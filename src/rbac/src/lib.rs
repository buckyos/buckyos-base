#![allow(dead_code)]
#![allow(unused)]

use casbin::RbacApi;
use casbin::{
    rhai::ImmutableString, CoreApi, DefaultModel, Enforcer, Filter, MemoryAdapter, MgmtApi,
};
use lazy_static::lazy_static;
use log::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

mod matcher;

pub use matcher::{matcher_cached_pattern_count, matcher_regex_compile_count};

/// Single-subject results kept per enforcer. When the table is full it is
/// emptied as a whole; a Zone's working set is about a thousand triples.
const RESULT_CACHE_CAPACITY: usize = 4096;

/// A summary line is logged every this many single-subject lookups.
const RESULT_CACHE_LOG_INTERVAL: u64 = 10_000;

/// `(subject, res_path, op)` exactly as passed to Casbin.
type ResultKey = (String, String, String);

/// The process enforcer, the model/policy text it was built from and the
/// single-subject results it has given.
///
/// A result depends only on the model, the policy and the triple: the matcher
/// functions (`keyMatch3`, `keyGet3`, `regexMatch`, `g`) read no clock or
/// outside state. Installing a new enforcer replaces the whole value, so no
/// result outlives the policy it was computed from. Evaluation errors are not
/// cached.
struct AppliedEnforcer {
    enforcer: Enforcer,
    model: String,
    policy: String,
    results: HashMap<ResultKey, bool>,
}

impl AppliedEnforcer {
    fn new(enforcer: Enforcer, model_str: &str, policy_str: &str) -> Self {
        Self {
            enforcer,
            model: model_str.to_string(),
            policy: policy_str.to_string(),
            results: HashMap::new(),
        }
    }

    fn is_built_from(&self, model_str: &str, policy_str: &str) -> bool {
        self.model == model_str && self.policy == policy_str
    }

    fn enforce_subject(&mut self, subject: &str, res_path: &str, op_name: &str) -> Option<bool> {
        let key = (
            subject.to_string(),
            res_path.to_string(),
            op_name.to_string(),
        );
        let cached = self.results.get(&key).copied();
        let result = match cached {
            Some(allowed) => {
                RESULT_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
                Some(allowed)
            }
            None => {
                SUBJECT_EVALUATIONS.fetch_add(1, Ordering::Relaxed);
                let result = enforce_subject(&self.enforcer, subject, res_path, op_name);
                if let Some(allowed) = result {
                    if self.results.len() >= RESULT_CACHE_CAPACITY {
                        self.results.clear();
                        RESULT_CACHE_FLUSHES.fetch_add(1, Ordering::Relaxed);
                    }
                    self.results.insert(key, allowed);
                }
                result
            }
        };
        let lookups = SUBJECT_LOOKUPS.fetch_add(1, Ordering::Relaxed) + 1;
        if lookups % RESULT_CACHE_LOG_INTERVAL == 0 {
            let stats = enforce_stats();
            info!(
                "rbac result cache: lookups={}, hits={}, evaluations={}, entries={}, capacity_flushes={}, enforcer_builds={}",
                stats.lookups,
                stats.hits,
                stats.evaluations,
                self.results.len(),
                stats.capacity_flushes,
                enforcer_build_count()
            );
        }
        result
    }
}

lazy_static! {
    static ref SYS_ENFORCE: Arc<Mutex<Option<AppliedEnforcer>>> = { Arc::new(Mutex::new(None)) };
    /// Serializes builds, so concurrent applies of one policy build it once.
    /// `enforce` only waits for the final swap, never for a build.
    static ref BUILD_LOCK: Mutex<()> = Mutex::new(());
}

static ENFORCER_BUILDS: AtomicU64 = AtomicU64::new(0);
static SUBJECT_LOOKUPS: AtomicU64 = AtomicU64::new(0);
static RESULT_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static SUBJECT_EVALUATIONS: AtomicU64 = AtomicU64::new(0);
static RESULT_CACHE_FLUSHES: AtomicU64 = AtomicU64::new(0);

/// Single-subject lookups since process start. `enforce` makes one per
/// subject it checks: the app, the user and, when used, the sudo user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnforceStats {
    pub lookups: u64,
    /// Lookups answered from the current enforcer's result table.
    pub hits: u64,
    /// Lookups that ran Casbin (`lookups - hits`).
    pub evaluations: u64,
    /// Times the result table was emptied because it was full.
    pub capacity_flushes: u64,
}

pub fn enforce_stats() -> EnforceStats {
    EnforceStats {
        lookups: SUBJECT_LOOKUPS.load(Ordering::Relaxed),
        hits: RESULT_CACHE_HITS.load(Ordering::Relaxed),
        evaluations: SUBJECT_EVALUATIONS.load(Ordering::Relaxed),
        capacity_flushes: RESULT_CACHE_FLUSHES.load(Ordering::Relaxed),
    }
}

pub enum SudoMode {
    None,
    Sudo(String), //userid
}

fn enforce_subject(
    enforcer: &Enforcer,
    subject: &str,
    res_path: &str,
    op_name: &str,
) -> Option<bool> {
    match enforcer.enforce((subject, res_path, op_name)) {
        Ok(res) => {
            debug!(
                "enforce {},{},{} result:{}",
                subject, res_path, op_name, res
            );
            Some(res)
        }
        Err(err) => {
            warn!("enforce error: {}", err);
            None
        }
    }
}

async fn build_enforcer(
    model_str: &str,
    policy_str: &str,
) -> Result<Enforcer, Box<dyn std::error::Error>> {
    let m = DefaultModel::from_str(model_str).await?;
    let mut e = Enforcer::new(m, MemoryAdapter::default()).await?;
    matcher::install_cached_matchers(&mut e);
    for line in policy_str.lines() {
        let line = line.trim();
        if !line.is_empty() && !line.starts_with('#') {
            let rule: Vec<String> = line.split(',').map(|s| s.trim().to_string()).collect();
            if rule[0] == "p" {
                e.add_policy(rule[1..].to_vec()).await?;
            } else if rule[0] == "g" {
                e.add_grouping_policy(rule[1..].to_vec()).await?;
            }
        }
    }
    ENFORCER_BUILDS.fetch_add(1, Ordering::Relaxed);
    Ok(e)
}

/// Build the enforcer from `model_str`/`policy_str` and install it, even when
/// the same text is already installed.
pub async fn create_enforcer(
    model_str: &str,
    policy_str: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let _build = BUILD_LOCK.lock().await;
    let e = build_enforcer(model_str, policy_str).await?;
    let mut enforcer = SYS_ENFORCE.lock().await;
    *enforcer = Some(AppliedEnforcer::new(e, model_str, policy_str));
    Ok(())
}

/// Install the enforcer for `model_str`/`policy_str` unless it is already the
/// installed one. Returns whether a new enforcer was built and installed.
///
/// A cache refresh that reads back the same policy is therefore free; any
/// change of the text (a grant, a revocation, a removed policy tail) rebuilds.
/// Callers that may race should serialize their read-then-apply, so an older
/// read is never applied after a newer one.
pub async fn apply_enforcer_policy(
    model_str: &str,
    policy_str: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    if is_enforcer_built_from(model_str, policy_str).await {
        return Ok(false);
    }
    let _build = BUILD_LOCK.lock().await;
    if is_enforcer_built_from(model_str, policy_str).await {
        return Ok(false);
    }
    let e = build_enforcer(model_str, policy_str).await?;
    let mut enforcer = SYS_ENFORCE.lock().await;
    *enforcer = Some(AppliedEnforcer::new(e, model_str, policy_str));
    info!(
        "rbac enforcer rebuilt for changed policy, model_bytes={}, policy_bytes={}",
        model_str.len(),
        policy_str.len()
    );
    Ok(true)
}

async fn is_enforcer_built_from(model_str: &str, policy_str: &str) -> bool {
    SYS_ENFORCE
        .lock()
        .await
        .as_ref()
        .is_some_and(|applied| applied.is_built_from(model_str, policy_str))
}

/// Enforcers built since process start.
pub fn enforcer_build_count() -> u64 {
    ENFORCER_BUILDS.load(Ordering::Relaxed)
}

// Use the configured RBAC enforcer to enforce access control.
pub async fn enforce(
    userid: &str,
    appid: &str,
    res_path: &str,
    op_name: &str,
    sudo: Option<SudoMode>,
) -> bool {
    // Held for the whole call: the result table needs no lock of its own.
    let mut applied = SYS_ENFORCE.lock().await;
    let Some(applied) = applied.as_mut() else {
        error!("enforcer is not initialized");
        return false;
    };

    //let roles = enforcer.get_roles_for_user(userid,None);
    //println!("roles for user {}: {:?}", userid, roles);
    //info!("roles for user {}: {:?}", userid, roles);

    let res2 = applied.enforce_subject(appid, res_path, op_name);
    if res2.is_none() {
        return false;
    }
    let res2 = res2.unwrap();
    if !res2 {
        return false;
    }

    let res = applied.enforce_subject(userid, res_path, op_name);
    if res.is_none() {
        return false;
    }
    let res = res.unwrap();
    if !res {
        let sudo_res = match sudo {
            Some(SudoMode::Sudo(sudo_userid)) => applied
                .enforce_subject(&sudo_userid, res_path, op_name)
                .unwrap_or(false),
            _ => false,
        };
        if !sudo_res {
            return false;
        }
    }

    return true;
}

//test
#[cfg(test)]
mod tests {
    use super::*;
    use casbin::{
        rhai::ImmutableString, CoreApi, DefaultModel, Enforcer, Filter, MemoryAdapter, MgmtApi,
    };
    use std::collections::HashMap;
    use tokio::test;

    const TEST_MODEL: &str = r#"
[request_definition]
r = sub,obj,act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _ # sub, role

[policy_effect]
e = priority(p.eft) || deny

[matchers]
m = (g(r.sub, p.sub) || r.sub == p.sub) && ((r.sub == keyGet3(r.obj, p.obj, p.sub) || keyGet3(r.obj, p.obj, p.sub) =="") && keyMatch3(r.obj,p.obj)) && regexMatch(r.act, p.act)
"#;

    const TEST_POLICY: &str = r#"
p, kernel, /config/*, read|write,allow
p, root, /config/*, read|write,allow

p, ood,/config/*,read,allow
p, ood,/config/agents/*/doc,read,allow
p, ood,/config/users/*/apps/*,read|write,allow
p, ood,/config/nodes/{device}/*,read|write,allow
p, ood,/config/services/*,read|write,allow
p, ood,/config/system/rbac/policy,read|write,allow
p, ood,/config/system/scheduler/*,read|write,allow

p, client,/config/boot/*, read,allow
p, client,/config/agents/*/doc,read,allow
p, client,/config/devices/{device}/*,read,allow
p, client,/config/devices/{device}/info,read|write,allow

p, service, /config/boot/*, read,allow
p, service, /config/agents/*/doc,read,allow
p, service,/config/services/{service}/*,read|write,allow
p, service,/config/services/*/info,read,allow
p, service,/config/users*,read,allow
p, service,/config/users/*/*,read,allow
p, service,/config/system/*,read,allow
p, scheduler,/config/services/*/*,read|write,allow
p, scheduler,/config/system/scheduler/*,read|write,allow

p, app, /config/boot/*, read,allow
p, app, /config/agents/*/doc,read,allow
p, app, /config/users/*/apps/{app}/settings,read|write,allow
p, app, /config/users/*/apps/{app}/spec,read,allow
p, app, /config/users/*/apps/{app}/info,read|write,allow
p, app, /config/services/*/info,read,allow

p, admin, /config/boot/*, read,allow
p, admin,/config/agents/*/doc,read|write,allow
p, admin,/config/users/{user}/*,read|write,allow
p, admin,/config/services/*,read|write,allow

p, user,/config/boot/*, read,allow
p, user,/config/agents/*/doc,read,allow
p, user,/config/users/{user}/*,read,allow
p, user,/config/users/{user}/apps/*/*,read|write,allow
p, user,/config/services/*/info,read,allow

g, node-daemon, kernel
g, scheduler, kernel
g, system-config, kernel
g, verify-hub, kernel
g, task-manager, kernel
g, kmsg, kernel
g, repo-service, kernel
g, aicc, kernel
g, msg-center, kernel
g, control-panel, kernel
g, buckycli, kernel
g, cyfs-gateway, kernel
"#;

    #[test]
    async fn test_simple_enforce() -> Result<(), Box<dyn std::error::Error>> {
        // 定义模型配置
        let model_str = r#"
[request_definition]
r = sub,act, obj 

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = priority(p.eft) || deny

[matchers]
m = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && regexMatch(r.act, p.act)
        "#;

        // 定义策略配置
        let policy_str = r#"
        p, owner, /config/*, read|write,allow
        p, owner, dfs://*, read|write,allow
        p, owner, fs://$device_id:/, read,allow
    
        p, kernel_service, /config/*, read,allow
        p, kernel_service, dfs://*, read,allow
        p, kernel_service, fs://$device_id:/, read,allow
    
        p, frame_service, /config/*, read,allow
        p, frame_service, dfs://*, read,allow
        p, frame_service, fs://$device_id:/, read,allow
    
        p, sudo_user, /config/*, read|write,allow
        p, sudo_user, dfs://*, read|write,allow
    
    
        p, user, dfs://homes/:userid, read|write,allow
        p, user, dfs://public,read|write,allow
        
    
        p, limit_user, dfs://homes/:userid, read,allow
    
        p, guest, dfs://public, read,allow
        p, bob,dfs://public,write,deny
    
        g, alice, owner
        g, bob, user
        g, charlie, user
        g, app1, app_service 
        "#;

        // 使用字符串创建 Casbin 模型和策略适配器
        let m = DefaultModel::from_str(model_str).await?;
        // 创建一个空的内存适配器
        let mut e = Enforcer::new(m, MemoryAdapter::default()).await?;

        // 手动加载策略
        for line in policy_str.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                let rule: Vec<String> = line.split(',').map(|s| s.trim().to_string()).collect();
                if rule[0] == "p" {
                    println!("add policy {:?}", &rule);
                    e.add_policy(rule[1..].to_vec()).await?;
                } else if rule[0] == "g" {
                    println!("add group policy {:?}", &rule);
                    e.add_grouping_policy(rule[1..].to_vec()).await?;
                }
            }
        }

        // 测试权限
        let alice_read_kv = e.enforce(("alice", "write", "/config/config")).unwrap();
        println!("Alice can write /config/config: {}", alice_read_kv); // true
        assert_eq!(alice_read_kv, true);

        Ok(())
    }

    #[test]
    async fn test_enforce() {
        std::env::set_var("BUCKY_LOG", "debug");
        buckyos_kit::init_logging("test_rbac", false);
        let mut policy_str = TEST_POLICY.to_string();
        policy_str = policy_str
            + r#"
g, sys-test, app
g, buckyos-filebrowser, app
g, ood1, ood
g, app1, app
g, lzc-laptop,client
g, alice,admin
g, smb-service,service
g, repo-service,service
g, bob,user
g, jarvis,app
p, su_bob,/config/users/bob/*,read|write,allow
        "#;
        create_enforcer(TEST_MODEL, &policy_str).await.unwrap();
        let res = enforce("ood", "node-daemon", "/config/boot/config", "read", None).await;
        assert_eq!(res, true);
        assert_eq!(
            enforce("ood1", "node-daemon", "/config/boot/config", "write", None).await,
            false
        );
        assert_eq!(
            enforce("bob", "kernel", "/config/boot/config", "write", None).await,
            false
        );
        assert_eq!(
            enforce(
                "scheduler",
                "ood1",
                "/config/system/scheduler/snapshot",
                "write",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce("jarvis", "bob", "/config/agents/jarvis/doc", "read", None).await,
            true
        );
        assert_eq!(
            enforce(
                "jarvis",
                "bob",
                "/config/services/task-manager/info",
                "read",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce(
                "ood1",
                "verify-hub",
                "/config/system/verify-hub/key",
                "read",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce("root", "node-daemon", "/config/boot/config", "write", None).await,
            true
        );
        assert_eq!(
            enforce(
                "ood1",
                "repo-service",
                "/config/services/repo-service/instance/ood1",
                "write",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce(
                "ood1",
                "smb-service",
                "/config/services/smb-service/latest_smb_items",
                "read",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce("ood1", "smb-service", "/config/boot/config", "read", None).await,
            true
        );
        assert_eq!(
            enforce(
                "ood1",
                "scheduler",
                "/config/users/alice/apps/app2/config",
                "write",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce(
                "bob",
                "node-daemon",
                "/config/users/alice/apps/app2",
                "read",
                None,
            )
            .await,
            false
        );
        assert_eq!(
            enforce(
                "bob",
                "app1",
                "/config/users/bob/apps/app1/settings",
                "read",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce(
                "bob",
                "control-panel",
                "/config/users/bob/settings",
                "read",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce(
                "bob",
                "control-panel",
                "/config/users/bob/settings",
                "write",
                None,
            )
            .await,
            false
        );
        assert_eq!(
            enforce(
                "bob",
                "control-panel",
                "/config/users/bob/settings",
                "write",
                Some(SudoMode::Sudo("su_bob".to_string())),
            )
            .await,
            true
        );
        assert_eq!(
            enforce(
                "su_bob",
                "control-panel",
                "/config/users/bob/settings",
                "write",
                None,
            )
            .await,
            true
        );

        assert_eq!(
            enforce(
                "ood1",
                "repo-service",
                "/config/services/verify-hub/info",
                "read",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce("ood1", "cyfs-gateway", "/config/boot/config", "read", None).await,
            true
        );
        //app1 can read and write config and info
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "/config/users/alice/apps/app1/spec",
                "read",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "/config/users/alice/apps/app1/spec",
                "write",
                None,
            )
            .await,
            false
        );
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "/config/users/alice/apps/app1/info",
                "read",
                None,
            )
            .await,
            true
        );
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "/config/users/alice/apps/app1/info",
                "write",
                None,
            )
            .await,
            true
        );

        assert_eq!(
            enforce(
                "root",
                "app1",
                "/config/users/alice/apps/app1/settings",
                "write",
                None,
            )
            .await,
            true
        );

        //can not read and write app2
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "/config/users/alice/apps/app2/settings",
                "write",
                None,
            )
            .await,
            false
        );
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "/config/users/alice/apps/app2/info",
                "read",
                None,
            )
            .await,
            false
        );
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "dfs://users/alice/appdata/app2/readme.txt",
                "write",
                None,
            )
            .await,
            false
        );
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "dfs://users/alice/appdata/app2/readme.txt",
                "read",
                None,
            )
            .await,
            false
        );
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "dfs://users/alice/cache/app2/readme_cache.txt",
                "write",
                None,
            )
            .await,
            false
        );
        assert_eq!(
            enforce(
                "alice",
                "app1",
                "dfs://users/alice/cache/app2/readme_cache.txt",
                "read",
                None,
            )
            .await,
            false
        );
        assert_eq!(true, true);
        assert_eq!(false, false);
        //su_alice has more permission than alice
        //assert_eq!(enforce("su_alice", "control_panel", "/config/users/alice/apps/app2/config", "write").await, true);
    }
}
