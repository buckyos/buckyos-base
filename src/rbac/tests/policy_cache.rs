//! The process enforcer with the cached matcher functions, against plain
//! Casbin on the BuckyOS model and default policy (fixtures copied from
//! buckyos `kernel/buckyos-api/src/rbac_config.rs`).
//!
//! The enforcer and the counters are process-wide, so every test here holds
//! `SERIAL`. `cargo test -p rbac --release --test policy_cache -- --include-ignored --nocapture`
//! runs the full equivalence matrix and prints the benchmark figures.

use casbin::{CoreApi, DefaultModel, Enforcer, MemoryAdapter, MgmtApi};
use lazy_static::lazy_static;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::sync::Mutex;

const MODEL: &str = include_str!("fixtures/buckyos_model.conf");
const DEFAULT_POLICY: &str = include_str!("fixtures/buckyos_policy.csv");

/// Zone tail in the shape the scheduler writes it.
const ZONE_TAIL: &str = r#"
g, alice, admin
g, su_alice, su_admin
g, bob, users
g, su_bob, su_users
g, carol, limited
g, ood1, ood
g, node2, node
g, app:notes, app
g, system:workflow, system
g, did:web:xiaobai.test.buckyos.io, agent
g, app:xiaobai.test.buckyos.io, agent_runtime
"#;

lazy_static! {
    static ref SERIAL: Mutex<()> = Mutex::new(());
}

struct CountingAlloc;

static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn policy_with(tail: &str) -> String {
    format!("{}\n{}", DEFAULT_POLICY.trim(), tail.trim())
}

/// Plain Casbin, built the way `rbac` built it before the cached matchers.
async fn reference_enforcer(policy: &str) -> Enforcer {
    let mut e = Enforcer::new(
        DefaultModel::from_str(MODEL).await.unwrap(),
        MemoryAdapter::default(),
    )
    .await
    .unwrap();
    for line in policy.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let rule: Vec<String> = line.split(',').map(|s| s.trim().to_string()).collect();
        if rule[0] == "p" {
            e.add_policy(rule[1..].to_vec()).await.unwrap();
        } else if rule[0] == "g" {
            e.add_grouping_policy(rule[1..].to_vec()).await.unwrap();
        }
    }
    e
}

const SUBJECTS: &[&str] = &[
    "alice",
    "su_alice",
    "bob",
    "su_bob",
    "carol",
    "mallory",
    "ood1",
    "node2",
    "root",
    "app:notes",
    "app:unknown",
    "app:xiaobai.test.buckyos.io",
    "did:web:xiaobai.test.buckyos.io",
    "system:control-panel",
    "system:msg-center",
    "system:scheduler",
    "system:homestation",
    "system:workflow",
    "system:node-daemon",
    "张三",
];

const RESOURCES: &[&str] = &[
    "obj://config/boot/config",
    "obj://config/system/rbac/policy",
    "obj://config/system/content_registry",
    "obj://config/security/alice/key",
    "obj://config/users",
    "obj://config/users/alice",
    "obj://config/users/alice/profile",
    "obj://config/users/alice/settings",
    "obj://config/users/bob/profile",
    "obj://config/users/alice/content_defaults",
    "obj://config/users/alice/apps/notes/settings",
    "obj://config/users/alice/apps/notes/spec",
    "obj://config/users/bob/apps/notes/settings",
    "obj://config/users/alice/agents",
    "obj://config/users/alice/agents/xiaobai.test.buckyos.io/spec",
    "obj://config/users/alice/agents/xiaobai.test.buckyos.io/profile",
    "obj://config/users/bob/agents/xiaobai.test.buckyos.io/settings",
    "obj://config/services/msg-center/info",
    "obj://config/services/msg-center/settings",
    "obj://config/services/notes@alice/instances/ood1",
    "obj://config/services/notes@alice@x/instances/ood1",
    "obj://config/services/workflow/state",
    "obj://msg-center/objects",
    "obj://msg-center/notify",
    "obj://msg-center/group",
    "obj://msg-center/inbox/did:web:alice.test.buckyos.io",
    "obj://msg-center/owners/did:web:xiaobai.test.buckyos.io",
    "obj://task/alice",
    "obj://task/bob",
    "obj://config/users/张三/profile",
    "obj://config/users/a+b/apps/x.y/settings",
    "dfs://homes/alice",
];

const ACTIONS: &[&str] = &[
    "read",
    "write",
    "create",
    "delete",
    "list",
    "all",
    "subscribe",
];

async fn compare_with_casbin(subjects: &[&str], resources: &[&str], actions: &[&str]) {
    let policy = policy_with(ZONE_TAIL);
    let reference = reference_enforcer(&policy).await;
    rbac::create_enforcer(MODEL, &policy).await.unwrap();

    let mut allowed = 0;
    let mut compared = 0;
    for subject in subjects {
        for resource in resources {
            for action in actions {
                let expected = reference.enforce((*subject, *resource, *action)).unwrap();
                // Same subject on the app and user side: one subject's answer.
                let actual = rbac::enforce(subject, subject, resource, action, None).await;
                assert_eq!(actual, expected, "{subject} {action} {resource}");
                allowed += usize::from(expected);
                compared += 1;
            }
        }
    }
    assert!(
        allowed > compared / 10 && allowed < compared * 9 / 10,
        "{allowed}/{compared}"
    );
}

#[tokio::test]
async fn cached_enforcer_matches_casbin_on_buckyos_policy() {
    let _serial = SERIAL.lock().await;
    // Every other subject and resource keeps the debug run short; the full
    // matrix is `full_matrix_matches_casbin`.
    let subjects: Vec<_> = SUBJECTS.iter().copied().step_by(2).collect();
    let resources: Vec<_> = RESOURCES.iter().copied().step_by(2).collect();
    compare_with_casbin(&subjects, &resources, &["read", "write", "all"]).await;
}

#[tokio::test]
#[ignore = "slow in debug builds; run with --release -- --ignored"]
async fn full_matrix_matches_casbin() {
    let _serial = SERIAL.lock().await;
    compare_with_casbin(SUBJECTS, RESOURCES, ACTIONS).await;
}

#[tokio::test]
async fn sudo_and_two_sided_checks_are_unchanged() {
    let _serial = SERIAL.lock().await;
    rbac::create_enforcer(MODEL, &policy_with(ZONE_TAIL))
        .await
        .unwrap();
    let settings = "obj://config/users/bob/apps/notes/settings";
    assert!(rbac::enforce("bob", "app:notes", settings, "write", None).await);
    assert!(!rbac::enforce("alice", "app:notes", settings, "write", None).await);
    assert!(!rbac::enforce("bob", "app:unknown", settings, "read", None).await);
    let profile = "obj://config/users/alice/profile";
    assert!(rbac::enforce("alice", "system:control-panel", profile, "write", None).await);
    assert!(!rbac::enforce("bob", "system:control-panel", profile, "write", None).await);
    assert!(
        rbac::enforce(
            "bob",
            "system:control-panel",
            profile,
            "write",
            Some(rbac::SudoMode::Sudo("su_alice".to_string())),
        )
        .await
    );
}

#[tokio::test]
async fn apply_rebuilds_only_for_changed_policy() {
    let _serial = SERIAL.lock().await;
    let base = policy_with(ZONE_TAIL);
    let probe = "obj://config/users/carol/apps/notes/settings";
    rbac::create_enforcer(MODEL, &base).await.unwrap();
    let builds = rbac::enforcer_build_count();

    // A TTL refresh reads back the same text again and again.
    for _ in 0..50 {
        assert!(!rbac::apply_enforcer_policy(MODEL, &base).await.unwrap());
    }
    assert_eq!(rbac::enforcer_build_count(), builds);
    assert!(!rbac::enforce("carol", "app:notes", probe, "write", None).await);

    // Grant.
    let granted = policy_with(&format!(
        "{ZONE_TAIL}\np, carol, {probe}, read|write, allow"
    ));
    assert!(rbac::apply_enforcer_policy(MODEL, &granted).await.unwrap());
    assert_eq!(rbac::enforcer_build_count(), builds + 1);
    assert!(rbac::enforce("carol", "app:notes", probe, "write", None).await);
    assert!(!rbac::apply_enforcer_policy(MODEL, &granted).await.unwrap());

    // Revocation.
    assert!(rbac::apply_enforcer_policy(MODEL, &base).await.unwrap());
    assert!(!rbac::enforce("carol", "app:notes", probe, "write", None).await);

    // Removed policy tail: the default policy alone.
    let alice_profile = "obj://config/users/alice/profile";
    assert!(
        rbac::enforce(
            "alice",
            "system:control-panel",
            alice_profile,
            "write",
            None
        )
        .await
    );
    assert!(rbac::apply_enforcer_policy(MODEL, DEFAULT_POLICY)
        .await
        .unwrap());
    assert!(
        !rbac::enforce(
            "alice",
            "system:control-panel",
            alice_profile,
            "write",
            None
        )
        .await
    );
    assert_eq!(rbac::enforcer_build_count(), builds + 3);

    // An invalid policy leaves the installed enforcer in place.
    assert!(rbac::apply_enforcer_policy("[matchers]\nm = (", &base)
        .await
        .is_err());
    assert!(
        !rbac::enforce(
            "alice",
            "system:control-panel",
            alice_profile,
            "write",
            None
        )
        .await
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_applies_of_one_policy_build_once() {
    let _serial = SERIAL.lock().await;
    rbac::create_enforcer(MODEL, DEFAULT_POLICY).await.unwrap();
    let builds = rbac::enforcer_build_count();
    let policy = policy_with(ZONE_TAIL);
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let policy = policy.clone();
            tokio::spawn(async move { rbac::apply_enforcer_policy(MODEL, &policy).await.unwrap() })
        })
        .collect();
    let mut installed = 0;
    for task in tasks {
        installed += usize::from(task.await.unwrap());
    }
    assert_eq!(installed, 1);
    assert_eq!(rbac::enforcer_build_count(), builds + 1);
    assert!(
        rbac::enforce(
            "alice",
            "system:control-panel",
            "obj://config/users/alice/profile",
            "write",
            None
        )
        .await
    );
}

/// A request mix in the shape msg-center and system-config see.
const BENCH_REQUESTS: &[(&str, &str, &str, &str)] = &[
    (
        "alice",
        "system:control-panel",
        "obj://config/users/alice/profile",
        "read",
    ),
    (
        "alice",
        "app:xiaobai.test.buckyos.io",
        "obj://msg-center/inbox/did:web:alice.test.buckyos.io",
        "read",
    ),
    (
        "bob",
        "app:notes",
        "obj://config/users/bob/apps/notes/settings",
        "write",
    ),
    (
        "ood1",
        "system:msg-center",
        "obj://config/users/alice/agents/xiaobai.test.buckyos.io/spec",
        "read",
    ),
    (
        "ood1",
        "system:homestation",
        "obj://msg-center/owners/did:web:alice.test.buckyos.io",
        "read",
    ),
    ("alice", "app:notes", "obj://msg-center/notify", "write"),
    (
        "bob",
        "app:notes",
        "obj://config/users/alice/profile",
        "read",
    ),
];

struct Measure {
    seconds: f64,
    allocs: u64,
    bytes: u64,
}

async fn measure<F, Fut>(rounds: usize, mut run: F) -> Measure
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let calls = ALLOC_CALLS.load(Ordering::Relaxed);
    let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
    let started = Instant::now();
    for _ in 0..rounds {
        run().await;
    }
    Measure {
        seconds: started.elapsed().as_secs_f64(),
        allocs: ALLOC_CALLS.load(Ordering::Relaxed) - calls,
        bytes: ALLOC_BYTES.load(Ordering::Relaxed) - bytes,
    }
}

#[tokio::test]
async fn cached_matchers_stop_recompiling_and_allocating() {
    let _serial = SERIAL.lock().await;
    let policy = policy_with(ZONE_TAIL);
    let reference = reference_enforcer(&policy).await;
    rbac::create_enforcer(MODEL, &policy).await.unwrap();
    let rounds = 20;
    let requests = (rounds * BENCH_REQUESTS.len()) as f64;

    let before = measure(rounds, || async {
        for (user, app, resource, action) in BENCH_REQUESTS {
            let allowed = reference.enforce((*app, *resource, *action)).unwrap()
                && reference.enforce((*user, *resource, *action)).unwrap();
            std::hint::black_box(allowed);
        }
    })
    .await;

    // Warm the pattern caches and the result table, then measure: repeated
    // requests are answered from the table.
    for (user, app, resource, action) in BENCH_REQUESTS {
        rbac::enforce(user, app, resource, action, None).await;
    }
    let compiles = rbac::matcher_regex_compile_count();
    let patterns = rbac::matcher_cached_pattern_count();
    let after = measure(rounds, || async {
        for (user, app, resource, action) in BENCH_REQUESTS {
            std::hint::black_box(rbac::enforce(user, app, resource, action, None).await);
        }
    })
    .await;
    assert_eq!(rbac::matcher_regex_compile_count(), compiles);

    // Distinct request paths are inputs, never cached patterns. Each of these
    // requests is new, so both subjects are evaluated.
    let distinct_paths = 2_000;
    let evaluated = measure(1, || async {
        for i in 0..distinct_paths {
            let inbox = format!("obj://msg-center/inbox/did:web:user{i}.test.buckyos.io");
            let profile = format!("obj://config/users/user{i}/profile");
            rbac::enforce("alice", "app:xiaobai.test.buckyos.io", &inbox, "read", None).await;
            rbac::enforce("alice", "system:control-panel", &profile, "read", None).await;
        }
    })
    .await;
    assert_eq!(rbac::matcher_regex_compile_count(), compiles);
    assert_eq!(rbac::matcher_cached_pattern_count(), patterns);
    let evaluated_requests = (2 * distinct_paths) as f64;

    println!(
        "casbin built-ins:            {:.1} us/request, {:.0} allocs/request, {:.0} KiB/request",
        before.seconds * 1e6 / requests,
        before.allocs as f64 / requests,
        before.bytes as f64 / requests / 1024.0
    );
    println!(
        "cached matchers, evaluated:  {:.1} us/request, {:.0} allocs/request, {:.1} KiB/request; {} patterns cached, {} regex compiles in total",
        evaluated.seconds * 1e6 / evaluated_requests,
        evaluated.allocs as f64 / evaluated_requests,
        evaluated.bytes as f64 / evaluated_requests / 1024.0,
        patterns,
        compiles
    );
    println!(
        "repeated, from result table: {:.2} us/request, {:.0} allocs/request, {:.2} KiB/request",
        after.seconds * 1e6 / requests,
        after.allocs as f64 / requests,
        after.bytes as f64 / requests / 1024.0
    );
    assert!(
        evaluated.bytes as f64 / evaluated_requests * 20.0 < before.bytes as f64 / requests,
        "{} vs {}",
        evaluated.bytes,
        before.bytes
    );
    assert!(after.bytes * 20 < before.bytes, "{} vs {}", after.bytes, before.bytes);
}

/// `rbac::enforce`'s two-sided check, sudo included, on plain Casbin.
fn reference_enforce(
    reference: &Enforcer,
    user: &str,
    app: &str,
    resource: &str,
    action: &str,
    sudo_user: Option<&str>,
) -> bool {
    let allows = |subject: &str| reference.enforce((subject, resource, action)).unwrap();
    allows(app) && (allows(user) || sudo_user.is_some_and(|sudo| allows(sudo)))
}

struct Request {
    user: &'static str,
    app: &'static str,
    resource: &'static str,
    action: &'static str,
    sudo_user: Option<&'static str>,
}

fn result_cache_requests() -> Vec<Request> {
    let users = ["alice", "bob", "carol", "mallory"];
    let apps = [
        "app:notes",
        "app:unknown",
        "system:control-panel",
        "app:xiaobai.test.buckyos.io",
    ];
    let resources = [
        "obj://config/users/alice/profile",
        "obj://config/users/bob/profile",
        "obj://config/users/bob/apps/notes/settings",
        "obj://config/users/carol/apps/notes/settings",
        "obj://config/users/alice/agents/xiaobai.test.buckyos.io/spec",
        "obj://config/services/msg-center/info",
        "obj://msg-center/notify",
        "obj://msg-center/inbox/did:web:alice.test.buckyos.io",
    ];
    let mut requests = Vec::new();
    for resource in resources {
        for action in ["read", "write"] {
            for app in apps {
                for user in users {
                    // The same request without and with a sudo session.
                    for sudo_user in [None, Some("su_alice")] {
                        requests.push(Request {
                            user,
                            app,
                            resource,
                            action,
                            sudo_user,
                        });
                    }
                }
            }
        }
    }
    requests
}

/// Plain Casbin's answers, one evaluation per distinct triple (plain Casbin
/// is slow in debug builds).
fn reference_results(reference: &Enforcer, requests: &[Request]) -> Vec<bool> {
    let mut memo = std::collections::HashMap::new();
    let mut allows = |subject: &str, resource: &str, action: &str| {
        *memo
            .entry((subject.to_string(), resource.to_string(), action.to_string()))
            .or_insert_with(|| reference.enforce((subject, resource, action)).unwrap())
    };
    requests
        .iter()
        .map(|r| {
            allows(r.app, r.resource, r.action)
                && (allows(r.user, r.resource, r.action)
                    || r.sudo_user
                        .is_some_and(|sudo| allows(sudo, r.resource, r.action)))
        })
        .collect()
}

/// Runs every request through `rbac::enforce` and checks each answer.
async fn replay(requests: &[Request], expected: &[bool], phase: &str) {
    for (r, expected) in requests.iter().zip(expected) {
        let sudo = r
            .sudo_user
            .map(|user| rbac::SudoMode::Sudo(user.to_string()));
        assert_eq!(
            rbac::enforce(r.user, r.app, r.resource, r.action, sudo).await,
            *expected,
            "{phase}: {} via {} {} {} sudo={:?}",
            r.user,
            r.app,
            r.action,
            r.resource,
            r.sudo_user
        );
    }
}

fn tail_without(line: &str) -> String {
    let tail: Vec<_> = ZONE_TAIL
        .lines()
        .filter(|l| l.trim() != line)
        .collect();
    assert_ne!(tail.join("\n").trim(), ZONE_TAIL.trim(), "{line} not in tail");
    tail.join("\n")
}

/// Request by request, the cached results equal plain Casbin's, across a
/// grant, a revocation, a removal from a role group and a reload of the same
/// text, each installed after the previous policy's results were cached.
#[tokio::test]
async fn result_cache_follows_every_policy_change() {
    let _serial = SERIAL.lock().await;
    let requests = result_cache_requests();
    let carol_settings = "obj://config/users/carol/apps/notes/settings";
    let bob_settings = "obj://config/users/bob/apps/notes/settings";
    let phases = [
        ("base", policy_with(ZONE_TAIL), true),
        (
            "grant carol",
            policy_with(&format!(
                "{ZONE_TAIL}\np, carol, {carol_settings}, read|write, allow"
            )),
            false,
        ),
        // Revokes `app:notes` as an app.
        ("revoke app:notes", policy_with(&tail_without("g, app:notes, app")), true),
        ("remove bob from users", policy_with(&tail_without("g, bob, users")), false),
        ("base again", policy_with(ZONE_TAIL), true),
    ];
    // Probes whose answer flips at the given phase.
    let probes = [
        ("grant carol", "carol", "app:notes", carol_settings, "write", true),
        ("revoke app:notes", "bob", "app:notes", bob_settings, "write", false),
        (
            "remove bob from users",
            "bob",
            "system:control-panel",
            "obj://config/users/bob/profile",
            "write",
            false,
        ),
        ("base again", "bob", "app:notes", bob_settings, "write", true),
    ];

    let mut previous: Option<Vec<bool>> = None;
    for (phase, policy, via_create) in &phases {
        let expected = reference_results(&reference_enforcer(policy).await, &requests);
        if *via_create {
            rbac::create_enforcer(MODEL, policy).await.unwrap();
        } else {
            assert!(rbac::apply_enforcer_policy(MODEL, policy).await.unwrap());
        }
        // The first request after the install already has the new answer.
        for (at, user, app, resource, action, allowed) in probes {
            if at == *phase {
                assert_eq!(
                    rbac::enforce(user, app, resource, action, None).await,
                    allowed,
                    "{phase}: {user} via {app} {action} {resource}"
                );
            }
        }

        let first_pass = rbac::enforce_stats();
        replay(&requests, &expected, phase).await;
        let second_pass = rbac::enforce_stats();
        assert!(second_pass.evaluations > first_pass.evaluations, "{phase}");
        // Same requests again: every answer comes from the table and is still
        // the reference answer.
        replay(&requests, &expected, phase).await;
        let done = rbac::enforce_stats();
        assert_eq!(done.evaluations, second_pass.evaluations, "{phase}");
        assert_eq!(
            done.hits - second_pass.hits,
            done.lookups - second_pass.lookups,
            "{phase}"
        );

        if let Some(previous) = previous {
            let changed = previous.iter().zip(&expected).filter(|(a, b)| a != b).count();
            assert!(changed > 0, "{phase} changed no answer");
        }
        // Reading back the installed text keeps the table.
        assert!(!rbac::apply_enforcer_policy(MODEL, policy).await.unwrap());
        replay(&requests, &expected, phase).await;
        assert_eq!(rbac::enforce_stats().evaluations, done.evaluations);
        previous = Some(expected);
    }
}

/// Distinct paths fill the table; a full table is emptied, so it never grows
/// past the bound, and answers stay those of plain Casbin.
#[tokio::test]
async fn result_cache_is_bounded() {
    let _serial = SERIAL.lock().await;
    let policy = policy_with(ZONE_TAIL);
    let reference = reference_enforcer(&policy).await;
    rbac::create_enforcer(MODEL, &policy).await.unwrap();
    let start = rbac::enforce_stats();
    let app = "app:xiaobai.test.buckyos.io";
    let inbox = |i: usize| format!("obj://msg-center/inbox/did:web:user{i}.test.buckyos.io");
    let paths = 5_000;
    for i in 0..paths {
        let path = inbox(i);
        let allowed = rbac::enforce("alice", app, &path, "read", None).await;
        if i % 97 == 0 {
            assert_eq!(
                allowed,
                reference_enforce(&reference, "alice", app, &path, "read", None)
            );
        }
    }
    let filled = rbac::enforce_stats();
    // Two distinct subjects per path, all new: every lookup evaluated.
    let evaluations = filled.evaluations - start.evaluations;
    assert_eq!(evaluations, 2 * paths as u64);
    assert_eq!(filled.hits, start.hits);
    // Insert n into an empty table of capacity c: (n - 1) / c flushes.
    assert_eq!(
        filled.capacity_flushes - start.capacity_flushes,
        (evaluations - 1) / 4096
    );

    // The newest path is still cached, the oldest was flushed.
    assert!(rbac::enforce("alice", app, &inbox(paths - 1), "read", None).await);
    assert_eq!(rbac::enforce_stats().evaluations, filled.evaluations);
    assert!(rbac::enforce("alice", app, &inbox(0), "read", None).await);
    assert_eq!(rbac::enforce_stats().evaluations, filled.evaluations + 2);
}
