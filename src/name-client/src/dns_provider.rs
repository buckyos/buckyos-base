#![allow(unused)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use buckyos_kit::buckyos_get_unix_timestamp;
use hickory_resolver::config::*;
use hickory_resolver::lookup_ip::LookupIp;
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{RData, RecordType as HickoryRecordType};
use hickory_resolver::proto::xfer::Protocol;
use hickory_resolver::proto::ProtoErrorKind;
use hickory_resolver::{ResolveError, TokioResolver};
use jsonwebtoken::DecodingKey;
use serde_json::json;

use crate::resolver::{Carrier, ResolveOpts, Revision, Source, SourceAnswer, SourceRef, SourceTier};
use crate::{DidDocType, NameInfo, NsProvider, RecordType};
use std::collections::HashMap as StdHashMap;
use name_lib::*;
pub struct DnsProvider {
    dns_server: Option<String>,
    /// 一次 TXT 查询解析出的全部文档(owner / boot / zone / device)短期缓存,
    /// 避免同一名字的多种类型查询重复发 DNS。
    txt_cache: std::sync::Mutex<StdHashMap<String, (StdHashMap<String, EncodedDocument>, u64)>>,
}

const TXT_DOCS_CACHE_SECS: u64 = 30;

impl DnsProvider {
    pub fn new(dns_server: Option<String>) -> Self {
        Self {
            dns_server,
            txt_cache: std::sync::Mutex::new(StdHashMap::new()),
        }
    }

    pub fn new_with_config(config: serde_json::Value) -> NSResult<Self> {
        let dns_server = config
            .get("dns_server")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Ok(Self::new(dns_server))
    }

    fn build_resolver(&self) -> NSResult<TokioResolver> {
        let mut builder = if let Some(dns_server) = &self.dns_server {
            let dns_ip_addr = if let Ok(ip) = IpAddr::from_str(dns_server) {
                SocketAddr::new(ip, 53)
            } else {
                SocketAddr::from_str(dns_server).map_err(|e| {
                    NSError::ReadLocalFileError(format!("Invalid dns server: {}", e))
                })?
            };
            let name_server_configs = vec![
                NameServerConfig::new(dns_ip_addr, Protocol::Udp),
                NameServerConfig::new(dns_ip_addr, Protocol::Tcp),
            ];
            let server_config = ResolverConfig::from_parts(None, vec![], name_server_configs);
            TokioResolver::builder_with_config(server_config, TokioConnectionProvider::default())
        } else {
            TokioResolver::builder_tokio()
                .map_err(|e| NSError::Failed(format!("create system resolver failed! {}", e)))?
        };

        let resolver_opts = builder.options_mut();
        resolver_opts.edns0 = true;
        resolver_opts.try_tcp_on_error = true;

        Ok(builder.build())
    }

    async fn lookup_txt(resolver: &TokioResolver, name: &str) -> Result<NameInfo, ResolveError> {
        //TODO: 这里似乎有崩溃bug，需要排查
        debug!("dns query TXT: {}", name);
        let response = resolver.txt_lookup(name).await?;
        let mut txt_vec = Vec::new();
        for record in response.iter() {
            let txt = record
                .txt_data()
                .iter()
                .map(|s| -> String { String::from_utf8_lossy(s).to_string() })
                .collect::<Vec<String>>()
                .join("");
            txt_vec.push(txt);
        }

        debug!("lookup txt success! {}", name);
        let ttl = response
            .as_lookup()
            .record_iter()
            .next()
            .map(|r| r.ttl())
            .unwrap_or(300);
        Ok(NameInfo {
            name: name.to_string(),
            address: Vec::new(),
            cname: None,
            txt: txt_vec,
            caa: Vec::new(),
            ptr_records: Vec::new(),
            iat: buckyos_get_unix_timestamp(),
            ttl: Some(ttl),
        })
    }
}

/// 区分 DNS 的三种"没有记录":NXDOMAIN 是 `NotFound`,NODATA 是 `NoRecord`,
/// 没得到有效回答(超时、SERVFAIL、REFUSED 等)是 `Failed`。hickory 把 SERVFAIL 和
/// REFUSED 也报成 no records found,所以必须看应答码。
fn lookup_error(name: &str, record_type: HickoryRecordType, err: ResolveError) -> NSError {
    match err.proto().map(|err| err.kind()) {
        Some(ProtoErrorKind::NoRecordsFound {
            response_code: ResponseCode::NXDomain,
            ..
        }) => NSError::NotFound(format!("domain {}", name)),
        Some(ProtoErrorKind::NoRecordsFound {
            response_code: ResponseCode::NoError,
            ..
        }) => NSError::NoRecord(format!("{} {}", name, record_type)),
        _ => {
            warn!("lookup {} {} failed! {}", name, record_type, err);
            NSError::Failed(format!("lookup {} {} failed! {}", name, record_type, err))
        }
    }
}

#[async_trait::async_trait]
impl NsProvider for DnsProvider {
    fn get_id(&self) -> String {
        return "dns provider".to_string();
    }

    async fn query(
        &self,
        name: &str,
        record_type: Option<RecordType>,
        from_ip: Option<IpAddr>,
    ) -> NSResult<NameInfo> {
        let resolver = self.build_resolver()?;

        match record_type.unwrap_or(RecordType::A) {
            RecordType::TXT => {
                return Self::lookup_txt(&resolver, name)
                    .await
                    .map_err(|err| lookup_error(name, HickoryRecordType::TXT, err));
            }
            RecordType::CAA => {
                debug!("dns query CAA: {}", name);
                let response = resolver
                    .lookup(name, HickoryRecordType::CAA)
                    .await
                    .map_err(|err| lookup_error(name, HickoryRecordType::CAA, err))?;
                let ttl = response
                    .record_iter()
                    .next()
                    .map(|r| r.ttl())
                    .unwrap_or(300);
                let caa = response
                    .iter()
                    .filter_map(|rdata| match rdata {
                        RData::CAA(caa) => Some(caa.to_string()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let name_info = NameInfo {
                    name: name.to_string(),
                    address: Vec::new(),
                    cname: None,
                    txt: Vec::new(),
                    caa,
                    ptr_records: Vec::new(),
                    iat: buckyos_get_unix_timestamp(),
                    ttl: Some(ttl),
                };
                return Ok(name_info);
            }
            RecordType::HTTPS => {
                let mut name_info = NameInfo::new(name);
                name_info.ttl = Some(300);
                return Ok(name_info);
            }
            RecordType::A | RecordType::AAAA => {
                debug!("dns query ip: {}", name);
                // 没有指定类型才是"任意地址":先 A 后 AAAA。指定了 A 就不能用 AAAA 的结果
                // 代替,否则 A 的"没有"和"失败"都会被掩盖。
                let ip_type = match record_type {
                    Some(RecordType::AAAA) => HickoryRecordType::AAAA,
                    _ => HickoryRecordType::A,
                };
                let response = if record_type.is_none() {
                    resolver.lookup_ip(name).await
                } else {
                    resolver.lookup(name, ip_type).await.map(LookupIp::from)
                }
                .map_err(|err| lookup_error(name, ip_type, err))?;
                let addrs = response.iter().collect();
                let ttl = response
                    .as_lookup()
                    .record_iter()
                    .next()
                    .map(|r| r.ttl())
                    .unwrap_or(0);
                let name_info = NameInfo {
                    name: name.to_string(),
                    address: addrs,
                    cname: None,
                    txt: Vec::new(),
                    caa: Vec::new(),
                    ptr_records: Vec::new(),
                    iat: buckyos_get_unix_timestamp(),
                    ttl: Some(ttl),
                };
                return Ok(name_info);
            }
            RecordType::PTR => {
                debug!("dns query PTR: {}", name);

                let ip = IpAddr::from_str(name).map_err(|e| {
                    NSError::InvalidParam(format!(
                        "PTR query requires IP input, got '{}': {}",
                        name, e
                    ))
                })?;
                let response = resolver
                    .reverse_lookup(ip)
                    .await
                    .map_err(|err| lookup_error(name, HickoryRecordType::PTR, err))?;

                let mut ptr_records = Vec::new();
                for ptr in response.iter() {
                    ptr_records.push(ptr.to_utf8());
                }
                let ttl = response
                    .as_lookup()
                    .record_iter()
                    .next()
                    .map(|r| r.ttl())
                    .unwrap_or(0);

                let name_info = NameInfo {
                    name: name.to_string(),
                    address: Vec::new(),
                    cname: None,
                    txt: Vec::new(),
                    caa: Vec::new(),
                    ptr_records,
                    iat: buckyos_get_unix_timestamp(),
                    ttl: Some(ttl),
                };
                return Ok(name_info);
            }
            _ => {
                return Err(NSError::Failed(format!(
                    "Invalid record type: {:?}",
                    record_type
                )));
            }
        }
    }

}


impl DnsProvider {
    /// 从 TXT 记录解析出该名字下的全部 DID 文档(owner / boot / zone / device)。
    pub async fn query_did_documents(
        &self,
        did: &DID,
        from_ip: Option<IpAddr>,
    ) -> NSResult<StdHashMap<String, EncodedDocument>> {
        let host = did.to_host_name();
        let now = buckyos_get_unix_timestamp();
        if let Some((docs, until)) = self.txt_cache.lock().unwrap().get(&host).cloned() {
            if until > now {
                return Ok(docs);
            }
        }
        // DID 解析只分"没有文档"(NotFound,可缓存)和"失败"(Failed,触发退避),
        // 界线沿用 hickory 的 no records found,不随 `query` 的细分改变。
        let resolver = self.build_resolver()?;
        let name_info = Self::lookup_txt(&resolver, &host).await.map_err(|err| {
            if err.is_no_records_found() {
                return NSError::NotFound(format!("no TXT record for {}", host));
            }
            warn!("lookup txt failed! {}", err);
            NSError::Failed(format!("lookup txt failed! {}", err))
        })?;
        let docs = name_info.parse_txt_record_to_did_documents()?;
        let mut cache = self.txt_cache.lock().unwrap();
        if cache.len() > 256 {
            cache.retain(|_, (_, until)| *until > now);
        }
        cache.insert(host, (docs.clone(), now + TXT_DOCS_CACHE_SECS));
        Ok(docs)
    }
}

/// DNS TXT 只用于 current-zone 自举(注册为 zone-bootstrap normal 来源):
/// 没有发布状态机和负状态信令,只贡献候选。
#[async_trait::async_trait]
impl Source for DnsProvider {
    fn id(&self) -> String {
        "dns-provider".to_string()
    }

    async fn get_document(
        &self,
        did: &DID,
        doc_type: &DidDocType,
        _revision: &Revision,
        _opts: &ResolveOpts,
    ) -> SourceAnswer {
        let sref = SourceRef::provider(self.id(), SourceTier::Normal);
        let own = match self.query_did_documents(did, None).await {
            Ok(documents) => match documents.get(doc_type.as_str()) {
                Some(doc) => return SourceAnswer::new(sref).with_body(doc.clone(), Carrier::Body),
                None => SourceAnswer::no_answer(sref.clone(), format!("no {} document in TXT", doc_type)),
            },
            Err(NSError::NotFound(msg)) => SourceAnswer::no_answer(sref.clone(), msg),
            Err(err) => SourceAnswer::failure(sref.clone(), err.to_string()),
        };
        // zone 的 TXT 里用 `DEV=` 携带子设备文档:`{device}.{zone}` 的 device 文档
        // 在上级名字的记录中按设备名查找。
        if matches!(doc_type, DidDocType::Device | DidDocType::Zone) {
            if let Some(upper) = did.upper_did() {
                let device_name = did.id.split('.').next().unwrap_or_default().to_string();
                if !device_name.is_empty() {
                    if let Ok(documents) = self.query_did_documents(&upper, None).await {
                        if let Some(doc) = documents.get(&device_name) {
                            return SourceAnswer::new(sref).with_body(doc.clone(), Carrier::Body);
                        }
                    }
                }
            }
        }
        own
    }
}

#[cfg(test)]
mod tests {
    use buckyos_kit::init_logging;

    use super::*;
    use hickory_resolver::proto::xfer::Protocol;
    use std::time::Duration;

    #[test]
    fn test_custom_dns_resolver_enables_edns0_and_tcp_fallback() {
        let dns_provider = DnsProvider::new(Some("1.1.1.1".to_string()));
        let resolver = dns_provider
            .build_resolver()
            .expect("resolver should build");

        assert!(resolver.options().edns0, "edns0 should be enabled");
        assert!(
            resolver.options().try_tcp_on_error,
            "tcp fallback should be enabled"
        );

        let protocols = resolver
            .config()
            .name_servers()
            .iter()
            .map(|server| server.protocol)
            .collect::<Vec<_>>();
        assert!(protocols.contains(&Protocol::Udp));
        assert!(protocols.contains(&Protocol::Tcp));
    }

    #[tokio::test]
    async fn explicit_aaaa_query_uses_ipv6_even_when_a_exists() {
        use hickory_resolver::proto::op::{Message, MessageType};
        use hickory_resolver::proto::rr::{rdata, Record};
        use tokio::net::UdpSocket;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = crate::NameQuery::new();
        let provider = DnsProvider::new(Some(socket.local_addr().unwrap().to_string()));
        resolver.add_dns_provider(Box::new(provider)).await;
        let dual = "dual-stack.example.org.";
        for (host, kind, expected) in [
            (dual, None, Some(("192.0.2.1", 60))),
            (dual, Some(RecordType::A), Some(("192.0.2.1", 60))),
            (dual, Some(RecordType::AAAA), Some(("2001:db8::1", 120))),
            ("ipv4-only.example.org.", Some(RecordType::AAAA), None),
        ] {
            let respond = async {
                let mut buffer = [0u8; 2048];
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let mut message = Message::from_vec(&buffer[..len]).unwrap();
                let query = message.queries()[0].clone();
                let answer = match query.query_type() {
                    HickoryRecordType::A => {
                        Some((RData::A(rdata::A("192.0.2.1".parse().unwrap())), 60))
                    }
                    HickoryRecordType::AAAA if host == dual => Some((
                        RData::AAAA(rdata::AAAA("2001:db8::1".parse().unwrap())),
                        120,
                    )),
                    HickoryRecordType::AAAA => None,
                    other => panic!("unexpected DNS query: {other}"),
                };
                message
                    .set_message_type(MessageType::Response)
                    .set_recursion_available(true);
                if let Some((data, ttl)) = answer {
                    message.add_answer(Record::from_rdata(query.name().clone(), ttl, data));
                }
                socket
                    .send_to(&message.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(resolver.query(host, kind), respond)
            })
            .await
            .unwrap();
            if let Some((ip, ttl)) = expected {
                let info = result.unwrap();
                assert_eq!(info.address, vec![ip.parse::<IpAddr>().unwrap()]);
                assert_eq!(info.ttl, Some(ttl));
            } else {
                assert!(matches!(result, Err(NSError::NotFound(_))));
            }
        }
    }

    const QUERY_TYPES: [RecordType; 5] = [
        RecordType::A,
        RecordType::AAAA,
        RecordType::CAA,
        RecordType::PTR,
        RecordType::TXT,
    ];

    /// 一个 127.0.0.1 上的 DNS 服务器,按名字的第一段决定应答:`host` / `1` 有记录,
    /// `empty` / `2` 是 NODATA,`missing` / `3` 是 NXDOMAIN,`servfail` / `4`、
    /// `refused` / `5` 是对应的错误;`v6only` 只有 AAAA,`half` 的 AAAA 正常而 A 失败,
    /// `nosoa-*` 的否定应答不带 SOA。
    async fn start_mock_dns() -> String {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
                let _ = socket.send_to(&mock_dns_reply(&buffer[..len]), peer).await;
            }
        });
        addr
    }

    fn mock_dns_reply(query: &[u8]) -> Vec<u8> {
        use hickory_resolver::proto::op::{Message, MessageType};
        use hickory_resolver::proto::rr::{rdata, Name, Record};

        let mut message = Message::from_vec(query).unwrap();
        let question = message.queries()[0].clone();
        let (name, kind) = (question.name().clone(), question.query_type());
        let other = Name::from_str("other.example.org.").unwrap();
        let record = match kind {
            HickoryRecordType::A => RData::A(rdata::A("192.0.2.1".parse().unwrap())),
            HickoryRecordType::AAAA => RData::AAAA(rdata::AAAA("2001:db8::1".parse().unwrap())),
            HickoryRecordType::CAA => RData::CAA(rdata::CAA::new_issue(
                false,
                Some(Name::from_str("ca.example.org").unwrap()),
                vec![],
            )),
            HickoryRecordType::PTR => RData::PTR(rdata::PTR(other.clone())),
            HickoryRecordType::TXT => RData::TXT(rdata::TXT::new(vec!["hello".to_string()])),
            kind => panic!("unexpected DNS query: {kind}"),
        };
        let is_aaaa = kind == HickoryRecordType::AAAA;
        let label = name.to_utf8().split('.').next().unwrap().to_string();
        let (code, answer) = match label.trim_start_matches("nosoa-") {
            "host" | "1" => (ResponseCode::NoError, Some(record)),
            "v6only" | "half" if is_aaaa => (ResponseCode::NoError, Some(record)),
            "empty" | "2" | "v6only" => (ResponseCode::NoError, None),
            "missing" | "3" => (ResponseCode::NXDomain, None),
            "servfail" | "4" | "half" => (ResponseCode::ServFail, None),
            "refused" | "5" => (ResponseCode::Refused, None),
            label => panic!("unexpected DNS name: {label}"),
        };
        message
            .set_message_type(MessageType::Response)
            .set_recursion_available(true)
            .set_response_code(code);
        if let Some(answer) = answer {
            message.add_answer(Record::from_rdata(name, 60, answer));
        } else if matches!(code, ResponseCode::NoError | ResponseCode::NXDomain)
            && !label.starts_with("nosoa-")
        {
            let soa = rdata::SOA::new(other.clone(), other.clone(), 1, 300, 60, 86400, 60);
            message.add_name_server(Record::from_rdata(other, 60, RData::SOA(soa)));
        }
        message.to_vec().unwrap()
    }

    /// 没有任何进程监听的端口。
    fn dead_dns_server() -> String {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().to_string()
    }

    #[tokio::test]
    async fn query_tells_no_record_no_domain_and_failure_apart() {
        let live = DnsProvider::new(Some(start_mock_dns().await));
        for kind in QUERY_TYPES {
            let name = |label: &str| match (kind, label) {
                (RecordType::PTR, "host") => "192.0.2.1".to_string(),
                (RecordType::PTR, "empty") => "192.0.2.2".to_string(),
                (RecordType::PTR, "missing") => "192.0.2.3".to_string(),
                (RecordType::PTR, "servfail") => "192.0.2.4".to_string(),
                (RecordType::PTR, "refused") => "192.0.2.5".to_string(),
                _ => format!("{label}.example.org."),
            };
            let info = live.query(&name("host"), Some(kind), None).await.unwrap();
            let found = match kind {
                RecordType::CAA => info.caa,
                RecordType::PTR => info.ptr_records,
                RecordType::TXT => info.txt,
                _ => info.address.iter().map(|ip| ip.to_string()).collect(),
            };
            let expected = match kind {
                RecordType::A => "192.0.2.1",
                RecordType::AAAA => "2001:db8::1",
                RecordType::CAA => "0 issue \"ca.example.org\"",
                RecordType::PTR => "other.example.org.",
                _ => "hello",
            };
            assert_eq!(found, vec![expected.to_string()], "{kind:?}");
            assert_eq!(info.ttl, Some(60), "{kind:?}");

            let empty = live.query(&name("empty"), Some(kind), None).await;
            assert!(matches!(empty, Err(NSError::NoRecord(_))), "{kind:?}: {empty:?}");
            let missing = live.query(&name("missing"), Some(kind), None).await;
            assert!(matches!(missing, Err(NSError::NotFound(_))), "{kind:?}: {missing:?}");
            for label in ["servfail", "refused"] {
                let failed = live.query(&name(label), Some(kind), None).await;
                assert!(matches!(failed, Err(NSError::Failed(_))), "{kind:?}: {failed:?}");
            }
        }

        // 否定应答不带 SOA 也一样
        let empty = live.query("nosoa-empty.example.org.", Some(RecordType::A), None).await;
        assert!(matches!(empty, Err(NSError::NoRecord(_))), "{empty:?}");
        let missing = live.query("nosoa-missing.example.org.", Some(RecordType::A), None).await;
        assert!(matches!(missing, Err(NSError::NotFound(_))), "{missing:?}");
    }

    // 时钟是暂停的:没有应答时直接跳到超时。
    #[tokio::test(start_paused = true)]
    async fn dead_upstream_is_a_failure() {
        let dead = DnsProvider::new(Some(dead_dns_server()));
        for kind in QUERY_TYPES {
            let name = match kind {
                RecordType::PTR => "192.0.2.1",
                _ => "host.example.org.",
            };
            let result = dead.query(name, Some(kind), None).await;
            assert!(matches!(result, Err(NSError::Failed(_))), "{kind:?}: {result:?}");
        }

        let did = DID::from_str("did:web:host.example.org").unwrap();
        let answer = boot_answer(&dead, &did).await;
        assert!(answer.failure && !answer.cacheable, "{:?}", answer.reason);
    }

    #[tokio::test]
    async fn only_an_unspecified_type_falls_back_to_aaaa() {
        let provider = DnsProvider::new(Some(start_mock_dns().await));
        let empty = provider.query("v6only.example.org.", Some(RecordType::A), None).await;
        assert!(matches!(empty, Err(NSError::NoRecord(_))), "{empty:?}");
        let failed = provider.query("half.example.org.", Some(RecordType::A), None).await;
        assert!(matches!(failed, Err(NSError::Failed(_))), "{failed:?}");

        let resolver = crate::NameQuery::new();
        resolver.add_dns_provider(Box::new(provider)).await;
        for name in ["v6only.example.org.", "half.example.org."] {
            let info = resolver.query(name, None).await.unwrap();
            assert_eq!(info.address, vec!["2001:db8::1".parse::<IpAddr>().unwrap()]);
        }
        // 对 NameQuery 的调用者,所有错误仍然是 NotFound
        for name in ["empty", "missing", "servfail"] {
            let result = resolver.query(&format!("{name}.example.org."), None).await;
            assert!(matches!(result, Err(NSError::NotFound(_))), "{name}: {result:?}");
        }
    }

    async fn boot_answer(provider: &DnsProvider, did: &DID) -> SourceAnswer {
        let opts = ResolveOpts::default().normalize(Duration::from_secs(10));
        provider
            .get_document(did, &DidDocType::Boot, &Revision::current(), &opts)
            .await
    }

    /// DID 解析对 TXT 结果的归类:服务器答了但没有记录(含 SERVFAIL / REFUSED)是可缓存的
    /// NoAnswer,连不上服务器才是失败(见 `dead_upstream_is_a_failure`)。
    #[tokio::test]
    async fn did_documents_treat_every_answer_without_records_as_no_answer() {
        let provider = DnsProvider::new(Some(start_mock_dns().await));
        for label in ["host", "empty", "missing", "servfail", "refused"] {
            let did = DID::from_str(&format!("did:web:{label}.example.org")).unwrap();
            let answer = boot_answer(&provider, &did).await;
            assert!(answer.body.is_none(), "{label}");
            assert!(!answer.failure && answer.cacheable, "{label}: {:?}", answer.reason);
        }
    }

    #[tokio::test]
    async fn test_dns_provider() {
        init_logging("test_dns_provider", false);
        let dns_provider = DnsProvider::new(None);
        let result = dns_provider.query("test.buckyos.io", None, None).await;
        assert!(result.is_ok(), "query should succeed");
        let result = result.unwrap();
        assert!(result.address.len() > 0, "address should not be empty");

        let answer = dns_provider
            .get_document(
                &DID::from_str("did:web:test.buckyos.io").unwrap(),
                &DidDocType::Zone,
                &Revision::current(),
                &ResolveOpts::default().normalize(Duration::from_secs(10)),
            )
            .await;
        assert!(answer.body.is_some(), "get_document should succeed: {:?}", answer.reason);
        println!("* result_str: {}", answer.body.unwrap().to_string());

        let answer = dns_provider
            .get_document(
                &DID::from_str("did:web:test.buckyos.io").unwrap(),
                &DidDocType::Boot,
                &Revision::current(),
                &ResolveOpts::default().normalize(Duration::from_secs(10)),
            )
            .await;
        assert!(answer.body.is_some(), "get_document should succeed: {:?}", answer.reason);
        println!("* result_str: {}", answer.body.unwrap().to_string());

        let answer = dns_provider
            .get_document(
                &DID::from_str("did:web:test.buckyos.io").unwrap(),
                &DidDocType::Owner,
                &Revision::current(),
                &ResolveOpts::default().normalize(Duration::from_secs(10)),
            )
            .await;
        assert!(answer.body.is_some(), "get_document should succeed: {:?}", answer.reason);
        println!("* result_str: {}", answer.body.unwrap().to_string());

        if let Ok(did) = DID::from_str("filebrowser.buckyos.web3.devtests.org") {
            let answer = dns_provider
                .get_document(
                    &did,
                    &DidDocType::Zone,
                    &Revision::current(),
                    &ResolveOpts::default().normalize(Duration::from_secs(10)),
                )
                .await;
            if answer.body.is_none() {
                warn!("get_document failed! {:?}", answer.reason);
            }
        }

        println!("✓ test_dns_provider passed");
    }
}
