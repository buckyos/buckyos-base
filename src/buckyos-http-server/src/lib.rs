#![allow(dead_code)]

mod did_obj_server;
mod dir_server;
mod runner;
mod s2s_rpc_server;
#[cfg(test)]
mod test_did_obj_server;
#[cfg(test)]
mod test_s2s_rpc_server;

use std::net::IpAddr;
use std::sync::Arc;

use ::kRPC::{
    RPCErrorDetail, RPCErrors, RPCHandler, RPCRequest, RPCResponse, RPCResult, RPCServerContext,
    RPCServerHandler,
};
use buckyos_kit::AsyncStream;
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes};
use hyper_util::rt::{TokioExecutor, TokioIo};

pub use did_obj_server::*;
pub use dir_server::*;
pub use runner::*;
pub use s2s_rpc_server::*;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ServerErrorCode {
    BindFailed,
    NotFound,
    InvalidConfig,
    InvalidParam,
    ProcessChainError,
    StreamError,
    TunnelError,
    InvalidTlsKey,
    InvalidTlsCert,
    InvalidData,
    IOError,
    BadRequest,
    UnknownServerType,
    EncodeError,
    DnsQueryError,
    InvalidDnsOpType,
    InvalidDnsMessageType,
    InvalidDnsRecordType,
    Rejected,
    AlreadyExists,
    /// Upstream sent no response head within the response budget.
    ResponseHeadTimeout,
    /// Request body produced no data within the idle budget.
    BodyIdleTimeout,
}

#[derive(thiserror::Error)]
#[error("{}", self.display_line())]
pub struct ServerError {
    code: ServerErrorCode,
    msg: String,
    #[source]
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    trace: buckyos_kit::ErrorTrace,
}

pub type ServerResult<T> = std::result::Result<T, ServerError>;

impl ServerError {
    #[track_caller]
    pub fn new(code: ServerErrorCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            source: None,
            trace: buckyos_kit::ErrorTrace::capture(),
        }
    }

    #[track_caller]
    pub fn with_source(
        code: ServerErrorCode,
        msg: impl Into<String>,
        source: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        Self {
            code,
            msg: msg.into(),
            source: Some(source.into()),
            trace: buckyos_kit::ErrorTrace::capture(),
        }
    }

    pub fn code(&self) -> ServerErrorCode {
        self.code
    }

    pub fn msg(&self) -> &str {
        &self.msg
    }

    pub fn trace(&self) -> &buckyos_kit::ErrorTrace {
        &self.trace
    }

    fn source_ref(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }

    fn display_line(&self) -> buckyos_kit::ErrorLine<'_> {
        buckyos_kit::ErrorLine::new(&self.code, &self.msg, self.source_ref())
    }
}

impl std::fmt::Debug for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.trace
            .fmt_debug(f, &self.code, &self.msg, self.source_ref())
    }
}

/// `server_err!(code)` / `server_err!(code, fmt, args..)`
#[macro_export]
macro_rules! server_err {
    ( $fmt:literal ) => {
        $crate::ServerError::new(::std::default::Default::default(), format!($fmt))
    };
    ( $fmt:literal, $($arg:tt)* ) => {
        $crate::ServerError::new(::std::default::Default::default(), format!($fmt, $($arg)*))
    };
    ( $code:path ) => {
        $crate::ServerError::new($code, ::std::string::String::new())
    };
    ( $code:path, $($arg:tt)* ) => {
        $crate::ServerError::new($code, format!($($arg)*))
    };
}

/// Closure for `map_err` that keeps the error as `source`. Same forms as `server_err!`.
#[macro_export]
macro_rules! into_server_err {
    ( $fmt:literal ) => {
        |e| $crate::ServerError::with_source(::std::default::Default::default(), format!($fmt), e)
    };
    ( $fmt:literal, $($arg:tt)* ) => {
        |e| $crate::ServerError::with_source(::std::default::Default::default(), format!($fmt, $($arg)*), e)
    };
    ( $code:path ) => {
        |e| $crate::ServerError::with_source($code, ::std::string::String::new(), e)
    };
    ( $code:path, $($arg:tt)* ) => {
        |e| $crate::ServerError::with_source($code, format!($($arg)*), e)
    };
}

#[derive(Default, Debug, Clone)]
pub struct StreamInfo {
    pub src_addr: Option<String>,
    pub dst_addr: Option<String>,
    pub conn_src_addr: Option<String>,
    pub real_src_addr: Option<String>,
    pub source_mac: Option<String>,
    pub source_hostname: Option<String>,
    pub source_online_secs: Option<String>,
    pub source_device_did: Option<String>,
    pub source_identity_trust: Option<String>,
}

impl StreamInfo {
    pub fn new(src_addr: String) -> Self {
        Self {
            src_addr: Some(src_addr.clone()),
            conn_src_addr: Some(src_addr),
            ..Default::default()
        }
    }

    pub fn with_addrs(conn_src_addr: Option<String>, real_src_addr: Option<String>) -> Self {
        let src_addr = real_src_addr.clone().or_else(|| conn_src_addr.clone());
        Self {
            src_addr,
            conn_src_addr,
            real_src_addr,
            ..Default::default()
        }
    }

    pub fn with_source_device(
        mut self,
        source_device_did: Option<String>,
        source_identity_trust: Option<String>,
    ) -> Self {
        self.source_device_did = source_device_did;
        self.source_identity_trust = source_identity_trust;
        self
    }

    pub fn with_device_info(
        mut self,
        source_mac: Option<String>,
        source_hostname: Option<String>,
        source_online_secs: Option<String>,
    ) -> Self {
        self.source_mac = source_mac;
        self.source_hostname = source_hostname;
        self.source_online_secs = source_online_secs;
        self
    }

    pub fn with_dst_addr(mut self, dst_addr: Option<String>) -> Self {
        self.dst_addr = dst_addr;
        self
    }
}

#[async_trait::async_trait]
pub trait HttpServer: Send + Sync + 'static {
    async fn serve_request(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>>;

    fn id(&self) -> String;
    fn http_version(&self) -> http::Version;
    fn http3_port(&self) -> Option<u16>;
}

/// Hard limit for kRPC request bodies, per doc/krpc-s2s-payload-encryption-TODO.md §11.5.
pub const DEFAULT_MAX_RPC_BODY_SIZE: usize = 1024 * 1024;

pub async fn serve_http_by_rpc_handler<T: RPCHandler + Send + Sync + 'static>(
    req: http::Request<BoxBody<Bytes, ServerError>>,
    info: StreamInfo,
    rpc_handler: &T,
) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
    serve_http_by_rpc_handler_with_limit(req, info, rpc_handler, DEFAULT_MAX_RPC_BODY_SIZE).await
}

pub async fn serve_http_by_rpc_handler_with_limit<T: RPCHandler + Send + Sync + 'static>(
    req: http::Request<BoxBody<Bytes, ServerError>>,
    info: StreamInfo,
    rpc_handler: &T,
    max_body_size: usize,
) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
    if req.method() != hyper::Method::POST {
        return Ok(text_response(
            hyper::StatusCode::METHOD_NOT_ALLOWED,
            "Method Not Allowed",
        )?);
    }

    let client_ip = match client_ip(&info) {
        Ok(client_ip) => client_ip,
        Err(resp) => return Ok(resp),
    };

    let body_bytes = match read_body_with_limit(req, max_body_size).await {
        Ok(bytes) => bytes,
        Err(resp) => return Ok(resp),
    };

    let body_str = match String::from_utf8(body_bytes.to_vec()) {
        Ok(s) => s,
        Err(e) => {
            return Ok(text_response(
                hyper::StatusCode::BAD_REQUEST,
                format!("Failed to convert body to string: {}", e),
            )?);
        }
    };

    let rpc_request: RPCRequest = match serde_json::from_str(body_str.as_str()) {
        Ok(rpc_request) => rpc_request,
        Err(e) => {
            return Ok(text_response(
                hyper::StatusCode::BAD_REQUEST,
                format!("Failed to parse request body to RPCRequest: {}", e),
            )?);
        }
    };

    log::debug!("|==>recv kRPC req: method={}", rpc_request.method);

    let server_ctx = RPCServerContext::plaintext(client_ip);
    let (resp, detail) = dispatch_rpc_request(rpc_handler, rpc_request, &server_ctx).await;

    let body_json = rpc_response_json(&resp, detail.as_ref()).map_err(|e| {
        server_err!(
            ServerErrorCode::EncodeError,
            "Failed to convert response to string: {}",
            e
        )
    })?;

    Ok(Response::builder()
        .body(full_body(body_json))
        .map_err(|e| {
            server_err!(
                ServerErrorCode::InvalidData,
                "Failed to build response: {}",
                e
            )
        })?)
}

/// 共享 RPC dispatch(doc/krpc-s2s-payload-encryption-TODO.md §9.2):
/// plaintext 与 S2S 加密入口都经由它把 `RPCRequest` 变成 `RPCResponse`,
/// handler 错误统一映射为 `RPCResult::Failed`,不复制 error mapping;
/// `RPCErrors::Detailed` 的错误码随响应一起返回(见 `rpc_response_json`)。
pub(crate) async fn dispatch_rpc_request<T: RPCServerHandler + Send + Sync + 'static>(
    rpc_handler: &T,
    rpc_request: RPCRequest,
    server_ctx: &RPCServerContext,
) -> (RPCResponse, Option<RPCErrorDetail>) {
    let rpc_seq = rpc_request.seq;
    let rpc_trace_id = rpc_request.trace_id.clone();
    match rpc_handler
        .handle_rpc_call_with_context(rpc_request, server_ctx)
        .await
    {
        Ok(resp) => (resp, None),
        Err(e) => {
            log::warn!("Failed to handle rpc call: {}", e);
            let detail = match &e {
                RPCErrors::Detailed(detail) => Some(detail.clone()),
                _ => None,
            };
            (
                RPCResponse {
                    result: RPCResult::Failed(e.to_string()),
                    seq: rpc_seq,
                    trace_id: rpc_trace_id,
                },
                detail,
            )
        }
    }
}

/// Response body of a dispatched call, with the error code of a detailed failure.
pub(crate) fn rpc_response_json(
    resp: &RPCResponse,
    detail: Option<&RPCErrorDetail>,
) -> serde_json::Result<String> {
    serde_json::to_string(&resp.to_wire_value(detail)?)
}

pub async fn hyper_serve_http(
    stream: Box<dyn AsyncStream>,
    server: Arc<dyn HttpServer>,
    info: StreamInfo,
) -> ServerResult<()> {
    if server.http_version() <= http::Version::HTTP_11 {
        hyper_serve_http1(stream, server, info).await
    } else if server.http_version() == http::Version::HTTP_3 && server.http3_port().is_some() {
        serve_auto_http(stream, server, info, true).await
    } else {
        serve_auto_http(stream, server, info, false).await
    }
}

pub async fn hyper_serve_http1(
    stream: Box<dyn AsyncStream>,
    server: Arc<dyn HttpServer>,
    info: StreamInfo,
) -> ServerResult<()> {
    // `with_upgrades()` lets hyper hand the raw connection over once a
    // handler answers 101 Switching Protocols (WebSocket / CONNECT).
    // Without it hyper writes the 101 and then drops the connection.
    hyper::server::conn::http1::Builder::new()
        .serve_connection(
            TokioIo::new(stream),
            hyper::service::service_fn(|req| {
                let server = server.clone();
                let info = info.clone();
                async move { handle_request(req, server, info, false).await }
            }),
        )
        .with_upgrades()
        .await
        .map_err(|e| server_err!(ServerErrorCode::StreamError, "{e}"))?;

    Ok(())
}

async fn serve_auto_http(
    stream: Box<dyn AsyncStream>,
    server: Arc<dyn HttpServer>,
    info: StreamInfo,
    add_http3_alt_svc: bool,
) -> ServerResult<()> {
    // See hyper_serve_http1: upgrades must be enabled so 101 responses
    // (WebSocket) keep the connection alive for the upgraded protocol.
    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(
            TokioIo::new(stream),
            hyper::service::service_fn(|req| {
                let server = server.clone();
                let info = info.clone();
                async move { handle_request(req, server, info, add_http3_alt_svc).await }
            }),
        )
        .await
        .map_err(|e| server_err!(ServerErrorCode::StreamError, "{e}"))?;

    Ok(())
}

async fn handle_request(
    req: hyper::Request<hyper::body::Incoming>,
    server: Arc<dyn HttpServer>,
    info: StreamInfo,
    add_http3_alt_svc: bool,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    let (parts, body) = req.into_parts();
    let req = Request::new(BoxBody::new(body))
        .map_err(|e| server_err!(ServerErrorCode::BadRequest, "{}", e))
        .boxed();
    let req = Request::from_parts(parts, req);

    let remote = info
        .src_addr
        .clone()
        .unwrap_or_else(|| "unknown".to_string());
    let method_is_options = req.method() == Method::OPTIONS;
    let method = req.method().to_string();
    let host = req
        .headers()
        .get("host")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("none")
        .to_string();
    let uri = req.uri().path().to_string();

    log::debug!(
        "recv http request:remote {} method {} host {} path {}",
        remote,
        method,
        host,
        uri,
    );

    match server.serve_request(req, info).await {
        Ok(mut resp) => {
            if add_http3_alt_svc {
                if let Some(http3_port) = server.http3_port() {
                    let value = format!("h3=\":{http3_port}\"; ma=86400");
                    resp.headers_mut().insert(
                        http::header::ALT_SVC,
                        http::HeaderValue::from_str(value.as_str())
                            .map_err(|e| server_err!(ServerErrorCode::InvalidData, "{:?}", e))?,
                    );
                }
            }

            log_forbidden(
                &server,
                resp.status(),
                method_is_options,
                remote,
                method,
                host,
                uri,
            );
            Ok(resp)
        }
        Err(e) => {
            log::error!("http error {}", e);
            let status = match e.code() {
                ServerErrorCode::ResponseHeadTimeout => StatusCode::GATEWAY_TIMEOUT,
                ServerErrorCode::BodyIdleTimeout => StatusCode::REQUEST_TIMEOUT,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(
                    Full::new(Bytes::from(e.msg().to_string()))
                        .map_err(|e| server_err!(ServerErrorCode::BadRequest, "{:?}", e))
                        .boxed(),
                )
                .map_err(|e| server_err!(ServerErrorCode::StreamError, "{:?}", e))
        }
    }
}

fn log_forbidden(
    server: &Arc<dyn HttpServer>,
    status: StatusCode,
    method_is_options: bool,
    remote: String,
    method: String,
    host: String,
    uri: String,
) {
    if status != StatusCode::FORBIDDEN {
        return;
    }

    if method_is_options {
        log::warn!(
            "http_forbidden server={} remote={} method={} host={} uri={}",
            server.id(),
            remote,
            method,
            host,
            uri,
        );
    } else {
        log::debug!(
            "http_forbidden server={} remote={} method={} host={} uri={}",
            server.id(),
            remote,
            method,
            host,
            uri,
        );
    }
}

fn client_ip(info: &StreamInfo) -> Result<IpAddr, http::Response<BoxBody<Bytes, ServerError>>> {
    match info.src_addr.as_ref() {
        Some(addr) => match addr.parse::<std::net::SocketAddr>() {
            Ok(sa) => Ok(sa.ip()),
            Err(e) => {
                log::error!("parse client ip {} err {}", addr, e);
                Err(text_response(hyper::StatusCode::BAD_REQUEST, "Bad Request")
                    .expect("static bad request response should build"))
            }
        },
        None => {
            log::error!("Failed to get client ip");
            Err(text_response(hyper::StatusCode::BAD_REQUEST, "Bad Request")
                .expect("static bad request response should build"))
        }
    }
}

/// Reads the request body while enforcing `max_body_size` as a hard limit.
///
/// Requests whose declared size (Content-Length header or body size hint)
/// already exceeds the limit are rejected before any body data is read;
/// chunked/unknown-length bodies are read frame by frame and rejected as
/// soon as the accumulated size would exceed the limit.
pub(crate) async fn read_body_with_limit(
    req: http::Request<BoxBody<Bytes, ServerError>>,
    max_body_size: usize,
) -> Result<Bytes, Response<BoxBody<Bytes, ServerError>>> {
    if let Some(len) = req
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if len > max_body_size as u64 {
            return Err(reject_oversized_body(req.into_body()));
        }
    }

    let mut body = req.into_body();
    if body.size_hint().lower() > max_body_size as u64 {
        return Err(reject_oversized_body(body));
    }

    let mut collected = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(e) => {
                return Err(text_response(
                    hyper::StatusCode::BAD_REQUEST,
                    format!("Failed to read body: {:?}", e),
                )
                .expect("static bad request response should build"));
            }
        };
        if let Some(data) = frame.data_ref() {
            if data.len() > max_body_size - collected.len() {
                return Err(reject_oversized_body(body));
            }
            collected.extend_from_slice(data);
        }
    }

    Ok(Bytes::from(collected))
}

const REJECTED_BODY_DRAIN_MAX_BYTES: u64 = 256 * 1024 * 1024;
const REJECTED_BODY_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Answers 413 at once and discards the rest of the body in the background.
/// Without this the connection closes while the client is still writing, and
/// HTTP/1 clients such as hyper then report the failed write instead of the
/// 413. The drain is bounded because the request is not authenticated yet;
/// past the bounds the connection closes as if the body had not been read.
fn reject_oversized_body(
    body: BoxBody<Bytes, ServerError>,
) -> Response<BoxBody<Bytes, ServerError>> {
    tokio::spawn(drain_body(
        body,
        REJECTED_BODY_DRAIN_MAX_BYTES,
        REJECTED_BODY_DRAIN_TIMEOUT,
    ));
    payload_too_large()
}

async fn drain_body(
    mut body: BoxBody<Bytes, ServerError>,
    max_bytes: u64,
    timeout: std::time::Duration,
) -> u64 {
    let mut drained = 0;
    let _ = tokio::time::timeout(timeout, async {
        while drained < max_bytes {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        drained += data.len() as u64;
                    }
                }
                Some(Err(_)) | None => break,
            }
        }
    })
    .await;
    drained
}

fn payload_too_large() -> Response<BoxBody<Bytes, ServerError>> {
    text_response(StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large")
        .expect("static payload too large response should build")
}

pub(crate) fn text_response(
    status: StatusCode,
    body: impl Into<Bytes>,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    Response::builder()
        .status(status)
        .body(full_body(body))
        .map_err(|e| {
            server_err!(
                ServerErrorCode::BadRequest,
                "Failed to build response: {}",
                e
            )
        })
}

pub(crate) fn full_body(body: impl Into<Bytes>) -> BoxBody<Bytes, ServerError> {
    Full::new(body.into())
        .map_err(|never| match never {})
        .boxed()
}

#[cfg(test)]
mod tests {
    use super::*;

    use ::kRPC::RPCErrors;
    use async_trait::async_trait;
    use http_body_util::BodyExt;
    use serde_json::json;

    struct TimeoutHttpServer(ServerErrorCode);

    #[async_trait]
    impl HttpServer for TimeoutHttpServer {
        async fn serve_request(
            &self,
            req: Request<BoxBody<Bytes, ServerError>>,
            _info: StreamInfo,
        ) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
            req.into_body().collect().await?;
            Err(ServerError::new(
                self.0,
                "upstream response timed out after 60000ms",
            ))
        }

        fn id(&self) -> String {
            "timeout-test".to_string()
        }

        fn http_version(&self) -> http::Version {
            http::Version::HTTP_11
        }

        fn http3_port(&self) -> Option<u16> {
            None
        }
    }

    #[tokio::test]
    async fn http_timeout_status_and_diagnostic_reach_krpc_client() {
        for (code, status) in [
            (ServerErrorCode::ResponseHeadTimeout, 504),
            (ServerErrorCode::BodyIdleTimeout, 408),
            (ServerErrorCode::IOError, 500),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                hyper_serve_http1(
                    Box::new(stream),
                    Arc::new(TimeoutHttpServer(code)),
                    StreamInfo::new(peer.to_string()),
                )
                .await
                .unwrap();
            });
            let client = ::kRPC::kRPC::new(&format!("http://{addr}/kapi/test"), None);
            let error = client.call("test", json!({})).await.unwrap_err();
            let detail = error.detail().unwrap();
            assert_eq!(detail.code, "http_error");
            assert_eq!(detail.data, Some(json!({ "status": status })));
            assert!(detail
                .message
                .contains(&format!("rpc call error: {status}")));
            assert!(detail
                .message
                .contains("upstream response timed out after 60000ms"));
            drop(client);
            tokio::time::timeout(std::time::Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    struct ErrorRpcHandler;

    #[async_trait]
    impl RPCHandler for ErrorRpcHandler {
        async fn handle_rpc_call(
            &self,
            _req: RPCRequest,
            _ip_from: IpAddr,
        ) -> Result<RPCResponse, RPCErrors> {
            Err(RPCErrors::ReasonError("boom".to_string()))
        }
    }

    #[tokio::test]
    async fn serve_http_by_rpc_handler_returns_rpc_error_response() {
        let mut rpc_request = RPCRequest::new("test", json!({ "ok": false }));
        rpc_request.seq = 42;
        rpc_request.trace_id = Some("trace-1".to_string());

        let request = http::Request::builder()
            .method("POST")
            .uri("http://localhost/krpc")
            .body(full_body(serde_json::to_string(&rpc_request).unwrap()))
            .unwrap();

        let response = serve_http_by_rpc_handler(
            request,
            StreamInfo::new("127.0.0.1:12345".to_string()),
            &ErrorRpcHandler,
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let rpc_response: RPCResponse =
            serde_json::from_slice(&response.collect().await.unwrap().to_bytes()).unwrap();

        assert_eq!(
            rpc_response,
            RPCResponse {
                result: RPCResult::Failed("Failed due to reason: boom".to_string()),
                seq: 42,
                trace_id: Some("trace-1".to_string()),
            }
        );
    }

    struct DetailedErrorRpcHandler;

    #[async_trait]
    impl RPCHandler for DetailedErrorRpcHandler {
        async fn handle_rpc_call(
            &self,
            _req: RPCRequest,
            _ip_from: IpAddr,
        ) -> Result<RPCResponse, RPCErrors> {
            Err(RPCErrors::Detailed(RPCErrorDetail::new(
                "access_denied",
                "denied",
                Some(json!({ "reason": "resource_grant_missing" })),
            )))
        }
    }

    #[tokio::test]
    async fn detailed_errors_carry_their_code_on_the_wire() {
        let mut rpc_request = RPCRequest::new("test", json!({}));
        rpc_request.seq = 9;
        let request = http::Request::builder()
            .method("POST")
            .uri("http://localhost/krpc")
            .body(full_body(serde_json::to_string(&rpc_request).unwrap()))
            .unwrap();
        let response = serve_http_by_rpc_handler(
            request,
            StreamInfo::new("127.0.0.1:12345".to_string()),
            &DetailedErrorRpcHandler,
        )
        .await
        .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&response.collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["code"], "access_denied");
        assert_eq!(body["data"]["reason"], "resource_grant_missing");
        let detail = RPCErrorDetail::from_response_value(&body).unwrap();
        assert_eq!(detail.code, "access_denied");
        let rpc_response: RPCResponse = serde_json::from_value(body).unwrap();
        assert_eq!(rpc_response.seq, 9);
        assert!(matches!(rpc_response.result, RPCResult::Failed(_)));
    }

    fn rpc_request_body() -> String {
        serde_json::to_string(&RPCRequest::new("test", json!({}))).unwrap()
    }

    async fn assert_payload_too_large(response: Response<BoxBody<Bytes, ServerError>>) {
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response.collect().await.unwrap().to_bytes(),
            Bytes::from("Payload Too Large")
        );
    }

    #[tokio::test]
    async fn rejects_request_by_content_length_header() {
        let request = http::Request::builder()
            .method("POST")
            .uri("http://localhost/krpc")
            .header(http::header::CONTENT_LENGTH, DEFAULT_MAX_RPC_BODY_SIZE + 1)
            .body(full_body(rpc_request_body()))
            .unwrap();

        let response = serve_http_by_rpc_handler(
            request,
            StreamInfo::new("127.0.0.1:12345".to_string()),
            &ErrorRpcHandler,
        )
        .await
        .unwrap();

        assert_payload_too_large(response).await;
    }

    #[tokio::test]
    async fn rejects_oversized_body_without_content_length() {
        let request = http::Request::builder()
            .method("POST")
            .uri("http://localhost/krpc")
            .body(full_body(vec![b'a'; DEFAULT_MAX_RPC_BODY_SIZE + 1]))
            .unwrap();

        let response = serve_http_by_rpc_handler(
            request,
            StreamInfo::new("127.0.0.1:12345".to_string()),
            &ErrorRpcHandler,
        )
        .await
        .unwrap();

        assert_payload_too_large(response).await;
    }

    #[tokio::test]
    async fn rejects_oversized_streaming_body_with_unknown_length() {
        // Simulates a chunked request: the stream reports no size hint, so the
        // limit can only be enforced while reading frames.
        let chunks: Vec<Result<hyper::body::Frame<Bytes>, ServerError>> = (0..3)
            .map(|_| Ok(hyper::body::Frame::data(Bytes::from(vec![b'a'; 64]))))
            .collect();
        let body = BoxBody::new(http_body_util::StreamBody::new(futures_util::stream::iter(
            chunks,
        )));
        assert_eq!(body.size_hint().lower(), 0);

        let request = http::Request::builder()
            .method("POST")
            .uri("http://localhost/krpc")
            .body(body)
            .unwrap();

        let response = serve_http_by_rpc_handler_with_limit(
            request,
            StreamInfo::new("127.0.0.1:12345".to_string()),
            &ErrorRpcHandler,
            128,
        )
        .await
        .unwrap();

        assert_payload_too_large(response).await;
    }

    #[tokio::test]
    async fn accepts_body_exactly_at_limit() {
        let body = rpc_request_body();
        let limit = body.len();

        let request = http::Request::builder()
            .method("POST")
            .uri("http://localhost/krpc")
            .header(http::header::CONTENT_LENGTH, limit)
            .body(full_body(body))
            .unwrap();

        let response = serve_http_by_rpc_handler_with_limit(
            request,
            StreamInfo::new("127.0.0.1:12345".to_string()),
            &ErrorRpcHandler,
            limit,
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let rpc_response: RPCResponse =
            serde_json::from_slice(&response.collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(
            rpc_response.result,
            RPCResult::Failed("Failed due to reason: boom".to_string())
        );
    }

    struct LimitedRpcServer(usize);

    #[async_trait]
    impl HttpServer for LimitedRpcServer {
        async fn serve_request(
            &self,
            req: Request<BoxBody<Bytes, ServerError>>,
            info: StreamInfo,
        ) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
            serve_http_by_rpc_handler_with_limit(req, info, &ErrorRpcHandler, self.0).await
        }

        fn id(&self) -> String {
            "limited-rpc-test".to_string()
        }

        fn http_version(&self) -> http::Version {
            http::Version::HTTP_11
        }

        fn http3_port(&self) -> Option<u16> {
            None
        }
    }

    async fn spawn_limited_rpc_server(limit: usize) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, peer) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let _ = hyper_serve_http1(
                        Box::new(stream),
                        Arc::new(LimitedRpcServer(limit)),
                        StreamInfo::new(peer.to_string()),
                    )
                    .await;
                });
            }
        });
        addr
    }

    // Both bodies are larger than the socket buffers, so the client is still
    // writing when the server rejects the request. The tests need a multi-thread
    // runtime: on one thread the server only runs once the client's write would
    // block, and the race never happens.
    const UPLOAD_LARGER_THAN_SOCKET_BUFFERS: usize = 8 * 1024 * 1024;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn krpc_client_gets_413_while_still_uploading_a_rejected_body() {
        let addr = spawn_limited_rpc_server(1024).await;
        let client = ::kRPC::kRPC::new(&format!("http://{addr}/kapi/test"), None);
        let params = json!({ "padding": "a".repeat(UPLOAD_LARGER_THAN_SOCKET_BUFFERS) });
        for _ in 0..20 {
            let error = client.call("test", params.clone()).await.unwrap_err();
            let detail = error
                .detail()
                .unwrap_or_else(|| panic!("expected HTTP 413, got: {error}"));
            assert_eq!(detail.code, "http_error");
            assert_eq!(detail.data, Some(json!({ "status": 413 })));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http_client_gets_413_while_still_uploading_a_rejected_chunked_body() {
        let addr = spawn_limited_rpc_server(1024).await;
        for _ in 0..20 {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(conn);
            let frame_size = 1024 * 1024;
            let frames = futures_util::stream::iter(
                (0..UPLOAD_LARGER_THAN_SOCKET_BUFFERS / frame_size).map(move |_| {
                    Ok::<_, ServerError>(hyper::body::Frame::data(Bytes::from(vec![
                        b'a';
                        frame_size
                    ])))
                }),
            );
            let request = http::Request::builder()
                .method("POST")
                .uri("/kapi/test")
                .header(http::header::HOST, addr.to_string())
                .body(BoxBody::new(http_body_util::StreamBody::new(frames)))
                .unwrap();
            let response = sender.send_request(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        }
    }

    #[tokio::test]
    async fn rejection_does_not_wait_for_the_rest_of_the_body() {
        let body = BoxBody::new(http_body_util::StreamBody::new(
            futures_util::stream::pending::<Result<hyper::body::Frame<Bytes>, ServerError>>(),
        ));
        let request = http::Request::builder()
            .method("POST")
            .uri("http://localhost/krpc")
            .header(http::header::CONTENT_LENGTH, 1025)
            .body(body)
            .unwrap();

        let response = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            serve_http_by_rpc_handler_with_limit(
                request,
                StreamInfo::new("127.0.0.1:12345".to_string()),
                &ErrorRpcHandler,
                1024,
            ),
        )
        .await
        .expect("the 413 must not wait for the body")
        .unwrap();

        assert_payload_too_large(response).await;
    }

    #[tokio::test]
    async fn drain_reads_a_body_to_its_end() {
        let frames = futures_util::stream::iter((0..3).map(|_| {
            Ok::<_, ServerError>(hyper::body::Frame::data(Bytes::from(vec![b'a'; 1024])))
        }));
        let drained = drain_body(
            BoxBody::new(http_body_util::StreamBody::new(frames)),
            u64::MAX,
            std::time::Duration::from_secs(5),
        )
        .await;
        assert_eq!(drained, 3 * 1024);
    }

    #[tokio::test]
    async fn drain_stops_at_the_byte_bound() {
        let frames = futures_util::stream::repeat_with(|| {
            Ok::<_, ServerError>(hyper::body::Frame::data(Bytes::from(vec![b'a'; 1024])))
        });
        let drained = drain_body(
            BoxBody::new(http_body_util::StreamBody::new(frames)),
            4 * 1024,
            std::time::Duration::from_secs(5),
        )
        .await;
        assert_eq!(drained, 4 * 1024);
    }

    #[tokio::test]
    async fn drain_stops_at_the_time_bound_when_the_client_stalls() {
        let body = BoxBody::new(http_body_util::StreamBody::new(
            futures_util::stream::pending::<Result<hyper::body::Frame<Bytes>, ServerError>>(),
        ));
        let drained = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            drain_body(body, u64::MAX, std::time::Duration::from_millis(20)),
        )
        .await
        .expect("the time bound must end the drain");
        assert_eq!(drained, 0);
    }
}
