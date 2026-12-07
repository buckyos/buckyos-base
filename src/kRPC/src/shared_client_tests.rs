//! Sessions share one pooled HTTP client per transport; these check what
//! that sharing changes: connections are reused, a timeout stays per session,
//! tokens stay per request, and a connection the server closed is not used.

use super::*;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy)]
struct ServerBehavior {
    /// Wait before each response.
    delay: Duration,
    /// Close a kept-alive connection after this much idle time.
    idle_close: Option<Duration>,
}

impl Default for ServerBehavior {
    fn default() -> Self {
        Self {
            delay: Duration::ZERO,
            idle_close: None,
        }
    }
}

/// A keep-alive kRPC server: answers every request with its own token as the
/// result and counts accepted connections.
struct TestServer {
    url: String,
    connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(behavior: ServerBehavior) -> Self {
        Self::start_on(TcpListener::bind("127.0.0.1:0").await.unwrap(), behavior)
    }

    fn start_on(listener: TcpListener, behavior: ServerBehavior) -> Self {
        let url = format!("http://{}/kapi/test", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = connections.clone();
        let task = tokio::spawn(async move {
            let mut handlers = tokio::task::JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                accepted.fetch_add(1, Ordering::SeqCst);
                handlers.spawn(serve_connection(stream, behavior));
            }
        });
        Self {
            url,
            connections,
            task,
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Stops accepting and drops every open connection, like a process exit.
    async fn stop(self) -> std::net::SocketAddr {
        self.task.abort();
        let _ = self.task.await;
        self.url
            .trim_start_matches("http://")
            .trim_end_matches("/kapi/test")
            .parse()
            .unwrap()
    }
}

async fn serve_connection(mut stream: TcpStream, behavior: ServerBehavior) {
    let mut buffer = Vec::new();
    loop {
        let header_end = loop {
            if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            let mut chunk = [0u8; 4096];
            let read = match behavior.idle_close {
                Some(idle) if buffer.is_empty() => {
                    match tokio::time::timeout(idle, stream.read(&mut chunk)).await {
                        Ok(read) => read,
                        Err(_) => return, // idle: close the connection
                    }
                }
                _ => stream.read(&mut chunk).await,
            };
            match read {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        };
        let headers = String::from_utf8_lossy(&buffer[..header_end]).to_ascii_lowercase();
        let length: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map(|value| value.trim().parse().unwrap())
            .unwrap_or(0);
        while buffer.len() < header_end + length {
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        }
        let request: RPCRequest =
            serde_json::from_slice(&buffer[header_end..header_end + length]).unwrap();
        buffer.drain(..header_end + length);

        tokio::time::sleep(behavior.delay).await;
        let body = serde_json::to_string(&RPCResponse::new(
            RPCResult::Success(json!(request.token)),
            request.seq,
        ))
        .unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
    }
}

async fn call_as(url: &str, token: &str) -> Result<Value> {
    kRPC::new(url, Some(token.to_string()))
        .call("test", json!({}))
        .await
}

#[tokio::test]
async fn short_sessions_reuse_one_connection() {
    let server = TestServer::start(ServerBehavior::default()).await;
    for i in 0..20 {
        let token = format!("token-{i}");
        assert_eq!(call_as(&server.url, &token).await.unwrap(), json!(token));
    }
    assert_eq!(server.connections(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_identities_keep_their_own_tokens() {
    let server = TestServer::start(ServerBehavior {
        delay: Duration::from_millis(20),
        idle_close: None,
    })
    .await;
    let calls: Vec<_> = (0..64)
        .map(|i| {
            let url = server.url.clone();
            tokio::spawn(async move {
                let token = if i % 2 == 0 { "alice-token" } else { "bob-token" };
                (token, call_as(&url, token).await.unwrap())
            })
        })
        .collect();
    for call in calls {
        let (token, result) = call.await.unwrap();
        assert_eq!(result, json!(token));
    }
    // Concurrent calls need several connections; afterwards up to 10 stay
    // pooled, and sequential calls use them.
    let before = server.connections();
    for _ in 0..10 {
        call_as(&server.url, "alice-token").await.unwrap();
    }
    assert_eq!(server.connections(), before);
}

#[tokio::test]
async fn timeout_stays_per_session() {
    let server = TestServer::start(ServerBehavior {
        delay: Duration::from_millis(300),
        idle_close: None,
    })
    .await;
    let short = kRPC::new_with_timeout(&server.url, None, Duration::from_millis(100));
    let long = kRPC::new_with_timeout(&server.url, None, Duration::from_secs(5));
    let error = short.call("test", json!({})).await.unwrap_err();
    assert!(matches!(error, RPCErrors::HttpTransportError(ref e) if e.is_timeout()), "{error:?}");
    assert!(long.call("test", json!({})).await.is_ok());
    // The short session times out again; the long one's success did not
    // change it.
    let error = short.call("test", json!({})).await.unwrap_err();
    assert!(matches!(error, RPCErrors::HttpTransportError(ref e) if e.is_timeout()), "{error:?}");
}

#[tokio::test]
async fn connection_closed_by_idle_server_is_not_reused() {
    let server = TestServer::start(ServerBehavior {
        delay: Duration::ZERO,
        idle_close: Some(Duration::from_millis(100)),
    })
    .await;
    call_as(&server.url, "t").await.unwrap();
    assert_eq!(server.connections(), 1);
    // The server closes the idle connection long before reqwest's 90 s.
    tokio::time::sleep(Duration::from_millis(400)).await;
    for _ in 0..3 {
        call_as(&server.url, "t").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    assert_eq!(server.connections(), 4);
}

#[tokio::test]
async fn call_after_server_restart_succeeds() {
    let server = TestServer::start(ServerBehavior::default()).await;
    let url = server.url.clone();
    call_as(&url, "t").await.unwrap();
    let addr = server.stop().await;

    // While the server is down the call fails as a connect error.
    let error = call_as(&url, "t").await.unwrap_err();
    assert!(error.is_retryable_transport(), "{error:?}");

    let restarted = TestServer::start_on(TcpListener::bind(addr).await.unwrap(), ServerBehavior::default());
    assert_eq!(restarted.url, url);
    assert_eq!(call_as(&url, "t").await.unwrap(), json!("t"));
    assert_eq!(restarted.connections(), 1);
}
