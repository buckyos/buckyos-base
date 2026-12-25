use super::*;

use crate::{hyper_serve_http1, StreamInfo};
use http_body_util::Full;
use hyper::body::Body;
use hyper_util::rt::TokioIo;
use std::sync::Arc;

async fn request_dir_server(
    server: Arc<DirServer>,
    uri: &str,
    headers: &[(&str, String)],
) -> http::Response<hyper::body::Incoming> {
    let (client, server_stream) = tokio::io::duplex(4096);

    tokio::spawn(async move {
        hyper_serve_http1(Box::new(server_stream), server, StreamInfo::default())
            .await
            .unwrap();
    });

    let mut builder = http::Request::builder().method("GET").uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }

    let request = builder.body(Full::new(Bytes::new())).unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    sender.send_request(request).await.unwrap()
}

#[tokio::test]
async fn test_create_server_without_id() {
    let result = DirServer::builder()
        .root_path(PathBuf::from("/tmp"))
        .build()
        .await;
    assert!(result.is_err());
    if let Err(e) = result {
        assert_eq!(e.code(), ServerErrorCode::InvalidConfig);
    }
}

#[tokio::test]
async fn test_create_server_without_root_dir() {
    let result = DirServer::builder().id("test").build().await;
    assert!(result.is_err());
    if let Err(e) = result {
        assert_eq!(e.code(), ServerErrorCode::InvalidConfig);
    }
}

#[tokio::test]
async fn test_create_server_with_valid_config() {
    let temp_dir = tempfile::tempdir().unwrap();

    let result = DirServer::builder()
        .id("test")
        .root_path(temp_dir.path().to_path_buf())
        .build()
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn test_serve_existing_file() {
    let temp_dir = tempfile::tempdir().unwrap();
    tokio::fs::write(temp_dir.path().join("test.txt"), b"Hello, World!")
        .await
        .unwrap();

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .build()
            .await
            .unwrap(),
    );

    let resp = request_dir_server(server, "http://localhost/test.txt", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let body_bytes = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body_bytes.as_ref(), b"Hello, World!");
}

#[tokio::test]
async fn test_serve_non_existent_file() {
    let temp_dir = tempfile::tempdir().unwrap();

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .build()
            .await
            .unwrap(),
    );

    let resp = request_dir_server(server, "http://localhost/non_existent.txt", &[]).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_dir_prefers_index_file_before_autoindex_listing() {
    let temp_dir = tempfile::tempdir().unwrap();
    tokio::fs::write(temp_dir.path().join("index.html"), b"index-body")
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("another.txt"), b"another")
        .await
        .unwrap();

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .autoindex(true)
            .build()
            .await
            .unwrap(),
    );

    let resp = request_dir_server(server, "http://localhost/", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body_bytes.as_ref(), b"index-body");
}

#[tokio::test]
async fn test_dir_returns_listing_when_index_missing_and_autoindex_enabled() {
    let temp_dir = tempfile::tempdir().unwrap();
    tokio::fs::write(temp_dir.path().join("visible.txt"), b"visible")
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join(".hidden.txt"), b"hidden")
        .await
        .unwrap();

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .autoindex(true)
            .build()
            .await
            .unwrap(),
    );

    let resp = request_dir_server(server, "http://localhost/", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get("Content-Type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert_eq!(content_type, "text/html; charset=utf-8");

    let body = String::from_utf8(resp.collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains("visible.txt"));
    assert!(!body.contains(".hidden.txt"));
    assert!(body.contains("Index of /"));
}

#[tokio::test]
async fn test_if_none_match_returns_not_modified() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("etag.txt");
    tokio::fs::write(&file_path, b"etag-body").await.unwrap();

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .build()
            .await
            .unwrap(),
    );

    let first_resp = request_dir_server(server.clone(), "http://localhost/etag.txt", &[]).await;
    assert_eq!(first_resp.status(), StatusCode::OK);
    let etag = first_resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();

    let second_resp = request_dir_server(
        server,
        "http://localhost/etag.txt",
        &[("if-none-match", etag)],
    )
    .await;
    assert_eq!(second_resp.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn test_fallback_answers_pages_but_not_missing_code() {
    let temp_dir = tempfile::tempdir().unwrap();
    let root = temp_dir.path();
    std::fs::create_dir(root.join("assets")).unwrap();
    std::fs::write(root.join("index.html"), "<main>page</main>").unwrap();
    std::fs::write(root.join("assets/Panel-B5NrgKt5.js"), "export {}").unwrap();
    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(root)
            .fallback_file("index.html")
            .build()
            .await
            .unwrap(),
    );
    let script = [("accept", "*/*".to_string())];
    let style = [("accept", "text/css,*/*;q=0.1".to_string())];
    let page = [(
        "accept",
        "text/html,application/xhtml+xml,*/*;q=0.8".to_string(),
    )];

    for method in ["GET", "HEAD"] {
        for (uri, headers) in [
            ("/assets/Panel-DYJmpDEE.js", &script[..]),
            ("/assets/Panel-DYJmpDEE.js?v=1", &[]),
            ("/assets/Panel-DYJmpDEE.mjs", &script),
            ("/assets/Panel-DYJmpDEE.css", &style),
            ("/assets/core-DYJmpDEE.WASM", &script),
        ] {
            let response = send_dir_request(server.clone(), method, uri, headers).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {uri}");
            assert_ne!(
                header(&response, "content-type"),
                Some("text/html"),
                "{uri}"
            );
        }
    }

    for (uri, headers) in [
        ("/documents/notes", &[][..]),
        ("/homestation/did:bns:alice.example", &script),
        ("/documents/app.js", &page),
    ] {
        let response = send_dir_request(server.clone(), "GET", uri, headers).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_eq!(body_of(response).await, b"<main>page</main>", "{uri}");
    }

    let response = send_dir_request(server, "GET", "/assets/Panel-B5NrgKt5.js", &script).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_of(response).await, b"export {}");
}

#[tokio::test]
async fn test_html_revalidates_for_index_and_fallback_paths() {
    let temp_dir = tempfile::tempdir().unwrap();
    let body = b"<script src='/assets/app.js'></script>";
    tokio::fs::write(temp_dir.path().join("index.html"), body)
        .await
        .unwrap();
    tokio::fs::create_dir(temp_dir.path().join("assets"))
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("assets/app.js"), b"export {}")
        .await
        .unwrap();

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .fallback_file("index.html")
            .build()
            .await
            .unwrap(),
    );

    for path in ["/", "/index.html", "/documents/notes?src=notes.md"] {
        let uri = format!("http://localhost{path}");
        let response = request_dir_server(server.clone(), &uri, &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-cache");
        let etag = response.headers()[ETAG].to_str().unwrap().to_string();
        let modified = response.headers()[LAST_MODIFIED]
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(response.collect().await.unwrap().to_bytes().as_ref(), body);

        for validator in [("if-none-match", etag), ("if-modified-since", modified)] {
            let response = request_dir_server(server.clone(), &uri, &[validator]).await;
            assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(response.headers()[CACHE_CONTROL], "no-cache");
        }

        let response =
            request_dir_server(server.clone(), &uri, &[("range", "bytes=0-6".to_string())]).await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-cache");
        assert_eq!(
            response.collect().await.unwrap().to_bytes().as_ref(),
            &body[..7]
        );
    }

    let uri = "http://localhost/assets/app.js";
    let response = request_dir_server(server.clone(), uri, &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(CACHE_CONTROL));
    let etag = response.headers()[ETAG].to_str().unwrap().to_string();
    assert_eq!(
        response.collect().await.unwrap().to_bytes().as_ref(),
        b"export {}"
    );
    let response = request_dir_server(server.clone(), uri, &[("if-none-match", etag)]).await;
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert!(!response.headers().contains_key(CACHE_CONTROL));
    let response = request_dir_server(server, uri, &[("range", "bytes=0-5".to_string())]).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert!(!response.headers().contains_key(CACHE_CONTROL));
    assert_eq!(
        response.collect().await.unwrap().to_bytes().as_ref(),
        b"export"
    );
}

#[tokio::test]
async fn test_if_modified_since_exact_returns_not_modified() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("ims.txt");
    tokio::fs::write(&file_path, b"ims-body").await.unwrap();

    let metadata = tokio::fs::metadata(&file_path).await.unwrap();
    let modified = metadata.modified().unwrap();
    let since = httpdate::fmt_http_date(modified);

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .if_modified_since("exact")
            .build()
            .await
            .unwrap(),
    );

    let resp = request_dir_server(
        server,
        "http://localhost/ims.txt",
        &[("if-modified-since", since)],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn test_archive_mtime_does_not_validate_stale_content() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("index.html");
    let old_body = b"<script src='/assets/old.js'></script>";
    let new_body = b"<script src='/assets/new.js'></script>";
    assert_eq!(old_body.len(), new_body.len());

    for mode in ["exact", "before"] {
        for modified in [UNIX_EPOCH, UNIX_EPOCH - Duration::from_secs(1)] {
            tokio::fs::write(&file_path, old_body).await.unwrap();
            std::fs::File::open(&file_path)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(modified))
                .unwrap();

            let server = Arc::new(
                DirServer::builder()
                    .id("test")
                    .root_path(temp_dir.path().to_path_buf())
                    .if_modified_since(mode)
                    .build()
                    .await
                    .unwrap(),
            );

            let initial = request_dir_server(server.clone(), "http://localhost/", &[]).await;
            assert_eq!(initial.status(), StatusCode::OK);
            assert_eq!(initial.headers()[CACHE_CONTROL], "no-cache");
            assert!(!initial.headers().contains_key(ETAG));
            assert!(!initial.headers().contains_key(LAST_MODIFIED));
            assert_eq!(
                initial.collect().await.unwrap().to_bytes().as_ref(),
                old_body
            );

            // A package update changes the asset URL but preserves its size and mtime.
            tokio::fs::write(&file_path, new_body).await.unwrap();
            std::fs::File::open(&file_path)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(modified))
                .unwrap();

            let old_etag = format!("\"{:x}-0-0\"", old_body.len());
            let old_date = httpdate::fmt_http_date(UNIX_EPOCH);
            for headers in [
                vec![("if-none-match", old_etag.clone())],
                vec![("if-modified-since", old_date.clone())],
                vec![("if-none-match", old_etag), ("if-modified-since", old_date)],
            ] {
                let response =
                    request_dir_server(server.clone(), "http://localhost/", &headers).await;
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[CACHE_CONTROL], "no-cache");
                assert!(!response.headers().contains_key(ETAG));
                assert!(!response.headers().contains_key(LAST_MODIFIED));
                assert_eq!(
                    response.collect().await.unwrap().to_bytes().as_ref(),
                    new_body
                );
            }
        }
    }
}

#[tokio::test]
async fn packaged_files_revalidate_by_snapshot_and_resolved_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for package in ["a", "b"] {
        let dir = root.join(package);
        std::fs::create_dir(&dir).unwrap();
        for name in ["index.html", "scene.js", "home.png"] {
            let path = dir.join(name);
            std::fs::write(&path, package).unwrap();
            if name != "scene.js" {
                std::fs::File::options()
                    .write(true)
                    .open(path)
                    .unwrap()
                    .set_modified(UNIX_EPOCH)
                    .unwrap();
            }
        }
    }
    let server = |package: &str| {
        DirServer::builder()
            .id("app")
            .root_path(root.join(package))
            .etag_namespace(package)
            .cache_control("no-cache")
            .fallback_file("index.html")
    };
    let a = Arc::new(server("a").build().await.unwrap());
    let restarted = Arc::new(server("a").build().await.unwrap());
    let b = Arc::new(server("b").build().await.unwrap());
    let mut tags = std::collections::HashSet::new();
    for uri in ["/", "/scene.js", "/home.png"] {
        let first = send_dir_request(a.clone(), "GET", uri, &[]).await;
        let tag = header(&first, "etag").unwrap().to_owned();
        assert!(tag.starts_with("W/\""));
        assert!(tags.insert(tag.clone()));
        assert_eq!(header(&first, "last-modified"), None);
        assert_eq!(body_of(first).await, b"a");
        let condition = [("if-none-match", tag.clone())];
        for method in ["GET", "HEAD"] {
            let hit = send_dir_request(restarted.clone(), method, uri, &condition).await;
            assert_eq!(hit.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(header(&hit, "etag"), Some(tag.as_str()));
            assert_eq!(header(&hit, "cache-control"), Some("no-cache"));
            assert!(body_of(hit).await.is_empty());
        }
        let upgraded = send_dir_request(b.clone(), "GET", uri, &condition).await;
        assert_eq!(upgraded.status(), StatusCode::OK);
        let new_tag = header(&upgraded, "etag").unwrap().to_owned();
        assert_ne!(tag, new_tag);
        assert_eq!(body_of(upgraded).await, b"b");
        let rolled_back =
            send_dir_request(a.clone(), "GET", uri, &[("if-none-match", new_tag)]).await;
        assert_eq!(rolled_back.status(), StatusCode::OK);
        assert_eq!(header(&rolled_back, "etag"), Some(tag.as_str()));
        assert_eq!(body_of(rolled_back).await, b"a");
        if uri == "/" {
            for alias in ["/index.html?reload", "/missing"] {
                let hit = send_dir_request(a.clone(), "GET", alias, &condition).await;
                assert_eq!(hit.status(), StatusCode::NOT_MODIFIED);
            }
        }
    }
    let modified = std::fs::metadata(root.join("b/scene.js"))
        .unwrap()
        .modified()
        .unwrap();
    let dates = [("if-modified-since", httpdate::fmt_http_date(modified))];
    let stale = send_dir_request(b, "GET", "/scene.js", &dates).await;
    assert_eq!(stale.status(), StatusCode::OK);
    let disabled = Arc::new(server("a").etag(false).build().await.unwrap());
    let head = send_dir_request(disabled, "HEAD", "/", &[]).await;
    assert_eq!(header(&head, "etag"), None);
    assert!(server("a").etag_namespace("  ").build().await.is_err());
}

#[tokio::test]
async fn immutable_cache_requires_a_verified_public_asset() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("assets")).unwrap();
    let data = b"sample";
    let digest = format!("{:x}", Sha256::digest(data));
    let image = format!("assets/home.{digest}.png");
    let script = format!("assets/main-{digest}.js");
    let ordinary = [
        "assets/home.png".to_owned(),
        format!("assets/home.{}.png", &digest[..8]),
        format!("assets/home.{}.png", "0".repeat(64)),
        format!("assets/index.{digest}.html"),
        format!("assets/sw.{digest}.js"),
        format!("assets/service-worker.{digest}.js"),
        format!("home.{digest}.png"),
    ];
    for name in ordinary.iter().chain([&image, &script]) {
        std::fs::write(root.path().join(name), data).unwrap();
    }
    let builder = || {
        DirServer::builder()
            .id("web")
            .root_path(root.path())
            .immutable_assets(true)
            .cache_control("no-cache")
    };
    let server = Arc::new(builder().etag_namespace("a").build().await.unwrap());
    for name in [&image, &script] {
        let path = format!("/{name}");
        let first = send_dir_request(server.clone(), "GET", &path, &[]).await;
        let tag = header(&first, "etag").unwrap().to_owned();
        assert_eq!(first.headers()[CACHE_CONTROL], IMMUTABLE);
        assert_eq!(body_of(first).await, data);
        let range = send_dir_request(
            server.clone(),
            "GET",
            &path,
            &[("range", "bytes=1-3".into())],
        )
        .await;
        assert_eq!(range.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(range.headers()[CACHE_CONTROL], IMMUTABLE);
        assert_eq!(body_of(range).await, b"amp");
        let hit = send_dir_request(server.clone(), "HEAD", &path, &[("if-none-match", tag)]).await;
        assert_eq!(hit.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(hit.headers()[CACHE_CONTROL], IMMUTABLE);
        assert_eq!(
            header(&hit, "vary"),
            (name == &script).then_some("Service-Worker, Sec-Fetch-Dest")
        );
    }
    for name in ordinary {
        let response = send_dir_request(server.clone(), "GET", &format!("/{name}"), &[]).await;
        assert_eq!(response.headers()[CACHE_CONTROL], "no-cache", "{name}");
        assert_eq!(body_of(response).await, data);
    }
    for worker in [("service-worker", "script"), ("sec-fetch-dest", "worker")] {
        let response = send_dir_request(
            server.clone(),
            "GET",
            &format!("/{script}"),
            &[(worker.0, worker.1.to_owned())],
        )
        .await;
        assert_eq!(response.headers()[VARY], "Service-Worker, Sec-Fetch-Dest");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-cache");
    }
    for (config, policy) in [
        (builder(), "no-cache"),
        (
            builder()
                .etag_namespace("a")
                .cache_control("private, no-cache"),
            "private, no-cache",
        ),
        (
            builder().etag_namespace("a").cache_control("no-store"),
            "no-store",
        ),
    ] {
        let dir = Arc::new(config.build().await.unwrap());
        let response = send_dir_request(dir, "GET", &format!("/{image}"), &[]).await;
        assert_eq!(response.headers()[CACHE_CONTROL], policy);
    }
}

#[tokio::test]
async fn test_invalid_if_modified_since_config() {
    let temp_dir = tempfile::tempdir().unwrap();
    let result = DirServer::builder()
        .id("test")
        .root_path(temp_dir.path().to_path_buf())
        .if_modified_since("invalid")
        .build()
        .await;

    assert!(result.is_err());
    if let Err(e) = result {
        assert_eq!(e.code(), ServerErrorCode::InvalidConfig);
    }
}

async fn send_dir_request(
    server: Arc<DirServer>,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
) -> http::Response<BoxBody<Bytes, ServerError>> {
    let mut builder = http::Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }
    let request = builder
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();
    server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap()
}

async fn body_of(resp: http::Response<BoxBody<Bytes, ServerError>>) -> Vec<u8> {
    resp.into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec()
}

fn header<'a, B>(resp: &'a http::Response<B>, name: &str) -> Option<&'a str> {
    resp.headers().get(name).and_then(|v| v.to_str().ok())
}

/// Writes one raw HTTP/1.1 request to the server and returns the whole
/// response stream, so a HEAD response can be checked for stray body bytes.
async fn raw_http_exchange(server: Arc<DirServer>, request: &str) -> Vec<u8> {
    use tokio::io::AsyncWriteExt;

    let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _ = hyper_serve_http1(Box::new(server_stream), server, StreamInfo::default()).await;
    });
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    response
}

async fn digits_server(etag: bool) -> (tempfile::TempDir, Arc<DirServer>) {
    let temp_dir = tempfile::tempdir().unwrap();
    tokio::fs::write(temp_dir.path().join("digits.txt"), b"0123456789")
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("empty.txt"), b"")
        .await
        .unwrap();
    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .etag(etag)
            .build()
            .await
            .unwrap(),
    );
    (temp_dir, server)
}

#[tokio::test]
async fn test_file_body_uses_bounded_stream_buffer() {
    let temp_dir = tempfile::tempdir().unwrap();
    let size = 64 * 1024 * 1024u64;
    // Sparse: the test needs the size, not the disk space.
    let file = std::fs::File::create(temp_dir.path().join("big.bin")).unwrap();
    file.set_len(size).unwrap();
    drop(file);

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .build()
            .await
            .unwrap(),
    );

    // HEAD never builds a file stream.
    let resp = send_dir_request(server.clone(), "HEAD", "/big.bin", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(header(&resp, "content-length"), Some("67108864"));
    assert_eq!(resp.body().size_hint().exact(), Some(0));
    assert!(resp.body().is_end_stream());

    let start = 32 * 1024 * 1024u64;
    let end = start + 1024 * 1024 - 1;
    for (method_headers, expected_len) in [
        (vec![], size),
        (
            vec![("range", format!("bytes={}-{}", start, end))],
            end - start + 1,
        ),
    ] {
        let mut body = send_dir_request(server.clone(), "GET", "/big.bin", &method_headers)
            .await
            .into_body();
        let mut total = 0u64;
        let mut largest = 0usize;
        while let Some(frame) = body.frame().await {
            let data = frame.unwrap().into_data().unwrap();
            largest = largest.max(data.len());
            total += data.len() as u64;
        }
        assert_eq!(total, expected_len);
        assert!(
            largest > 0 && largest <= STREAM_BUFFER_SIZE,
            "frame of {largest} bytes"
        );
    }
}

#[tokio::test]
async fn test_percent_encoded_paths_are_decoded_once() {
    let temp_dir = tempfile::tempdir().unwrap();
    for (name, body) in [
        ("a b.txt", "space"),
        ("中文.txt", "unicode"),
        ("100%.txt", "percent"),
        ("%41.txt", "literal-escape"),
    ] {
        tokio::fs::write(temp_dir.path().join(name), body)
            .await
            .unwrap();
    }
    tokio::fs::create_dir(temp_dir.path().join("sub dir"))
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("sub dir/inner.txt"), b"inner")
        .await
        .unwrap();
    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .build()
            .await
            .unwrap(),
    );

    for (uri, body) in [
        ("/a%20b.txt", "space"),
        ("/%E4%B8%AD%E6%96%87.txt", "unicode"),
        ("/100%25.txt", "percent"),
        // Decoding happens once: %2541 is the literal name "%41.txt".
        ("/%2541.txt", "literal-escape"),
        ("/sub%20dir/inner.txt", "inner"),
        ("/./sub%20dir//inner.txt", "inner"),
    ] {
        let resp = send_dir_request(server.clone(), "GET", uri, &[]).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        assert_eq!(body_of(resp).await, body.as_bytes(), "{uri}");
    }

    for (uri, status) in [
        ("/%41.txt", StatusCode::NOT_FOUND),
        ("/%2e%2e/etc/passwd", StatusCode::FORBIDDEN),
        ("/sub%20dir/%2E%2E/a%20b.txt", StatusCode::FORBIDDEN),
        ("/../a%20b.txt", StatusCode::FORBIDDEN),
        ("/sub%20dir%2Finner.txt", StatusCode::BAD_REQUEST),
        ("/a%00b.txt", StatusCode::BAD_REQUEST),
    ] {
        let resp = send_dir_request(server.clone(), "GET", uri, &[]).await;
        assert_eq!(resp.status(), status, "{uri}");
    }
}

fn listing_hrefs(html: &str) -> Vec<String> {
    html.split("<a href=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(|href| {
            href.replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&")
        })
        .filter(|href| href != "../")
        .collect()
}

#[tokio::test]
async fn test_autoindex_links_resolve_to_listed_entries() {
    let temp_dir = tempfile::tempdir().unwrap();
    let names = [
        "a b.txt",
        "中文.txt",
        "100%.txt",
        "q?x#y.txt",
        "amp&'quote\".txt",
        "back\\slash.txt",
        "colon:name.txt",
    ];
    for name in names {
        tokio::fs::write(temp_dir.path().join(name), name)
            .await
            .unwrap();
    }
    tokio::fs::create_dir(temp_dir.path().join("sub dir"))
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("sub dir/inner.txt"), b"inner")
        .await
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let name = OsStr::from_bytes(b"raw\xff.txt");
        tokio::fs::write(temp_dir.path().join(name), b"raw-bytes")
            .await
            .unwrap();
    }

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .autoindex(true)
            .build()
            .await
            .unwrap(),
    );

    let resp = send_dir_request(server.clone(), "GET", "/", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8(body_of(resp).await).unwrap();
    let hrefs = listing_hrefs(&html);
    let expected_entries = names.len() + 1 + usize::from(cfg!(unix));
    assert_eq!(hrefs.len(), expected_entries, "{hrefs:?}");

    let mut bodies = Vec::new();
    for href in hrefs {
        // The listing is served at "/", so "./x" resolves to "/x".
        let path = href.strip_prefix("./").expect("listing links are relative");
        let resp = send_dir_request(server.clone(), "GET", &format!("/{path}"), &[]).await;
        assert_eq!(resp.status(), StatusCode::OK, "{href}");
        let body = body_of(resp).await;
        if href.ends_with('/') {
            let sub_html = String::from_utf8(body).unwrap();
            assert!(sub_html.contains("Index of /sub dir/"), "{sub_html}");
            let sub_hrefs = listing_hrefs(&sub_html);
            assert_eq!(sub_hrefs, vec!["./inner.txt".to_string()]);
            let resp = send_dir_request(server.clone(), "GET", "/sub%20dir/inner.txt", &[]).await;
            assert_eq!(body_of(resp).await, b"inner");
        } else {
            bodies.push(body);
        }
    }
    for name in names {
        assert!(bodies.iter().any(|body| body == name.as_bytes()), "{name}");
    }
    #[cfg(unix)]
    assert!(bodies.iter().any(|body| body == b"raw-bytes"));
}

#[tokio::test]
async fn test_directory_urls_redirect_to_trailing_slash() {
    let temp_dir = tempfile::tempdir().unwrap();
    for dir in ["docs", "listed", "bare"] {
        tokio::fs::create_dir(temp_dir.path().join(dir))
            .await
            .unwrap();
    }
    tokio::fs::write(temp_dir.path().join("docs/index.html"), b"docs-index")
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("listed/item.txt"), b"item")
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("bare/item.txt"), b"item")
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("file.txt"), b"file")
        .await
        .unwrap();

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .build()
            .await
            .unwrap(),
    );

    for (uri, location) in [
        ("/docs", "./docs/"),
        ("/docs?lang=en&x=1", "./docs/?lang=en&x=1"),
    ] {
        for method in ["GET", "HEAD"] {
            let resp = send_dir_request(server.clone(), method, uri, &[]).await;
            assert_eq!(
                resp.status(),
                StatusCode::MOVED_PERMANENTLY,
                "{method} {uri}"
            );
            assert_eq!(header(&resp, "location"), Some(location));
        }
    }
    let resp = send_dir_request(server.clone(), "GET", "/docs/?lang=en", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_of(resp).await, b"docs-index");

    // Without an index or autoindex nothing is served as a directory, so
    // there is nothing to redirect to.
    let resp = send_dir_request(server.clone(), "GET", "/bare", &[]).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    // A trailing slash never selects a file.
    let resp = send_dir_request(server.clone(), "GET", "/file.txt/", &[]).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let listing = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .base_url("/static")
            .autoindex(true)
            .build()
            .await
            .unwrap(),
    );
    for (uri, location) in [("/static", "./static/"), ("/static/listed", "./listed/")] {
        let resp = send_dir_request(listing.clone(), "GET", uri, &[]).await;
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY, "{uri}");
        assert_eq!(header(&resp, "location"), Some(location));
    }
    let resp = send_dir_request(listing, "GET", "/static/listed/", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8(body_of(resp).await).unwrap();
    assert_eq!(listing_hrefs(&html), vec!["./item.txt".to_string()]);
}

#[cfg(unix)]
#[tokio::test]
async fn test_symlink_mime_type_follows_requested_name() {
    let temp_dir = tempfile::tempdir().unwrap();
    let outside_dir = tempfile::tempdir().unwrap();
    let root = temp_dir.path();
    tokio::fs::write(root.join("blob"), b"export {}")
        .await
        .unwrap();
    tokio::fs::write(root.join("page"), b"<p>page</p>")
        .await
        .unwrap();
    tokio::fs::write(outside_dir.path().join("secret.txt"), b"secret")
        .await
        .unwrap();
    std::os::unix::fs::symlink(root.join("blob"), root.join("app.js")).unwrap();
    std::os::unix::fs::symlink("page", root.join("index.html")).unwrap();
    std::os::unix::fs::symlink(outside_dir.path().join("secret.txt"), root.join("leak.txt"))
        .unwrap();

    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(root.to_path_buf())
            .build()
            .await
            .unwrap(),
    );

    let js_type = mime_guess::from_path("app.js").first_or_octet_stream();
    let resp = send_dir_request(server.clone(), "GET", "/app.js", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(header(&resp, "content-type"), Some(js_type.as_ref()));
    assert_eq!(body_of(resp).await, b"export {}");

    let resp = send_dir_request(server.clone(), "GET", "/blob", &[]).await;
    assert_eq!(
        header(&resp, "content-type"),
        Some("application/octet-stream")
    );

    // The index file is a symlink too; its configured name decides the type.
    let resp = send_dir_request(server.clone(), "GET", "/", &[]).await;
    assert_eq!(header(&resp, "content-type"), Some("text/html"));
    assert_eq!(header(&resp, "cache-control"), Some("no-cache"));

    let resp = send_dir_request(server, "GET", "/leak.txt", &[]).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_range_requests() {
    let (_temp_dir, server) = digits_server(true).await;

    for (range, body, content_range) in [
        ("bytes=0-1", "01", "bytes 0-1/10"),
        ("bytes=-3", "789", "bytes 7-9/10"),
        ("bytes=-30", "0123456789", "bytes 0-9/10"),
        ("bytes=5-", "56789", "bytes 5-9/10"),
        ("bytes=5-999", "56789", "bytes 5-9/10"),
        ("bytes=9-9", "9", "bytes 9-9/10"),
        ("BYTES = 2-3", "23", "bytes 2-3/10"),
        ("bytes=3-4,", "34", "bytes 3-4/10"),
        (
            "bytes=0-99999999999999999999999",
            "0123456789",
            "bytes 0-9/10",
        ),
    ] {
        let resp = send_dir_request(
            server.clone(),
            "GET",
            "/digits.txt",
            &[("range", range.to_string())],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT, "{range}");
        assert_eq!(
            header(&resp, "content-range"),
            Some(content_range),
            "{range}"
        );
        assert_eq!(
            header(&resp, "content-length"),
            Some(body.len().to_string().as_str())
        );
        assert_eq!(body_of(resp).await, body.as_bytes(), "{range}");
    }

    for range in [
        "bytes=10-",
        "bytes=10-20",
        "bytes=-0",
        "bytes=99999999999999999999999-",
    ] {
        let resp = send_dir_request(
            server.clone(),
            "GET",
            "/digits.txt",
            &[("range", range.to_string())],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE, "{range}");
        assert_eq!(
            header(&resp, "content-range"),
            Some("bytes */10"),
            "{range}"
        );
    }

    // Multipart ranges are not supported, and invalid fields or other
    // units are ignored: the complete file with 200, never an invented range.
    for range in [
        "bytes=0-1,7-8",
        "bytes=0-1, 20-30",
        "bytes=3-1",
        "bytes=a-b",
        "bytes=",
        "bytes=-",
        "bytes=1",
        "items=0-1",
        "0-1",
    ] {
        let resp = send_dir_request(
            server.clone(),
            "GET",
            "/digits.txt",
            &[("range", range.to_string())],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "{range}");
        assert!(!resp.headers().contains_key(CONTENT_RANGE), "{range}");
        assert_eq!(body_of(resp).await, b"0123456789", "{range}");
    }

    for (range, status, content_range) in [
        (
            "bytes=0-0",
            StatusCode::RANGE_NOT_SATISFIABLE,
            Some("bytes */0"),
        ),
        (
            "bytes=0-",
            StatusCode::RANGE_NOT_SATISFIABLE,
            Some("bytes */0"),
        ),
        ("bytes=-5", StatusCode::OK, None),
        (
            "bytes=-0",
            StatusCode::RANGE_NOT_SATISFIABLE,
            Some("bytes */0"),
        ),
    ] {
        let resp = send_dir_request(
            server.clone(),
            "GET",
            "/empty.txt",
            &[("range", range.to_string())],
        )
        .await;
        assert_eq!(resp.status(), status, "empty {range}");
        assert_eq!(
            header(&resp, "content-range"),
            content_range,
            "empty {range}"
        );
        if status == StatusCode::OK {
            assert_eq!(header(&resp, "content-length"), Some("0"));
            assert!(body_of(resp).await.is_empty());
        }
    }
}

#[tokio::test]
async fn test_conditional_request_precedence() {
    let (temp_dir, server) = digits_server(true).await;
    let resp = send_dir_request(server.clone(), "GET", "/digits.txt", &[]).await;
    let etag = header(&resp, "etag").unwrap().to_string();
    let last_modified = header(&resp, "last-modified").unwrap().to_string();
    let modified = tokio::fs::metadata(temp_dir.path().join("digits.txt"))
        .await
        .unwrap()
        .modified()
        .unwrap();
    let earlier = httpdate::fmt_http_date(modified - Duration::from_secs(3600));
    let later = httpdate::fmt_http_date(modified + Duration::from_secs(3600));
    let stale_etag = "\"a-1-1\"".to_string();
    let weak_etag = format!("W/{etag}");

    let cases: Vec<(Vec<(&str, String)>, StatusCode)> = vec![
        (vec![("if-match", etag.clone())], StatusCode::OK),
        (
            vec![("if-match", format!("{stale_etag}, {etag}"))],
            StatusCode::OK,
        ),
        (vec![("if-match", "*".to_string())], StatusCode::OK),
        (
            vec![("if-match", stale_etag.clone())],
            StatusCode::PRECONDITION_FAILED,
        ),
        // If-Match uses the strong comparison.
        (
            vec![("if-match", weak_etag.clone())],
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            vec![("if-match", "garbage".to_string())],
            StatusCode::PRECONDITION_FAILED,
        ),
        // A failed If-Match outranks a matching If-None-Match.
        (
            vec![
                ("if-match", stale_etag.clone()),
                ("if-none-match", etag.clone()),
            ],
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            vec![("if-unmodified-since", earlier.clone())],
            StatusCode::PRECONDITION_FAILED,
        ),
        (vec![("if-unmodified-since", later.clone())], StatusCode::OK),
        (
            vec![("if-unmodified-since", "not a date".to_string())],
            StatusCode::OK,
        ),
        // If-Match present: If-Unmodified-Since is not evaluated.
        (
            vec![
                ("if-match", etag.clone()),
                ("if-unmodified-since", earlier.clone()),
            ],
            StatusCode::OK,
        ),
        (
            vec![("if-none-match", etag.clone())],
            StatusCode::NOT_MODIFIED,
        ),
        // If-None-Match uses the weak comparison.
        (
            vec![("if-none-match", weak_etag.clone())],
            StatusCode::NOT_MODIFIED,
        ),
        (
            vec![("if-none-match", "*".to_string())],
            StatusCode::NOT_MODIFIED,
        ),
        (vec![("if-none-match", stale_etag.clone())], StatusCode::OK),
        // If-None-Match present: If-Modified-Since is not evaluated.
        (
            vec![
                ("if-none-match", stale_etag.clone()),
                ("if-modified-since", last_modified.clone()),
            ],
            StatusCode::OK,
        ),
        (
            vec![("if-modified-since", last_modified.clone())],
            StatusCode::NOT_MODIFIED,
        ),
        // Range on a not-modified resource is still 304.
        (
            vec![
                ("if-none-match", etag.clone()),
                ("range", "bytes=0-1".to_string()),
            ],
            StatusCode::NOT_MODIFIED,
        ),
    ];
    for (headers, status) in cases {
        for method in ["GET", "HEAD"] {
            let resp = send_dir_request(server.clone(), method, "/digits.txt", &headers).await;
            assert_eq!(resp.status(), status, "{method} {headers:?}");
        }
    }

    let mut headers = http::HeaderMap::new();
    headers.append(IF_NONE_MATCH, HeaderValue::from_static("\"other\""));
    headers.append(IF_NONE_MATCH, HeaderValue::try_from(etag.as_str()).unwrap());
    assert_eq!(
        server.evaluate_preconditions(&headers, Some(etag.as_str()), Some(modified)),
        Precondition::NotModified
    );

    // If-Range decides between the range and the complete current file,
    // so a resumed download never mixes two versions.
    for (if_range, status) in [
        (etag.clone(), StatusCode::PARTIAL_CONTENT),
        (last_modified.clone(), StatusCode::PARTIAL_CONTENT),
        (stale_etag.clone(), StatusCode::OK),
        (weak_etag.clone(), StatusCode::OK),
        (earlier.clone(), StatusCode::OK),
        ("garbage".to_string(), StatusCode::OK),
    ] {
        let resp = send_dir_request(
            server.clone(),
            "GET",
            "/digits.txt",
            &[
                ("range", "bytes=2-3".to_string()),
                ("if-range", if_range.clone()),
            ],
        )
        .await;
        assert_eq!(resp.status(), status, "{if_range}");
        let body = body_of(resp).await;
        if status == StatusCode::OK {
            assert_eq!(body, b"0123456789");
        } else {
            assert_eq!(body, b"23");
        }
    }
    // A stale If-Range also bypasses an unsatisfiable range.
    let resp = send_dir_request(
        server.clone(),
        "GET",
        "/digits.txt",
        &[("range", "bytes=50-".to_string()), ("if-range", stale_etag)],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    // If-Range without Range changes nothing.
    let resp = send_dir_request(
        server,
        "GET",
        "/digits.txt",
        &[("if-range", "\"other\"".to_string())],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_conditional_requests_without_etag() {
    let (_temp_dir, server) = digits_server(false).await;
    let resp = send_dir_request(server.clone(), "GET", "/digits.txt", &[]).await;
    assert!(!resp.headers().contains_key(ETAG));

    for (headers, status) in [
        (
            vec![("if-none-match", "*".to_string())],
            StatusCode::NOT_MODIFIED,
        ),
        (
            vec![("if-none-match", "\"a-1-1\"".to_string())],
            StatusCode::OK,
        ),
        (vec![("if-match", "*".to_string())], StatusCode::OK),
        (
            vec![("if-match", "\"a-1-1\"".to_string())],
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            vec![
                ("range", "bytes=0-1".to_string()),
                ("if-range", "\"a-1-1\"".to_string()),
            ],
            StatusCode::OK,
        ),
    ] {
        let resp = send_dir_request(server.clone(), "GET", "/digits.txt", &headers).await;
        assert_eq!(resp.status(), status, "{headers:?}");
    }
}

fn split_raw_response(raw: &[u8]) -> (String, Vec<u8>) {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response head must be complete");
    (
        String::from_utf8(raw[..end].to_vec())
            .unwrap()
            .to_ascii_lowercase(),
        raw[end + 4..].to_vec(),
    )
}

#[tokio::test]
async fn test_head_over_http_has_metadata_and_no_body() {
    let (temp_dir, server) = digits_server(true).await;
    tokio::fs::create_dir(temp_dir.path().join("listed"))
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("listed/item.txt"), b"item")
        .await
        .unwrap();
    let listing = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .autoindex(true)
            .build()
            .await
            .unwrap(),
    );

    for range in ["", "Range: bytes=0-1\r\n"] {
        let raw = raw_http_exchange(
            server.clone(),
            &format!(
                "HEAD /digits.txt HTTP/1.1\r\nHost: localhost\r\n{range}Connection: close\r\n\r\n"
            ),
        )
        .await;
        let (head, body) = split_raw_response(&raw);
        assert!(head.starts_with("http/1.1 200 ok"), "{head}");
        assert!(head.contains("\r\ncontent-length: 10"), "{head}");
        assert!(head.contains("\r\naccept-ranges: bytes"), "{head}");
        assert!(head.contains("\r\netag: "), "{head}");
        assert!(!head.contains("content-range"), "{head}");
        assert!(body.is_empty(), "HEAD sent {} body bytes", body.len());
    }

    let get = raw_http_exchange(
        listing.clone(),
        "GET /listed/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (_, get_body) = split_raw_response(&get);
    let raw = raw_http_exchange(
        listing,
        "HEAD /listed/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split_raw_response(&raw);
    assert!(head.starts_with("http/1.1 200 ok"), "{head}");
    assert!(
        head.contains(&format!("\r\ncontent-length: {}", get_body.len())),
        "{head}"
    );
    assert!(body.is_empty());

    // Keep-alive: the next response starts right after the HEAD response head.
    let raw = raw_http_exchange(
        server,
        "HEAD /digits.txt HTTP/1.1\r\nHost: localhost\r\n\r\nGET /digits.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (_, rest) = split_raw_response(&raw);
    assert!(rest.starts_with(b"HTTP/1.1 200 OK"));
    assert!(rest.ends_with(b"\r\n\r\n0123456789"));
}

#[tokio::test]
async fn test_cache_policy_is_configurable() {
    let temp_dir = tempfile::tempdir().unwrap();
    tokio::fs::write(temp_dir.path().join("index.html"), b"<p>x</p>")
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join("app.js"), b"export {}")
        .await
        .unwrap();
    tokio::fs::create_dir(temp_dir.path().join("listed"))
        .await
        .unwrap();

    async fn cache_headers(
        server: DirServer,
    ) -> (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) {
        let server = Arc::new(server);
        let html = send_dir_request(server.clone(), "GET", "/", &[]).await;
        let etag = header(&html, "etag").unwrap().to_string();
        let not_modified =
            send_dir_request(server.clone(), "GET", "/", &[("if-none-match", etag)]).await;
        assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
        let js = send_dir_request(server.clone(), "GET", "/app.js", &[]).await;
        let listing = send_dir_request(server, "GET", "/listed/", &[]).await;
        assert_eq!(listing.status(), StatusCode::OK);
        let get = |resp: &http::Response<BoxBody<Bytes, ServerError>>| {
            header(resp, "cache-control").map(str::to_string)
        };
        (get(&html), get(&not_modified), get(&js), get(&listing))
    }

    let builder = || {
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .autoindex(true)
    };
    let no_cache = Some("no-cache".to_string());

    let default = cache_headers(builder().build().await.unwrap()).await;
    assert_eq!(
        default,
        (no_cache.clone(), no_cache.clone(), None, no_cache.clone())
    );

    let explicit = builder()
        .cache_policy("html-revalidate")
        .build()
        .await
        .unwrap();
    assert_eq!(cache_headers(explicit).await, default);

    let none = builder().cache_policy("none").build().await.unwrap();
    assert_eq!(cache_headers(none).await, (None, None, None, None));

    let custom = builder()
        .cache_policy("none")
        .html_cache_control("max-age=60")
        .cache_control("public, max-age=31536000, immutable")
        .build()
        .await
        .unwrap();
    let html = Some("max-age=60".to_string());
    assert_eq!(
        cache_headers(custom).await,
        (
            html.clone(),
            html.clone(),
            Some("public, max-age=31536000, immutable".to_string()),
            html
        )
    );

    for builder in [
        builder().cache_policy("aggressive"),
        builder().html_cache_control("no-cache\r\nx-injected: 1"),
        builder().cache_control("max-age=1\n"),
    ] {
        let err = builder.build().await.err().expect("invalid cache config");
        assert_eq!(err.code(), ServerErrorCode::InvalidConfig);
    }
}

#[tokio::test]
async fn test_method_not_allowed_lists_allowed_methods() {
    let (_temp_dir, server) = digits_server(true).await;
    let resp = send_dir_request(server, "POST", "/digits.txt", &[]).await;
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(header(&resp, "allow"), Some("GET, HEAD"));
}

#[tokio::test]
async fn test_base_url_strips_whole_segments() {
    let temp_dir = tempfile::tempdir().unwrap();
    tokio::fs::write(temp_dir.path().join("did.json"), b"did")
        .await
        .unwrap();
    tokio::fs::create_dir(temp_dir.path().join(".well-knownx"))
        .await
        .unwrap();
    tokio::fs::write(temp_dir.path().join(".well-knownx/did.json"), b"other")
        .await
        .unwrap();
    let server = Arc::new(
        DirServer::builder()
            .id("test")
            .root_path(temp_dir.path().to_path_buf())
            .base_url("/.well-known")
            .build()
            .await
            .unwrap(),
    );

    for (uri, body) in [
        ("/.well-known/did.json", "did"),
        ("/%2Ewell-known/did.json", "did"),
        ("/did.json", "did"),
        // Not the mount prefix: resolved relative to the root as is.
        ("/.well-knownx/did.json", "other"),
    ] {
        let resp = send_dir_request(server.clone(), "GET", uri, &[]).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        assert_eq!(body_of(resp).await, body.as_bytes(), "{uri}");
    }
}
