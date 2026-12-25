use crate::{server_err, HttpServer, ServerError, ServerErrorCode, ServerResult, StreamInfo};
use chrono::{DateTime, Local};
use futures_util::TryStreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame};
use hyper::header::{
    ACCEPT, ACCEPT_RANGES, ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, LAST_MODIFIED,
    LOCATION, RANGE, VARY,
};
use log::{debug, info, warn};
use percent_encoding::{percent_decode_str, AsciiSet, CONTROLS};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::{Mutex, OnceCell};

const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'/')
    .add(b'\\')
    .add(b'[')
    .add(b']')
    .add(b'^')
    .add(b'|');

/// Read buffer behind a file body stream. Memory per response is bounded by
/// this, whatever the file or range size.
const STREAM_BUFFER_SIZE: usize = 64 * 1024;
static IMMUTABLE: HeaderValue = HeaderValue::from_static("public, max-age=31536000, immutable");

type AssetChecks = Mutex<HashMap<PathBuf, Arc<OnceCell<bool>>>>;

/// DirServer Builder for fluent configuration
pub struct DirServerBuilder {
    id: Option<String>,
    version: Option<String>,
    root_path: Option<PathBuf>,
    index_file: Option<String>,
    fallback_file: Option<String>,
    base_url: Option<String>,
    autoindex: bool,
    etag: Option<bool>,
    etag_namespace: Option<String>,
    immutable_assets: bool,
    if_modified_since: Option<String>,
    cache_policy: Option<String>,
    html_cache_control: Option<String>,
    cache_control: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IfModifiedSinceMode {
    Off,
    Exact,
    Before,
}

impl IfModifiedSinceMode {
    fn parse(mode: &str) -> Option<Self> {
        match mode {
            "off" => Some(Self::Off),
            "exact" => Some(Self::Exact),
            "before" => Some(Self::Before),
            _ => None,
        }
    }
}

/// `Cache-Control` sent with file responses (200, 206 and 304) and listings.
#[derive(Clone, Debug, Default)]
struct CachePolicy {
    html: Option<HeaderValue>,
    other: Option<HeaderValue>,
}

impl CachePolicy {
    /// The default preset: HTML entry points revalidate on every use, so a page
    /// never keeps referencing the assets of an older deployment.
    fn html_revalidate() -> Self {
        Self {
            html: Some(HeaderValue::from_static("no-cache")),
            other: None,
        }
    }

    fn preset(name: &str) -> Option<Self> {
        match name {
            "html-revalidate" => Some(Self::html_revalidate()),
            "none" => Some(Self::default()),
            _ => None,
        }
    }

    fn header_value(&self, is_html: bool) -> Option<&HeaderValue> {
        if is_html {
            self.html.as_ref()
        } else {
            self.other.as_ref()
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PathError {
    /// A `..` segment, literal or percent-encoded.
    Traversal,
    /// A segment that does not decode to exactly one file name, e.g. an
    /// encoded separator or NUL.
    Invalid,
}

/// What a candidate path refers to once symlinks are followed.
enum Lookup {
    File(PathBuf),
    Dir(PathBuf),
    /// The canonical target lies outside the root directory.
    OutsideRoot,
    Missing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RangeSelection {
    /// The complete representation, with 200.
    Full,
    /// Bytes `start..=end`, with 206.
    Partial(u64, u64),
    /// 416 Range Not Satisfiable.
    Unsatisfiable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Precondition {
    Proceed,
    NotModified,
    Failed,
}

fn is_code_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| {
            ["js", "mjs", "css", "wasm"]
                .iter()
                .any(|code| ext.eq_ignore_ascii_case(code))
        })
}

fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.contains("text/html"))
}

impl DirServerBuilder {
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn version(mut self, version: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self
    }

    pub fn root_path(mut self, root_path: impl Into<PathBuf>) -> Self {
        self.root_path = Some(root_path.into());
        self
    }

    pub fn index_file(mut self, index_file: impl Into<String>) -> Self {
        self.index_file = Some(index_file.into());
        self
    }

    /// Served with 200 for a path that does not exist, for the routes of a
    /// single-page application. A missing script, style sheet or WASM module
    /// is still 404 unless the request is for a page (`Accept: text/html`):
    /// it belongs to another deployment, and HTML in its place cannot run.
    pub fn fallback_file(mut self, fallback_file: impl Into<String>) -> Self {
        self.fallback_file = Some(fallback_file.into());
        self
    }

    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    pub fn autoindex(mut self, autoindex: bool) -> Self {
        self.autoindex = autoindex;
        self
    }

    pub fn etag(mut self, etag: bool) -> Self {
        self.etag = Some(etag);
        self
    }

    /// Identifies an immutable directory snapshot. Change this value whenever
    /// any file in the directory changes, including same-size replacements.
    pub fn etag_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.etag_namespace = Some(namespace.into());
        self
    }

    /// Allow long-lived public caching for verified SHA-256 asset URLs.
    pub fn immutable_assets(mut self, enabled: bool) -> Self {
        self.immutable_assets = enabled;
        self
    }

    pub fn if_modified_since(mut self, mode: impl Into<String>) -> Self {
        self.if_modified_since = Some(mode.into());
        self
    }

    /// Cache-Control preset: `html-revalidate` (the default: HTML responses
    /// carry `no-cache`, other files none) or `none`.
    pub fn cache_policy(mut self, preset: impl Into<String>) -> Self {
        self.cache_policy = Some(preset.into());
        self
    }

    /// Cache-Control for HTML responses, replacing the preset's value.
    pub fn html_cache_control(mut self, value: impl Into<String>) -> Self {
        self.html_cache_control = Some(value.into());
        self
    }

    /// Cache-Control for non-HTML file responses, replacing the preset's value.
    pub fn cache_control(mut self, value: impl Into<String>) -> Self {
        self.cache_control = Some(value.into());
        self
    }

    pub async fn build(self) -> ServerResult<DirServer> {
        DirServer::create_server(self).await
    }
}

/// DirServer - A simple HTTP server that serves files from a local directory
pub struct DirServer {
    id: String,
    version: http::Version,
    root_dir: PathBuf,
    index_file: String,
    fallback_file: Option<String>,
    /// Decoded segments of the mount prefix stripped from request paths.
    base_segments: Vec<OsString>,
    autoindex: bool,
    etag: bool,
    etag_namespace: Option<String>,
    asset_checks: Option<AssetChecks>,
    if_modified_since: IfModifiedSinceMode,
    cache_policy: CachePolicy,
}

impl DirServer {
    pub fn builder() -> DirServerBuilder {
        DirServerBuilder {
            id: None,
            version: None,
            root_path: None,
            index_file: None,
            fallback_file: None,
            base_url: None,
            autoindex: false,
            etag: None,
            etag_namespace: None,
            immutable_assets: false,
            if_modified_since: None,
            cache_policy: None,
            html_cache_control: None,
            cache_control: None,
        }
    }

    async fn create_server(builder: DirServerBuilder) -> ServerResult<DirServer> {
        if builder.id.is_none() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "id is required"
            ));
        }

        if builder.root_path.is_none() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "root_path is required"
            ));
        }

        let root_path = builder.root_path.unwrap();
        if !root_path.exists() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "root_path does not exist: {:?}",
                root_path
            ));
        }

        if !root_path.is_dir() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "root_path is not a directory: {:?}",
                root_path
            ));
        }

        let version: http::Version = match builder.version {
            Some(ref version) => match version.as_str() {
                "HTTP/0.9" => http::Version::HTTP_09,
                "HTTP/1.0" => http::Version::HTTP_10,
                "HTTP/1.1" => http::Version::HTTP_11,
                "HTTP/2" => http::Version::HTTP_2,
                "HTTP/3" => http::Version::HTTP_3,
                _ => {
                    return Err(server_err!(
                        ServerErrorCode::InvalidConfig,
                        "invalid http version"
                    ));
                }
            },
            None => http::Version::HTTP_11,
        };

        let index_file = builder
            .index_file
            .unwrap_or_else(|| "index.html".to_string());
        let etag = builder.etag.unwrap_or(true);
        if builder
            .etag_namespace
            .as_ref()
            .is_some_and(|s| s.trim().is_empty() || s.contains('\0'))
        {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "etag_namespace must identify an immutable directory"
            ));
        }
        let if_modified_since = match builder.if_modified_since {
            Some(mode) => IfModifiedSinceMode::parse(mode.as_str()).ok_or_else(|| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "invalid if_modified_since: {}, expected one of off|exact|before",
                    mode
                )
            })?,
            None => IfModifiedSinceMode::Exact,
        };
        let mut cache_policy = match builder.cache_policy {
            Some(preset) => CachePolicy::preset(preset.as_str()).ok_or_else(|| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "invalid cache_policy: {}, expected one of html-revalidate|none",
                    preset
                )
            })?,
            None => CachePolicy::html_revalidate(),
        };
        if let Some(value) = builder.html_cache_control {
            cache_policy.html = Some(Self::parse_cache_control("html_cache_control", value)?);
        }
        if let Some(value) = builder.cache_control {
            cache_policy.other = Some(Self::parse_cache_control("cache_control", value)?);
        }
        let immutable_assets = builder.immutable_assets
            && builder.etag_namespace.is_some()
            && cache_policy.other.as_ref().is_none_or(|v| v == "no-cache");
        let fallback_file = if let Some(fallback_file) = builder.fallback_file {
            let fallback_path = Path::new(&fallback_file);
            if fallback_path.is_absolute() {
                return Err(server_err!(
                    ServerErrorCode::InvalidConfig,
                    "fallback_file must be a relative path"
                ));
            }
            if fallback_path
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(server_err!(
                    ServerErrorCode::InvalidConfig,
                    "fallback_file must not contain '..'"
                ));
            }
            Some(fallback_file)
        } else {
            None
        };
        let base_url = builder.base_url.unwrap_or_else(|| "/".to_string());
        let base_segments = Self::decode_path(&base_url).map_err(|_| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid base_url: {}",
                base_url
            )
        })?;
        let new_root_dir = root_path.canonicalize().map_err(|e| {
            server_err!(
                ServerErrorCode::IOError,
                "Failed to canonicalize path: {}",
                e
            )
        })?;
        debug!("after normalize,root_dir is : {:?}", new_root_dir);
        Ok(DirServer {
            id: builder.id.unwrap(),
            version,
            root_dir: new_root_dir,
            index_file,
            fallback_file,
            base_segments,
            autoindex: builder.autoindex,
            etag,
            etag_namespace: builder.etag_namespace,
            asset_checks: immutable_assets.then(AssetChecks::default),
            if_modified_since,
            cache_policy,
        })
    }

    fn parse_cache_control(field: &str, value: String) -> ServerResult<HeaderValue> {
        HeaderValue::try_from(value.as_str()).map_err(|_| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid {}: {:?} is not a valid header value",
                field,
                value
            )
        })
    }

    fn format_http_date(st: SystemTime) -> String {
        httpdate::fmt_http_date(st)
    }

    fn unix_secs(time: SystemTime) -> u64 {
        time.duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs()
    }

    fn trim_ows(mut input: &[u8]) -> &[u8] {
        while let [b' ' | b'\t', rest @ ..] = input {
            input = rest;
        }
        while let [rest @ .., b' ' | b'\t'] = input {
            input = rest;
        }
        input
    }

    /// Splits a leading `[W/]"opaque"` entity tag off `input`, returning
    /// whether it is weak, the quoted opaque tag and the remaining input.
    fn split_entity_tag(input: &[u8]) -> Option<(bool, &[u8], &[u8])> {
        let (weak, quoted) = match input.strip_prefix(b"W/") {
            Some(rest) => (true, rest),
            None => (false, input),
        };
        if quoted.first() != Some(&b'"') {
            return None;
        }
        let len = quoted[1..].iter().position(|&b| b == b'"')? + 2;
        Some((weak, &quoted[..len], &quoted[len..]))
    }

    /// Whether one `If-Match` / `If-None-Match` field line matches the current
    /// entity tag (RFC 9110 §8.8.3.2). `*` matches whenever a current
    /// representation exists, which is always the case for a served file.
    fn entity_tags_match(value: &[u8], current_etag: Option<&str>, strong: bool) -> bool {
        let current = current_etag.and_then(|etag| Self::split_entity_tag(etag.as_bytes()));
        let mut rest = value;
        loop {
            while let [b' ' | b'\t' | b',', tail @ ..] = rest {
                rest = tail;
            }
            if rest.is_empty() {
                return false;
            }
            if rest[0] == b'*' {
                return true;
            }
            match Self::split_entity_tag(rest) {
                Some((weak, tag, tail)) => {
                    if let Some((current_weak, current_tag, _)) = current {
                        let comparable = !strong || (!weak && !current_weak);
                        if comparable && tag == current_tag {
                            return true;
                        }
                    }
                    rest = tail;
                }
                // Skip a malformed member.
                None => match rest.iter().position(|&b| b == b',') {
                    Some(pos) => rest = &rest[pos + 1..],
                    None => return false,
                },
            }
        }
    }

    /// `None` when the field is absent, otherwise whether any of its lines
    /// matches the current entity tag.
    fn entity_tag_field_matches(
        headers: &HeaderMap,
        name: HeaderName,
        current_etag: Option<&str>,
        strong: bool,
    ) -> Option<bool> {
        let mut values = headers.get_all(name).iter().peekable();
        values.peek()?;
        Some(values.any(|value| Self::entity_tags_match(value.as_bytes(), current_etag, strong)))
    }

    fn header_date(headers: &HeaderMap, name: HeaderName) -> Option<SystemTime> {
        let value = headers.get(name)?.to_str().ok()?;
        httpdate::parse_http_date(value).ok()
    }

    fn compare_if_modified_since(&self, last_modified: SystemTime, since: SystemTime) -> bool {
        let mtime_secs = Self::unix_secs(last_modified);
        let since_secs = Self::unix_secs(since);

        match self.if_modified_since {
            IfModifiedSinceMode::Off => false,
            IfModifiedSinceMode::Exact => mtime_secs == since_secs,
            IfModifiedSinceMode::Before => mtime_secs <= since_secs,
        }
    }

    /// Evaluates the preconditions of a GET/HEAD in the order of RFC 9110
    /// §13.2.2. `If-Range` is not part of this; it only decides whether a
    /// `Range` is honored.
    fn evaluate_preconditions(
        &self,
        headers: &HeaderMap,
        current_etag: Option<&str>,
        last_modified: Option<SystemTime>,
    ) -> Precondition {
        match Self::entity_tag_field_matches(headers, IF_MATCH, current_etag, true) {
            Some(false) => return Precondition::Failed,
            Some(true) => {}
            None => {
                // Ignored when the date is invalid or the file has no usable mtime.
                if let (Some(last_modified), Some(since)) = (
                    last_modified,
                    Self::header_date(headers, IF_UNMODIFIED_SINCE),
                ) {
                    if Self::unix_secs(last_modified) > Self::unix_secs(since) {
                        return Precondition::Failed;
                    }
                }
            }
        }

        match Self::entity_tag_field_matches(headers, IF_NONE_MATCH, current_etag, false) {
            Some(true) => return Precondition::NotModified,
            Some(false) => {}
            None => {
                if let (Some(last_modified), Some(since)) =
                    (last_modified, Self::header_date(headers, IF_MODIFIED_SINCE))
                {
                    if self.compare_if_modified_since(last_modified, since) {
                        return Precondition::NotModified;
                    }
                }
            }
        }

        Precondition::Proceed
    }

    /// `If-Range` holds when its entity tag matches strongly or its date
    /// equals `Last-Modified`; otherwise the complete current representation
    /// is sent instead of a range of it.
    fn if_range_holds(
        value: &HeaderValue,
        current_etag: Option<&str>,
        last_modified: Option<SystemTime>,
    ) -> bool {
        let value = Self::trim_ows(value.as_bytes());
        if let Some((weak, tag, rest)) = Self::split_entity_tag(value) {
            let current = current_etag.and_then(|etag| Self::split_entity_tag(etag.as_bytes()));
            return match current {
                Some((current_weak, current_tag, _)) => {
                    !weak && !current_weak && rest.is_empty() && tag == current_tag
                }
                None => false,
            };
        }

        let since = std::str::from_utf8(value)
            .ok()
            .and_then(|value| httpdate::parse_http_date(value).ok());
        match (last_modified, since) {
            (Some(last_modified), Some(since)) => {
                Self::unix_secs(last_modified) == Self::unix_secs(since)
            }
            _ => false,
        }
    }

    /// Digits of a range position; values beyond `u64` saturate, which keeps
    /// their meaning (past the end of any file).
    fn parse_range_pos(digits: &str) -> Option<u64> {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(digits.parse::<u64>().unwrap_or(u64::MAX))
    }

    /// Selects the byte range a `Range` field asks for (RFC 9110 §14.1.2).
    /// Only a single `bytes` range is served; another unit, an invalid field
    /// or several ranges fall back to the complete representation, which a
    /// server may always send instead.
    fn select_range(range: &str, file_size: u64) -> RangeSelection {
        let Some((unit, specs)) = range.split_once('=') else {
            return RangeSelection::Full;
        };
        if !unit.trim().eq_ignore_ascii_case("bytes") {
            return RangeSelection::Full;
        }

        let mut specs = specs.split(',').map(str::trim).filter(|s| !s.is_empty());
        let (Some(spec), None) = (specs.next(), specs.next()) else {
            return RangeSelection::Full;
        };
        let Some((first, last)) = spec.split_once('-') else {
            return RangeSelection::Full;
        };
        let (first, last) = (first.trim(), last.trim());

        if first.is_empty() {
            let Some(suffix) = Self::parse_range_pos(last) else {
                return RangeSelection::Full;
            };
            if suffix == 0 {
                return RangeSelection::Unsatisfiable;
            }
            if file_size == 0 {
                // Satisfiable, but zero bytes cannot be written as a
                // Content-Range; the (empty) whole is the same answer.
                return RangeSelection::Full;
            }
            return RangeSelection::Partial(file_size.saturating_sub(suffix), file_size - 1);
        }

        let Some(start) = Self::parse_range_pos(first) else {
            return RangeSelection::Full;
        };
        let end = if last.is_empty() {
            None
        } else {
            match Self::parse_range_pos(last) {
                Some(end) if end >= start => Some(end),
                _ => return RangeSelection::Full,
            }
        };
        if start >= file_size {
            return RangeSelection::Unsatisfiable;
        }
        let end = end.map_or(file_size - 1, |end| end.min(file_size - 1));
        RangeSelection::Partial(start, end)
    }

    fn build_etag(file_size: u64, last_modified: Option<SystemTime>) -> Option<String> {
        let dur = last_modified?.duration_since(UNIX_EPOCH).ok()?;
        Some(format!(
            "\"{:x}-{:x}-{:x}\"",
            file_size,
            dur.as_secs(),
            dur.subsec_nanos()
        ))
    }

    fn file_etag(&self, path: &Path, size: u64, modified: Option<SystemTime>) -> Option<String> {
        if !self.etag {
            return None;
        }
        let Some(namespace) = &self.etag_namespace else {
            return Self::build_etag(size, modified);
        };
        let relative = path.strip_prefix(&self.root_dir).ok()?;
        let mut hash = Sha256::new();
        hash.update(namespace.as_bytes());
        for part in relative.iter() {
            hash.update([0]);
            hash.update(part.as_encoded_bytes());
        }
        Some(format!("W/\"{:x}-{size:x}\"", hash.finalize()))
    }

    fn asset_digest<'a>(&self, path: &'a Path) -> Option<&'a str> {
        let path = path
            .strip_prefix(&self.root_dir)
            .ok()?
            .strip_prefix("assets")
            .ok()?;
        let (stem, ext) = path.file_name()?.to_str()?.rsplit_once('.')?;
        let (name, digest) = stem.rsplit_once(['.', '-'])?;
        if name.is_empty()
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return None;
        }
        match ext {
            "js" | "mjs" => {
                let name = name.to_ascii_lowercase();
                if name.contains("worker") || name == "sw" {
                    return None;
                }
            }
            "css" | "wasm" | "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "svg" | "woff"
            | "woff2" | "ttf" | "otf" | "mp3" | "ogg" | "mp4" | "webm" => {}
            _ => return None,
        }
        Some(digest)
    }

    async fn digest_matches(file: &mut tokio::fs::File, expected: &str) -> std::io::Result<bool> {
        let mut hash = Sha256::new();
        let mut buffer = vec![0; STREAM_BUFFER_SIZE];
        loop {
            let n = file.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        file.rewind().await?;
        Ok(format!("{:x}", hash.finalize()) == expected)
    }

    async fn verified_asset(&self, file: &mut tokio::fs::File, path: &Path) -> ServerResult<bool> {
        let Some(checks) = &self.asset_checks else {
            return Ok(false);
        };
        let Some(digest) = self.asset_digest(path) else {
            return Ok(false);
        };
        // Only canonical files in this immutable snapshot can populate the map.
        // Concurrent requests share the first check without locking other assets.
        let check = checks
            .lock()
            .await
            .entry(path.to_owned())
            .or_default()
            .clone();
        check
            .get_or_try_init(|| Self::digest_matches(file, digest))
            .await
            .copied()
            .map_err(|e| server_err!(ServerErrorCode::IOError, "Failed to verify asset: {}", e))
    }

    fn empty_body() -> BoxBody<Bytes, ServerError> {
        Full::new(Bytes::new()).map_err(|e| match e {}).boxed()
    }

    /// Streams `length` bytes of `file` from `start` through a bounded buffer.
    async fn file_body(
        mut file: tokio::fs::File,
        start: u64,
        length: u64,
    ) -> ServerResult<BoxBody<Bytes, ServerError>> {
        if length == 0 {
            return Ok(Self::empty_body());
        }
        if start > 0 {
            file.seek(std::io::SeekFrom::Start(start))
                .await
                .map_err(|e| server_err!(ServerErrorCode::IOError, "Failed to seek file: {}", e))?;
        }

        let capacity = length.min(STREAM_BUFFER_SIZE as u64) as usize;
        let stream = tokio_util::io::ReaderStream::with_capacity(file.take(length), capacity);
        let stream_body = StreamBody::new(stream.map_ok(Frame::data));
        Ok(BodyExt::map_err(stream_body, |e| {
            ServerError::new(ServerErrorCode::StreamError, format!("Stream error: {}", e))
        })
        .boxed())
    }

    fn with_representation_headers(
        &self,
        mut builder: http::response::Builder,
        cache_control: Option<&HeaderValue>,
        etag: Option<&str>,
        last_modified: Option<SystemTime>,
    ) -> http::response::Builder {
        if let Some(cache_control) = cache_control {
            builder = builder.header(CACHE_CONTROL, cache_control.clone());
        }
        if let Some(etag) = etag {
            builder = builder.header(ETAG, etag);
        }
        if let Some(last_modified) = last_modified {
            builder = builder.header(LAST_MODIFIED, Self::format_http_date(last_modified));
        }
        builder
    }

    /// Serve a file from the local directory. `file_path` is the canonical
    /// path to open; `mime_path` is the name the client asked for, which
    /// decides the Content-Type even when `file_path` is a symlink target.
    async fn serve_file(
        &self,
        file_path: &Path,
        mime_path: &Path,
        req: &http::Request<BoxBody<Bytes, ServerError>>,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let mut file = match tokio::fs::File::open(file_path).await {
            Ok(file) => file,
            Err(e) => {
                warn!("Failed to open file: {:?}, error: {}", file_path, e);
                return match e.kind() {
                    std::io::ErrorKind::NotFound => {
                        Ok(self.build_text_response(StatusCode::NOT_FOUND, "Not found"))
                    }
                    std::io::ErrorKind::PermissionDenied => {
                        Ok(self.build_text_response(StatusCode::FORBIDDEN, "Forbidden"))
                    }
                    _ => Err(server_err!(
                        ServerErrorCode::IOError,
                        "Failed to open file: {}",
                        e
                    )),
                };
            }
        };

        let file_meta = file.metadata().await.map_err(|e| {
            warn!("Failed to get file metadata: {:?}, error: {}", file_path, e);
            server_err!(
                ServerErrorCode::IOError,
                "Failed to get file metadata: {}",
                e
            )
        })?;

        let file_size = file_meta.len();
        let mime_type = mime_guess::from_path(mime_path).first_or_octet_stream();
        let is_html = mime_type.essence_str() == "text/html";
        // Reproducible archives can use an epoch mtime for every package version.
        // Such timestamps cannot validate content changes, even for equal-size files.
        let last_modified = file_meta
            .modified()
            .ok()
            .filter(|mtime| self.etag_namespace.is_none() && *mtime > UNIX_EPOCH);
        let etag = self.file_etag(file_path, file_size, last_modified);
        let mut response = http::Response::builder();
        let mut cache_control = self.cache_policy.header_value(is_html);
        if !is_html && file_path == mime_path && self.verified_asset(&mut file, file_path).await? {
            let script = matches!(
                file_path.extension().and_then(OsStr::to_str),
                Some("js" | "mjs")
            );
            if script {
                response = response.header(VARY, "Service-Worker, Sec-Fetch-Dest");
            }
            let worker = req.headers().contains_key("service-worker")
                || req
                    .headers()
                    .get("sec-fetch-dest")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|dest| dest.ends_with("worker"));
            if !script || !worker {
                cache_control = Some(&IMMUTABLE);
            }
        }

        match self.evaluate_preconditions(req.headers(), etag.as_deref(), last_modified) {
            Precondition::Proceed => {}
            Precondition::Failed => {
                return Ok(self
                    .build_text_response(StatusCode::PRECONDITION_FAILED, "Precondition failed"));
            }
            Precondition::NotModified => {
                return self
                    .with_representation_headers(
                        response.status(StatusCode::NOT_MODIFIED),
                        cache_control,
                        etag.as_deref(),
                        last_modified,
                    )
                    .body(Self::empty_body())
                    .map_err(|e| {
                        server_err!(ServerErrorCode::IOError, "Failed to build response: {}", e)
                    });
            }
        }

        // Range is defined for GET only; HEAD describes the full representation.
        let range = match req.headers().get(RANGE) {
            Some(range) if req.method() == Method::GET => {
                let honored = req.headers().get(IF_RANGE).is_none_or(|if_range| {
                    Self::if_range_holds(if_range, etag.as_deref(), last_modified)
                });
                match range.to_str() {
                    Ok(range) if honored => Self::select_range(range, file_size),
                    _ => RangeSelection::Full,
                }
            }
            _ => RangeSelection::Full,
        };

        let mut response_builder = response.header(ACCEPT_RANGES, "bytes");
        let (status, start, content_length) = match range {
            RangeSelection::Full => (StatusCode::OK, 0, file_size),
            RangeSelection::Partial(start, end) => {
                response_builder = response_builder.header(
                    CONTENT_RANGE,
                    format!("bytes {}-{}/{}", start, end, file_size),
                );
                (StatusCode::PARTIAL_CONTENT, start, end - start + 1)
            }
            RangeSelection::Unsatisfiable => {
                return response_builder
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(CONTENT_RANGE, format!("bytes */{}", file_size))
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(
                        Full::new(Bytes::from_static(b"Range not satisfiable"))
                            .map_err(|e| match e {})
                            .boxed(),
                    )
                    .map_err(|e| {
                        server_err!(ServerErrorCode::IOError, "Failed to build response: {}", e)
                    });
            }
        };

        let body = if req.method() == Method::HEAD {
            Self::empty_body()
        } else {
            Self::file_body(file, start, content_length).await?
        };

        self.with_representation_headers(
            response_builder
                .status(status)
                .header(CONTENT_TYPE, mime_type.as_ref())
                .header(CONTENT_LENGTH, content_length),
            cache_control,
            etag.as_deref(),
            last_modified,
        )
        .body(body)
        .map_err(|e| server_err!(ServerErrorCode::IOError, "Failed to build response: {}", e))
    }

    #[cfg(unix)]
    fn os_string_from_bytes(bytes: Vec<u8>) -> Result<OsString, PathError> {
        use std::os::unix::ffi::OsStringExt;
        Ok(OsString::from_vec(bytes))
    }

    #[cfg(not(unix))]
    fn os_string_from_bytes(bytes: Vec<u8>) -> Result<OsString, PathError> {
        String::from_utf8(bytes)
            .map(OsString::from)
            .map_err(|_| PathError::Invalid)
    }

    /// Decodes one URL path segment. Empty and `.` segments yield `None`.
    fn decode_path_segment(raw: &str) -> Result<Option<OsString>, PathError> {
        let bytes: Vec<u8> = percent_decode_str(raw).collect();
        match bytes.as_slice() {
            b"" | b"." => return Ok(None),
            b".." => return Err(PathError::Traversal),
            _ => {}
        }
        if bytes.contains(&0) || (cfg!(windows) && bytes.contains(&b':')) {
            return Err(PathError::Invalid);
        }

        let segment = Self::os_string_from_bytes(bytes)?;
        // The decoded segment must stay one plain file name; this rejects
        // encoded separators and, on Windows, drive or UNC prefixes.
        let mut components = Path::new(&segment).components();
        match (components.next(), components.next()) {
            (Some(Component::Normal(name)), None) if name == segment.as_os_str() => {
                Ok(Some(segment))
            }
            _ => Err(PathError::Invalid),
        }
    }

    /// Decodes a URL path exactly once, segment by segment.
    fn decode_path(raw_path: &str) -> Result<Vec<OsString>, PathError> {
        let mut segments = Vec::new();
        for raw in raw_path.split('/') {
            if let Some(segment) = Self::decode_path_segment(raw)? {
                segments.push(segment);
            }
        }
        Ok(segments)
    }

    fn resolve_path(&self, req_path: &str) -> Result<PathBuf, PathError> {
        let segments = Self::decode_path(req_path)?;
        // base_url is a rewrite, not an access check: a path without the
        // prefix still resolves relative to the root.
        let sub_path = segments
            .strip_prefix(self.base_segments.as_slice())
            .unwrap_or(&segments);

        let mut path = self.root_dir.clone();
        for segment in sub_path {
            path.push(segment);
        }
        Ok(path)
    }

    async fn lookup(&self, path: &Path) -> Lookup {
        let canonical_path = match tokio::fs::canonicalize(path).await {
            Ok(path) => path,
            Err(_) => return Lookup::Missing,
        };
        if !canonical_path.starts_with(&self.root_dir) {
            return Lookup::OutsideRoot;
        }
        match tokio::fs::metadata(&canonical_path).await {
            Ok(metadata) if metadata.is_file() => Lookup::File(canonical_path),
            Ok(metadata) if metadata.is_dir() => Lookup::Dir(canonical_path),
            _ => Lookup::Missing,
        }
    }

    fn build_text_response(
        &self,
        status: StatusCode,
        body: impl Into<Bytes>,
    ) -> http::Response<BoxBody<Bytes, ServerError>> {
        http::Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(body.into()).map_err(|e| match e {}).boxed())
            .unwrap()
    }

    /// 301 to the trailing-slash form of a directory URL, keeping the query.
    /// The target is relative to the request URL, so it stays correct behind
    /// `base_url` and any prefix rewrite applied before this server.
    fn build_directory_redirect(
        &self,
        req: &http::Request<BoxBody<Bytes, ServerError>>,
    ) -> http::Response<BoxBody<Bytes, ServerError>> {
        let last_segment = req.uri().path().rsplit('/').next().unwrap_or_default();
        let mut location = format!("./{}/", last_segment);
        if let Some(query) = req.uri().query() {
            location.push('?');
            location.push_str(query);
        }
        match HeaderValue::try_from(location) {
            Ok(location) => http::Response::builder()
                .status(StatusCode::MOVED_PERMANENTLY)
                .header(LOCATION, location)
                .body(Self::empty_body())
                .unwrap(),
            Err(_) => self.build_text_response(StatusCode::BAD_REQUEST, "Bad request"),
        }
    }

    fn escape_html(input: &str) -> String {
        let mut escaped = String::with_capacity(input.len());
        for ch in input.chars() {
            match ch {
                '&' => escaped.push_str("&amp;"),
                '<' => escaped.push_str("&lt;"),
                '>' => escaped.push_str("&gt;"),
                '"' => escaped.push_str("&quot;"),
                '\'' => escaped.push_str("&#39;"),
                _ => escaped.push(ch),
            }
        }
        escaped
    }

    /// Percent-encodes a file name as one URL path segment. On Unix the raw
    /// bytes are encoded, so names that are not UTF-8 still round-trip.
    #[cfg(unix)]
    fn encode_file_name(name: &OsStr) -> String {
        use std::os::unix::ffi::OsStrExt;
        percent_encoding::percent_encode(name.as_bytes(), PATH_SEGMENT_ENCODE_SET).to_string()
    }

    #[cfg(not(unix))]
    fn encode_file_name(name: &OsStr) -> String {
        percent_encoding::utf8_percent_encode(&name.to_string_lossy(), PATH_SEGMENT_ENCODE_SET)
            .to_string()
    }

    fn format_modified_time(st: std::time::SystemTime) -> String {
        let dt: DateTime<Local> = st.into();
        dt.format("%d-%b-%Y %H:%M").to_string()
    }

    async fn serve_directory_listing(
        &self,
        req: &http::Request<BoxBody<Bytes, ServerError>>,
        dir_path: &Path,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        struct Entry {
            name: String,
            href: String,
            is_dir: bool,
            modified: String,
            size: String,
        }

        let mut entries = Vec::new();
        let mut read_dir = tokio::fs::read_dir(dir_path).await.map_err(|e| {
            server_err!(ServerErrorCode::IOError, "Failed to read directory: {}", e)
        })?;

        while let Some(entry) = read_dir.next_entry().await.map_err(|e| {
            server_err!(
                ServerErrorCode::IOError,
                "Failed to read directory entry: {}",
                e
            )
        })? {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }

            // Follow symlinks like requests do; a dangling one shows as itself.
            let metadata = match tokio::fs::metadata(entry.path()).await {
                Ok(metadata) => Some(metadata),
                Err(_) => entry.metadata().await.ok(),
            };
            let is_dir = metadata.as_ref().is_some_and(|m| m.is_dir());
            // Relative links resolve under this listing's own (slash-terminated) URL.
            let mut href = format!("./{}", Self::encode_file_name(&file_name));
            if is_dir {
                href.push('/');
            }

            let modified = metadata
                .as_ref()
                .and_then(|m| m.modified().ok())
                .map(Self::format_modified_time)
                .unwrap_or_else(|| "-".to_string());
            let size = match &metadata {
                Some(metadata) if !is_dir => metadata.len().to_string(),
                _ => "-".to_string(),
            };

            entries.push(Entry {
                name,
                href,
                is_dir,
                modified,
                size,
            });
        }

        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.as_bytes().cmp(b.name.as_bytes()))
        });

        let display_path = percent_decode_str(req.uri().path()).decode_utf8_lossy();
        let escaped_path = Self::escape_html(&display_path);
        let mut html = String::new();
        html.push_str("<!doctype html>\r\n<html lang=\"en\">\r\n<head>\r\n<meta charset=\"utf-8\">\r\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\r\n<title>Index of ");
        html.push_str(&escaped_path);
        html.push_str("</title>\r\n<style>\r\n:root {\r\n  color-scheme: light;\r\n  --bg: #f3f6fb;\r\n  --panel: #ffffff;\r\n  --text: #1f2937;\r\n  --muted: #64748b;\r\n  --line: #d8e1ec;\r\n  --link: #0f62d6;\r\n  --link-hover: #0b4fb0;\r\n}\r\n* { box-sizing: border-box; }\r\nbody {\r\n  margin: 0;\r\n  font-family: \"Segoe UI\", \"PingFang SC\", \"Microsoft YaHei\", sans-serif;\r\n  color: var(--text);\r\n  background: radial-gradient(circle at top right, #e8f0ff 0%, var(--bg) 45%, #edf2f9 100%);\r\n}\r\nmain {\r\n  max-width: 980px;\r\n  margin: 24px auto;\r\n  padding: 0 16px;\r\n}\r\nsection {\r\n  background: var(--panel);\r\n  border: 1px solid var(--line);\r\n  border-radius: 12px;\r\n  box-shadow: 0 10px 24px rgba(15, 23, 42, 0.08);\r\n  overflow: hidden;\r\n}\r\nh1 {\r\n  margin: 0;\r\n  padding: 18px 20px;\r\n  font-size: 20px;\r\n  font-weight: 600;\r\n  letter-spacing: 0.01em;\r\n}\r\nhr {\r\n  margin: 0;\r\n  border: 0;\r\n  border-top: 1px solid var(--line);\r\n}\r\npre {\r\n  margin: 0;\r\n  padding: 14px 20px 20px;\r\n  overflow-x: auto;\r\n  font-family: Consolas, \"Courier New\", monospace;\r\n  font-size: 14px;\r\n  line-height: 1.55;\r\n}\r\na {\r\n  color: var(--link);\r\n  text-decoration: none;\r\n}\r\na:hover {\r\n  color: var(--link-hover);\r\n  text-decoration: underline;\r\n}\r\n@media (max-width: 640px) {\r\n  main {\r\n    margin: 14px auto;\r\n    padding: 0 10px;\r\n  }\r\n  h1 {\r\n    padding: 14px 14px;\r\n    font-size: 18px;\r\n  }\r\n  pre {\r\n    padding: 10px 14px 14px;\r\n    font-size: 13px;\r\n  }\r\n}\r\n</style>\r\n</head>\r\n<body>\r\n<main><section>\r\n<h1>Index of ");
        html.push_str(&escaped_path);
        html.push_str("</h1><hr><pre><a href=\"../\">../</a>\r\n");

        for entry in entries {
            let mut display_name = entry.name;
            if entry.is_dir {
                display_name.push('/');
            }

            let mut short_name: String = display_name.chars().take(50).collect();
            if display_name.chars().count() > 50 {
                short_name = format!("{}..>", display_name.chars().take(47).collect::<String>());
            }

            let escaped_name = Self::escape_html(&short_name);
            let escaped_href = Self::escape_html(&entry.href);
            let pad = 50usize.saturating_sub(short_name.chars().count());
            let spaces = " ".repeat(pad);
            html.push_str(&format!(
                "<a href=\"{}\">{}</a>{} {} {:>19}\r\n",
                escaped_href, escaped_name, spaces, entry.modified, entry.size
            ));
        }

        html.push_str("</pre><hr></section></main></body>\r\n</html>\r\n");

        let content_length = html.len();
        let body = if req.method() == Method::HEAD {
            Self::empty_body()
        } else {
            Full::new(Bytes::from(html)).map_err(|e| match e {}).boxed()
        };
        let mut response_builder = http::Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .header(CONTENT_LENGTH, content_length);
        if let Some(cache_control) = self.cache_policy.header_value(true) {
            response_builder = response_builder.header(CACHE_CONTROL, cache_control.clone());
        }
        response_builder
            .body(body)
            .map_err(|e| server_err!(ServerErrorCode::IOError, "Failed to build response: {}", e))
    }
}

#[async_trait::async_trait]
impl HttpServer for DirServer {
    async fn serve_request(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        _info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let req_path = req.uri().path();
        let req_method = req.method();

        debug!("DirServer[{}] {} {}", self.id, req_method, req_path);

        // Only support GET and HEAD methods
        if req_method != Method::GET && req_method != Method::HEAD {
            warn!("Method not allowed: {}", req_method);
            let mut response =
                self.build_text_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
            response
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return Ok(response);
        }

        let file_path = match self.resolve_path(req_path) {
            Ok(path) => path,
            Err(PathError::Traversal) => {
                warn!("Path traversal attempt: {}", req_path);
                return Ok(self.build_text_response(StatusCode::FORBIDDEN, "Forbidden"));
            }
            Err(PathError::Invalid) => {
                warn!("Invalid request path: {}", req_path);
                return Ok(self.build_text_response(StatusCode::BAD_REQUEST, "Bad request"));
            }
        };
        // A trailing slash names a directory; it never selects a file.
        let names_dir = req_path.ends_with('/');

        match self.lookup(&file_path).await {
            Lookup::File(path) if !names_dir => {
                info!("Serving file: {:?}", path);
                return self.serve_file(&path, &file_path, &req).await;
            }
            Lookup::Dir(dir_path) => {
                let index_path = match self.lookup(&dir_path.join(&self.index_file)).await {
                    Lookup::File(index_path) => Some(index_path),
                    Lookup::OutsideRoot => {
                        warn!(
                            "Path traversal attempt: {:?}",
                            dir_path.join(&self.index_file)
                        );
                        return Ok(self.build_text_response(StatusCode::FORBIDDEN, "Forbidden"));
                    }
                    _ => None,
                };

                if index_path.is_some() || self.autoindex {
                    // Relative URLs in an index page or listing need the trailing slash.
                    if !names_dir {
                        return Ok(self.build_directory_redirect(&req));
                    }
                    if let Some(index_path) = index_path {
                        info!("Serving index file: {:?}", index_path);
                        return self
                            .serve_file(&index_path, Path::new(&self.index_file), &req)
                            .await;
                    }
                    info!("Serving directory listing: {:?}", dir_path);
                    return self.serve_directory_listing(&req, &dir_path).await;
                }
            }
            Lookup::OutsideRoot => {
                warn!("Path traversal attempt: {:?}", file_path);
                return Ok(self.build_text_response(StatusCode::FORBIDDEN, "Forbidden"));
            }
            Lookup::File(_) | Lookup::Missing => {}
        }

        warn!("File not found: {:?}", file_path);
        let fallback_file = self
            .fallback_file
            .as_ref()
            .filter(|_| !is_code_path(req_path) || accepts_html(req.headers()));
        if let Some(fallback_file) = fallback_file {
            let fallback_path = self.root_dir.join(fallback_file);
            match self.lookup(&fallback_path).await {
                Lookup::File(path) => {
                    info!("Fallback to file: {:?}", path);
                    return self.serve_file(&path, Path::new(fallback_file), &req).await;
                }
                Lookup::OutsideRoot => {
                    warn!(
                        "Fallback file is out of root directory: {:?}",
                        fallback_path
                    );
                }
                Lookup::Dir(_) | Lookup::Missing => {
                    warn!("Fallback file not found: {:?}", fallback_path);
                }
            }
        }
        Ok(self.build_text_response(StatusCode::NOT_FOUND, "Not found"))
    }

    fn id(&self) -> String {
        self.id.clone()
    }

    fn http_version(&self) -> Version {
        self.version
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }
}

#[cfg(test)]
#[path = "dir_server_tests.rs"]
mod tests;
