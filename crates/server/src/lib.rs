//! unpipe.crisidev.org's server. Two roles, one binary:
//!
//! - site: the page (UNPIPE_SITE), the machine files it boots (UNPIPE_FILES,
//!   under /files/) and shared reports (UNPIPE_REPORTS);
//! - wisp: the guest's network (/wisp/) and the page's lookups (/api/dns),
//!   run where its egress is a VPN, never the home address.
//!
//! UNPIPE_ROLE=all serves both. The proxy is off unless UNPIPE_WISP=on: by
//! default a page's guest has no network here, and the page offers the CLI,
//! whose own proxy uses its user's connection. /api/config tells the page.

pub mod reports;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, Path, Query, Request, State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::middleware::{self, Next};
use sha2::{Digest, Sha256};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;

use reports::Reports;

use unpipe_wisp::policy::{Cidr, Policy, Resolver};
use unpipe_wisp::{Limits, Wisp};

/// Wisp sessions one client may hold at once, and all clients together.
const SESSIONS_PER_ADDRESS: usize = 2;
const SESSIONS: usize = 64;

struct App {
    wisp: Arc<Wisp>,
    /// The last probe and when it ran (probe): one per PROBE_TTL whoever asks.
    probe: tokio::sync::Mutex<Option<(std::time::Instant, unpipe_wisp::Probe)>>,
    reports: Reports,
    /// Open Wisp sessions by client address.
    sessions: Mutex<HashMap<IpAddr, usize>>,
    /// Proxies in front that append to X-Forwarded-For (UNPIPE_PROXY_HOPS):
    /// the client is the address that many from its end; 0: the peer.
    proxy_hops: usize,
    /// /wisp/ carries the guest's network (Config::network).
    network: bool,
}

impl App {
    fn client(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        if self.proxy_hops == 0 {
            return client_key(peer.ip());
        }
        let xff: Vec<&str> = headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).collect();
        // Fewer entries than proxies: something skipped one; the peer then is all we know.
        client_key(xff.len().checked_sub(self.proxy_hops).and_then(|i| xff[i].trim().parse().ok()).unwrap_or(peer.ip()))
    }
}

/// What limits count a client by: its IPv4 address (also when written as
/// IPv4-mapped IPv6), or its IPv6 /56: a subscriber is often given one
/// whole, and counting by /64 would give each of them 256 quotas.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !((1u128 << 72) - 1)).into()),
        },
    }
}

/// Releases a client's session slot when its session ends.
struct Slot(Arc<App>, IpAddr);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut s = self.0.sessions.lock().unwrap();
        if let Some(n) = s.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                s.remove(&self.1);
            }
        }
    }
}

async fn wisp_ws(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let ip = app.client(peer, &headers);
    {
        let mut s = app.sessions.lock().unwrap();
        if s.values().sum::<usize>() >= SESSIONS {
            return (StatusCode::SERVICE_UNAVAILABLE, "too many sessions, try again later").into_response();
        }
        let n = s.entry(ip).or_default();
        if *n >= SESSIONS_PER_ADDRESS {
            return (StatusCode::TOO_MANY_REQUESTS, "too many sessions from this address").into_response();
        }
        *n += 1;
    }
    let slot = Slot(app.clone(), ip);
    ws.max_message_size(80 << 10).on_upgrade(move |socket| async move {
        let (sink, source) = unpipe_wisp::axum::messages(socket);
        app.wisp.clone().session(source, sink, ip.to_string()).await;
        drop(slot);
    })
}

/// What the page needs to know of this deployment: whether /wisp/ carries
/// the guest's network (served here or by a wisp-role server beside it).
async fn config(State(app): State<Arc<App>>) -> Response {
    ([(header::CACHE_CONTROL, "no-cache")], Json(serde_json::json!({ "wisp": app.network }))).into_response()
}

/// How long a probe's answer is given again: asking cannot make the server
/// connect out more often than this.
const PROBE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether this proxy reaches the internet (Wisp::probe), for the page's
/// network line before a run; the same answer for a minute.
async fn probe(State(app): State<Arc<App>>) -> Response {
    let mut last = app.probe.lock().await;
    let p = match &*last {
        Some((at, p)) if at.elapsed() < PROBE_TTL => p.clone(),
        _ => {
            let p = app.wisp.probe().await;
            *last = Some((std::time::Instant::now(), p.clone()));
            p
        }
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(serde_json::json!({ "ok": p.ok, "ms": p.ms, "error": p.error }))).into_response()
}

#[derive(Deserialize)]
struct DnsQuery {
    name: String,
}

async fn dns(State(app): State<Arc<App>>, Query(q): Query<DnsQuery>) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(app.wisp.lookup(&q.name).await)).into_response()
}

async fn share(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: axum::body::Body) -> Response {
    let ip = app.client(peer, &headers);
    app.reports.upload(ip, &headers, body).await
}

async fn shared(State(app): State<Arc<App>>, Path(id): Path<String>, req: Request) -> Response {
    app.reports.get(&id, req).await
}

async fn unshare(State(app): State<Arc<App>>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    app.reports.delete(&id, &headers).await
}

/// A validator for the files that keep their name across builds (the page,
/// machines.json). ServeDir's is the file's mtime and size, but in the Nix
/// store every mtime is 1970: a new build's file of the same size passed for
/// the old one, and the browser kept the old machines.json (a 304) and asked
/// for machines the new build does not have. This one also names the
/// directory served, another store path in every build (`root`); the server
/// answers If-None-Match itself, and sends no Last-Modified.
async fn revalidated(root: &str, mut req: Request, next: Next) -> Response {
    let asked = req.headers_mut().remove(header::IF_NONE_MATCH);
    req.headers_mut().remove(header::IF_MODIFIED_SINCE);
    let path = req.uri().path().to_owned();
    let mut res = next.run(req).await;
    res.headers_mut().remove(header::LAST_MODIFIED);
    if res.status() != StatusCode::OK {
        res.headers_mut().remove(header::ETAG);
        return res;
    }
    let mut d = Sha256::new();
    let h = res.headers();
    for part in [root.as_bytes(), path.as_bytes()].into_iter().chain([header::ETAG, header::CONTENT_LENGTH, header::CONTENT_ENCODING].iter().map(|n| h.get(n).map_or(&b""[..], |v| v.as_bytes()))) {
        d.update(part);
        d.update([0]);
    }
    let tag = format!("\"{}\"", &hex::encode(d.finalize())[..32]);
    let Ok(value) = HeaderValue::from_str(&tag) else { return res };
    let fresh = asked.as_ref().and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(',').any(|t| t.trim().trim_start_matches("W/") == tag));
    if fresh {
        return (StatusCode::NOT_MODIFIED, [(header::ETAG, value)]).into_response();
    }
    res.headers_mut().insert(header::ETAG, value);
    res
}

/// What `revalidated` names a served directory by: where it really is (a
/// `result` link resolves to its store path).
fn root_of(dir: &std::path::Path) -> Arc<str> {
    std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_owned()).to_string_lossy().into()
}

/// The machine files are named by what they hold (the kernel by its hash, a
/// machine's folder by its files' hashes, packages/web/build.ts): cached for
/// good, and the path is their ETag. Chrome caches range responses (the disks'
/// blocks) only under a strong validator, and a fresh Last-Modified is not one.
/// machines.json, which names the current ones, is always asked again.
async fn files_cache(State(root): State<Arc<str>>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let index = path.ends_with("/machines.json") || path == "machines.json";
    let mut res = if index { revalidated(&root, req, next).await } else { next.run(req).await };
    if res.status().is_success() || res.status() == StatusCode::NOT_MODIFIED {
        let v = if index { "no-cache" } else { "public, max-age=31536000, immutable" };
        res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static(v));
        if !index {
            // The gzipped kernel is another representation: another tag.
            let gz = res.headers().get(header::CONTENT_ENCODING).is_some();
            let tag = format!("\"{}{}\"", &hex::encode(Sha256::digest(path.as_bytes()))[..32], if gz { "-gz" } else { "" });
            if let Ok(v) = HeaderValue::from_str(&tag) {
                res.headers_mut().insert(header::ETAG, v);
            }
        }
    }
    res
}

/// The page and the SDK keep their names across builds: always asked again
/// (a 304 when unchanged, `revalidated`).
async fn site_cache(State(root): State<Arc<str>>, req: Request, next: Next) -> Response {
    let mut res = revalidated(&root, req, next).await;
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res
}

/// Visits counted by an Umami server (UNPIPE_UMAMI_SCRIPT and
/// UNPIPE_UMAMI_WEBSITE_ID): its tracker in every page, and its origin let
/// in by the CSP. Off unless both are set.
#[derive(Clone)]
pub struct Analytics {
    script: String,
    website_id: String,
}

impl Analytics {
    /// An https URL and an id of letters, digits and dashes: they go into
    /// the page's HTML and its CSP, so nothing that could leave either.
    pub fn new(script: &str, website_id: &str) -> Result<Self, String> {
        let plain = |s: &str, extra: &str| s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
        let Some(rest) = script.strip_prefix("https://") else { return Err("UNPIPE_UMAMI_SCRIPT: an https:// URL".into()) };
        if rest.is_empty() || !plain(rest, ".-_/:") || rest.starts_with('/') {
            return Err("UNPIPE_UMAMI_SCRIPT: an https URL of letters, digits and . - _ / :".into());
        }
        if website_id.is_empty() || website_id.len() > 64 || !plain(website_id, "-") {
            return Err("UNPIPE_UMAMI_WEBSITE_ID: letters, digits and dashes".into());
        }
        Ok(Analytics { script: script.into(), website_id: website_id.into() })
    }

    /// https://host[:port]: what the CSP lets in, for the script and its beacon.
    fn origin(&self) -> &str {
        let host_end = self.script["https://".len()..].find('/').map_or(self.script.len(), |i| i + "https://".len());
        &self.script[..host_end]
    }

    /// The tags: ANALYTICS_JS first, then the tracker. crossorigin: the page
    /// is cross-origin isolated, so a script from elsewhere loads only by
    /// CORS. exclude-hash: what follows # is the script and the command's
    /// token (script.ts), never sent anywhere.
    fn tag(&self) -> String {
        format!(
            "<script src=\"/analytics.js\"></script><script defer crossorigin=\"anonymous\" src=\"{}\" data-website-id=\"{}\" data-exclude-hash=\"true\" data-before-send=\"unpipeBeforeSend\"></script>",
            self.script, self.website_id
        )
    }
}

/// What each beacon goes through (data-before-send; the CSP allows no
/// inline script). A shared report's address is the key to it: counted as
/// /r/, never with its id.
const ANALYTICS_JS: &str = r#"window.unpipeBeforeSend = (type, payload) => {
  const redact = (u) => (typeof u === "string" ? u.replace(/\/r\/[0-9a-f]{64}/g, "/r/") : u);
  return { ...payload, url: redact(payload.url), referrer: redact(payload.referrer) };
};
"#;

/// Puts the tracker into each page (an HTML 200; a page is small) before
/// </head>.
async fn with_tracker(State(tag): State<Arc<str>>, req: Request, next: Next) -> Response {
    let res = next.run(req).await;
    let html = res.headers().get(header::CONTENT_TYPE).is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
    if res.status() != StatusCode::OK || !html {
        return res;
    }
    let (mut parts, body) = res.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 1 << 20).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let page = String::from_utf8_lossy(&bytes);
    let page = match page.find("</head>") {
        Some(at) => format!("{}{tag}\n{}", &page[..at], &page[at..]),
        None => page.into_owned(),
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::ACCEPT_RANGES);
    Response::from_parts(parts, axum::body::Body::from(page))
}

/// Headers on every response: cross-origin isolation (SharedArrayBuffer, which
/// the kernel needs), and a page that loads nothing from anywhere else and
/// connects only here and to the CLI's proxy on 127.0.0.1 (and, with
/// analytics, the Umami server).
fn hardened(router: Router, analytics: Option<&Analytics>) -> Router {
    let umami = analytics.map(|a| format!(" {}", a.origin())).unwrap_or_default();
    let csp = format!(
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'{umami}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
         connect-src 'self'{umami} ws://127.0.0.1:* http://127.0.0.1:*; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    );
    let set = |name: &'static str, value: &'static str| SetResponseHeaderLayer::overriding(HeaderName::from_static(name), HeaderValue::from_static(value));
    let csp = SetResponseHeaderLayer::overriding(HeaderName::from_static("content-security-policy"), HeaderValue::from_str(&csp).expect("checked by Analytics::new"));
    router
        .layer(set("cross-origin-opener-policy", "same-origin"))
        .layer(set("cross-origin-embedder-policy", "require-corp"))
        .layer(set("cross-origin-resource-policy", "same-origin"))
        .layer(set("x-content-type-options", "nosniff"))
        .layer(set("referrer-policy", "no-referrer"))
        .layer(csp)
}

pub struct Config {
    /// Serve the page, its files and shared reports.
    pub site: bool,
    /// Serve the proxy (/wisp/, /api/dns).
    pub wisp: bool,
    /// The page's guest has a network at /wisp/ (UNPIPE_WISP=on), whether
    /// this server serves it or a wisp-role one beside it does.
    pub network: bool,
    /// The page (index.html, shared.html, its scripts).
    pub site_dir: PathBuf,
    /// The machine files the page boots, under /files/.
    pub files_dir: PathBuf,
    pub reports_dir: PathBuf,
    pub refuse: Vec<Cidr>,
    pub limits: Limits,
    /// Where names are looked up (UNPIPE_DNS).
    pub resolver: Resolver,
    pub proxy_hops: usize,
    pub dev_target: Option<SocketAddr>,
    pub analytics: Option<Analytics>,
}

/// The service; serve it with into_make_service_with_connect_info::<SocketAddr>().
pub fn router(cfg: Config) -> Router {
    let app = Arc::new(App {
        wisp: Arc::new(Wisp { policy: Policy { refuse: cfg.refuse }, limits: cfg.limits, resolver: cfg.resolver, dev_target: cfg.dev_target }),
        probe: tokio::sync::Mutex::new(None),
        reports: Reports::new(cfg.reports_dir),
        sessions: Mutex::new(HashMap::new()),
        proxy_hops: cfg.proxy_hops,
        network: cfg.network,
    });
    let mut router = Router::new().route("/healthz", get(|| async { "ok" }));
    if cfg.wisp {
        router = router.route("/wisp/", get(wisp_ws)).route("/api/dns", get(dns)).route("/api/probe", get(probe));
    }
    if cfg.site {
        // The tracker is part of what a page is: its validator names it too.
        let tag: Arc<str> = cfg.analytics.as_ref().map(Analytics::tag).unwrap_or_default().into();
        let site_root: Arc<str> = format!("{}\0{tag}", root_of(&cfg.site_dir)).into();
        let page = |r: Router| if tag.is_empty() { r } else { r.layer(middleware::from_fn_with_state(tag.clone(), with_tracker)) };
        if cfg.analytics.is_some() {
            router = router.route("/analytics.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript"), (header::CACHE_CONTROL, "no-cache")], ANALYTICS_JS) }));
        }
        let files_root = root_of(&cfg.files_dir);
        router = router
            .route("/api/config", get(config))
            .route("/api/reports", post(share))
            .route("/api/reports/{id}", get(shared).delete(unshare))
            .route_service(
                "/r/{id}",
                page(Router::new().fallback_service(ServeFile::new(cfg.site_dir.join("shared.html"))))
                    .layer(middleware::from_fn_with_state(site_root.clone(), site_cache))
                    .layer(SetResponseHeaderLayer::overriding(reports::NOINDEX.0, reports::NOINDEX.1)),
            )
            // As text: a browser shows it to who wants to read it first, not saves it.
            .route_service(
                "/install.sh",
                Router::new()
                    .fallback_service(ServeFile::new(cfg.site_dir.join("install.sh")))
                    .layer(middleware::from_fn_with_state(site_root.clone(), site_cache))
                    .layer(SetResponseHeaderLayer::overriding(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))),
            )
            .nest_service(
                "/files",
                Router::new()
                    .fallback_service(ServeDir::new(&cfg.files_dir).precompressed_gzip())
                    .layer(middleware::from_fn_with_state(files_root, files_cache)),
            )
            .fallback_service(page(Router::new().fallback_service(ServeDir::new(cfg.site_dir).append_index_html_on_directories(true))).layer(middleware::from_fn_with_state(site_root, site_cache)));
    }
    hardened(router.with_state(app), cfg.analytics.as_ref())
}

#[cfg(test)]
mod tests {
    use super::client_key;

    #[test]
    fn clients_are_counted_by_v4_or_v6_56() {
        let k = |s: &str| client_key(s.parse().unwrap()).to_string();
        assert_eq!(k("1.2.3.4"), "1.2.3.4");
        assert_eq!(k("::ffff:1.2.3.4"), "1.2.3.4");
        assert_eq!(k("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1::");
        assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:ff:ffff::9"));
        assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:100::1"));
    }
}
