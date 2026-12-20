//! unpipe.crisidev.org's server. Two roles, one binary:
//!
//! - site: the page (UNPIPE_SITE), the machine files it boots (UNPIPE_FILES,
//!   under /files/) and shared reports (UNPIPE_REPORTS);
//! - wisp: the guest's network (/wisp/) and the page's lookups (/api/dns),
//!   run where its egress is a VPN, never the home address.
//!
//! UNPIPE_ROLE=all serves both (development).

pub mod policy;
pub mod reports;
pub mod wisp;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;

use policy::{Cidr, Policy};
use reports::Reports;
use wisp::{Limits, Wisp};

/// Wisp sessions one client may hold at once, and all clients together.
const SESSIONS_PER_ADDRESS: usize = 2;
const SESSIONS: usize = 64;

struct App {
    wisp: Arc<Wisp>,
    reports: Reports,
    /// Open Wisp sessions by client address.
    sessions: Mutex<HashMap<IpAddr, usize>>,
    /// Proxies in front that append to X-Forwarded-For (UNPIPE_PROXY_HOPS):
    /// the client is the address that many from its end; 0: the peer.
    proxy_hops: usize,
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
/// IPv4-mapped IPv6), or its IPv6 /64, which one subscriber holds whole.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !((1u128 << 64) - 1)).into()),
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
        app.wisp.clone().session(socket, ip.to_string()).await;
        drop(slot);
    })
}

#[derive(Deserialize)]
struct DnsQuery {
    name: String,
}

async fn dns(Query(q): Query<DnsQuery>) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(wisp::lookup(&q.name).await)).into_response()
}

async fn share(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let ip = app.client(peer, &headers);
    app.reports.upload(ip, body).await
}

async fn shared(State(app): State<Arc<App>>, Path(id): Path<String>) -> Response {
    app.reports.get(&id).await
}

/// Headers on every response: cross-origin isolation (SharedArrayBuffer, which
/// the kernel needs), and a page that loads nothing from anywhere else.
fn hardened(router: Router) -> Router {
    let csp = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
               connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
    let set = |name: &'static str, value: &'static str| SetResponseHeaderLayer::overriding(HeaderName::from_static(name), HeaderValue::from_static(value));
    router
        .layer(set("cross-origin-opener-policy", "same-origin"))
        .layer(set("cross-origin-embedder-policy", "require-corp"))
        .layer(set("cross-origin-resource-policy", "same-origin"))
        .layer(set("x-content-type-options", "nosniff"))
        .layer(set("referrer-policy", "no-referrer"))
        .layer(set("content-security-policy", csp))
}

pub struct Config {
    pub site: bool,
    pub wisp: bool,
    /// The page (index.html, shared.html, its scripts).
    pub site_dir: PathBuf,
    /// The machine files the page boots, under /files/.
    pub files_dir: PathBuf,
    pub reports_dir: PathBuf,
    pub refuse: Vec<Cidr>,
    pub limits: Limits,
    pub proxy_hops: usize,
    pub dev_target: Option<SocketAddr>,
}

/// The service; serve it with into_make_service_with_connect_info::<SocketAddr>().
pub fn router(cfg: Config) -> Router {
    let app = Arc::new(App {
        wisp: Arc::new(Wisp { policy: Policy { refuse: cfg.refuse }, limits: cfg.limits, dev_target: cfg.dev_target }),
        reports: Reports::new(cfg.reports_dir),
        sessions: Mutex::new(HashMap::new()),
        proxy_hops: cfg.proxy_hops,
    });
    let mut router = Router::new().route("/healthz", get(|| async { "ok" }));
    if cfg.wisp {
        router = router.route("/wisp/", get(wisp_ws)).route("/api/dns", get(dns));
    }
    if cfg.site {
        router = router
            .route("/api/reports", post(share).layer(DefaultBodyLimit::max(reports::MAX_SHARE)))
            .route("/api/reports/{id}", get(shared))
            .route_service("/r/{id}", ServeFile::new(cfg.site_dir.join("shared.html")))
            .nest_service("/files", ServeDir::new(cfg.files_dir).precompressed_gzip())
            .fallback_service(ServeDir::new(cfg.site_dir).append_index_html_on_directories(true));
    }
    hardened(router.with_state(app))
}

#[cfg(test)]
mod tests {
    use super::client_key;

    #[test]
    fn clients_are_counted_by_v4_or_v6_64() {
        let k = |s: &str| client_key(s.parse().unwrap()).to_string();
        assert_eq!(k("1.2.3.4"), "1.2.3.4");
        assert_eq!(k("::ffff:1.2.3.4"), "1.2.3.4");
        assert_eq!(k("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::");
        assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff::9"));
    }
}
