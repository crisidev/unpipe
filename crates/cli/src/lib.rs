//! The CLI's local proxy: the page's guest network through this machine's
//! own connection, for a page that this server gives none.
//!
//! It listens on 127.0.0.1 only and answers one page: every request must
//! carry the launch's token (in the URL fragment the CLI opened, so it never
//! reaches a server), come from the site's exact Origin, and name this
//! listener as its Host (no DNS rebinding). /wisp carries the guest's TCP
//! and UDP under the same policy as the server's proxy; /hello tells the page this
//! is its proxy, /probe whether it reaches the internet, /done that the page
//! is done with it (the command then stops); /dns answers the page's lookups through this machine's
//! resolver, public names only, and only with addresses the policy allows
//! (its LAN names and private answers stay out of the guest).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Query, State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use tokio::sync::Notify;
use unpipe_wisp::Wisp;

pub struct Proxy {
    pub wisp: Arc<Wisp>,
    /// The launch's secret, hex.
    pub token: String,
    /// The page's origin, exactly as a browser sends it (https://unpipe.crisidev.org).
    pub origin: String,
    /// Sessions open now.
    sessions: AtomicUsize,
    /// When the last session ended, or the proxy started.
    idle_since: Mutex<Instant>,
    /// The page said it is done with this proxy (/done).
    done: AtomicBool,
    /// Woken when a session starts or ends, and when the page is done.
    pub changed: Notify,
}

/// Sessions at once: one page, one run.
const SESSIONS: usize = 1;

impl Proxy {
    pub fn new(wisp: Wisp, token: String, origin: String) -> Arc<Proxy> {
        Arc::new(Proxy { wisp: Arc::new(wisp), token, origin, sessions: AtomicUsize::new(0), idle_since: Mutex::new(Instant::now()), done: AtomicBool::new(false), changed: Notify::new() })
    }

    /// How long no session has been open, or None while one is.
    pub fn idle(&self) -> Option<Duration> {
        (self.sessions.load(Ordering::SeqCst) == 0).then(|| self.idle_since.lock().unwrap().elapsed())
    }

    /// The page is done with this proxy, and no session is open: time to stop.
    pub fn finished(&self) -> bool {
        self.done.load(Ordering::SeqCst) && self.sessions.load(Ordering::SeqCst) == 0
    }

    /// The request comes from the page this launch opened.
    fn allowed(&self, headers: &HeaderMap, host: &str, token: Option<&str>) -> bool {
        let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        let got_host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
        origin == Some(self.origin.as_str()) && got_host == Some(host) && token.is_some_and(|t| same(t.as_bytes(), self.token.as_bytes()))
    }
}

/// Equal, in time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

struct App {
    proxy: Arc<Proxy>,
    /// This listener as a Host header: 127.0.0.1:PORT.
    host: String,
}

#[derive(Deserialize)]
struct WispQuery {
    k: Option<String>,
}

async fn wisp(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<WispQuery>, ws: WebSocketUpgrade) -> Response {
    let p = app.proxy.clone();
    if !p.allowed(&headers, &app.host, q.k.as_deref()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if p.sessions.fetch_add(1, Ordering::SeqCst) >= SESSIONS {
        p.sessions.fetch_sub(1, Ordering::SeqCst);
        return (StatusCode::CONFLICT, "a run is already using this proxy").into_response();
    }
    p.changed.notify_waiters();
    ws.max_message_size(80 << 10).on_upgrade(move |socket| async move {
        let (sink, source) = unpipe_wisp::axum::messages(socket);
        p.wisp.clone().session(source, sink, "page".into()).await;
        *p.idle_since.lock().unwrap() = Instant::now();
        p.sessions.fetch_sub(1, Ordering::SeqCst);
        p.changed.notify_waiters();
    })
}

/// The page's check before a run that this port is this launch's unpipe (a
/// link can name any port: only this answers with the token and the page's
/// origin, and the browser lets the page read nothing else).
async fn hello(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<WispQuery>) -> Response {
    if !app.proxy.allowed(&headers, &app.host, q.k.as_deref()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    (cors(&app.proxy.origin), [(header::CACHE_CONTROL, "no-store")], axum::Json(serde_json::json!({ "unpipe": env!("CARGO_PKG_VERSION") }))).into_response()
}

/// Whether this machine's connection reaches the internet (Wisp::probe),
/// for the page's network line before a run.
async fn probe(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<WispQuery>) -> Response {
    if !app.proxy.allowed(&headers, &app.host, q.k.as_deref()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let p = app.proxy.wisp.probe().await;
    (cors(&app.proxy.origin), [(header::CACHE_CONTROL, "no-store")], axum::Json(serde_json::json!({ "ok": p.ok, "ms": p.ms, "error": p.error }))).into_response()
}

/// The page is done with this proxy (its run is over): the command stops
/// once no session is open. Only the page this launch opened can say so.
async fn done(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<WispQuery>) -> Response {
    if !app.proxy.allowed(&headers, &app.host, q.k.as_deref()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    app.proxy.done.store(true, Ordering::SeqCst);
    app.proxy.changed.notify_waiters();
    (StatusCode::NO_CONTENT, cors(&app.proxy.origin)).into_response()
}

#[derive(Deserialize)]
struct DnsQuery {
    k: Option<String>,
    name: String,
}

/// Headers that let the page (another origin, cross-origin isolated) read
/// what this listener answers.
fn cors(origin: &str) -> [(header::HeaderName, HeaderValue); 3] {
    [
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_str(origin).unwrap_or(HeaderValue::from_static("null"))),
        (header::VARY, HeaderValue::from_static("Origin")),
        (header::HeaderName::from_static("cross-origin-resource-policy"), HeaderValue::from_static("cross-origin")),
    ]
}

async fn dns(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<DnsQuery>) -> Response {
    if !app.proxy.allowed(&headers, &app.host, q.k.as_deref()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let answers = app.proxy.wisp.lookup(&q.name).await;
    (cors(&app.proxy.origin), [(header::CACHE_CONTROL, "no-store")], axum::Json(answers)).into_response()
}

/// The browser's preflight before a page reaches this machine (Private
/// Network Access / Local Network Access): yes, for the page's origin only.
async fn preflight(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if origin != Some(app.proxy.origin.as_str()) || host != Some(app.host.as_str()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    (
        StatusCode::NO_CONTENT,
        cors(&app.proxy.origin),
        [
            (header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET")),
            (header::HeaderName::from_static("access-control-allow-private-network"), HeaderValue::from_static("true")),
            (header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600")),
        ],
    )
        .into_response()
}

/// Listens on 127.0.0.1 (a free port); returns its address and the server to run.
pub async fn bind(proxy: Arc<Proxy>) -> std::io::Result<(SocketAddr, impl std::future::Future<Output = std::io::Result<()>>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = Arc::new(App { proxy, host: addr.to_string() });
    let router = Router::new().route("/wisp", get(wisp)).route("/dns", get(dns).options(preflight)).route("/hello", get(hello).options(preflight))
        .route("/probe", get(probe).options(preflight))
        .route("/done", get(done).options(preflight))
        .with_state(app);
    Ok((addr, async move { axum::serve(listener, router).await }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn same_compares_whole() {
        assert!(super::same(b"abcd", b"abcd"));
        assert!(!super::same(b"abcd", b"abce"));
        assert!(!super::same(b"abc", b"abcd"));
    }
}
