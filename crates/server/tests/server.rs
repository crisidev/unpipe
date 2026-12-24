//! The server as the page sees it: Wisp refuses what the policy refuses, even
//! from a client that skips the page's own checks; reports go in and out.
//! No test reaches the internet: allowed connections go to a local echo
//! server (dev_target).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use unpipe_wisp::Limits;
use unpipe_wisp::policy::{Cidr, Resolver};
use unpipe_server::{Analytics, Config, router};

async fn echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn server(bytes: u64) -> (SocketAddr, PathBuf) {
    server_with(bytes, true).await
}

async fn server_with(bytes: u64, wisp: bool) -> (SocketAddr, PathBuf) {
    server_full(bytes, wisp, None).await
}

async fn server_full(bytes: u64, wisp: bool, analytics: Option<Analytics>) -> (SocketAddr, PathBuf) {
    // One folder per server: tests run in parallel and each one clears its own.
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("unpipe-server-test-{}-{bytes}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("site")).unwrap();
    std::fs::write(dir.join("site/index.html"), "<!DOCTYPE html>page").unwrap();
    std::fs::create_dir_all(dir.join("files/x86_64/abc")).unwrap();
    std::fs::write(dir.join("files/machines.json"), "{}").unwrap();
    std::fs::write(dir.join("files/x86_64/abc/machine.img"), vec![7u8; 100_000]).unwrap();
    let cfg = Config {
        site: true,
        wisp,
        network: wisp,
        site_dir: dir.join("site"),
        files_dir: dir.join("files"),
        reports_dir: dir.join("reports"),
        refuse: vec![Cidr::parse("81.2.3.4/32").unwrap()],
        limits: Limits { streams: 8, udp_streams: 0, connects: 100, bytes, session: Duration::from_secs(60), connect_timeout: Duration::from_secs(2) },
        proxy_hops: 0,
        resolver: Resolver::System,
        dev_target: Some(echo().await),
        analytics,
    };
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router(cfg).into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
    (addr, dir)
}

fn frame(t: u8, id: u32, payload: &[u8]) -> Message {
    let mut b = vec![t];
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(payload);
    Message::Binary(b.into())
}

fn connect(id: u32, udp: bool, host: &str, port: u16) -> Message {
    let mut p = vec![if udp { 2 } else { 1 }];
    p.extend_from_slice(&port.to_le_bytes());
    p.extend_from_slice(host.as_bytes());
    frame(1, id, &p)
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

async fn next(ws: &mut Ws) -> Option<(u8, u32, Vec<u8>)> {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await.expect("a frame in time")? {
            Ok(Message::Binary(b)) => return Some((b[0], u32::from_le_bytes([b[1], b[2], b[3], b[4]]), b[5..].to_vec())),
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

async fn wisp(addr: SocketAddr) -> Ws {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/wisp/")).await.unwrap();
    let (t, id, p) = next(&mut ws).await.unwrap();
    assert_eq!((t, id), (3, 0), "the handshake is a CONTINUE on stream 0");
    assert_eq!(u32::from_le_bytes(p[..4].try_into().unwrap()), 32);
    ws
}

#[tokio::test]
async fn refuses_what_the_policy_refuses() {
    let (addr, _) = server(1 << 20).await;
    let mut ws = wisp(addr).await;
    let cases: &[(bool, &str, u16, u8)] = &[
        (false, "10.255.255.1", 80, 0x48),
        (false, "127.0.0.1", 80, 0x48),
        (false, "169.254.169.254", 80, 0x48),
        (false, "100.64.0.10", 22, 0x48),
        (false, "198.18.0.1", 80, 0x48),
        (false, "1.1.1.1", 25, 0x48),
        (false, "81.2.3.4", 443, 0x48),
        (false, "::1", 80, 0x48),
        (false, "2606:4700::1111", 443, 0x48),
        (true, "1.1.1.1", 53, 0x48),
        (false, "localhost", 80, 0x42),
        (false, "printer.local", 80, 0x42),
        (false, "kubernetes.default.svc", 443, 0x42),
        (false, "2130706433", 80, 0x42),
        (false, "1.1.1.1", 0, 0x41),
    ];
    for (i, (udp, host, port, want)) in cases.iter().enumerate() {
        let id = i as u32 + 1;
        ws.send(connect(id, *udp, host, *port)).await.unwrap();
        let (t, got_id, p) = next(&mut ws).await.unwrap();
        assert_eq!((t, got_id, p[0]), (4, id, *want), "{host}:{port} udp={udp}");
    }
}

#[tokio::test]
async fn carries_what_it_allows() {
    let (addr, _) = server(1 << 20).await;
    let mut ws = wisp(addr).await;
    // A public address: dialled (to the local echo, dev_target).
    ws.send(connect(7, false, "1.1.1.1", 80)).await.unwrap();
    ws.send(frame(2, 7, b"hello")).await.unwrap();
    let (t, id, p) = next(&mut ws).await.unwrap();
    assert_eq!((t, id, p.as_slice()), (2, 7, &b"hello"[..]));
    // Credit comes back after half the buffer.
    for _ in 0..16 {
        ws.send(frame(2, 7, b"x")).await.unwrap();
    }
    let mut credit = None;
    let mut echoed = 0;
    while credit.is_none() || echoed < 16 {
        let (t, id, p) = next(&mut ws).await.unwrap();
        assert_eq!(id, 7);
        match t {
            2 => echoed += p.len(),
            3 => credit = Some(u32::from_le_bytes(p[..4].try_into().unwrap())),
            _ => panic!("frame {t}"),
        }
    }
    assert!(credit.unwrap() > 0);
}

#[tokio::test]
async fn ends_a_session_past_its_quota() {
    let (addr, _) = server(64 << 10).await;
    let mut ws = wisp(addr).await;
    ws.send(connect(1, false, "1.1.1.1", 80)).await.unwrap();
    let chunk = vec![0u8; 16 << 10];
    for _ in 0..8 {
        if ws.send(frame(2, 1, &chunk)).await.is_err() {
            break;
        }
    }
    // Echoes, then the end of the session.
    while next(&mut ws).await.is_some() {}
}

#[tokio::test]
async fn two_sessions_per_address() {
    let (addr, _) = server(1 << 20).await;
    let _a = wisp(addr).await;
    let _b = wisp(addr).await;
    assert!(tokio_tungstenite::connect_async(format!("ws://{addr}/wisp/")).await.is_err());
}

async fn http(addr: SocketAddr, req: String) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out[9..12].parse().unwrap();
    let body = out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body)
}

/// The id a share was given.
fn shared_id(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body).unwrap()["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn shares_reports_and_names() {
    let (addr, _) = server(1 << 20).await;
    let doc = format!(
        r#"{{"report":{{"unpipe":"0.0.0","schema":2,"script":{{"sha256":"{}"}},"environment":{{}},"run":{{}},"processes":[],"files":{{}},"network":{{}},"findings":[],"output":{{}}}}}}"#,
        "ab".repeat(32)
    );
    let post = |body: &str| format!("POST /api/reports HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let (status, body) = http(addr, post(&doc)).await;
    assert_eq!(status, 201, "{body}");
    let id = shared_id(&body);
    let (status, got) = http(addr, format!("GET /api/reports/{id} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")).await;
    assert_eq!((status, got.as_str()), (200, doc.as_str()));
    assert_eq!(http(addr, post(r#"{"report":{"schema":1}}"#)).await.0, 400);
    // Only the page shares: another site's form or fetch is refused.
    let plain = format!("POST /api/reports HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{doc}", doc.len());
    assert_eq!(http(addr, plain).await.0, 415);
    let cross = format!("POST /api/reports HTTP/1.1\r\nHost: x\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{doc}", doc.len());
    assert_eq!(http(addr, cross).await.0, 403);
    let (status, got) = http(addr, format!("GET /api/reports/{} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "0".repeat(64))).await;
    assert_eq!(status, 404, "{got}");
    assert_eq!(http(addr, "GET /api/reports/..%2F..%2Fetc HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into()).await.0, 404);
    let (status, names) = http(addr, "GET /api/dns?name=localhost HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into()).await;
    assert_eq!((status, names.as_str()), (200, "[]"));
    let (status, page) = http(addr, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into()).await;
    assert_eq!((status, page.as_str()), (200, "<!DOCTYPE html>page"));
}

#[tokio::test]
async fn only_who_shared_a_report_deletes_it() {
    let (addr, dir) = server(1 << 20).await;
    let doc = format!(
        r#"{{"report":{{"unpipe":"0.0.0","schema":2,"script":{{"sha256":"{}"}},"environment":{{}},"run":{{}},"processes":[],"files":{{}},"network":{{}},"findings":[],"output":{{}}}}}}"#,
        "ef".repeat(32)
    );
    let post = || format!("POST /api/reports HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{doc}", doc.len());
    let (status, body) = http(addr, post()).await;
    assert_eq!(status, 201, "{body}");
    let first: serde_json::Value = serde_json::from_str(&body).unwrap();
    let (id, key) = (first["id"].as_str().unwrap().to_string(), first["delete"].as_str().unwrap().to_string());
    assert_eq!(key.len(), 32);
    // The key itself is not kept.
    let kept = std::fs::read_to_string(dir.join(format!("reports/{}/{id}.key", &id[..2]))).unwrap();
    assert!(!kept.contains(&key));
    // Anyone can read the report and send it again: that gives them no key, and leaves the first one's.
    let again: serde_json::Value = serde_json::from_str(&http(addr, post()).await.1).unwrap();
    assert_eq!(again, serde_json::json!({ "id": id }));

    let get = || format!("GET /api/reports/{id} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let delete = |id: &str, extra: &str| format!("DELETE /api/reports/{id} HTTP/1.1\r\nHost: x\r\n{extra}Connection: close\r\n\r\n");
    assert_eq!(http(addr, delete(&id, "")).await.0, 403);
    assert_eq!(http(addr, delete(&id, &format!("X-Delete-Key: {}\r\n", "0".repeat(32)))).await.0, 403);
    assert_eq!(http(addr, delete(&id, &format!("X-Delete-Key: {kept}\r\n"))).await.0, 403, "the hash is no key");
    assert_eq!(http(addr, delete(&id, &format!("X-Delete-Key: {key}\r\nOrigin: https://evil.example\r\n"))).await.0, 403);
    assert_eq!(http(addr, delete(&"0".repeat(64), &format!("X-Delete-Key: {key}\r\n"))).await.0, 404);
    assert_eq!(http(addr, delete("..%2F..%2Fetc", &format!("X-Delete-Key: {key}\r\n"))).await.0, 404);
    // Read again each time, so a deleted one is gone; and never indexed.
    let h = head(addr, &format!("/api/reports/{id}"), "").await;
    assert!(h.starts_with("http/1.1 200") && h.contains("cache-control: no-cache") && h.contains("x-robots-tag: noindex"), "{h}");
    let h = head(addr, &format!("/r/{id}"), "").await;
    assert!(h.contains("x-robots-tag: noindex"), "{h}");
    let h = head(addr, "/", "").await;
    assert!(!h.contains("x-robots-tag"), "{h}");

    let ours = format!("X-Delete-Key: {key}\r\n");
    assert_eq!(http(addr, delete(&id, &ours)).await.0, 204);
    assert_eq!(http(addr, get()).await.0, 404);
    assert_eq!(http(addr, delete(&id, &ours)).await.0, 404);
    assert_eq!(std::fs::read_dir(dir.join(format!("reports/{}", &id[..2]))).unwrap().count(), 0, "nothing is left of it");
    // Shared anew, it has another key.
    let anew: serde_json::Value = serde_json::from_str(&http(addr, post()).await.1).unwrap();
    assert!(anew["delete"].as_str().is_some_and(|k| k != key));
}

#[tokio::test]
async fn shares_gzipped_reports_as_sent() {
    use std::io::{Read, Write};
    let (addr, _) = server(1 << 20).await;
    let doc = format!(
        r#"{{"report":{{"unpipe":"0.0.0","schema":2,"script":{{"sha256":"{}"}},"environment":{{}},"run":{{}},"processes":[],"files":{{}},"network":{{}},"findings":[],"output":{{}}}}}}"#,
        "cd".repeat(32)
    );
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(doc.as_bytes()).unwrap();
    let gz = e.finish().unwrap();
    let send = |encoding: &str, body: &[u8]| {
        let mut req = format!("POST /api/reports HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Encoding: {encoding}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        req.extend_from_slice(body);
        req
    };
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&send("gzip", &gz)).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 201"), "{out}");
    let id = shared_id(out.split_once("\r\n\r\n").unwrap().1);
    let want = { use sha2::Digest; hex::encode(sha2::Sha256::digest(doc.as_bytes())) };
    assert_eq!(id, want, "the id is the report's, gzipped or not");
    // Served as it was sent, gzipped, for the browser to unzip.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET /api/reports/{id} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut res = Vec::new();
    s.read_to_end(&mut res).await.unwrap();
    let at = res.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = String::from_utf8_lossy(&res[..at]).to_ascii_lowercase();
    assert!(headers.starts_with("http/1.1 200") && headers.contains("content-encoding: gzip"), "{headers}");
    let mut got = String::new();
    flate2::read::GzDecoder::new(&res[at + 4..]).read_to_string(&mut got).unwrap();
    assert_eq!(got, doc);
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&send("br", &gz)).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 415"), "{out}");
}

#[tokio::test]
async fn counts_visits_only_when_asked() {
    for bad in [("http://u.example/script.js", "abc"), ("https://u.example/s.js\"><x", "abc"), ("https://u.example/script.js", "a b"), ("https:///x", "abc")] {
        assert!(Analytics::new(bad.0, bad.1).is_err(), "{bad:?}");
    }
    let (addr, dir) = server_full(1 << 20, false, Some(Analytics::new("https://umami.example/script.js", "8054aeea-e78f").unwrap())).await;
    std::fs::write(dir.join("site/index.html"), "<!DOCTYPE html><head><title>t</title></head><body>page</body>").unwrap();
    std::fs::write(dir.join("site/app.js"), "let x = '</head>';").unwrap();
    let page = raw(addr, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into()).await;
    let tag = r#"<script src="/analytics.js"></script><script defer crossorigin="anonymous" src="https://umami.example/script.js" data-website-id="8054aeea-e78f" data-exclude-hash="true" data-before-send="unpipebeforesend"></script>"#.to_ascii_lowercase();
    assert!(page.contains(&format!("<title>t</title>{tag}\n</head><body>page")), "{page}");
    assert!(page.contains("script-src 'self' 'wasm-unsafe-eval' https://umami.example;") && page.contains("connect-src 'self' https://umami.example ws://"), "{page}");
    // Revalidated as before, the tracker included.
    let etag = page.lines().find_map(|l| l.strip_prefix("etag: ")).unwrap().trim().to_string();
    let again = raw(addr, format!("GET / HTTP/1.1\r\nHost: x\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n")).await;
    assert!(again.starts_with("http/1.1 304"), "{again}");
    // Not in scripts, not in shared reports' data.
    let js = raw(addr, "GET /app.js HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into()).await;
    assert!(js.ends_with("let x = '</head>';"), "{js}");
    // A shared report's id never goes in a beacon.
    let js = raw(addr, "GET /analytics.js HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into()).await;
    assert!(js.starts_with("http/1.1 200") && js.contains("window.unpipebeforesend") && js.contains(r#""/r/""#), "{js}");
    // Off by default.
    let (plain, _) = server(1 << 20).await;
    assert!(raw(plain, "GET /analytics.js HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into()).await.starts_with("http/1.1 404"));
    let page = raw(plain, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into()).await;
    assert!(!page.contains("umami") && page.contains("script-src 'self' 'wasm-unsafe-eval';"), "{page}");
}

async fn head(addr: SocketAddr, path: &str, extra: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n{extra}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let out = String::from_utf8_lossy(&out).to_ascii_lowercase();
    out.split("\r\n\r\n").next().unwrap().to_string()
}

#[tokio::test]
async fn caches_machine_files_for_good() {
    let (addr, _) = server(1 << 20).await;
    let img = head(addr, "/files/x86_64/abc/machine.img?kwb=3", "Range: bytes=0-65535\r\n").await;
    assert!(img.starts_with("http/1.1 206"), "{img}");
    assert!(img.contains("cache-control: public, max-age=31536000, immutable"), "{img}");
    assert!(img.contains("etag: \""), "{img}");
    let index = head(addr, "/files/machines.json", "").await;
    assert!(index.contains("cache-control: no-cache"), "{index}");
    let page = head(addr, "/", "").await;
    assert!(page.contains("cache-control: no-cache") && page.contains("cross-origin-embedder-policy: require-corp"), "{page}");
    assert!(head(addr, "/files/x86_64/nope.img", "").await.starts_with("http/1.1 404"));
}

#[tokio::test]
async fn the_installer_is_text_to_read() {
    let (addr, dir) = server(1 << 20).await;
    std::fs::write(dir.join("site/install.sh"), "#!/bin/sh\necho hi\n").unwrap();
    let res = raw(addr, "GET /install.sh HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into()).await;
    assert!(res.starts_with("http/1.1 200") && res.ends_with("#!/bin/sh\necho hi\n"), "{res}");
    assert!(res.contains("content-type: text/plain; charset=utf-8") && res.contains("cache-control: no-cache"), "{res}");
}

#[tokio::test]
async fn the_proxy_is_off_unless_asked_for() {
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let (off, _) = server_with(1 << 20, false).await;
    assert_eq!(http(off, get("/api/config")).await, (200, r#"{"wisp":false}"#.to_string()));
    assert_eq!(http(off, get("/api/dns?name=example.com")).await.0, 404);
    let upgrade = "GET /wisp/ HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let mut s = TcpStream::connect(off).await.unwrap();
    s.write_all(upgrade.as_bytes()).await.unwrap();
    let mut status = [0u8; 12];
    s.read_exact(&mut status).await.unwrap();
    assert_ne!(&status[9..12], b"101", "no WebSocket at /wisp/ when the proxy is off");
    assert_eq!(http(off, get("/api/probe")).await.0, 404);
    let (on, _) = server_with(1 << 20, true).await;
    assert_eq!(http(on, get("/api/config")).await, (200, r#"{"wisp":true}"#.to_string()));
    // The dev target (the echo server) stands for the internet.
    let (status, body) = http(on, get("/api/probe")).await;
    assert!(status == 200 && body.contains(r#""ok":true"#) && body.contains(r#""error":null"#), "{body}");
}

/// The whole response, headers lowercased.
async fn raw(addr: SocketAddr, req: String) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

fn etag(res: &str) -> Option<String> {
    res.lines().find_map(|l| l.strip_prefix("etag: ")).map(|t| t.trim().to_owned())
}

#[tokio::test]
async fn a_new_build_is_never_the_old_one() {
    // Two builds: machines.json and the page of the same size, both from
    // 1970 (as in the Nix store), in another folder each.
    let (old, old_dir) = server_with(1 << 20, false).await;
    let (new, new_dir) = server_with(1 << 20, false).await;
    for (dir, which) in [(&old_dir, "a"), (&new_dir, "b")] {
        for f in ["files/machines.json", "site/index.html"] {
            std::fs::write(dir.join(f), format!("{{\"build\":\"{which}\"}}")).unwrap();
            std::fs::File::options().write(true).open(dir.join(f)).unwrap().set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1)).unwrap();
        }
    }
    for path in ["/files/machines.json", "/"] {
        let get = |inm: Option<&str>| format!("GET {path} HTTP/1.1\r\nHost: x\r\n{}Connection: close\r\n\r\n", inm.map(|t| format!("If-None-Match: {t}\r\n")).unwrap_or_default());
        let a = raw(old, get(None)).await;
        let tag = etag(&a).expect("an etag");
        assert!(!a.contains("last-modified"), "{a}");
        // The same build: unchanged.
        assert!(raw(old, get(Some(&tag))).await.starts_with("http/1.1 304"), "{path}");
        // The old build's tag at the new build: the new file, whole.
        let b = raw(new, get(Some(&tag))).await;
        assert!(b.starts_with("http/1.1 200") && b.ends_with("{\"build\":\"b\"}"), "{path}: {b}");
        assert_ne!(etag(&b), Some(tag));
        // An If-Modified-Since from 1970 is not taken as unchanged either.
        let since = format!("GET {path} HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: Thu, 01 Jan 1970 00:00:01 GMT\r\nConnection: close\r\n\r\n");
        assert!(raw(new, since).await.starts_with("http/1.1 200"), "{path}");
    }
}
