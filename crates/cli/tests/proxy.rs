//! The local proxy on 127.0.0.1: only the launch's page gets in. Allowed
//! connections go to a local echo server (dev_target): nothing leaves.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error, Message};
use unpipe::Proxy;
use unpipe_wisp::policy::{Policy, Resolver};
use unpipe_wisp::{Limits, Wisp};

const ORIGIN: &str = "https://unpipe.example";
const TOKEN: &str = "00112233445566778899aabbccddeeff";

async fn echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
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

async fn proxy() -> SocketAddr {
    proxy_and_state().await.0
}

async fn proxy_and_state() -> (SocketAddr, std::sync::Arc<Proxy>) {
    let wisp = Wisp {
        policy: Policy { refuse: vec![] },
        limits: Limits { streams: 8, udp_streams: 8, connects: 100, bytes: 1 << 20, session: Duration::from_secs(60), connect_timeout: Duration::from_secs(2) },
        resolver: Resolver::System,
        dev_target: Some(echo().await),
    };
    let proxy = Proxy::new(wisp, TOKEN.into(), ORIGIN.into());
    let (addr, serve) = unpipe::bind(proxy.clone()).await.unwrap();
    tokio::spawn(serve);
    (addr, proxy)
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

async fn ws(addr: SocketAddr, token: &str, origin: &str, host: Option<&str>) -> Result<Ws, u16> {
    let mut req = format!("ws://{addr}/wisp?k={token}").into_client_request().unwrap();
    req.headers_mut().insert("origin", origin.parse().unwrap());
    if let Some(h) = host {
        req.headers_mut().insert("host", h.parse().unwrap());
    }
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("{e}"),
    }
}

fn frame(t: u8, id: u32, payload: &[u8]) -> Message {
    let mut b = vec![t];
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(payload);
    Message::Binary(b.into())
}

/// The next binary frame: (type, id, payload).
async fn next(ws: &mut Ws) -> (u8, u32, Vec<u8>) {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("a frame in time") {
            Some(Ok(Message::Binary(b))) => return (b[0], u32::from_le_bytes([b[1], b[2], b[3], b[4]]), b[5..].to_vec()),
            Some(Ok(_)) => continue,
            other => panic!("socket ended: {other:?}"),
        }
    }
}

#[tokio::test]
async fn only_the_launch_page_gets_in() {
    let addr = proxy().await;
    assert_eq!(ws(addr, "wrong", ORIGIN, None).await.err(), Some(403), "token");
    assert_eq!(ws(addr, TOKEN, "https://evil.example", None).await.err(), Some(403), "origin");
    assert_eq!(ws(addr, TOKEN, ORIGIN, Some(&format!("rebound.example:{}", addr.port()))).await.err(), Some(403), "host");

    let mut first = ws(addr, TOKEN, ORIGIN, None).await.expect("the page gets in");
    assert_eq!(next(&mut first).await, (0x03, 0, 32u32.to_le_bytes().to_vec()));
    let mut p = vec![0x01];
    p.extend_from_slice(&80u16.to_le_bytes());
    p.extend_from_slice(b"1.1.1.1");
    first.send(frame(0x01, 1, &p)).await.unwrap();
    first.send(frame(0x02, 1, b"hello")).await.unwrap();
    assert_eq!(next(&mut first).await, (0x02, 1, b"hello".to_vec()));

    // One run at a time; the next gets in once it is over.
    assert_eq!(ws(addr, TOKEN, ORIGIN, None).await.err(), Some(409));
    first.close(None).await.unwrap();
    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(ws(addr, TOKEN, ORIGIN, None).await.is_ok());
}

async fn http(addr: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out.to_ascii_lowercase()
}

#[tokio::test]
async fn lookups_answer_the_page_only() {
    let addr = proxy().await;
    let get = |path: &str, origin: &str| format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nConnection: close\r\n\r\n");
    let hi = http(addr, &get(&format!("/hello?k={TOKEN}"), ORIGIN)).await;
    assert!(hi.starts_with("http/1.1 200") && hi.contains(&format!("access-control-allow-origin: {ORIGIN}")) && hi.contains("\"unpipe\":"), "{hi}");
    assert!(http(addr, &get("/hello?k=wrong", ORIGIN)).await.starts_with("http/1.1 403"));
    // localhost is never looked up (not a public name): [] without the network.
    let ok = http(addr, &get(&format!("/dns?k={TOKEN}&name=localhost"), ORIGIN)).await;
    assert!(ok.starts_with("http/1.1 200"), "{ok}");
    assert!(ok.contains(&format!("access-control-allow-origin: {ORIGIN}")), "{ok}");
    assert!(ok.contains("cross-origin-resource-policy: cross-origin"), "{ok}");
    assert!(ok.ends_with("[]"), "{ok}");
    assert!(http(addr, &get("/dns?k=wrong&name=localhost", ORIGIN)).await.starts_with("http/1.1 403"));
    assert!(http(addr, &get(&format!("/dns?k={TOKEN}&name=localhost"), "https://evil.example")).await.starts_with("http/1.1 403"));

    let pre = |origin: &str| format!("OPTIONS /dns HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: GET\r\nAccess-Control-Request-Private-Network: true\r\nConnection: close\r\n\r\n");
    let yes = http(addr, &pre(ORIGIN)).await;
    assert!(yes.starts_with("http/1.1 204") && yes.contains("access-control-allow-private-network: true"), "{yes}");
    assert!(http(addr, &pre("https://evil.example")).await.starts_with("http/1.1 403"));
}

#[tokio::test]
async fn the_page_says_when_it_is_done() {
    let (addr, proxy) = proxy_and_state().await;
    let get = |path: &str, origin: &str| format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nConnection: close\r\n\r\n");
    // Only the launch's page: another token or origin changes nothing.
    assert!(http(addr, &get("/done?k=wrong", ORIGIN)).await.starts_with("http/1.1 403"));
    assert!(http(addr, &get(&format!("/done?k={TOKEN}"), "https://evil.example")).await.starts_with("http/1.1 403"));
    assert!(!proxy.finished());
    // Done while a run's session is open: finished once it closes.
    let mut run = ws(addr, TOKEN, ORIGIN, None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ok = http(addr, &get(&format!("/done?k={TOKEN}"), ORIGIN)).await;
    assert!(ok.starts_with("http/1.1 204") && ok.contains(&format!("access-control-allow-origin: {ORIGIN}")), "{ok}");
    assert!(!proxy.finished(), "a session is still open");
    run.close(None).await.unwrap();
    drop(run);
    for _ in 0..50 {
        if proxy.finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(proxy.finished());
}

#[tokio::test]
async fn the_probe_answers_the_page_only() {
    let addr = proxy().await;
    let get = |path: &str, origin: &str| format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nConnection: close\r\n\r\n");
    // The dev target (the echo server) stands for the internet.
    let ok = http(addr, &get(&format!("/probe?k={TOKEN}"), ORIGIN)).await;
    assert!(ok.starts_with("http/1.1 200") && ok.contains(&format!("access-control-allow-origin: {ORIGIN}")), "{ok}");
    assert!(ok.contains("\"ok\":true") && ok.contains("\"error\":null"), "{ok}");
    assert!(http(addr, &get("/probe?k=wrong", ORIGIN)).await.starts_with("http/1.1 403"));
    assert!(http(addr, &get(&format!("/probe?k={TOKEN}"), "https://evil.example")).await.starts_with("http/1.1 403"));
}
