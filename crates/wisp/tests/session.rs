//! A session over in-memory channels, no WebSocket: what the server and the
//! CLI both hand it. Allowed connections go to a local echo server
//! (dev_target), so nothing leaves this machine.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_channel::mpsc;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use unpipe_wisp::policy::{Policy, Resolver};
use unpipe_wisp::{Limits, Wisp};

const T_CONNECT: u8 = 0x01;
const T_DATA: u8 = 0x02;
const T_CONTINUE: u8 = 0x03;
const T_CLOSE: u8 = 0x04;
const R_REFUSED: u8 = 0x44;
const R_BLOCKED: u8 = 0x48;
const R_THROTTLED: u8 = 0x49;

fn frame(t: u8, id: u32, payload: &[u8]) -> Bytes {
    let mut b = vec![t];
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(payload);
    b.into()
}

fn connect(id: u32, kind: u8, host: &str, port: u16) -> Bytes {
    let mut p = vec![kind];
    p.extend_from_slice(&port.to_le_bytes());
    p.extend_from_slice(host.as_bytes());
    frame(T_CONNECT, id, &p)
}

async fn echo_server() -> std::net::SocketAddr {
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

fn limits() -> Limits {
    Limits { streams: 4, udp_streams: 2, connects: 10, bytes: 1 << 20, session: Duration::from_secs(30), connect_timeout: Duration::from_secs(5) }
}

/// Sends each datagram back, twice when it says "twice".
async fn udp_echo() -> std::net::SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = s.recv_from(&mut buf).await {
            for _ in 0..if &buf[..n] == b"twice" { 2 } else { 1 } {
                let _ = s.send_to(&buf[..n], from).await;
            }
        }
    });
    addr
}

/// The next frame for `id` (CONTINUEs for others are skipped): (type, payload).
async fn next(rx: &mut mpsc::Receiver<Bytes>, id: u32) -> (u8, Vec<u8>) {
    loop {
        let b = tokio::time::timeout(Duration::from_secs(5), rx.next()).await.expect("a frame in time").expect("session open");
        let fid = u32::from_le_bytes([b[1], b[2], b[3], b[4]]);
        if fid == id {
            return (b[0], b[5..].to_vec());
        }
    }
}

#[tokio::test]
async fn carries_allowed_streams_and_refuses_the_rest() {
    let wisp = Arc::new(Wisp {
        policy: Policy { refuse: vec![] },
        limits: Limits { udp_streams: 0, ..limits() },
        resolver: Resolver::System,
        dev_target: Some(echo_server().await),
    });
    let (mut to_session, source) = mpsc::channel::<Bytes>(16);
    let (sink, mut from_session) = mpsc::channel::<Bytes>(16);
    let session = tokio::spawn(wisp.session(source, sink, "test".into()));

    // The session opens with credit for new streams.
    assert_eq!(next(&mut from_session, 0).await, (T_CONTINUE, 32u32.to_le_bytes().to_vec()));

    to_session.send(connect(1, 0x01, "1.1.1.1", 80)).await.unwrap();
    to_session.send(frame(T_DATA, 1, b"hello")).await.unwrap();
    assert_eq!(next(&mut from_session, 1).await, (T_DATA, b"hello".to_vec()));

    // A private address, SMTP, and UDP where none is carried: refused before anything is dialled.
    to_session.send(connect(2, 0x01, "10.0.0.1", 80)).await.unwrap();
    assert_eq!(next(&mut from_session, 2).await, (T_CLOSE, vec![R_BLOCKED]));
    to_session.send(connect(3, 0x01, "1.1.1.1", 25)).await.unwrap();
    assert_eq!(next(&mut from_session, 3).await, (T_CLOSE, vec![R_BLOCKED]));
    to_session.send(connect(4, 0x02, "1.1.1.1", 53)).await.unwrap();
    assert_eq!(next(&mut from_session, 4).await, (T_CLOSE, vec![R_BLOCKED]));

    // The socket closing ends the session.
    drop(to_session);
    tokio::time::timeout(Duration::from_secs(5), session).await.expect("session ends").unwrap();
}

#[test]
fn refused_answers_never_reach_the_guest() {
    let wisp = Wisp {
        policy: Policy { refuse: vec![unpipe_wisp::policy::Cidr::parse("81.2.3.4").unwrap()] },
        limits: Limits { streams: 1, udp_streams: 0, connects: 1, bytes: 1, session: Duration::from_secs(1), connect_timeout: Duration::from_secs(1) },
        resolver: Resolver::System,
        dev_target: None,
    };
    let ips = ["10.0.1.5", "140.82.121.3", "100.64.0.10", "81.2.3.4", "127.0.0.1", "1.1.1.1"].map(|s| s.parse().unwrap());
    assert_eq!(wisp.answers(ips.to_vec()), ["140.82.121.3", "1.1.1.1"]);
}

#[tokio::test]
async fn carries_datagrams_whole_and_counts_them_apart() {
    let wisp = Arc::new(Wisp { policy: Policy { refuse: vec![] }, limits: limits(), resolver: Resolver::System, dev_target: Some(udp_echo().await) });
    let (mut to, source) = mpsc::channel::<Bytes>(16);
    let (sink, mut from) = mpsc::channel::<Bytes>(16);
    let session = tokio::spawn(wisp.session(source, sink, "test".into()));

    to.send(connect(1, 0x02, "1.1.1.1", 123)).await.unwrap();
    to.send(frame(T_DATA, 1, b"twice")).await.unwrap();
    assert_eq!(next(&mut from, 1).await, (T_DATA, b"twice".to_vec()));
    assert_eq!(next(&mut from, 1).await, (T_DATA, b"twice".to_vec()));
    // An empty datagram is one, and a large one comes back in one piece.
    to.send(frame(T_DATA, 1, b"")).await.unwrap();
    assert_eq!(next(&mut from, 1).await, (T_DATA, vec![]));
    let big = vec![7u8; 60_000];
    to.send(frame(T_DATA, 1, &big)).await.unwrap();
    assert_eq!(next(&mut from, 1).await, (T_DATA, big));

    // The same addresses as TCP's.
    for (id, host) in [(2, "10.0.0.1"), (3, "127.0.0.1"), (4, "169.254.169.254"), (5, "2606:4700::1111")] {
        to.send(connect(id, 0x02, host, 53)).await.unwrap();
        assert_eq!(next(&mut from, id).await, (T_CLOSE, vec![R_BLOCKED]), "{host}");
    }

    // Two at most, until one is closed.
    to.send(connect(6, 0x02, "1.1.1.1", 53)).await.unwrap();
    to.send(frame(T_DATA, 6, b"a")).await.unwrap();
    assert_eq!(next(&mut from, 6).await, (T_DATA, b"a".to_vec()));
    to.send(connect(7, 0x02, "1.1.1.1", 53)).await.unwrap();
    assert_eq!(next(&mut from, 7).await, (T_CLOSE, vec![R_THROTTLED]));
    to.send(frame(T_CLOSE, 6, &[0x02])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    to.send(connect(8, 0x02, "1.1.1.1", 53)).await.unwrap();
    to.send(frame(T_DATA, 8, b"b")).await.unwrap();
    assert_eq!(next(&mut from, 8).await, (T_DATA, b"b".to_vec()));

    drop(to);
    tokio::time::timeout(Duration::from_secs(5), session).await.expect("session ends").unwrap();
}

#[tokio::test]
async fn a_closed_udp_port_reads_as_refused() {
    let gone = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let wisp = Arc::new(Wisp { policy: Policy { refuse: vec![] }, limits: limits(), resolver: Resolver::System, dev_target: Some(gone) });
    let (mut to, source) = mpsc::channel::<Bytes>(16);
    let (sink, mut from) = mpsc::channel::<Bytes>(16);
    tokio::spawn(wisp.session(source, sink, "test".into()));
    to.send(connect(1, 0x02, "1.1.1.1", 9)).await.unwrap();
    to.send(frame(T_DATA, 1, b"x")).await.unwrap();
    assert_eq!(next(&mut from, 1).await, (T_CLOSE, vec![R_REFUSED]));
}

#[tokio::test]
async fn a_burst_of_datagrams_is_dropped_not_the_stream() {
    let wisp = Arc::new(Wisp { policy: Policy { refuse: vec![] }, limits: limits(), resolver: Resolver::System, dev_target: Some(udp_echo().await) });
    let (mut to, source) = mpsc::channel::<Bytes>(16);
    let (sink, mut from) = mpsc::channel::<Bytes>(4096);
    tokio::spawn(wisp.session(source, sink, "test".into()));
    to.send(connect(1, 0x02, "1.1.1.1", 9)).await.unwrap();
    for _ in 0..1000 {
        to.send(frame(T_DATA, 1, b"x")).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    to.send(frame(T_DATA, 1, b"last")).await.unwrap();
    loop {
        let (t, p) = next(&mut from, 1).await;
        assert_eq!(t, T_DATA, "still open");
        if p == b"last" {
            break;
        }
    }
}
