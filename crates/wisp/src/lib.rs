//! Wisp v1 (https://github.com/MercuryWorkshop/wisp-protocol), the server
//! side of the SDK's wispBackend: TCP and UDP streams multiplexed over one
//! WebSocket. Every CONNECT goes through the policy first; UDP is carried
//! only where Limits::udp_streams allows some. The
//! server (axum) and the CLI (its local proxy) each hand a session their
//! socket's binary messages: this crate knows no WebSocket library.
//!
//! Frames: type (u8), stream id (u32 LE), payload. The client may send a
//! stream `BUFFER` DATA frames, then waits for CONTINUE (credit, u32 LE). On
//! a UDP stream each DATA frame is one datagram, and there is no credit: what
//! does not fit is dropped, as a network would.

pub mod policy;
#[cfg(feature = "axum")]
pub mod axum;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{Sink, SinkExt, Stream as MessageStream, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tracing::{debug, info};

use policy::{Policy, Resolver};

const T_CONNECT: u8 = 0x01;
const T_DATA: u8 = 0x02;
const T_CONTINUE: u8 = 0x03;
const T_CLOSE: u8 = 0x04;
const STREAM_TCP: u8 = 0x01;
const STREAM_UDP: u8 = 0x02;

const R_VOLUNTARY: u8 = 0x02;
const R_NETWORK: u8 = 0x03;
const R_INVALID: u8 = 0x41;
const R_UNREACHABLE: u8 = 0x42;
const R_TIMEOUT: u8 = 0x43;
const R_REFUSED: u8 = 0x44;
const R_IDLE: u8 = 0x47;
const R_BLOCKED: u8 = 0x48;
const R_THROTTLED: u8 = 0x49;

/// DATA frames a client may send a stream before a CONTINUE.
const BUFFER: u32 = 32;
/// What one read from the remote side sends at most (under the SDK's 64 KiB packet).
const READ_CHUNK: usize = 32 * 1024;
/// How long a stream the client closed may take to write what it sent.
const DRAIN: Duration = Duration::from_secs(30);
/// The largest datagram: UDP's length field is 16 bits.
const DATAGRAM: usize = 64 * 1024;
/// How long a UDP stream may carry nothing either way (the SDK ends its own after 60 s).
const UDP_IDLE: Duration = Duration::from_secs(90);

pub struct Limits {
    /// Open TCP streams at once.
    pub streams: usize,
    /// Open UDP streams at once; 0: UDP is not carried. Counted apart, so a
    /// burst of datagrams (each new peer or port is a stream until it is
    /// idle) leaves TCP its own.
    pub udp_streams: usize,
    /// CONNECTs in a session.
    pub connects: u32,
    /// Bytes both ways in a session.
    pub bytes: u64,
    /// How long a session may last.
    pub session: Duration,
    pub connect_timeout: Duration,
}

pub struct Wisp {
    pub policy: Policy,
    pub limits: Limits,
    /// Where names are looked up: lookups, and CONNECTs by name.
    pub resolver: Resolver,
    /// Development only: every allowed connection goes here instead (a local
    /// test server), so tests never reach the internet from where they run.
    pub dev_target: Option<SocketAddr>,
}

fn frame(t: u8, id: u32, payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(5 + payload.len());
    b.put_u8(t);
    b.put_u32_le(id);
    b.put_slice(payload);
    b.freeze()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tcp,
    Udp,
}

/// A stream counts toward its kind's limit until its task ends, closed by the client or not.
struct Stream {
    kind: Kind,
    /// None once the client closed it: what it sent is still being written.
    tx: Option<mpsc::Sender<Bytes>>,
    task: tokio::task::AbortHandle,
}

struct Usage {
    bytes: AtomicU64,
    limit: u64,
}

impl Usage {
    /// Counts n bytes; false once the session's quota is spent.
    fn add(&self, n: usize) -> bool {
        self.bytes.fetch_add(n as u64, Ordering::Relaxed) + n as u64 <= self.limit
    }
}

impl Wisp {
    /// Where a CONNECT goes, or the CLOSE reason that refuses it.
    async fn target(&self, kind: Kind, host: &str, port: u16) -> Result<SocketAddr, u8> {
        if port == 0 {
            return Err(R_INVALID);
        }
        if kind == Kind::Tcp && port == policy::SMTP_PORT {
            return Err(R_BLOCKED);
        }
        let ip = if let Ok(ip) = host.parse::<Ipv4Addr>() {
            ip
        } else if host.parse::<IpAddr>().is_ok() || host.contains(':') {
            return Err(R_BLOCKED);
        } else {
            // A name (the SDK sends one when the page did not resolve it):
            // the first address that passes, so no name reaches a private one.
            let ips = self.resolver.resolve(host).await;
            if ips.is_empty() {
                return Err(R_UNREACHABLE);
            }
            *ips.iter().find(|ip| self.policy.refused(IpAddr::V4(**ip)).is_none()).ok_or(R_BLOCKED)?
        };
        if self.policy.refused(IpAddr::V4(ip)).is_some() {
            return Err(R_BLOCKED);
        }
        Ok(self.dev_target.unwrap_or(SocketAddr::new(IpAddr::V4(ip), port)))
    }

    /// One WebSocket: until the client goes, the session's time is up, or its
    /// quota is spent. `source` is the socket's binary messages, ending when
    /// the socket closes or fails (the caller drops every other kind);
    /// `sink` sends binary messages back.
    pub async fn session<S, K>(self: Arc<Self>, source: S, sink: K, peer: String)
    where
        S: MessageStream<Item = Bytes> + Send,
        K: Sink<Bytes> + Send + 'static,
    {
        let mut source = std::pin::pin!(source);
        let (out, mut out_rx) = mpsc::channel::<Bytes>(256);
        let writer = tokio::spawn(async move {
            let mut sink = std::pin::pin!(sink);
            while let Some(b) = out_rx.recv().await {
                if sink.send(b).await.is_err() {
                    break;
                }
            }
            let _ = sink.close().await;
        });
        let usage = Arc::new(Usage { bytes: AtomicU64::new(0), limit: self.limits.bytes });
        let (done_tx, mut done_rx) = mpsc::unbounded_channel::<u32>();
        let mut streams: HashMap<u32, Stream> = HashMap::new();
        let mut connects = 0u32;
        let deadline = tokio::time::sleep(self.limits.session);
        tokio::pin!(deadline);
        let _ = out.send(frame(T_CONTINUE, 0, &BUFFER.to_le_bytes())).await;
        info!(%peer, "wisp session");
        let why = loop {
            tokio::select! {
                _ = &mut deadline => break "time is up",
                // Every live stream task is in `streams` until it reports here (ids are not
                // reused while their entry lives: a CONNECT for one is ignored).
                Some(id) = done_rx.recv() => { streams.remove(&id); }
                msg = source.next() => {
                    let Some(b) = msg else { break "closed" };
                    if b.len() < 5 {
                        continue;
                    }
                    let (t, id, payload) = (b[0], u32::from_le_bytes([b[1], b[2], b[3], b[4]]), b.slice(5..));
                    match t {
                        T_CONNECT => {
                            if id == 0 || streams.contains_key(&id) {
                                continue;
                            }
                            if payload.len() < 3 || payload.len() > 3 + 253 {
                                let _ = out.send(frame(T_CLOSE, id, &[R_INVALID])).await;
                                continue;
                            }
                            let (kind, most) = match payload[0] {
                                STREAM_TCP => (Kind::Tcp, self.limits.streams),
                                STREAM_UDP if self.limits.udp_streams > 0 => (Kind::Udp, self.limits.udp_streams),
                                _ => {
                                    let _ = out.send(frame(T_CLOSE, id, &[R_BLOCKED])).await;
                                    continue;
                                }
                            };
                            connects += 1;
                            if streams.values().filter(|s| s.kind == kind).count() >= most || connects > self.limits.connects {
                                let _ = out.send(frame(T_CLOSE, id, &[R_THROTTLED])).await;
                                continue;
                            }
                            let port = u16::from_le_bytes([payload[1], payload[2]]);
                            let Ok(host) = std::str::from_utf8(&payload[3..]).map(str::to_owned) else {
                                let _ = out.send(frame(T_CLOSE, id, &[R_INVALID])).await;
                                continue;
                            };
                            let (tx, rx) = mpsc::channel(2 * BUFFER as usize);
                            let task = tokio::spawn(self.clone().stream(id, kind, host, port, rx, out.clone(), usage.clone(), done_tx.clone()));
                            streams.insert(id, Stream { kind, tx: Some(tx), task: task.abort_handle() });
                        }
                        T_DATA => {
                            let Some(tx) = streams.get(&id).and_then(|s| s.tx.as_ref()) else { continue };
                            if !usage.add(payload.len()) {
                                break "quota spent";
                            }
                            if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(payload) {
                                let s = &streams[&id];
                                if s.kind == Kind::Udp {
                                    continue;
                                }
                                // Past its credit: the client ignored CONTINUE.
                                s.task.abort();
                                streams.remove(&id);
                                let _ = out.send(frame(T_CLOSE, id, &[R_THROTTLED])).await;
                            }
                        }
                        // The client is done with it: what it sent is still written (for a
                        // while), then the stream ends; it counts until then.
                        T_CLOSE => {
                            if let Some(s) = streams.get_mut(&id) && s.tx.take().is_some() {
                                let task = s.task.clone();
                                tokio::spawn(async move {
                                    tokio::time::sleep(DRAIN).await;
                                    task.abort();
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
        };
        for s in streams.values() {
            s.task.abort();
        }
        drop(streams);
        drop(out);
        let _ = writer.await;
        info!(%peer, why, connects, bytes = usage.bytes.load(Ordering::Relaxed), "wisp session ended");
    }

    #[allow(clippy::too_many_arguments)]
    async fn stream(self: Arc<Self>, id: u32, kind: Kind, host: String, port: u16, rx: mpsc::Receiver<Bytes>, out: mpsc::Sender<Bytes>, usage: Arc<Usage>, done: mpsc::UnboundedSender<u32>) {
        let reason = match self.target(kind, &host, port).await {
            Err(r) => {
                info!(host, port, ?kind, reason = r, "refused");
                Some(r)
            }
            Ok(addr) => match kind {
                Kind::Tcp => self.pipe(id, addr, rx, &out, &usage).await,
                Kind::Udp => datagrams(id, addr, rx, &out, &usage).await,
            },
        };
        debug!(id, ?kind, host, port, ?reason, "stream ended");
        if let Some(r) = reason {
            let _ = out.send(frame(T_CLOSE, id, &[r])).await;
        }
        let _ = done.send(id);
    }

    /// The CLOSE reason to send, or None when the client closed the stream.
    async fn pipe(&self, id: u32, addr: SocketAddr, mut rx: mpsc::Receiver<Bytes>, out: &mpsc::Sender<Bytes>, usage: &Usage) -> Option<u8> {
        let tcp = match tokio::time::timeout(self.limits.connect_timeout, TcpStream::connect(addr)).await {
            Err(_) => return Some(R_TIMEOUT),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Some(R_REFUSED),
            Ok(Err(_)) => return Some(R_UNREACHABLE),
            Ok(Ok(s)) => s,
        };
        let _ = tcp.set_nodelay(true);
        let (mut rd, mut wr) = tcp.into_split();
        let reader = async {
            let mut buf = vec![0u8; READ_CHUNK];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) => return Some(R_VOLUNTARY),
                    Ok(n) => {
                        if !usage.add(n) {
                            return Some(R_THROTTLED);
                        }
                        if out.send(frame(T_DATA, id, &buf[..n])).await.is_err() {
                            return None;
                        }
                    }
                    Err(_) => return Some(R_NETWORK),
                }
            }
        };
        let writer = async {
            let mut since = 0u32;
            while let Some(chunk) = rx.recv().await {
                if wr.write_all(&chunk).await.is_err() {
                    return Some(R_NETWORK);
                }
                since += 1;
                if since >= BUFFER / 2 {
                    since = 0;
                    let credit = BUFFER.saturating_sub(rx.len() as u32);
                    if out.send(frame(T_CONTINUE, id, &credit.to_le_bytes())).await.is_err() {
                        return None;
                    }
                }
            }
            let _ = wr.shutdown().await;
            None
        };
        tokio::select! { r = reader => r, r = writer => r }
    }
}

/// A UDP stream: a socket connected to the one address that was checked, so
/// only its datagrams come back. As pipe: the CLOSE reason to send, or None.
async fn datagrams(id: u32, addr: SocketAddr, mut rx: mpsc::Receiver<Bytes>, out: &mpsc::Sender<Bytes>, usage: &Usage) -> Option<u8> {
    let Ok(udp) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else { return Some(R_NETWORK) };
    if udp.connect(addr).await.is_err() {
        return Some(R_UNREACHABLE);
    }
    let mut buf = vec![0u8; DATAGRAM];
    loop {
        let sent = tokio::select! {
            _ = tokio::time::sleep(UDP_IDLE) => return Some(R_IDLE),
            chunk = rx.recv() => udp.send(&chunk?).await.map(drop),
            got = udp.recv(&mut buf) => match got {
                Ok(n) => {
                    if !usage.add(n) {
                        return Some(R_THROTTLED);
                    }
                    out.send(frame(T_DATA, id, &buf[..n])).await.ok()?;
                    Ok(())
                }
                Err(e) => Err(e),
            },
        };
        // An ICMP "port unreachable" shows up on either call. Any other error
        // is one datagram's (too long for the path, a full queue): it is lost.
        if sent.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused) {
            return Some(R_REFUSED);
        }
    }
}

/// What `Wisp::probe` reaches: Debian's mirror over HTTPS, a public name
/// that install scripts reach anyway.
pub const PROBE: (&str, u16) = ("deb.debian.org", 443);

/// Whether a proxy reaches the internet, and how long finding out took.
#[derive(Debug, Clone)]
pub struct Probe {
    pub ok: bool,
    pub ms: u64,
    /// Why not, in words for the page.
    pub error: Option<String>,
}

impl Wisp {
    /// Whether this proxy reaches the internet: PROBE looked up and connected
    /// to as a guest's CONNECT would be (resolver, policy, dev target), then
    /// closed at once, nothing sent.
    pub async fn probe(&self) -> Probe {
        let t = Instant::now();
        // Development: no lookup either, the local target stands for the internet.
        let target = match self.dev_target {
            Some(t) => Ok(t),
            None => self.target(Kind::Tcp, PROBE.0, PROBE.1).await,
        };
        let error = match target {
            Err(R_UNREACHABLE) => Some(format!("could not look up {}", PROBE.0)),
            Err(_) => Some(format!("{} has no address this proxy may reach", PROBE.0)),
            Ok(addr) => match tokio::time::timeout(self.limits.connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(_)) => None,
                Ok(Err(e)) => Some(format!("could not connect to {}: {e}", PROBE.0)),
                Err(_) => Some(format!("connecting to {} timed out", PROBE.0)),
            },
        };
        Probe { ok: error.is_none(), ms: t.elapsed().as_millis() as u64, error }
    }
}

impl Wisp {
    /// The page's lookups (wispBackend's `lookup`): the name's IPv4
    /// addresses the policy would let it connect to; [] for a name that is
    /// not public. A refused answer never reaches the guest, which could
    /// send it on: a name that points only somewhere private reads as one
    /// that does not resolve.
    pub async fn lookup(&self, name: &str) -> Vec<String> {
        self.answers(self.resolver.resolve(name).await)
    }

    /// The answers the guest may see.
    pub fn answers(&self, ips: Vec<Ipv4Addr>) -> Vec<String> {
        ips.into_iter().filter(|ip| self.policy.refused(IpAddr::V4(*ip)).is_none()).map(|ip| ip.to_string()).collect()
    }
}

