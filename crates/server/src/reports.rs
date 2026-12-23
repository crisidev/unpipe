//! Shared reports: a page uploads one, anyone with its link reads it, at
//! /r/<sha256> (the sha256 of the stored bytes). They were made in someone's
//! browser and are shown as unverified: this side only checks their shape
//! and size, never their content.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tower::ServiceExt;
use tower_http::services::ServeFile;

/// The largest share as sent: the page gzips a report (a report of
/// get.docker.com is 1.3 MB, of a rustup install many times that, and
/// either shrinks about tenfold).
pub const MAX_SHARE: usize = 4 << 20;
/// The largest report once unzipped: past it, a share is refused (a small
/// gzip can unzip to gigabytes). Checked as it unzips, never held whole.
pub const MAX_REPORT: u64 = 64 << 20;
/// The report schema the page writes (src/report.ts).
const SCHEMA: u64 = 2;
/// Shares one address may upload in an hour, and their bytes.
const PER_HOUR: usize = 30;
const PER_HOUR_BYTES: usize = 32 << 20;
/// The bytes all addresses together may upload in a day.
const PER_DAY_BYTES: u64 = 2 << 30;
/// Uploads read at once: what a share holds in memory is its body, so this
/// bounds them all (checking one costs no more). One per address, so a slow
/// sender holds one slot, not all of them.
const UPLOADS: usize = 16;
/// Reports checked at once. Unzipped, a share's JSON can hold a key or a
/// string up to MAX_REPORT long, which serde_json buffers whole (and a
/// refusal may quote): this bounds that memory, as UPLOADS bounds the bodies.
const CHECKS: usize = 2;
/// How long a body may take to arrive: a slow one holds an upload slot.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// The share of the volume past which new shares are refused, so a full
/// volume never breaks anything else.
const FULL: f64 = 0.8;

/// Shared reports are for who has the link: search engines keep out.
pub const NOINDEX: (HeaderName, HeaderValue) = (HeaderName::from_static("x-robots-tag"), HeaderValue::from_static("noindex"));

pub struct Reports {
    pub dir: PathBuf,
    /// Each address's shares in the last hour: when, and their bytes.
    recent: Mutex<HashMap<IpAddr, Vec<(Instant, usize)>>>,
    /// Bytes shared since the day's start.
    day: Mutex<(Instant, u64)>,
    uploads: Arc<Semaphore>,
    checks: Arc<Semaphore>,
    /// Addresses with an upload being read.
    reading: Arc<Mutex<std::collections::HashSet<IpAddr>>>,
}

/// An address's upload slot: released when its upload ends, however it ends.
struct Reading(Arc<Mutex<std::collections::HashSet<IpAddr>>>, IpAddr);

impl Drop for Reading {
    fn drop(&mut self) {
        self.0.lock().unwrap().remove(&self.1);
    }
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Any JSON array or object, read and dropped. A share is checked for its
/// shape only, and reading one this way builds nothing, however many
/// elements it has (a parsed tree of 4 MB of `{},` was 80 MB).
struct Seq;
struct Obj;

impl<'de> Deserialize<'de> for Seq {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Seq, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Seq;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Seq, A::Error> {
                while a.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Seq)
            }
        }
        d.deserialize_seq(V)
    }
}

impl<'de> Deserialize<'de> for Obj {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Obj, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Obj;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Obj, A::Error> {
                while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Obj)
            }
        }
        d.deserialize_map(V)
    }
}

/// What a share must look like: { report: <a schema-2 report> }.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Share {
    report: Shape,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct Shape {
    schema: u64,
    script: Script,
    environment: Obj,
    run: Obj,
    processes: Seq,
    files: Obj,
    network: Obj,
    findings: Seq,
    output: Obj,
}

#[derive(Deserialize)]
struct Script {
    sha256: String,
}

/// Reads the report through, hashing it and counting it against MAX_REPORT.
struct Counted<R> {
    inner: R,
    hash: Sha256,
    read: u64,
}

impl<R: std::io::Read> std::io::Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read > MAX_REPORT {
            return Err(std::io::Error::other("over MAX_REPORT"));
        }
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

/// Checks a share's shape, gzipped (as the page sends it) or not, and
/// gives its id: the sha256 of the report's JSON, however it came.
fn check(body: &[u8], gzipped: bool) -> Result<String, (StatusCode, &'static str)> {
    if !gzipped {
        return parse(body);
    }
    // One gzip member and nothing after it: what is kept, and served, is
    // what was checked (a second member or trailing bytes never are).
    let mut z = flate2::bufread::GzDecoder::new(body);
    let id = parse(&mut z)?;
    if !z.get_ref().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "more after the gzip"));
    }
    Ok(id)
}

/// Reads a report to its end (serde_json refuses anything after it).
fn parse(inner: impl std::io::Read) -> Result<String, (StatusCode, &'static str)> {
    let mut counted = Counted { inner, hash: Sha256::new(), read: 0 };
    let share: Share = match serde_json::from_reader(std::io::BufReader::new(&mut counted)) {
        Ok(s) => s,
        Err(_) if counted.read > MAX_REPORT => return Err((StatusCode::PAYLOAD_TOO_LARGE, "too large once unzipped")),
        Err(_) => return Err((StatusCode::BAD_REQUEST, "not an unpipe report")),
    };
    if share.report.schema != SCHEMA {
        return Err((StatusCode::BAD_REQUEST, "not a schema 2 report"));
    }
    if !valid_id(&share.report.script.sha256) {
        return Err((StatusCode::BAD_REQUEST, "bad script sha256"));
    }
    Ok(hex::encode(counted.hash.finalize()))
}

/// The header a deletion brings its key in. Another site can only send it
/// after a preflight this server never answers.
pub const DELETE_KEY: &str = "x-delete-key";

/// A new share's deletion key: given once, to who uploaded it, and kept only
/// as its hash.
fn new_key() -> Result<String, getrandom::Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)?;
    Ok(hex::encode(b))
}

/// What is kept of a deletion key.
fn key_hash(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// Whether an upload comes from the page itself. Its content type is
/// application/json, which another site can only send after a preflight this
/// server never answers; and a browser says where a request comes from
/// (same_site). Without its headers (curl) the content type is enough.
fn from_the_page(h: &HeaderMap) -> Result<(), (StatusCode, &'static str)> {
    let json = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json")));
    if !json {
        return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "not application/json"));
    }
    same_site(h)
}

/// No other site, not even another crisidev.org one, may share or delete
/// through a visitor.
fn same_site(h: &HeaderMap) -> Result<(), (StatusCode, &'static str)> {
    if h.get("sec-fetch-site").is_some_and(|v| v != "same-origin" && v != "none") {
        return Err((StatusCode::FORBIDDEN, "not from this site"));
    }
    if let Some(origin) = h.get(header::ORIGIN) {
        let host = h.get(header::HOST).and_then(|v| v.to_str().ok());
        let same = origin.to_str().ok().and_then(|o| o.split_once("://")).is_some_and(|(_, o)| Some(o) == host);
        if !same {
            return Err((StatusCode::FORBIDDEN, "not from this site"));
        }
    }
    Ok(())
}

/// How full the volume holding `dir` is, 0 to 1 (None: unknown).
fn used(dir: &Path) -> Option<f64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs fills the struct it is given, from a NUL-terminated path.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 || s.f_blocks == 0 {
        return None;
    }
    Some(1.0 - s.f_bavail as f64 / s.f_blocks as f64)
}

/// Temporary files' names: two uploads of the same bytes never share one.
static TMP: AtomicU64 = AtomicU64::new(0);

impl Reports {
    pub fn new(dir: PathBuf) -> Reports {
        Reports { dir, recent: Mutex::new(HashMap::new()), day: Mutex::new((Instant::now(), 0)), uploads: Arc::new(Semaphore::new(UPLOADS)), checks: Arc::new(Semaphore::new(CHECKS)), reading: Arc::default() }
    }

    /// Where a share is kept: as sent, so .json or (gzipped) .json.gz.
    fn path(&self, id: &str, gzipped: bool) -> PathBuf {
        self.dir.join(&id[..2]).join(format!("{id}.json{}", if gzipped { ".gz" } else { "" }))
    }

    /// Where the hash of a share's deletion key is kept: beside it, and as
    /// old, so both are pruned together.
    fn key_path(&self, id: &str) -> PathBuf {
        self.dir.join(&id[..2]).join(format!("{id}.key"))
    }

    /// Counts a share against its address before its body is read, so one
    /// over its quota costs nothing; its bytes are added once known.
    fn charge(&self, ip: IpAddr) -> bool {
        let mut recent = self.recent.lock().unwrap();
        let now = Instant::now();
        recent.retain(|_, v| {
            v.retain(|(t, _)| now.duration_since(*t) < Duration::from_secs(3600));
            !v.is_empty()
        });
        let v = recent.entry(ip).or_default();
        if v.len() >= PER_HOUR || v.iter().map(|(_, n)| n).sum::<usize>() >= PER_HOUR_BYTES {
            return false;
        }
        v.push((now, 0));
        true
    }

    /// Adds a share's bytes: `charged` to its address, `received` to the day.
    /// The day only ever counts bytes that came, so an address's failed
    /// uploads (charged as the most they could be) cost others nothing.
    fn weigh(&self, ip: IpAddr, charged: usize, received: usize) {
        if let Some(last) = self.recent.lock().unwrap().get_mut(&ip).and_then(|v| v.last_mut()) {
            last.1 += charged;
        }
        self.day.lock().unwrap().1 += received as u64;
    }

    fn day_left(&self) -> bool {
        let mut day = self.day.lock().unwrap();
        if day.0.elapsed() >= Duration::from_secs(86400) {
            *day = (Instant::now(), 0);
        }
        day.1 < PER_DAY_BYTES
    }

    pub async fn upload(&self, ip: IpAddr, headers: &HeaderMap, body: Body) -> Response {
        if let Err(e) = from_the_page(headers) {
            return e.into_response();
        }
        let length = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
        if length.is_some_and(|n| n > MAX_SHARE) {
            return (StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response();
        }
        // A slot first, then room: a share refused for either costs no quota.
        if !self.reading.lock().unwrap().insert(ip) {
            return (StatusCode::TOO_MANY_REQUESTS, "one share at a time").into_response();
        }
        let mine = Reading(self.reading.clone(), ip);
        let Ok(slot) = self.uploads.clone().try_acquire_owned() else {
            return (StatusCode::SERVICE_UNAVAILABLE, "busy, try again in a moment").into_response();
        };
        if !self.day_left() || used(&self.dir).is_some_and(|u| u >= FULL) {
            return (StatusCode::INSUFFICIENT_STORAGE, "no room for more shares today").into_response();
        }
        if !self.charge(ip) {
            return (StatusCode::TOO_MANY_REQUESTS, "too many shares, try again later").into_response();
        }
        // Read with a running count, so what arrived is known however it ends.
        let mut got: Vec<u8> = Vec::new();
        let read = async {
            let mut chunks = body.into_data_stream();
            while let Some(chunk) = chunks.next().await {
                let chunk = chunk.map_err(|_| StatusCode::BAD_REQUEST)?;
                if got.len() + chunk.len() > MAX_SHARE {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                got.extend_from_slice(&chunk);
            }
            Ok(())
        };
        let read = tokio::time::timeout(READ_TIMEOUT, read).await.unwrap_or(Err(StatusCode::REQUEST_TIMEOUT));
        if let Err(status) = read {
            // Failed: its address is charged the most it could have been.
            self.weigh(ip, MAX_SHARE, got.len());
            return (status, "the share did not arrive whole").into_response();
        }
        self.weigh(ip, got.len(), got.len());
        let body = got;
        let gzipped = match headers.get(header::CONTENT_ENCODING).map(|v| v.as_bytes()) {
            None => false,
            Some(b"gzip") => true,
            Some(_) => return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "gzip or nothing").into_response(),
        };
        // Unzipping and reading up to 64 MiB is CPU work: off the async
        // threads. The check holds the slots, not this handler: a client that
        // hangs up stops the handler, but not a check already started.
        let turn = self.checks.clone().acquire_owned().await.expect("never closed");
        let (checked, body, _held) = tokio::task::spawn_blocking(move || (check(&body, gzipped), body, (mine, slot, turn)))
            .await
            .expect("the check does not panic");
        let id = match checked {
            Ok(id) => id,
            Err(e) => return e.into_response(),
        };
        let path = self.path(&id, gzipped);
        let known = tokio::fs::metadata(self.path(&id, false)).await.is_ok() || tokio::fs::metadata(self.path(&id, true)).await.is_ok();
        // Only a new share gives a key: a report anyone can read, sent again,
        // must not let them delete it.
        let mut delete = None;
        if !known {
            let Ok(key) = new_key() else {
                return (StatusCode::INTERNAL_SERVER_ERROR, "could not store it").into_response();
            };
            let tmp = path.with_extension(format!("tmp{}-{}", std::process::id(), TMP.fetch_add(1, Ordering::Relaxed)));
            let ok = async {
                tokio::fs::create_dir_all(path.parent().unwrap()).await?;
                tokio::fs::write(self.key_path(&id), key_hash(&key)).await?;
                tokio::fs::write(&tmp, &body).await?;
                tokio::fs::rename(&tmp, &path).await
            }
            .await;
            if let Err(e) = ok {
                tracing::error!(error = %e, "storing a share");
                let _ = tokio::fs::remove_file(&tmp).await;
                return (StatusCode::INTERNAL_SERVER_ERROR, "could not store it").into_response();
            }
            tracing::info!(id, size = body.len(), gzipped, "shared");
            delete = Some(key);
        }
        let answer = match delete {
            Some(key) => serde_json::json!({ "id": id, "delete": key }),
            None => serde_json::json!({ "id": id }),
        };
        (StatusCode::CREATED, [(header::CACHE_CONTROL, "no-store")], axum::Json(answer)).into_response()
    }

    /// Deletes a share, for who holds the key its upload was given.
    pub async fn delete(&self, id: &str, headers: &HeaderMap) -> Response {
        if let Err(e) = same_site(headers) {
            return e.into_response();
        }
        if !valid_id(id) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let files = [self.path(id, false), self.path(id, true)];
        if tokio::fs::metadata(&files[0]).await.is_err() && tokio::fs::metadata(&files[1]).await.is_err() {
            return (StatusCode::NOT_FOUND, "no such report").into_response();
        }
        // A share from before keys has none: nobody can delete it here.
        let key = headers.get(DELETE_KEY).and_then(|v| v.to_str().ok());
        let kept = tokio::fs::read_to_string(self.key_path(id)).await.ok();
        if !key.zip(kept).is_some_and(|(key, kept)| key_hash(key) == kept) {
            return (StatusCode::FORBIDDEN, "not this report's delete link").into_response();
        }
        // The report first: if that fails, its key still works.
        for f in files.into_iter().chain([self.key_path(id)]) {
            match tokio::fs::remove_file(&f).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    tracing::error!(error = %e, "deleting a share");
                    return (StatusCode::INTERNAL_SERVER_ERROR, "could not delete it").into_response();
                }
                _ => {}
            }
        }
        tracing::info!(id, "deleted");
        StatusCode::NO_CONTENT.into_response()
    }

    /// A share, streamed from its file: however many read it, and however
    /// slowly, none holds it whole in memory.
    pub async fn get(&self, id: &str, req: Request) -> Response {
        if !valid_id(id) {
            return StatusCode::NOT_FOUND.into_response();
        }
        // Kept as it was sent: plain, or gzipped, which goes out as it is
        // (every browser unzips it; curl wants --compressed).
        let mut found = None;
        for gzipped in [false, true] {
            let path = self.path(id, gzipped);
            if tokio::fs::metadata(&path).await.is_ok_and(|m| m.is_file()) {
                found = Some((path, gzipped));
                break;
            }
        }
        let Some((path, gzipped)) = found else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Ok(res) = ServeFile::new(path).oneshot(req).await;
        let mut res = res.map(Body::new);
        res.headers_mut().insert(NOINDEX.0, NOINDEX.1);
        if res.status().is_success() {
            let h = res.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
            // It never changes, but it can be deleted: always asked again.
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            if gzipped {
                h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            }
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn check(v: &Value) -> Result<String, (StatusCode, &'static str)> {
        super::check(&serde_json::to_vec(v).unwrap(), false)
    }

    fn gzip(b: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn gzipped_shares_have_the_same_id_and_a_limit_once_unzipped() {
        let doc = serde_json::to_vec(&json!({"report": report()})).unwrap();
        let plain = super::check(&doc, false).unwrap();
        assert_eq!(plain, hex::encode(Sha256::digest(&doc)), "the id is the report's sha256, as before");
        assert_eq!(super::check(&gzip(&doc), true).unwrap(), plain);
        assert_eq!(super::check(&doc, true).unwrap_err().0, StatusCode::BAD_REQUEST, "not gzip");
        // Only what was checked is kept: a second member, or bytes after.
        let mut two = gzip(&doc);
        two.extend(gzip(b" "));
        assert_eq!(super::check(&two, true).unwrap_err(), (StatusCode::BAD_REQUEST, "more after the gzip"));
        let mut tail = gzip(&doc);
        tail.extend(b"<script>");
        assert_eq!(super::check(&tail, true).unwrap_err(), (StatusCode::BAD_REQUEST, "more after the gzip"));
        let mut cut = gzip(&doc);
        cut.truncate(cut.len() - 4);
        assert_eq!(super::check(&cut, true).unwrap_err().0, StatusCode::BAD_REQUEST, "no trailer");
        // A small gzip that unzips past MAX_REPORT: refused as it unzips.
        let mut r = report();
        r["findings"] = Value::Array(vec![]);
        let mut big = serde_json::to_vec(&json!({"report": r})).unwrap();
        big.truncate(big.len() - 2);
        big.extend(std::iter::repeat_n(b' ', MAX_REPORT as usize));
        big.extend(b"}}");
        let bomb = gzip(&big);
        assert!(bomb.len() < MAX_SHARE);
        assert_eq!(super::check(&bomb, true).unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    fn report() -> Value {
        json!({"unpipe": "0.0.0", "schema": 2, "script": {"sha256": "a".repeat(64)}, "environment": {}, "run": {}, "processes": [], "files": {}, "network": {}, "findings": [], "output": {}})
    }

    #[test]
    fn shapes() {
        assert!(check(&json!({"report": report()})).is_ok());
        assert!(check(&json!({"report": report(), "script": "echo hi"})).is_err());
        assert!(check(&json!({"report": report(), "extra": 1})).is_err());
        let mut r = report();
        r["schema"] = json!(1);
        assert!(check(&json!({"report": r})).is_err());
        let mut r = report();
        r["script"]["sha256"] = json!("../etc");
        assert!(check(&json!({"report": r})).is_err());
        assert!(check(&json!([])).is_err());
        let mut r = report();
        r["findings"] = json!({});
        assert!(check(&json!({"report": r})).is_err());
        let mut r = report();
        r.as_object_mut().unwrap().remove("output");
        assert!(check(&json!({"report": r})).is_err());
        // Big and wide: checked without building it.
        let mut r = report();
        r["findings"] = Value::Array(vec![json!({"a": [1, {"b": null}]}); 100_000]);
        assert!(check(&json!({"report": r})).is_ok());
        assert!(super::check(b"{\"report\":{}} trailing", false).is_err());
    }

    #[test]
    fn only_the_page_shares() {
        let h = |pairs: &[(&str, &str)]| {
            let mut m = HeaderMap::new();
            for (k, v) in pairs {
                m.insert(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
            }
            from_the_page(&m).map_err(|e| e.0.as_u16())
        };
        let json = ("content-type", "application/json");
        assert_eq!(h(&[json]), Ok(()));
        assert_eq!(h(&[("content-type", "application/json; charset=utf-8"), ("host", "unpipe.example"), ("origin", "https://unpipe.example"), ("sec-fetch-site", "same-origin")]), Ok(()));
        assert_eq!(h(&[("content-type", "text/plain")]), Err(415));
        assert_eq!(h(&[]), Err(415));
        assert_eq!(h(&[json, ("sec-fetch-site", "cross-site")]), Err(403));
        assert_eq!(h(&[json, ("sec-fetch-site", "same-site")]), Err(403));
        assert_eq!(h(&[json, ("host", "unpipe.example"), ("origin", "https://evil.example")]), Err(403));
        assert_eq!(h(&[json, ("host", "unpipe.example"), ("origin", "null")]), Err(403));
        assert_eq!(h(&[json, ("origin", "https://unpipe.example")]), Err(403));
    }

    #[tokio::test]
    async fn one_upload_per_address_and_refusals_cost_nothing() {
        let r = Reports::new(std::env::temp_dir().join(format!("unpipe-one-{}", std::process::id())));
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        // An upload of this address still being read: a second one is refused, and not charged.
        r.reading.lock().unwrap().insert(ip);
        assert_eq!(r.upload(ip, &h, Body::from("{}")).await.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r.recent.lock().unwrap().get(&ip).is_none());
        r.reading.lock().unwrap().remove(&ip);
        // Its own slot is let go however the upload ends.
        assert_eq!(r.upload(ip, &h, Body::from("{}")).await.status(), StatusCode::BAD_REQUEST);
        assert!(r.reading.lock().unwrap().is_empty());
        assert_eq!(r.uploads.available_permits(), UPLOADS);
    }

    #[test]
    fn quotas_count_before_the_body() {
        let r = Reports::new(std::env::temp_dir());
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..PER_HOUR {
            assert!(r.charge(ip));
        }
        assert!(!r.charge(ip));
        assert!(r.charge("192.0.2.2".parse().unwrap()));
        let other: IpAddr = "192.0.2.3".parse().unwrap();
        assert!(r.charge(other));
        r.weigh(other, PER_HOUR_BYTES, 10);
        assert_eq!(r.day.lock().unwrap().1, 10, "the day counts what came, not the charge");
        assert!(!r.charge(other));
    }

    #[test]
    fn ids() {
        assert!(valid_id(&"0f".repeat(32)));
        assert!(!valid_id(&"0F".repeat(32)));
        assert!(!valid_id("../../etc/passwd"));
    }
}
