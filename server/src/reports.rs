//! Shared reports: a page uploads one, anyone with its link reads it, at
//! /r/<sha256> (the sha256 of the stored bytes). They were made in someone's
//! browser and are shown as unverified: this side only checks their shape
//! and size, never their content.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The largest share (a report of get.docker.com is 1.3 MB).
pub const MAX_SHARE: usize = 4 << 20;
/// The report schema the page writes (src/report.ts).
const SCHEMA: u64 = 2;
/// Shares one address may upload in an hour.
const PER_HOUR: usize = 30;

pub struct Reports {
    pub dir: PathBuf,
    recent: Mutex<HashMap<IpAddr, Vec<Instant>>>,
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// What a share must look like: { report: <a schema-2 report> }. No script
/// text: a shared report is read, never run again.
fn check(doc: &Value) -> Result<(), &'static str> {
    let obj = doc.as_object().ok_or("not an object")?;
    if obj.keys().any(|k| k != "report") {
        return Err("unknown fields");
    }
    let r = obj.get("report").and_then(Value::as_object).ok_or("no report")?;
    if r.get("schema").and_then(Value::as_u64) != Some(SCHEMA) {
        return Err("not a schema 2 report");
    }
    for k in ["findings", "processes"] {
        if !r.get(k).is_some_and(Value::is_array) {
            return Err("report without findings or processes");
        }
    }
    for k in ["script", "environment", "run", "files", "network", "output"] {
        if !r.get(k).is_some_and(Value::is_object) {
            return Err("report missing a section");
        }
    }
    let sha = r["script"].get("sha256").and_then(Value::as_str).ok_or("report without the script's sha256")?;
    if !valid_id(sha) {
        return Err("bad script sha256");
    }
    Ok(())
}

impl Reports {
    pub fn new(dir: PathBuf) -> Reports {
        Reports { dir, recent: Mutex::new(HashMap::new()) }
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(&id[..2]).join(format!("{id}.json"))
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let mut recent = self.recent.lock().unwrap();
        let now = Instant::now();
        recent.retain(|_, v| {
            v.retain(|t| now.duration_since(*t) < Duration::from_secs(3600));
            !v.is_empty()
        });
        let v = recent.entry(ip).or_default();
        if v.len() >= PER_HOUR {
            return false;
        }
        v.push(now);
        true
    }

    pub async fn upload(&self, ip: IpAddr, body: Bytes) -> Response {
        if body.len() > MAX_SHARE {
            return (StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response();
        }
        let doc: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return (StatusCode::BAD_REQUEST, "not JSON").into_response(),
        };
        if let Err(why) = check(&doc) {
            return (StatusCode::BAD_REQUEST, why).into_response();
        }
        if !self.allow(ip) {
            return (StatusCode::TOO_MANY_REQUESTS, "too many shares, try again later").into_response();
        }
        let id = hex::encode(Sha256::digest(&body));
        let path = self.path(&id);
        if tokio::fs::metadata(&path).await.is_err() {
            let tmp = path.with_extension(format!("tmp{}", std::process::id()));
            let ok = async {
                tokio::fs::create_dir_all(path.parent().unwrap()).await?;
                tokio::fs::write(&tmp, &body).await?;
                tokio::fs::rename(&tmp, &path).await
            }
            .await;
            if let Err(e) = ok {
                tracing::error!(error = %e, "storing a share");
                let _ = tokio::fs::remove_file(&tmp).await;
                return (StatusCode::INTERNAL_SERVER_ERROR, "could not store it").into_response();
            }
            tracing::info!(id, size = body.len(), "shared");
        }
        (StatusCode::CREATED, [(header::CONTENT_TYPE, "application/json")], format!("{{\"id\":\"{id}\"}}")).into_response()
    }

    pub async fn get(&self, id: &str) -> Response {
        if !valid_id(id) {
            return StatusCode::NOT_FOUND.into_response();
        }
        match tokio::fs::read(self.path(id)).await {
            Ok(b) => ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "public, max-age=31536000, immutable")], b).into_response(),
            Err(_) => StatusCode::NOT_FOUND.into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
    }

    #[test]
    fn ids() {
        assert!(valid_id(&"0f".repeat(32)));
        assert!(!valid_id(&"0F".repeat(32)));
        assert!(!valid_id("../../etc/passwd"));
    }
}
