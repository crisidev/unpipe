//! A disk stored without its holes. A machine's disk is 4 GiB of which a
//! few MB hold data; neither the Nix store nor an image layer keeps holes,
//! so packages/web/build.ts writes `machine.img.sparse` in its place and the
//! server answers for `machine.img` from it, the holes as zeros.
//!
//! The format, little-endian: the magic `UPSPARS1`, the disk's size (u64),
//! the number of extents (u64), each extent's offset and length (u64 each,
//! in order, not overlapping), then the extents' bytes one after another.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

pub const MAGIC: &[u8; 8] = b"UPSPARS1";
/// The most one range may ask for, held in memory while it is answered: the
/// page reads 64 KiB blocks, the SDK at most 4 MiB at once (its readahead).
/// Larger asks get 416, so a public server cannot be made to hold much per
/// request.
const MAX_RANGE: u64 = 4 << 20;
/// What a whole-file answer reads at a time.
const STEP: u64 = 1 << 20;

/// Where each extent's bytes start in the file.
#[derive(Debug)]
pub struct Index {
    pub size: u64,
    /// (offset in the disk, length, offset in the file)
    extents: Vec<(u64, u64, u64)>,
}

impl Index {
    pub fn read(file: &File) -> io::Result<Index> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_owned());
        let mut head = [0u8; 24];
        file.read_exact_at(&mut head, 0)?;
        if &head[..8] != MAGIC {
            return Err(bad("not a sparse disk"));
        }
        let size = u64::from_le_bytes(head[8..16].try_into().unwrap());
        let n = u64::from_le_bytes(head[16..24].try_into().unwrap());
        let len = file.metadata()?.len();
        if n > len / 16 {
            return Err(bad("more extents than the file holds"));
        }
        let mut table = vec![0u8; (n * 16) as usize];
        file.read_exact_at(&mut table, 24)?;
        let mut pos = 24 + n * 16;
        let mut end = 0;
        let mut extents = Vec::with_capacity(n as usize);
        for e in table.as_chunks::<16>().0 {
            let off = u64::from_le_bytes(e[..8].try_into().unwrap());
            let l = u64::from_le_bytes(e[8..].try_into().unwrap());
            if off < end || off.checked_add(l).is_none_or(|x| x > size) {
                return Err(bad("extents out of order or past the disk"));
            }
            extents.push((off, l, pos));
            end = off + l;
            pos += l;
        }
        if pos != len {
            return Err(bad("the extents do not add up to the file"));
        }
        Ok(Index { size, extents })
    }

    /// Bytes [start, end) of the disk.
    pub fn read_range(&self, file: &File, start: u64, end: u64) -> io::Result<Vec<u8>> {
        let mut out = vec![0u8; (end - start) as usize];
        // The first extent that ends after start.
        let first = self.extents.partition_point(|&(off, l, _)| off + l <= start);
        for &(off, l, at) in &self.extents[first..] {
            if off >= end {
                break;
            }
            let (a, b) = (off.max(start), (off + l).min(end));
            file.read_exact_at(&mut out[(a - start) as usize..(b - start) as usize], at + (a - off))?;
        }
        Ok(out)
    }
}

/// Indexes read so far: the files never change under their names.
fn indexes() -> &'static Mutex<HashMap<PathBuf, Arc<Index>>> {
    static I: OnceLock<Mutex<HashMap<PathBuf, Arc<Index>>>> = OnceLock::new();
    I.get_or_init(Default::default)
}

fn open(path: &Path) -> io::Result<(File, Arc<Index>)> {
    let file = File::open(path)?;
    if let Some(i) = indexes().lock().unwrap().get(path) {
        return Ok((file, i.clone()));
    }
    let i = Arc::new(Index::read(&file)?);
    indexes().lock().unwrap().insert(path.to_owned(), i.clone());
    Ok((file, i))
}

/// "bytes=A-B" or "bytes=A-": one range, inclusive end.
fn range(v: &str, size: u64) -> Option<(u64, u64)> {
    let (a, b) = v.strip_prefix("bytes=")?.split_once('-')?;
    let a: u64 = a.parse().ok()?;
    let b: u64 = if b.is_empty() { size.checked_sub(1)? } else { b.parse::<u64>().ok()?.min(size.checked_sub(1)?) };
    (a <= b).then_some((a, b + 1))
}

/// In front of the machine files (dir: UNPIPE_FILES): a request for X.img
/// that only exists as X.img.sparse is answered from it.
pub async fn serve(State(dir): State<Arc<PathBuf>>, req: Request, next: Next) -> Response {
    let rel = req.uri().path().trim_start_matches('/');
    if !(rel.ends_with(".img") && matches!(*req.method(), Method::GET | Method::HEAD)) {
        return next.run(req).await;
    }
    let rel = Path::new(rel);
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let plain = dir.join(rel);
    let mut sparse = plain.clone().into_os_string();
    sparse.push(".sparse");
    let sparse = PathBuf::from(sparse);
    if plain.exists() || !sparse.exists() {
        return next.run(req).await;
    }
    let head = req.method() == Method::HEAD;
    let asked = req.headers().get(header::RANGE).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let opened = tokio::task::spawn_blocking(move || open(&sparse)).await;
    let Ok(Ok((file, index))) = opened else {
        tracing::warn!(path = %plain.display(), "unreadable sparse disk");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let size = index.size;
    let mut res = match asked {
        Some(v) => {
            let Some((start, end)) = range(&v, size).filter(|(a, b)| b - a <= MAX_RANGE) else {
                let mut r = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                r.headers_mut().insert(header::CONTENT_RANGE, HeaderValue::from_str(&format!("bytes */{size}")).unwrap());
                return r;
            };
            let body = if head {
                Body::empty()
            } else {
                match tokio::task::spawn_blocking(move || index.read_range(&file, start, end)).await {
                    Ok(Ok(b)) => Body::from(b),
                    _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                }
            };
            let mut r = (StatusCode::PARTIAL_CONTENT, body).into_response();
            r.headers_mut().insert(header::CONTENT_RANGE, HeaderValue::from_str(&format!("bytes {start}-{}/{size}", end - 1)).unwrap());
            r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(end - start));
            r
        }
        None => {
            // The whole disk, a step at a time.
            let file = Arc::new(file);
            let body = if head {
                Body::empty()
            } else {
                Body::from_stream(futures_util::stream::unfold(0u64, move |at| {
                    let (file, index) = (file.clone(), index.clone());
                    async move {
                        if at >= size {
                            return None;
                        }
                        let end = (at + STEP).min(size);
                        let chunk = tokio::task::spawn_blocking(move || index.read_range(&file, at, end)).await;
                        let chunk = chunk.map_err(io::Error::other).and_then(|r| r);
                        Some((chunk.map(bytes::Bytes::from), end))
                    }
                }))
            };
            let mut r = (StatusCode::OK, body).into_response();
            r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(size));
            r
        }
    };
    let h = res.headers_mut();
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A disk of `size` bytes with `extents` of data, the way build.ts writes it.
    fn write(path: &Path, size: u64, extents: &[(u64, Vec<u8>)]) {
        let mut f = File::create(path).unwrap();
        f.write_all(MAGIC).unwrap();
        f.write_all(&size.to_le_bytes()).unwrap();
        f.write_all(&(extents.len() as u64).to_le_bytes()).unwrap();
        for (off, d) in extents {
            f.write_all(&off.to_le_bytes()).unwrap();
            f.write_all(&(d.len() as u64).to_le_bytes()).unwrap();
        }
        for (_, d) in extents {
            f.write_all(d).unwrap();
        }
    }

    #[test]
    fn holes_read_as_zeros() {
        let dir = std::env::temp_dir().join(format!("unpipe-sparse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("d.img.sparse");
        write(&p, 100, &[(10, vec![1; 5]), (50, vec![2; 10])]);
        let f = File::open(&p).unwrap();
        let i = Index::read(&f).unwrap();
        assert_eq!(i.size, 100);
        let all = i.read_range(&f, 0, 100).unwrap();
        let mut want = vec![0u8; 100];
        want[10..15].fill(1);
        want[50..60].fill(2);
        assert_eq!(all, want);
        assert_eq!(i.read_range(&f, 12, 55).unwrap(), want[12..55]);
        assert_eq!(i.read_range(&f, 70, 100).unwrap(), vec![0; 30]);
        // A table that claims more than the file holds is refused.
        write(&p, 10, &[(5, vec![1; 10])]);
        assert!(Index::read(&File::open(&p).unwrap()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ranges() {
        assert_eq!(range("bytes=0-65535", 1 << 32), Some((0, 65536)));
        assert_eq!(range("bytes=10-", 100), Some((10, 100)));
        assert_eq!(range("bytes=90-200", 100), Some((90, 100)));
        assert_eq!(range("bytes=100-200", 100), None);
        assert_eq!(range("bytes=5-1", 100), None);
        assert_eq!(range("items=0-1", 100), None);
    }
}
