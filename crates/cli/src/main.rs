//! unpipe: hand an install script to the page, and the page's guest your
//! connection.
//!
//!   curl -fsSL https://get.example.sh | unpipe
//!   unpipe install.sh
//!
//! The script goes to the page in the URL's fragment (gzipped, base64url),
//! which the browser never sends to a server. The page runs it in a machine
//! in the tab; its network goes through the proxy this command runs on
//! 127.0.0.1 (lib.rs) until the page is done with it.

use std::io::Read;
use std::process::ExitCode;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Compression;
use flate2::write::GzEncoder;
use unpipe::Proxy;
use unpipe_wisp::policy::{Cidr, Policy, Resolver};
use unpipe_wisp::{Limits, Wisp};

const SITE: &str = "https://unpipe.crisidev.org";
/// The biggest script read: an install script, not an installer.
const MAX_SCRIPT: usize = 4 << 20;
/// The biggest fragment: browsers take URLs of a few MB, and opening one goes
/// through a command line.
const MAX_FRAGMENT: usize = 1 << 20;
/// Arguments for the script (after --): as many, and as long, as a person types.
const MAX_ARGS: usize = 64;
const MAX_ARGS_BYTES: usize = 4096;
/// How long the proxy waits for the page, and with no session open, when
/// the page never says it is done (/done: a closed tab, an older page).
const IDLE: Duration = Duration::from_secs(10 * 60);

const USAGE: &str = "usage: curl -fsSL URL | unpipe [options] [-- ARGS]
       unpipe [options] SCRIPT [-- ARGS]

Opens unpipe in your browser with the script, and gives the run your
connection through a proxy on 127.0.0.1 (one page, this launch only). The
script reaches no server (unless you share its report, which holds it): it
travels in the URL's fragment.

options:
  --distro NAME         debian, ubuntu or fedora (the page's default: debian)
  --arch x86_64|arm64   the machine to run it on (the page's default: x86_64)
  --cpus 1|2|4          the machine's CPUs (the page's default: 2)
  --memory 1|2|4        its memory in GiB (the page's default: 2)
  --no-open             print the URL instead of opening a browser
  --site URL            the page (default https://unpipe.crisidev.org)
  -- ARGS               arguments for the script, as `sh -s -- ARGS`
                        (curl -sSf https://sh.rustup.rs | unpipe -- -y)
  -h, --help            this
  -V, --version         the version";

#[derive(Debug)]
struct Args {
    distro: Option<String>,
    arch: Option<String>,
    cpus: Option<String>,
    /// In MiB, as the page takes it.
    memory: Option<String>,
    open: bool,
    site: String,
    file: Option<String>,
    /// What follows --: the script's own arguments, as `sh -s -- ARGS`.
    script_args: Vec<String>,
}

/// A number of CPUs or GiB the page has a machine for.
fn preset(option: &str, v: Option<String>) -> Result<u32, String> {
    let v = v.ok_or_else(|| format!("{option} needs 1, 2 or 4"))?;
    v.parse().ok().filter(|n| [1, 2, 4].contains(n)).ok_or_else(|| format!("{option}: 1, 2 or 4, not {v}"))
}

/// The machine asked for, as the page takes it.
fn query(a: &Args) -> String {
    let asked: Vec<String> = [("distro", &a.distro), ("arch", &a.arch), ("cpus", &a.cpus), ("mem", &a.memory)].iter().filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={v}"))).collect();
    if asked.is_empty() { String::new() } else { format!("?{}", asked.join("&")) }
}

fn parse() -> Result<Args, String> {
    parse_from(std::env::args().skip(1))
}

fn parse_from(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut a = Args { distro: None, arch: None, cpus: None, memory: None, open: true, site: SITE.into(), file: None, script_args: Vec::new() };
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--" => {
                a.script_args = it.by_ref().collect();
                if a.script_args.len() > MAX_ARGS || a.script_args.iter().map(|s| s.len() + 1).sum::<usize>() > MAX_ARGS_BYTES {
                    return Err(format!("the script's arguments: at most {MAX_ARGS}, {MAX_ARGS_BYTES} bytes in all"));
                }
                if a.script_args.iter().any(|s| s.chars().any(unsafe_char)) {
                    return Err("the script's arguments cannot hold control or invisible characters".into());
                }
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("unpipe {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--distro" => {
                let v = it.next().ok_or("--distro needs debian, ubuntu or fedora")?;
                if !["debian", "ubuntu", "fedora"].contains(&v.as_str()) {
                    return Err(format!("--distro: debian, ubuntu or fedora, not {v}"));
                }
                a.distro = Some(v);
            }
            "--arch" => {
                let v = it.next().ok_or("--arch needs x86_64 or arm64")?;
                if v != "x86_64" && v != "arm64" {
                    return Err(format!("--arch: x86_64 or arm64, not {v}"));
                }
                a.arch = Some(v);
            }
            "--cpus" => a.cpus = Some(preset("--cpus", it.next())?.to_string()),
            "--memory" => a.memory = Some((preset("--memory", it.next())? * 1024).to_string()),
            "--no-open" => a.open = false,
            "--site" => a.site = it.next().ok_or("--site needs a URL")?,
            s if s.starts_with('-') && s != "-" => return Err(format!("unknown option {s}")),
            s => {
                if a.file.replace(s.into()).is_some() {
                    return Err("one script at a time".into());
                }
            }
        }
    }
    Ok(a)
}

/// The site's origin as a browser sends it: scheme://host[:port], no path.
fn origin(site: &str) -> Result<String, String> {
    let (scheme, rest) = site.split_once("://").ok_or_else(|| format!("--site: not a URL: {site}"))?;
    if scheme != "https" && scheme != "http" {
        return Err(format!("--site: http or https, not {scheme}"));
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() {
        return Err(format!("--site: no host in {site}"));
    }
    Ok(format!("{scheme}://{}", host.to_ascii_lowercase()))
}

fn read_script(file: Option<&str>) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let read = match file {
        Some(f) if f != "-" => std::fs::File::open(f).map_err(|e| format!("{f}: {e}"))?.take(MAX_SCRIPT as u64 + 1).read_to_end(&mut buf),
        _ => {
            if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                return Err(format!("no script: pipe one in, or name a file\n\n{USAGE}"));
            }
            std::io::stdin().take(MAX_SCRIPT as u64 + 1).read_to_end(&mut buf)
        }
    };
    read.map_err(|e| format!("reading the script: {e}"))?;
    if buf.is_empty() {
        return Err("the script is empty (did the download fail?)".into());
    }
    if buf.len() > MAX_SCRIPT {
        return Err(format!("the script is over {} MiB: not an install script unpipe can carry", MAX_SCRIPT >> 20));
    }
    Ok(buf)
}

fn fragment(script: &[u8]) -> Result<String, String> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    std::io::Write::write_all(&mut gz, script).map_err(|e| e.to_string())?;
    let b64 = URL_SAFE_NO_PAD.encode(gz.finish().map_err(|e| e.to_string())?);
    if b64.len() > MAX_FRAGMENT {
        return Err(format!("the script compresses to {} KiB, too big for a URL", b64.len() >> 10));
    }
    Ok(b64)
}

/// What no argument may hold (the page says the same: packages/web/src/script.ts
/// UNSAFE_ARG): control characters, and invisible and direction-changing ones.
/// The page puts the arguments in a command to copy into a terminal.
fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// The script's arguments in the fragment: base64url of a JSON array.
fn args_fragment(args: &[String]) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(args).expect("strings serialise"))
}

fn token() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("no randomness: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// This machine's own IPv4 addresses: never dialled (on a server with a
/// public address, they are its own services).
fn own_addresses() -> Vec<Cidr> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.ip() {
            std::net::IpAddr::V4(v4) => Cidr::parse(&v4.to_string()),
            std::net::IpAddr::V6(_) => None,
        })
        .collect()
}

fn open_browser(url: &str) -> std::io::Result<()> {
    use std::process::{Command, Stdio};
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("open");
        c.arg(url);
        c
    } else if cfg!(windows) {
        let mut c = Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    } else {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map(drop)
}

async fn run() -> Result<(), String> {
    let args = parse()?;
    let origin = origin(&args.site)?;
    let script = read_script(args.file.as_deref())?;
    let frag = fragment(&script)?;
    let token = token()?;
    let wisp = Wisp {
        policy: Policy { refuse: own_addresses() },
        limits: Limits { streams: 64, udp_streams: 256, connects: 5000, bytes: 4 << 30, session: Duration::from_secs(30 * 60), connect_timeout: Duration::from_secs(10) },
        resolver: Resolver::System,
        // Tests only: every allowed connection goes to a local server.
        dev_target: std::env::var("UNPIPE_DEV_TARGET").ok().filter(|v| !v.is_empty()).map(|t| t.parse()).transpose().map_err(|_| "UNPIPE_DEV_TARGET: not host:port")?,
    };
    let proxy = Proxy::new(wisp, token.clone(), origin.clone());
    let (addr, serve) = unpipe::bind(proxy.clone()).await.map_err(|e| format!("the local proxy: {e}"))?;
    let query = query(&args);
    let mut url = format!("{origin}/{query}#s={frag}&p={}&k={token}", addr.port());
    if !args.script_args.is_empty() {
        url.push_str(&format!("&a={}", args_fragment(&args.script_args)));
    }
    eprintln!("unpipe: {} bytes of script, proxy on {addr} for {origin}", script.len());
    if args.open && open_browser(&url).is_ok() {
        eprintln!("unpipe: opened your browser; if nothing appeared, open:\n\n{url}\n");
    } else {
        eprintln!("unpipe: open this in your browser:\n\n{url}\n");
    }
    eprintln!("unpipe: the run's connections go out from this machine. It stops when the run is over; Ctrl-C to stop now.");
    let server = tokio::spawn(serve);
    loop {
        let changed = proxy.changed.notified();
        if proxy.finished() {
            eprintln!("unpipe: the run is over: stopping");
            break;
        }
        match proxy.idle() {
            Some(d) if d >= IDLE => {
                eprintln!("unpipe: no run for {} minutes: stopping", IDLE.as_secs() / 60);
                break;
            }
            Some(d) => tokio::select! {
                _ = tokio::time::sleep(IDLE - d) => {}
                _ = changed => {}
                _ = tokio::signal::ctrl_c() => break,
            },
            None => tokio::select! {
                _ = changed => {}
                _ = tokio::signal::ctrl_c() => break,
            },
        }
    }
    server.abort();
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("UNPIPE_LOG").unwrap_or_else(|_| "unpipe_wisp=info".into()))
        .init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("unpipe: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn origins_as_browsers_send_them() {
        assert_eq!(super::origin("https://unpipe.crisidev.org").unwrap(), "https://unpipe.crisidev.org");
        assert_eq!(super::origin("https://Unpipe.Crisidev.org/x?y#z").unwrap(), "https://unpipe.crisidev.org");
        assert_eq!(super::origin("http://127.0.0.1:8765/").unwrap(), "http://127.0.0.1:8765");
        assert!(super::origin("ftp://x").is_err());
        assert!(super::origin("unpipe.crisidev.org").is_err());
    }

    fn parse(args: &[&str]) -> Result<super::Args, String> {
        super::parse_from(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn the_machine_goes_in_the_query() {
        assert_eq!(super::query(&parse(&["install.sh"]).unwrap()), "");
        assert_eq!(super::query(&parse(&["--distro", "fedora"]).unwrap()), "?distro=fedora");
        assert_eq!(super::query(&parse(&["--arch", "arm64", "--distro", "ubuntu"]).unwrap()), "?distro=ubuntu&arch=arm64");
        assert_eq!(super::query(&parse(&["--cpus", "4", "--memory", "1"]).unwrap()), "?cpus=4&mem=1024");
        for bad in [["--distro", "gentoo"], ["--cpus", "3"], ["--memory", "2048"]] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
        assert!(parse(&["--cpus"]).is_err());
    }

    #[test]
    fn what_follows_two_dashes_is_the_scripts() {
        let a = parse(&["--arch", "arm64", "--", "-y", "--default-toolchain", "none"]).unwrap();
        assert_eq!(a.arch.as_deref(), Some("arm64"));
        assert_eq!(a.script_args, ["-y", "--default-toolchain", "none"]);
        assert!(a.file.is_none());
        // Options and names after -- are the script's, not ours.
        let a = parse(&["install.sh", "--", "--arch", "x"]).unwrap();
        assert_eq!(a.file.as_deref(), Some("install.sh"));
        assert_eq!(a.script_args, ["--arch", "x"]);
        assert!(parse(&["--", "a\0b"]).is_err());
        assert!(parse(&["--", "\u{1b}[2J"]).is_err());
        assert!(parse(&["--", "a\u{202e}b"]).is_err());
        assert!(parse(&["--", "\u{9b}"]).is_err());
        assert!(parse(&["--", "naïve", "日本"]).is_ok());
        assert!(parse(&["--"].into_iter().chain(std::iter::repeat_n("x", 65)).collect::<Vec<_>>()).is_err());
        assert!(parse(&["-y"]).is_err());
        assert!(parse(&[]).unwrap().script_args.is_empty());
    }

    #[test]
    fn arguments_travel_as_base64url_json() {
        use base64::Engine;
        let f = super::args_fragment(&["-y".into(), "a b".into()]);
        let back: Vec<String> = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(f).unwrap()).unwrap();
        assert_eq!(back, ["-y", "a b"]);
    }
}
