//! unpipe-server: configured from the environment (see lib.rs for the roles).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use tracing::{info, warn};
use unpipe_wisp::Limits;
use unpipe_wisp::policy::{Cidr, Resolver};
use unpipe_server::{Analytics, Config, router};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn env_num(name: &str, default: u64) -> u64 {
    env(name).and_then(|v| v.parse().ok()).unwrap_or(default)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_env("UNPIPE_LOG").or_else(|_| tracing_subscriber::EnvFilter::try_from_default_env()).unwrap_or_else(|_| "info".into())).init();
    let role = env("UNPIPE_ROLE").unwrap_or_else(|| "all".into());
    let (site_role, wisp_role) = match role.as_str() {
        "all" => (true, true),
        "site" => (true, false),
        "wisp" => (false, true),
        r => panic!("UNPIPE_ROLE must be all, site or wisp, not {r}"),
    };
    // The proxy is off unless asked for: UNPIPE_WISP=on serves it (role all
    // or wisp), or tells the page a wisp-role server serves it (role site).
    let network = match env("UNPIPE_WISP").as_deref().unwrap_or("off") {
        "on" => true,
        "off" => false,
        other => panic!("UNPIPE_WISP: on or off, not {other}"),
    };
    if wisp_role && !site_role && !network {
        panic!("UNPIPE_ROLE=wisp serves only the proxy, which is off: set UNPIPE_WISP=on");
    }
    let wisp_role = wisp_role && network;
    let listen: SocketAddr = env("UNPIPE_LISTEN").unwrap_or_else(|| "0.0.0.0:8080".into()).parse().expect("UNPIPE_LISTEN");
    let refuse: Vec<Cidr> = env("UNPIPE_REFUSE")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| Cidr::parse(s).unwrap_or_else(|| panic!("UNPIPE_REFUSE: not an IPv4 network: {s}")))
        .collect();
    let dev_target: Option<SocketAddr> = env("UNPIPE_DEV_TARGET").map(|t| t.parse().expect("UNPIPE_DEV_TARGET"));
    if let Some(t) = dev_target {
        warn!(%t, "UNPIPE_DEV_TARGET: every allowed connection goes to {t} (development only)");
    }
    if wisp_role && refuse.is_empty() && dev_target.is_none() {
        warn!("UNPIPE_REFUSE is empty: set it to the addresses this proxy must never reach (the home public address)");
    }
    // system: the host's resolver (in the cluster, the VPN sidecar's); public:
    // Cloudflare and Quad9 over HTTPS, nothing of the host's.
    let resolver = match env("UNPIPE_DNS").as_deref().unwrap_or("system") {
        "system" => Resolver::System,
        "public" => Resolver::public().unwrap_or_else(|e| panic!("UNPIPE_DNS=public: {e}")),
        other => panic!("UNPIPE_DNS: system or public, not {other}"),
    };
    let cfg = Config {
        site: site_role,
        wisp: wisp_role,
        network,
        site_dir: PathBuf::from(env("UNPIPE_SITE").unwrap_or_else(|| "site".into())),
        files_dir: PathBuf::from(env("UNPIPE_FILES").unwrap_or_else(|| "files".into())),
        reports_dir: PathBuf::from(env("UNPIPE_REPORTS").unwrap_or_else(|| "reports".into())),
        refuse,
        limits: Limits {
            streams: env_num("UNPIPE_WISP_STREAMS", 32) as usize,
            // Off unless asked for: a public UDP relay is worth abusing.
            udp_streams: env_num("UNPIPE_WISP_UDP_STREAMS", 0) as usize,
            connects: env_num("UNPIPE_WISP_CONNECTS", 2000) as u32,
            bytes: env_num("UNPIPE_WISP_BYTES", 2 << 30),
            session: Duration::from_secs(env_num("UNPIPE_WISP_SECONDS", 20 * 60)),
            connect_timeout: Duration::from_secs(10),
        },
        proxy_hops: env_num("UNPIPE_PROXY_HOPS", 0) as usize,
        resolver,
        dev_target,
        analytics: match (env("UNPIPE_UMAMI_SCRIPT"), env("UNPIPE_UMAMI_WEBSITE_ID")) {
            (Some(s), Some(id)) => Some(Analytics::new(&s, &id).unwrap_or_else(|e| panic!("{e}"))),
            (None, None) => None,
            _ => panic!("UNPIPE_UMAMI_SCRIPT and UNPIPE_UMAMI_WEBSITE_ID: both or neither"),
        },
    };
    let router = router(cfg);
    let listener = tokio::net::TcpListener::bind(listen).await.expect("bind");
    info!(%listen, role, wisp = network, "listening");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("serve");
}
