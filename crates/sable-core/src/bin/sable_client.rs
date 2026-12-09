use clap::Parser;
use sable_core::client::{run_client, self_test};
use sable_core::config::ClientConfig;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Debug, Parser)]
#[command(
    name = "sable-client",
    about = "Sable Core client — ShortFlow & Anti-TSPU proxy client for direct connections to blocked VPS nodes"
)]
struct Args {
    /// Connection URI (sable://<secret>@<host>:<port>?pk=...&mode=short-tcp&...)
    #[arg(long)]
    uri: Option<String>,

    /// Path to JSON ClientConfig file
    #[arg(long)]
    config: Option<PathBuf>,

    /// Local SOCKS5 listen address
    #[arg(long, default_value = "127.0.0.1:1080")]
    socks: String,

    /// Optional local HTTP CONNECT proxy listen address (e.g. 127.0.0.1:8080)
    #[arg(long)]
    http: Option<String>,

    /// Run handshake + Ping/Pong latency test against the server and exit
    #[arg(long)]
    test: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let mut cfg = if let Some(uri) = args.uri {
        ClientConfig::from_uri(&uri)?
    } else if let Some(path) = args.config {
        let raw = std::fs::read_to_string(&path)?;
        serde_json::from_str::<ClientConfig>(&raw)?
    } else {
        anyhow::bail!("Provide either --uri 'sable://...' or --config <path.json>");
    };

    cfg.socks_listen = Some(args.socks);
    cfg.http_listen = args.http;

    if args.test {
        let rtt = self_test(&cfg).await?;
        println!(
            "OK: connected to {}:{} via sable-core ({} / {}), RTT={}ms",
            cfg.server_host,
            cfg.server_port,
            cfg.mode.as_str(),
            cfg.obfs.as_str(),
            rtt
        );
        return Ok(());
    }

    tracing::info!(
        server = %format!("{}:{}", cfg.server_host, cfg.server_port),
        mode = %cfg.mode.as_str(),
        max_carrier_bytes = cfg.effective_max_carrier_bytes(),
        obfs = %cfg.obfs.as_str(),
        socks = ?cfg.socks_listen,
        http = ?cfg.http_listen,
        "starting sable-client"
    );

    let shutdown = Arc::new(Notify::new());
    let stop = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop.notify_waiters();
    });

    run_client(cfg, shutdown).await
}
