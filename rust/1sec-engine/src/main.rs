//! 1SEC Engine — High-performance Rust sidecar for the 1SEC cybersecurity platform.
//!
//! This binary connects to the same NATS JetStream bus as the Go engine and provides:
//! - Additional pattern matching with RegexSet candidate selection
//! - Optional raw packet capture and protocol parsing

#[allow(dead_code)]
mod analytics;
mod config;
mod events;
mod file_hunt;
mod matcher;
mod nats_bridge;
mod normalize;
#[allow(dead_code)]
mod packet;
mod patterns;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result};
use clap::Parser;
use std::{future::pending, io, time::Duration};
use tokio::sync::oneshot;
use tracing::{info, warn};

const ENGINE_VERSION: &str = match option_env!("ONESEC_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Parser, Debug)]
#[command(
    name = "1sec-engine",
    version = ENGINE_VERSION,
    about = "1SEC high-performance security engine"
)]
struct Cli {
    /// Read scoped file observation deltas on stdin without capture or a broker
    #[arg(long, exclusive = true)]
    file_hunt: bool,

    /// Path to configuration file
    #[arg(short, long, default_value = "configs/default.yaml")]
    config: String,

    /// NATS server URL (overrides config)
    #[arg(long)]
    nats_url: Option<String>,

    /// Request packet capture (requires a capture-capable build)
    #[arg(long)]
    capture: bool,

    /// Network interface for packet capture
    #[arg(long, default_value = "eth0")]
    interface: String,

    /// Log format: "json" or "pretty"
    #[arg(long, default_value = "pretty")]
    log_format: String,

    /// Log level: trace, debug, info, warn, error
    #[arg(long, default_value = "info")]
    log_level: String,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.file_hunt {
        return file_hunt::serve(io::stdin().lock(), io::stdout().lock());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting scanner runtime")?;
    let result = runtime.block_on(run(cli));
    // An unfinished blocking computation has no publish authority after its
    // async caller is dropped. An unacknowledged delivery remains retryable.
    runtime.shutdown_timeout(Duration::from_millis(500));
    result
}

async fn console_stop() -> Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = term.recv() => {},
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}

async fn managed_stop(managed: bool) -> Result<()> {
    if !managed {
        return pending().await;
    }
    let (send, receive) = oneshot::channel();
    // Do not use Tokio's uncancellable blocking stdin adapter; a standalone
    // console signal can win while the supervisor still owns the pipe.
    std::thread::Builder::new()
        .name("scanner-supervisor-control".to_owned())
        .spawn(move || {
            let result = io::copy(&mut io::stdin().lock(), &mut io::sink());
            let _ = send.send(result);
        })
        .context("starting scanner control reader")?;
    receive.await.context("scanner control reader stopped")??;
    Ok(())
}

async fn wait_for_stop(managed: bool) -> Result<()> {
    tokio::select! {
        result = console_stop() => result,
        result = managed_stop(managed) => result,
    }
}

async fn run(cli: Cli) -> Result<()> {
    // Initialize tracing
    let env_filter = tracing_subscriber::EnvFilter::try_new(&cli.log_level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    if cli.log_format == "json" {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(env_filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }

    info!(version = ENGINE_VERSION, "starting 1sec-engine");

    // Load config
    let cfg = config::EngineConfig::load(&cli.config)?;
    let nats_url = std::env::var("ONESEC_NATS_URL")
        .ok()
        .or(cli.nats_url)
        .unwrap_or(cfg.nats_url.clone());
    let engine_cfg = &cfg.rust_engine;

    // Compile pattern matcher with config-driven settings
    let matcher = matcher::PatternMatcher::new(
        &patterns::all_patterns(),
        engine_cfg.min_score,
        engine_cfg.aho_corasick_prefilter,
    );
    info!(
        pattern_count = matcher.pattern_count(),
        prefiltered = matcher.prefiltered_count(),
        "pattern matcher compiled"
    );

    // Connect to NATS and start processing with configured buffer/worker limits
    let managed = std::env::var("ONESEC_MANAGED_LIFECYCLE").as_deref() == Ok("1");
    let stop = wait_for_stop(managed);
    tokio::pin!(stop);
    let mut bridge = tokio::select! {
        biased;
        outcome = &mut stop => return outcome,
        connection = nats_bridge::NatsBridge::connect(
            &nats_url, matcher, engine_cfg.buffer_size, engine_cfg.workers,
        ) => connection?,
    };

    // Optionally start packet capture
    #[cfg(feature = "pcap-capture")]
    if cli.capture {
        let capture_bridge = bridge.clone_publisher();
        let iface = cli.interface.clone();
        let capture_cfg = engine_cfg.capture.clone();
        tokio::spawn(async move {
            if let Err(e) = packet::capture_loop(&iface, capture_bridge, &capture_cfg).await {
                warn!(error = %e, "packet capture stopped");
            }
        });
        info!(interface = %cli.interface, "packet capture started");
    }

    #[cfg(not(feature = "pcap-capture"))]
    if cli.capture {
        warn!(interface = %cli.interface, "native capture unavailable in this build; supplied telemetry scanning remains active");
    }

    info!("1sec-engine running — press Ctrl+C to stop");

    let cause = tokio::select! {
        biased;
        outcome = &mut stop => outcome,
        stopped = bridge.consumer_exited() => stopped.and_then(
            |()| anyhow::bail!("scanner consumer exited before shutdown"),
        ),
    };
    let drained = bridge.shutdown().await;
    cause.and(drained)?;
    info!("1sec-engine stopped");
    Ok(())
}
