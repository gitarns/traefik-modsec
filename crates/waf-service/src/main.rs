//! traefik-modsec: CRS checks for the Traefik plugin.
//!
//! Every flag can be set from the environment (`WAF_*`), which is how the
//! container is configured.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use waf_core::config::ModeName;
use waf_service::reload::{PolicySource, Reloader, fallback_config};
use waf_service::{App, AppConfig, AuditConfig};

#[derive(Parser, Debug)]
#[command(version, about)]
struct Args {
    /// Address for /v1/check.
    #[arg(long, env = "WAF_LISTEN", default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    /// Address for /healthz, /readyz and /metrics.
    #[arg(long, env = "WAF_ADMIN_LISTEN", default_value = "0.0.0.0:9090")]
    admin_listen: SocketAddr,
    /// Rules directory: base/, crs/ (and crs.lock), custom/.
    #[arg(long, env = "WAF_RULES_DIR", default_value = "rules")]
    rules_dir: PathBuf,
    /// Policies file (waf.yaml). Without it, one policy from WAF_POLICY and
    /// WAF_MODE over rules/custom/{before,after}-crs/*.conf.
    #[arg(long, env = "WAF_CONFIG")]
    config: Option<PathBuf>,
    /// Seconds between checks for changed policy files (0: only on SIGHUP).
    #[arg(long, env = "WAF_RELOAD_INTERVAL", default_value_t = 10)]
    reload_interval: u64,
    /// Name of the single policy, without WAF_CONFIG.
    #[arg(long, env = "WAF_POLICY", default_value = "default")]
    policy: String,
    /// Mode of the single policy, without WAF_CONFIG.
    #[arg(long, env = "WAF_MODE", value_enum, default_value_t = ModeArg::DetectOnly)]
    mode: ModeArg,
    /// Largest body accepted, in bytes: the default and maximum of every
    /// policy's body_limit; at least the plugin's maxBodyBytes.
    #[arg(long, env = "WAF_BODY_LIMIT", default_value_t = 1 << 20)]
    body_limit: u64,
    /// Serve /v1/forwardauth for Traefik's ForwardAuth middleware.
    #[arg(long, env = "WAF_FORWARDAUTH")]
    forwardauth: bool,
    /// Checks running at once before answering 503 [default: 4 × CPUs].
    #[arg(long, env = "WAF_MAX_INFLIGHT")]
    max_inflight: Option<usize>,
    /// File holding the shared token expected in X-Waf-Token.
    #[arg(long, env = "WAF_TOKEN_FILE")]
    token_file: Option<PathBuf>,
    /// Put matched values (truncated) in audit events.
    #[arg(long, env = "WAF_AUDIT_MATCHED_DATA")]
    audit_matched_data: bool,
    /// Put query strings in audit events.
    #[arg(long, env = "WAF_AUDIT_QUERY")]
    audit_query: bool,
    /// Seconds between SIGTERM (readiness off) and closing the listeners.
    #[arg(long, env = "WAF_SHUTDOWN_DELAY", default_value_t = 5)]
    shutdown_delay: u64,
    /// Test only: write go-ftw log lines (`[id "…"]`) for every check to this file.
    #[arg(long, env = "WAF_FTW_LOG", hide = true)]
    ftw_log: Option<PathBuf>,
    /// Test only: write each check's request (JSON) to this file.
    #[arg(long, env = "WAF_FTW_REQUEST_LOG", hide = true)]
    ftw_request_log: Option<PathBuf>,
    #[arg(long, env = "WAF_LOG_FORMAT", value_enum, default_value_t = LogFormat::Json)]
    log_format: LogFormat,
    /// Load the policies, report, and exit (0 if they load): validate a
    /// configuration before deploying it.
    #[arg(long)]
    check: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ModeArg {
    Enforce,
    DetectOnly,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum LogFormat {
    Json,
    Text,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let logs = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    match args.log_format {
        LogFormat::Json => logs.json().init(),
        LogFormat::Text => logs.init(),
    }
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    if args.config.is_some() {
        for var in ["WAF_POLICY", "WAF_MODE"] {
            if std::env::var_os(var).is_some() {
                tracing::warn!("{var} is ignored with WAF_CONFIG: set it in the file");
            }
        }
    }
    let mode = match args.mode {
        ModeArg::Enforce => ModeName::Enforce,
        ModeArg::DetectOnly => ModeName::DetectOnly,
    };
    let source = PolicySource {
        config_file: args.config.clone(),
        fallback: fallback_config(&args.policy, mode, &args.rules_dir),
        rules_dir: args.rules_dir.clone(),
        body_ceiling: args.body_limit,
    };
    let (reloader, policies) = Reloader::start(source)?;
    if args.check {
        for p in policies.iter() {
            println!(
                "{}{}: {} rules, {:?}, body limit {}",
                p.name(),
                if p.name() == policies.default_name() {
                    " (default)"
                } else {
                    ""
                },
                p.rule_count(),
                p.mode(),
                p.body_limit()
            );
        }
        return Ok(());
    }

    let token = match &args.token_file {
        Some(p) => {
            let t = std::fs::read(p).map_err(|e| format!("token file {}: {e}", p.display()))?;
            let t = t.trim_ascii().to_vec();
            if t.is_empty() {
                return Err(format!("token file {} is empty", p.display()).into());
            }
            Some(t)
        }
        None => None,
    };
    let open_test_log = |p: &PathBuf| -> Result<Arc<std::sync::Mutex<std::fs::File>>, String> {
        tracing::warn!(path = %p.display(), "go-ftw test log enabled: test use only");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .map_err(|e| format!("test log {}: {e}", p.display()))?;
        Ok(Arc::new(std::sync::Mutex::new(f)))
    };
    let ftw_log = args.ftw_log.as_ref().map(open_test_log).transpose()?;
    let ftw_request_log = args
        .ftw_request_log
        .as_ref()
        .map(open_test_log)
        .transpose()?;
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let max_inflight = args.max_inflight.unwrap_or(4 * cpus).max(1);
    let app = App::new(
        policies,
        AppConfig {
            token,
            max_inflight,
            body_limit: args.body_limit,
            forwardauth: args.forwardauth,
            crs_version: crs_version(&args.rules_dir),
            audit: AuditConfig {
                matched_data: args.audit_matched_data,
                query: args.audit_query,
            },
            ftw_log,
            ftw_request_log,
        },
    );

    let reload_now = spawn_reloader(reloader, app.clone(), args.reload_interval);

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(max_inflight)
        .build()?
        .block_on(async move {
            #[cfg(unix)]
            tokio::spawn(async move {
                use tokio::signal::unix::{SignalKind, signal};
                let Ok(mut hup) = signal(SignalKind::hangup()) else {
                    return;
                };
                while hup.recv().await.is_some() {
                    tracing::info!("SIGHUP: reloading policies");
                    let _ = reload_now.send(());
                }
            });
            serve(
                app,
                args.listen,
                args.admin_listen,
                Duration::from_secs(args.shutdown_delay),
            )
            .await
        })
}

/// Reloads run on their own thread (a CRS compile takes a while and must not
/// hold a check worker): every `interval_s` if the files changed, and at
/// once, unconditionally, when the returned sender is signalled.
fn spawn_reloader(
    mut reloader: Reloader,
    app: App,
    interval_s: u64,
) -> std::sync::mpsc::Sender<()> {
    use std::sync::mpsc::RecvTimeoutError;
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("reloader".into())
        .spawn(move || {
            loop {
                let force = if interval_s == 0 {
                    match rx.recv() {
                        Ok(()) => true,
                        Err(_) => return,
                    }
                } else {
                    match rx.recv_timeout(Duration::from_secs(interval_s)) {
                        Ok(()) => true,
                        Err(RecvTimeoutError::Timeout) => false,
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                };
                reloader.poll(&app, force);
            }
        })
        .expect("reloader thread");
    tx
}

async fn serve(
    app: App,
    listen: SocketAddr,
    admin: SocketAddr,
    delay: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let check_l = tokio::net::TcpListener::bind(listen).await?;
    let admin_l = tokio::net::TcpListener::bind(admin).await?;
    tracing::info!(%listen, %admin, "listening");
    app.set_ready(true);

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|s| *s).await;
    };
    let check_srv =
        axum::serve(check_l, app.check_router()).with_graceful_shutdown(stopped(stop_rx.clone()));
    let admin_srv =
        axum::serve(admin_l, app.admin_router()).with_graceful_shutdown(stopped(stop_rx));

    let drain = {
        let app = app.clone();
        async move {
            shutdown_signal().await;
            tracing::info!(
                delay_s = delay.as_secs(),
                "shutting down: readiness off, draining"
            );
            app.set_ready(false);
            tokio::time::sleep(delay).await;
            let _ = stop_tx.send(true);
        }
    };
    tokio::spawn(drain);
    tokio::try_join!(async { check_srv.await }, async { admin_srv.await })?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
}

/// `version:` from crs.lock next to the rules, for the ruleset metric.
fn crs_version(rules_dir: &Path) -> String {
    std::fs::read_to_string(rules_dir.join("crs.lock"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("version: ").map(str::to_string))
        })
        .unwrap_or_else(|| "unknown".into())
}
