//! Desktop/server entrypoint for `quicproxy`.
//!
//! Two run modes:
//! 1. Core mode (default): `quicproxy -c config.json`
//! 2. Manage mode: `quicproxy --manage [-c manage.json] [--port 8080]`

use anyhow::Result;
use axum::{Router, response::Json, routing::get};
use clap::Parser;
use quicproxy::bootstrap;
use quicproxy::config::Config;
use quicproxy::utils::elevate::{self, ElevateConfig};
use quicproxy::utils::error::Context;
use quicproxy::{
    api::{
        common::cors_middleware,
        core_manager::CoreManager,
        management::{self, ManagementState},
        persist_handler::{self, PersistHandlerState},
        persist_store::PersistStore,
        static_files,
    },
    proxy::inbound::create_tcp_listener,
};
use serde::Deserialize;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process;
use tracing::info;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long)]
    config: Option<PathBuf>,

    #[arg(long)]
    elevate: bool,

    #[arg(long)]
    elevate_no_show_window: bool,

    #[arg(long)]
    manage: bool,

    #[arg(long)]
    host: Option<String>,

    #[arg(long)]
    port: Option<u16>,

    #[arg(long)]
    core_path: Option<String>,

    #[arg(long)]
    work_dir: Option<PathBuf>,

    #[arg(long)]
    persist_file: Option<String>,

    #[arg(long)]
    password: Option<String>,

    #[arg(long)]
    web_dir: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
struct ManageFileConfig {
    host: Option<String>,
    port: Option<u16>,
    password: Option<String>,
    core_path: Option<String>,
    work_dir: Option<PathBuf>,
    persist_file: Option<String>,
    web_dir: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct ResolvedManageConfig {
    host: String,
    port: u16,
    password: String,
    core_path: String,
    work_dir: PathBuf,
    persist_file: String,
    web_dir: Option<PathBuf>,
}

fn load_manage_file_config(path: &Path) -> Result<ManageFileConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read manage config {}", path.display()))?;
    serde_json5::from_str(&raw)
        .with_context(|| format!("Failed to parse manage config {}", path.display()))
}

fn resolve_manage_config(
    args: &Args,
    file_cfg: ManageFileConfig,
    current_executable: Option<&Path>,
) -> ResolvedManageConfig {
    let work_dir = args
        .work_dir
        .clone()
        .or(file_cfg.work_dir)
        .unwrap_or_else(|| {
            current_executable
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from("."))
        });

    let core_path = args
        .core_path
        .clone()
        .or(file_cfg.core_path)
        .unwrap_or_else(|| {
            current_executable
                .and_then(|p| p.to_str().map(str::to_string))
                .unwrap_or_else(|| "./quicproxy".to_string())
        });

    let web_dir = args
        .web_dir
        .clone()
        .or(file_cfg.web_dir)
        .filter(|p| !p.as_os_str().is_empty());

    ResolvedManageConfig {
        host: args
            .host
            .clone()
            .or(file_cfg.host)
            .unwrap_or_else(|| "::".to_string()),
        port: args.port.or(file_cfg.port).unwrap_or(8080),
        password: args
            .password
            .clone()
            .or(file_cfg.password)
            .unwrap_or_default(),
        core_path,
        work_dir,
        persist_file: args
            .persist_file
            .clone()
            .or(file_cfg.persist_file)
            .unwrap_or_else(|| "persist.json".to_string()),
        web_dir,
    }
}

fn main() -> Result<()> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();

    let runtime = builder.build().context("Failed to build tokio runtime")?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<()> {
    let args = Args::parse();

    if args.manage {
        return run_manage(args).await;
    }

    if args.elevate {
        if !elevate::is_elevated() {
            eprintln!("Requesting administrator privileges...");

            let elevate_config = ElevateConfig {
                prompt_title: "QuicProxy".to_string(),
                prompt_message:
                    "QuicProxy requires administrator privileges to configure network interfaces."
                        .to_string(),
                show_window: !args.elevate_no_show_window,
                preserve_env_vars: vec![
                    "PATH".to_string(),
                    "HOME".to_string(),
                    "USER".to_string(),
                    "RUST_LOG".to_string(),
                    "RUST_BACKTRACE".to_string(),
                ],
                ..ElevateConfig::default()
            };

            let program_args = elevate::reconstruct_args();

            let executable =
                elevate::current_executable().context("Failed to get current executable path")?;
            if let Err(e) = elevate::elevate_command(
                executable.to_str().unwrap_or(""),
                &program_args,
                &elevate_config,
            ) {
                eprintln!("Failed to elevate privileges: {:#}", e);
                process::exit(1);
            }

            return Ok(());
        }
    }

    let config = match Config::load(args.config) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("Error loading configuration:");
            eprintln!("  {:#}", e);
            process::exit(1);
        }
    };

    if elevate::is_elevated() {
        info!("Running with elevated privileges");
    } else {
        info!("Running without elevated privileges");
    }

    let result = bootstrap::run_with_signal(config, async {
        info!("Proxy started. Press Ctrl-C to stop.");
        wait_for_exit_signal().await;
        Ok(())
    })
    .await;
    // Cleanup has run; a close/logoff/shutdown handler holding the process can return.
    #[cfg(windows)]
    quicproxy::utils::windows_shutdown::notify_cleanup_done();

    if let Err(e) = result {
        eprintln!("Application error: {:#}", e);
        process::exit(1);
    }

    Ok(())
}

/// Resolves on Ctrl-C, console close, logoff or system shutdown.
#[cfg(windows)]
async fn wait_for_exit_signal() {
    quicproxy::utils::windows_shutdown::wait_for_exit_signal().await;
}

/// Resolves on Ctrl-C, or on SIGTERM (`systemctl stop`, plain `kill`) where it exists,
/// so both go through the graceful shutdown path.
#[cfg(not(windows))]
async fn wait_for_exit_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => info!("Received Ctrl-C"),
                    _ = sigterm.recv() => info!("Received SIGTERM"),
                }
                return;
            }
            Err(e) => tracing::warn!("Failed to listen for SIGTERM: {e}"),
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn run_manage(args: Args) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "quicproxy=info".into()))
        .with_file(true)
        .with_line_number(true)
        .with_target(false)
        .without_time()
        .init();

    let current_executable = std::env::current_exe().ok();
    let manage_config_path = args.config.clone();
    let file_cfg = match manage_config_path.as_deref() {
        Some(path) => load_manage_file_config(path)?,
        None => ManageFileConfig::default(),
    };
    let cfg = resolve_manage_config(&args, file_cfg, current_executable.as_deref());

    let persist_path = cfg.work_dir.join(&cfg.persist_file);
    let persist_path_display = persist_path.display().to_string();
    let persist_store = PersistStore::new(Some(persist_path));
    let core_manager = CoreManager::new_with_store(
        cfg.core_path.clone(),
        cfg.work_dir.clone(),
        Some(persist_store.clone()),
    );

    let core_path_display = core_manager.status().core_path;
    let work_dir_display = core_manager.status().work_dir;
    let web_dir = cfg.web_dir.clone();

    let mgmt_router = management::router().with_state(ManagementState {
        core_manager: core_manager.clone(),
        password: cfg.password.clone(),
    });

    let persist_router = persist_handler::router().with_state(PersistHandlerState {
        persist_store: persist_store.clone(),
        password: cfg.password.clone(),
    });

    let cm = core_manager.clone();
    let ps = persist_store.clone();
    let health_route = Router::new().route(
        "/api/health",
        get(move || async move {
            let status = cm.status();
            Json(json!({
                "status": "ok",
                "persist_entries": ps.len(),
                "core_running": status.running,
                "core_pid": status.pid,
            }))
        }),
    );

    let core_api_router = Router::new()
        .merge(mgmt_router)
        .merge(persist_router)
        .merge(health_route);

    let app = if let Some(ref dir) = web_dir {
        core_api_router
            .merge(static_files::spa_router(dir.clone())?)
            .layer(axum::middleware::from_fn(cors_middleware))
    } else {
        core_api_router.layer(axum::middleware::from_fn(cors_middleware))
    };

    let addr = SocketAddr::new(cfg.host.parse::<IpAddr>()?, cfg.port);
    let listener = create_tcp_listener(addr)?;

    info!("Manage server listening on {}", addr);
    if let Some(ref path) = manage_config_path {
        info!("manage config: {}", path.display());
    }
    info!("core_path: {}", core_path_display);
    info!("work_dir: {}", work_dir_display);
    info!("persist file: {}", persist_path_display);
    if let Some(ref dir) = web_dir {
        info!("web_dir: {}", dir.display());
    }

    core_manager.restore_if_needed().await;

    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(wait_for_exit_signal())
        .await;
    core_manager.shutdown().await;
    serve_result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_args() -> Args {
        Args::parse_from(["quicproxy", "--manage"])
    }

    #[test]
    fn resolve_manage_config_uses_defaults() {
        let exe = Path::new("/opt/quicproxy/core/quicproxy");
        let resolved = resolve_manage_config(&empty_args(), ManageFileConfig::default(), Some(exe));
        assert_eq!(
            resolved,
            ResolvedManageConfig {
                host: "::".to_string(),
                port: 8080,
                password: String::new(),
                core_path: "/opt/quicproxy/core/quicproxy".to_string(),
                work_dir: PathBuf::from("/opt/quicproxy/core"),
                persist_file: "persist.json".to_string(),
                web_dir: None,
            }
        );
    }

    #[test]
    fn load_manage_config_parses_json5_and_ignores_extra_fields() {
        let dir = std::env::temp_dir().join(format!("qp-manage-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("manage.json");
        std::fs::write(
            &path,
            r#"{
              // JSON5 comment
              "manage": true,
              "host": "127.0.0.1",
              "port": 9090,
              "password": "secret",
              "core_path": "/usr/local/bin/quicproxy",
              "work_dir": "/opt/quicproxy",
              "persist_file": "state.json",
              "web_dir": "/opt/quicproxy/web",
            }"#,
        )
        .unwrap();

        let file_cfg = load_manage_file_config(&path).unwrap();
        let resolved = resolve_manage_config(&empty_args(), file_cfg, None);
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(
            resolved,
            ResolvedManageConfig {
                host: "127.0.0.1".to_string(),
                port: 9090,
                password: "secret".to_string(),
                core_path: "/usr/local/bin/quicproxy".to_string(),
                work_dir: PathBuf::from("/opt/quicproxy"),
                persist_file: "state.json".to_string(),
                web_dir: Some(PathBuf::from("/opt/quicproxy/web")),
            }
        );
    }

    #[test]
    fn cli_flags_override_file_config() {
        let args = Args::parse_from([
            "quicproxy",
            "--manage",
            "--port",
            "7070",
            "--password",
            "cli-pass",
            "--web-dir",
            "/custom/web",
        ]);
        let file_cfg = ManageFileConfig {
            host: Some("0.0.0.0".to_string()),
            port: Some(9090),
            password: Some("file-pass".to_string()),
            core_path: Some("/file/core".to_string()),
            work_dir: Some(PathBuf::from("/file/work")),
            persist_file: Some("file.json".to_string()),
            web_dir: Some(PathBuf::from("/file/web")),
        };

        let resolved = resolve_manage_config(&args, file_cfg, None);
        assert_eq!(resolved.host, "0.0.0.0");
        assert_eq!(resolved.port, 7070);
        assert_eq!(resolved.password, "cli-pass");
        assert_eq!(resolved.core_path, "/file/core");
        assert_eq!(resolved.work_dir, PathBuf::from("/file/work"));
        assert_eq!(resolved.persist_file, "file.json");
        assert_eq!(resolved.web_dir, Some(PathBuf::from("/custom/web")));
    }

    #[test]
    fn empty_web_dir_is_treated_as_none() {
        let file_cfg = ManageFileConfig {
            web_dir: Some(PathBuf::from("")),
            ..Default::default()
        };
        let resolved = resolve_manage_config(&empty_args(), file_cfg, None);
        assert_eq!(resolved.web_dir, None);
    }

    #[test]
    fn load_manage_config_errors_on_missing_or_invalid_file() {
        let dir = std::env::temp_dir().join(format!("qp-manage-err-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.json");
        assert!(load_manage_file_config(&missing).is_err());

        let invalid = dir.join("invalid.json");
        std::fs::write(&invalid, "{not valid json5").unwrap();
        assert!(load_manage_file_config(&invalid).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
