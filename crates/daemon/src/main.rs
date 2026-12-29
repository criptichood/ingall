use clap::{Parser, ValueEnum};
use ingall_daemon::ipc_server::run_ipc_server;
use ingall_daemon::monitor::spawn_platform_monitor;
use ingall_daemon::service::DaemonService;
use ingall_osnet::linux::LinuxBackend;
#[cfg(target_os = "macos")]
use ingall_osnet::macos::MacOsBackend;
use ingall_osnet::synthetic::SyntheticBackend;
use ingall_osnet::windows::WindowsBackend;
use ingall_osnet::FirewallBackend;
use ingall_storage::Storage;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendKind {
    Auto,
    Macos,
    Linux,
    Windows,
    Synthetic,
}

#[derive(Debug, Parser)]
#[command(
    name = "ingalld",
    version,
    about = "Ingall Firewall Control-Plane Daemon"
)]
struct Args {
    #[cfg_attr(unix, arg(long, default_value = "/tmp/ingalld.sock"))]
    #[cfg_attr(windows, arg(long, default_value = r"\\.\pipe\ingalld"))]
    socket: PathBuf,

    #[arg(long, default_value = "/tmp/ingall.db")]
    db: PathBuf,

    #[arg(long, value_enum, default_value_t = BackendKind::Auto)]
    backend: BackendKind,
}

fn select_backend(kind: BackendKind) -> Arc<dyn FirewallBackend> {
    match kind {
        BackendKind::Auto => {
            #[cfg(target_os = "macos")]
            {
                Arc::new(MacOsBackend::new())
            }
            #[cfg(target_os = "linux")]
            {
                Arc::new(LinuxBackend::new())
            }
            #[cfg(target_os = "windows")]
            {
                Arc::new(WindowsBackend::new())
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                Arc::new(SyntheticBackend::new())
            }
        }
        #[cfg(target_os = "macos")]
        BackendKind::Macos => Arc::new(MacOsBackend::new()),
        #[cfg(not(target_os = "macos"))]
        BackendKind::Macos => Arc::new(SyntheticBackend::new()),
        BackendKind::Linux => Arc::new(LinuxBackend::new()),
        BackendKind::Windows => Arc::new(WindowsBackend::new()),
        BackendKind::Synthetic => Arc::new(SyntheticBackend::new()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    info!(
        socket = %args.socket.display(),
        db = %args.db.display(),
        backend = ?args.backend,
        "starting ingalld"
    );

    let storage = Storage::open(&args.db)?;
    let backend = select_backend(args.backend);
    let service = Arc::new(DaemonService::new(storage, backend)?);
    if matches!(
        args.backend,
        BackendKind::Auto | BackendKind::Macos | BackendKind::Linux | BackendKind::Windows
    ) {
        spawn_platform_monitor(Arc::clone(&service));
    }
    run_ipc_server(&args.socket, service).await
}
