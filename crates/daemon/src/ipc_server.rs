#[cfg(unix)]
use crate::peer::extract_peer_identity;
#[cfg(windows)]
use crate::peer::extract_peer_identity_from_pipe;
use crate::service::DaemonService;
use ingall_core::{
    IpcError, IpcRequestEnvelope, IpcResponseEnvelope, PeerIdentity, API_VERSION,
    MAX_IPC_FRAME_BYTES,
};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::{info, warn};

#[cfg(unix)]
pub async fn run_ipc_server(
    socket_path: &Path,
    service: Arc<DaemonService>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        std::fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;
    // Strict permissions: owner + group rw only, no world access
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))?;
    // A root LaunchDaemon (packet enforcement) owns the socket; hand group
    // access to the macOS `admin` group (gid 80) so the operator's UI can
    // connect. Peer role is still derived from OS credentials (peer.rs).
    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::geteuid() } == 0 {
            if let Ok(cpath) = std::ffi::CString::new(socket_path.to_string_lossy().as_bytes()) {
                unsafe {
                    libc::chown(cpath.as_ptr(), 0, 80);
                }
            }
        }
    }
    info!(path = %socket_path.display(), "ingalld IPC server listening");

    loop {
        let (stream, _) = listener.accept().await?;
        let svc = Arc::clone(&service);
        tokio::spawn(async move {
            let peer = match extract_peer_identity(&stream) {
                Ok(p) => p,
                Err(err) => {
                    warn!(error = %err, "IPC peer verification failed");
                    return;
                }
            };
            if let Err(err) = handle_client(stream, peer, svc).await {
                warn!(error = %err, "IPC client session ended with error");
            }
        });
    }
}

/// Windows: named pipe `\\.\pipe\ingalld` (one server instance per client).
#[cfg(windows)]
pub async fn run_ipc_server(
    socket_path: &Path,
    service: Arc<DaemonService>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::windows::io::AsRawHandle;
    use tokio::net::windows::named_pipe::ServerOptions;

    let pipe_name = socket_path.to_string_lossy().to_string();
    let pipe_name = if pipe_name.starts_with(r"\\.\pipe\") {
        pipe_name
    } else {
        format!(r"\\.\pipe\{pipe_name}")
    };
    info!(pipe = %pipe_name, "ingalld IPC named pipe listening");

    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&pipe_name)?;
    loop {
        server.connect().await?;
        let connected = server;
        // Create the next instance before handling the current client so new
        // connections are not refused while a request is being processed.
        server = ServerOptions::new().create(&pipe_name)?;
        let svc = Arc::clone(&service);
        tokio::spawn(async move {
            let peer = match extract_peer_identity_from_pipe(connected.as_raw_handle()) {
                Ok(p) => p,
                Err(err) => {
                    warn!(error = %err, "IPC peer verification failed");
                    return;
                }
            };
            if let Err(err) = handle_client(connected, peer, svc).await {
                warn!(error = %err, "IPC client session ended with error");
            }
        });
    }
}

async fn handle_client<S>(
    stream: S,
    peer: PeerIdentity,
    service: Arc<DaemonService>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half.take(MAX_IPC_FRAME_BYTES as u64));

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            // Client disconnected (e.g., UI closed or crashed): daemon stays alive & enforcing (S6).
            break;
        }
        // Reset the take limit for the next frame
        reader.get_mut().set_limit(MAX_IPC_FRAME_BYTES as u64);

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<IpcRequestEnvelope>(trimmed) {
            Ok(req) => service.handle_request(req, &peer),
            Err(e) => IpcResponseEnvelope {
                api_version: API_VERSION.to_string(),
                request_id: "unknown".to_string(),
                ok: false,
                data: None,
                error: Some(IpcError {
                    code: "BAD_REQUEST".to_string(),
                    message: format!("Invalid IPC request frame: {e}"),
                    details: None,
                }),
            },
        };

        let mut encoded = serde_json::to_string(&response)?;
        encoded.push('\n');
        write_half.write_all(encoded.as_bytes()).await?;
        write_half.flush().await?;
    }

    Ok(())
}
