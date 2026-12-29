use ingall_core::{PeerIdentity, PeerRole};

#[cfg(unix)]
use tokio::net::UnixStream;

/// Extract OS-native peer credentials from a connected Unix domain socket.
/// Never relies on user-readable bearer-token files (ADR-002 / S3).
#[cfg(unix)]
pub fn extract_peer_identity(stream: &UnixStream) -> Result<PeerIdentity, String> {
    let cred = stream
        .peer_cred()
        .map_err(|e| format!("failed to read OS peer credentials: {e}"))?;

    let uid = cred.uid();
    let gid = cred.gid();
    let pid = cred.pid().map(|p| p as u32);
    let current_uid = unsafe { libc::geteuid() };

    // When ingalld runs as a root LaunchDaemon (packet enforcement), the
    // installing user's uid is recorded as the operator so the desktop UI
    // (running as that user) keeps operator rights over the root-owned socket.
    // Peer identity still comes from OS credentials, never from a token (S3).
    let operator_uid = operator_uid();
    let role = if uid == 0 {
        PeerRole::Admin
    } else if uid == current_uid || (current_uid == 0 && Some(uid) == operator_uid) {
        PeerRole::Operator
    } else {
        PeerRole::ReadOnly
    };

    let executable_path = pid.and_then(resolve_executable_path);

    Ok(PeerIdentity {
        uid,
        gid,
        pid,
        executable_path,
        role,
    })
}

/// Windows: peer identity from a named-pipe client. The pipe is created by the
/// elevated service; only local clients in the same session can connect. The
/// client process is identified via `GetNamedPipeClientProcessId` and its
/// executable path is resolved with `QueryFullProcessImageNameW`.
#[cfg(windows)]
pub fn extract_peer_identity_from_pipe(
    handle: std::os::windows::io::RawHandle,
) -> Result<PeerIdentity, String> {
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(handle as _, &mut pid) };
    if ok == 0 {
        return Err("GetNamedPipeClientProcessId failed".into());
    }
    let executable_path = resolve_executable_path(pid);
    Ok(PeerIdentity {
        // Windows has no numeric uid; a client of the service's pipe is an
        // operator (the daemon checks the executable path for audit/logs).
        uid: 1,
        gid: 1,
        pid: if pid == 0 { None } else { Some(pid) },
        executable_path,
        role: PeerRole::Operator,
    })
}

/// UID allowed to operate a root-owned daemon (set by the installer).
#[cfg(unix)]
fn operator_uid() -> Option<u32> {
    if let Ok(v) = std::env::var("INGALL_OPERATOR_UID") {
        if let Ok(uid) = v.trim().parse::<u32>() {
            return Some(uid);
        }
    }
    std::fs::read_to_string("/Library/Application Support/Ingall/operator_uid")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

#[cfg(target_os = "macos")]
extern "C" {
    fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
}

pub fn resolve_executable_path(pid: u32) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
        let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
        let ret = unsafe {
            proc_pidpath(
                pid as libc::c_int,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len() as u32,
            )
        };
        if ret > 0 {
            let len = ret as usize;
            if let Ok(path) = std::str::from_utf8(&buf[..len.min(buf.len())]) {
                let trimmed = path.trim_end_matches('\0');
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 32768];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok == 0 || len == 0 {
                None
            } else {
                Some(String::from_utf16_lossy(&buf[..len as usize]))
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = pid;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_own_executable_path_via_native_api() {
        let path = resolve_executable_path(std::process::id());
        assert!(
            path.is_some(),
            "should resolve current process executable path"
        );
    }
}
