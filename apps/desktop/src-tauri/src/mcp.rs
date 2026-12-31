//! Local-only MCP (Model Context Protocol) server for agent access.
//!
//! Security model:
//! - Listener binds 127.0.0.1 only and exists only while at least one named
//!   grant exists; removing the last grant closes it. Expired/suspended grants
//!   reject every request until extended/resumed or removed.
//! - Every request requires `Authorization: Bearer <random token>`, compared in
//!   constant time. Tokens live in memory only and are never written to disk.
//! - Grants must be named by the user before a token is generated.
//! - Requests with an `Origin` header are rejected (blocks browser/webpage use).
//! - Host headers must target localhost/127.0.0.1; responses are no-store.
//! - Access can be suspended globally, and suspending any agent session blocks
//!   new initialize attempts with the same token until resumed or revoked.
//! - Tool calls and lifecycle events are recorded in an in-memory audit log.

use crate::{collect_local_location, send_daemon_command};
use base64::Engine as _;
use ingall_core::{Direction, IpcCommand, Protocol, RuleAction, RuleMatch, RuleScope, API_VERSION};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MCP_PREFERRED_PORT: u16 = 47123;
const MCP_MAX_AUDIT: usize = 120;
const MCP_MAX_SESSIONS: usize = 20;
const MCP_MAX_GRANTS: usize = 20;
const MCP_MAX_DURATION_SECS: u64 = 30 * 24 * 3600;

#[derive(Debug, Clone)]
struct McpGrant {
    id: String,
    name: String,
    token: String,
    created_at_ms: u64,
    expires_at_ms: u64,
    suspended: bool,
    expired_logged: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSessionView {
    session_id: String,
    grant_id: String,
    grant_name: String,
    client_name: String,
    client_version: String,
    connected_at_ms: u64,
    last_seen_ms: u64,
    call_count: u64,
    suspended: bool,
    last_tool: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAuditEntry {
    ts_ms: u64,
    grant_id: Option<String>,
    grant_name: Option<String>,
    session_id: Option<String>,
    client_name: Option<String>,
    tool: String,
    detail: String,
    ok: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpGrantView {
    grant_id: String,
    name: String,
    endpoint: Option<String>,
    token: String,
    created_at_ms: u64,
    expires_at_ms: u64,
    remaining_secs: u64,
    expired: bool,
    suspended: bool,
    active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpStatus {
    port: Option<u16>,
    grants: Vec<McpGrantView>,
    sessions: Vec<McpSessionView>,
    audit: Vec<McpAuditEntry>,
}

#[derive(Default)]
struct McpState {
    grants: Vec<McpGrant>,
    sessions: Vec<McpSessionView>,
    audit: VecDeque<McpAuditEntry>,
    port: Option<u16>,
    server_running: bool,
}

fn state() -> &'static Arc<Mutex<McpState>> {
    static STATE: OnceLock<Arc<Mutex<McpState>>> = OnceLock::new();
    STATE.get_or_init(|| Arc::new(Mutex::new(McpState::default())))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return buf;
            }
        }
    }
    let mut seed = now_ms() ^ ((std::process::id() as u64) << 32) ^ 0x9e37_79b9_7f4a_7c15;
    for b in &mut buf {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (seed >> 33) as u8;
    }
    buf
}

fn random_token() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(32))
}

fn random_session_id() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(18))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[allow(clippy::too_many_arguments)]
fn push_audit_entry(
    st: &mut McpState,
    grant_id: Option<String>,
    grant_name: Option<String>,
    session_id: Option<String>,
    client_name: Option<String>,
    tool: &str,
    detail: String,
    ok: bool,
) {
    st.audit.push_front(McpAuditEntry {
        ts_ms: now_ms(),
        grant_id,
        grant_name,
        session_id,
        client_name,
        tool: tool.to_string(),
        detail,
        ok,
    });
    st.audit.truncate(MCP_MAX_AUDIT);
}

fn push_audit_for_grant(
    st: &mut McpState,
    grant_id: Option<&str>,
    session_id: Option<String>,
    client_name: Option<String>,
    tool: &str,
    detail: String,
    ok: bool,
) {
    let gid = grant_id.map(str::to_string);
    let gname = gid
        .as_ref()
        .and_then(|id| st.grants.iter().find(|g| &g.id == id))
        .map(|g| g.name.clone());
    push_audit_entry(st, gid, gname, session_id, client_name, tool, detail, ok);
}

/// Mark newly expired grants in the audit log. Expired grants stay in memory
/// (with their token) so the user can extend the same grant without re-creating
/// it or losing its name/session history; requests are rejected until extended.
fn mark_expiries(st: &mut McpState) {
    let now = now_ms();
    let newly: Vec<(String, String)> = st
        .grants
        .iter_mut()
        .filter_map(|g| {
            if now >= g.expires_at_ms && !g.expired_logged {
                g.expired_logged = true;
                Some((g.id.clone(), g.name.clone()))
            } else {
                None
            }
        })
        .collect();
    for (gid, name) in newly {
        push_audit_entry(
            st,
            Some(gid),
            Some(name.clone()),
            None,
            None,
            "grant_expired",
            format!("Grant '{name}' expired; access is suspended until extended or removed"),
            true,
        );
    }
}

fn build_status_locked(st: &mut McpState) -> McpStatus {
    mark_expiries(st);
    let now = now_ms();
    let port = st.port;
    let endpoint = port.map(|p| format!("http://127.0.0.1:{p}/mcp"));
    let grants = st
        .grants
        .iter()
        .map(|g| {
            let expired = now >= g.expires_at_ms;
            McpGrantView {
                grant_id: g.id.clone(),
                name: g.name.clone(),
                endpoint: endpoint.clone(),
                token: g.token.clone(),
                created_at_ms: g.created_at_ms,
                expires_at_ms: g.expires_at_ms,
                remaining_secs: g.expires_at_ms.saturating_sub(now) / 1000,
                expired,
                suspended: g.suspended,
                active: !expired && !g.suspended,
            }
        })
        .collect();
    McpStatus {
        port,
        grants,
        sessions: st.sessions.clone(),
        audit: st.audit.iter().cloned().collect(),
    }
}

fn status() -> McpStatus {
    let mut st = state().lock().unwrap();
    build_status_locked(&mut st)
}

fn validate_grant_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("Give this MCP grant a name so you can identify it later.".to_string());
    }
    if name.chars().count() > 64 {
        return Err("Grant name must be 64 characters or fewer.".to_string());
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("Grant name contains invalid characters.".to_string());
    }
    Ok(name.to_string())
}

#[tauri::command]
pub async fn mcp_create_grant(name: String, duration_secs: u64) -> Result<McpStatus, String> {
    let name = validate_grant_name(&name)?;
    if !(60..=MCP_MAX_DURATION_SECS).contains(&duration_secs) {
        return Err("Duration must be between 1 minute and 30 days.".to_string());
    }
    let id = format!("grant-{}", random_session_id());
    let now = now_ms();
    let grant = McpGrant {
        id: id.clone(),
        name: name.clone(),
        token: random_token(),
        created_at_ms: now,
        expires_at_ms: now.saturating_add(duration_secs.saturating_mul(1000)),
        suspended: false,
        expired_logged: false,
    };
    {
        let mut st = state().lock().unwrap();
        if st.grants.len() >= MCP_MAX_GRANTS {
            return Err(format!(
                "Maximum of {MCP_MAX_GRANTS} MCP grants reached. Remove one first."
            ));
        }
        if st.grants.iter().any(|g| g.name.eq_ignore_ascii_case(&name)) {
            return Err(format!(
                "An MCP grant named '{name}' already exists. Choose another name or remove it first."
            ));
        }
        st.grants.push(grant);
        let grant_name = st
            .grants
            .iter()
            .find(|g| g.id == id)
            .map(|g| g.name.clone());
        push_audit_entry(
            &mut st,
            Some(id.clone()),
            grant_name,
            None,
            None,
            "grant_created",
            format!(
                "Grant '{name}' created for {} minute(s)",
                (duration_secs / 60).max(1)
            ),
            true,
        );
    }
    if let Err(err) = ensure_server().await {
        let mut st = state().lock().unwrap();
        st.grants.retain(|g| g.id != id);
        push_audit_entry(
            &mut st,
            Some(id.clone()),
            Some(name.clone()),
            None,
            None,
            "grant_create_failed",
            err.clone(),
            false,
        );
        return Err(err);
    }
    Ok(status())
}

#[tauri::command]
pub fn mcp_remove_grant(grant_id: String) -> McpStatus {
    let mut st = state().lock().unwrap();
    if let Some(pos) = st.grants.iter().position(|g| g.id == grant_id) {
        let removed = st.grants.remove(pos);
        st.sessions.retain(|s| s.grant_id != removed.id);
        push_audit_entry(
            &mut st,
            Some(removed.id.clone()),
            Some(removed.name.clone()),
            None,
            None,
            "grant_removed",
            format!("Grant '{}' removed; token revoked", removed.name),
            true,
        );
    }
    build_status_locked(&mut st)
}

#[tauri::command]
pub async fn mcp_extend_grant(grant_id: String, extra_secs: u64) -> Result<McpStatus, String> {
    if !(60..=MCP_MAX_DURATION_SECS).contains(&extra_secs) {
        return Err("Extension must be between 1 minute and 30 days.".to_string());
    }
    {
        let mut st = state().lock().unwrap();
        mark_expiries(&mut st);
        let now = now_ms();
        let cap = now.saturating_add(MCP_MAX_DURATION_SECS.saturating_mul(1000));
        let (name, gid, old_expiry, new_expiry) = {
            let grant = st
                .grants
                .iter_mut()
                .find(|g| g.id == grant_id)
                .ok_or_else(|| "MCP grant not found.".to_string())?;
            let old_expiry = grant.expires_at_ms;
            let base = if old_expiry > now { old_expiry } else { now };
            let new_expiry = base
                .saturating_add(extra_secs.saturating_mul(1000))
                .min(cap);
            if new_expiry <= old_expiry && old_expiry > now {
                return Err("Grant is already at the 30-day maximum window.".to_string());
            }
            if new_expiry <= old_expiry {
                return Err("Grant is already at the 30-day maximum window.".to_string());
            }
            grant.expires_at_ms = new_expiry;
            grant.expired_logged = false;
            (grant.name.clone(), grant.id.clone(), old_expiry, new_expiry)
        };
        let _ = old_expiry;
        let additional_min = (extra_secs / 60).max(1);
        push_audit_for_grant(
            &mut st,
            Some(&gid),
            None,
            None,
            "grant_extended",
            format!(
                "Extended grant '{name}' by {additional_min} minute(s); expires at {}",
                new_expiry / 1000
            ),
            true,
        );
    }
    ensure_server().await?;
    Ok(status())
}

#[tauri::command]
pub fn mcp_suspend_grant(grant_id: String, suspended: bool) -> Result<McpStatus, String> {
    let mut st = state().lock().unwrap();
    mark_expiries(&mut st);
    let name = {
        let Some(grant) = st.grants.iter_mut().find(|g| g.id == grant_id) else {
            return Err("MCP grant not found.".to_string());
        };
        grant.suspended = suspended;
        grant.name.clone()
    };
    push_audit_for_grant(
        &mut st,
        Some(&grant_id),
        None,
        None,
        if suspended {
            "grant_suspended"
        } else {
            "grant_resumed"
        },
        if suspended {
            format!("Grant '{name}' suspended; all requests using its token are blocked")
        } else {
            format!("Grant '{name}' resumed")
        },
        true,
    );
    Ok(build_status_locked(&mut st))
}

#[tauri::command]
pub fn mcp_status() -> McpStatus {
    status()
}

#[tauri::command]
pub fn mcp_suspend_session(session_id: String, suspended: bool) -> Result<McpStatus, String> {
    let mut st = state().lock().unwrap();
    let (grant_id, grant_name, client_label) = {
        let Some(session) = st.sessions.iter_mut().find(|s| s.session_id == session_id) else {
            return Err("Session not found".to_string());
        };
        session.suspended = suspended;
        let label = if session.client_version.is_empty() {
            session.client_name.clone()
        } else {
            format!("{} {}", session.client_name, session.client_version)
        };
        (session.grant_id.clone(), session.grant_name.clone(), label)
    };
    push_audit_entry(
        &mut st,
        Some(grant_id),
        Some(grant_name),
        Some(session_id),
        Some(client_label),
        if suspended {
            "session_suspended"
        } else {
            "session_resumed"
        },
        if suspended {
            "Agent session suspended by user; new sessions for this grant are blocked until resumed"
                .into()
        } else {
            "Agent session resumed by user".into()
        },
        true,
    );
    Ok(build_status_locked(&mut st))
}

async fn ensure_server() -> Result<u16, String> {
    {
        let st = state().lock().unwrap();
        if st.server_running {
            if let Some(port) = st.port {
                return Ok(port);
            }
        }
    }
    let listener = match TcpListener::bind(("127.0.0.1", MCP_PREFERRED_PORT)).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("Could not start local MCP listener: {e}"))?,
    };
    let port = listener
        .local_addr()
        .map_err(|e| format!("Could not read MCP listener address: {e}"))?
        .port();
    {
        let mut st = state().lock().unwrap();
        st.port = Some(port);
        st.server_running = true;
    }
    let shared = state().clone();
    tauri::async_runtime::spawn(async move {
        run_server(listener, shared, port).await;
    });
    Ok(port)
}

async fn run_server(listener: TcpListener, shared: Arc<Mutex<McpState>>, port: u16) {
    loop {
        let active = {
            let mut st = shared.lock().unwrap();
            mark_expiries(&mut st);
            if st.grants.is_empty() {
                if st.port == Some(port) {
                    st.port = None;
                    st.server_running = false;
                }
                false
            } else {
                true
            }
        };
        if !active {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(400), listener.accept()).await {
            Ok(Ok((stream, _peer))) => {
                let st = shared.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(20),
                        handle_connection(stream, st),
                    )
                    .await;
                });
            }
            Ok(Err(_)) => {
                let mut st = shared.lock().unwrap();
                if st.port == Some(port) {
                    st.port = None;
                    st.server_running = false;
                }
                break;
            }
            Err(_) => {}
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 128 * 1024 {
            return None;
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.split('?').next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > 1024 * 1024 {
        return None;
    }
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > header_end + content_length + 4096 {
            break;
        }
    }
    let body = buf
        .get(header_end..header_end + content_length)
        .unwrap_or(&[])
        .to_vec();
    Some(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn write_http(
    stream: &mut TcpStream,
    status: u16,
    body: Option<&Value>,
    extra_headers: &[(&str, &str)],
) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    if !payload.is_empty() {
        let _ = stream.write_all(payload.as_bytes()).await;
    }
    let _ = stream.flush().await;
}

fn json_rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

async fn handle_connection(mut stream: TcpStream, shared: Arc<Mutex<McpState>>) {
    let Some(req) = read_http_request(&mut stream).await else {
        return;
    };
    // Reject browser-originated requests (DNS rebinding / CSRF hardening).
    if req.headers.contains_key("origin") {
        write_http(
            &mut stream,
            403,
            Some(&json!({"error": "Browser origins are not allowed"})),
            &[],
        )
        .await;
        return;
    }
    let Some(host) = req.headers.get("host") else {
        write_http(
            &mut stream,
            400,
            Some(&json!({"error": "Missing Host header"})),
            &[],
        )
        .await;
        return;
    };
    let h = host.to_ascii_lowercase();
    if !(h == "127.0.0.1"
        || h.starts_with("127.0.0.1:")
        || h == "localhost"
        || h.starts_with("localhost:"))
    {
        write_http(
            &mut stream,
            403,
            Some(&json!({"error": "Invalid Host header"})),
            &[],
        )
        .await;
        return;
    }
    // Authentication: match the bearer token against every grant (constant
    // time per comparison) and capture that grant's state.
    let auth_state = {
        let mut st = shared.lock().unwrap();
        mark_expiries(&mut st);
        let now = now_ms();
        let header = req
            .headers
            .get("authorization")
            .map(String::as_str)
            .unwrap_or("");
        let token = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "));
        let mut found: Option<(String, String, bool, bool)> = None;
        if let Some(t) = token {
            let t = t.trim();
            for g in &st.grants {
                if constant_time_eq(&g.token, t) {
                    found = Some((
                        g.id.clone(),
                        g.name.clone(),
                        g.suspended,
                        now >= g.expires_at_ms,
                    ));
                }
            }
        }
        found
    };
    let Some((grant_id, grant_name, grant_suspended, grant_expired)) = auth_state else {
        write_http(
            &mut stream,
            401,
            Some(&json!({"error": "Missing or invalid MCP token"})),
            &[("WWW-Authenticate", "Bearer")],
        )
        .await;
        return;
    };
    if grant_expired {
        write_http(
            &mut stream,
            403,
            Some(&json!({
                "error": format!("MCP grant '{grant_name}' has expired. Extend it in Ingall to resume access.")
            })),
            &[],
        )
        .await;
        return;
    }
    if grant_suspended {
        {
            let mut st = shared.lock().unwrap();
            push_audit_for_grant(
                &mut st,
                Some(&grant_id),
                None,
                None,
                "request_rejected",
                "Blocked: grant is suspended".into(),
                false,
            );
        }
        write_http(
            &mut stream,
            403,
            Some(&json!({"error": format!("MCP grant '{grant_name}' is suspended by user")})),
            &[],
        )
        .await;
        return;
    }
    if req.path != "/mcp" {
        write_http(
            &mut stream,
            404,
            Some(&json!({"error": "Use POST /mcp"})),
            &[],
        )
        .await;
        return;
    }
    if req.method == "GET" {
        write_http(
            &mut stream,
            405,
            Some(&json!({"error": "SSE stream is not offered; use POST /mcp"})),
            &[("Allow", "POST")],
        )
        .await;
        return;
    }
    if req.method != "POST" {
        write_http(
            &mut stream,
            405,
            Some(&json!({"error": "Method not allowed"})),
            &[("Allow", "POST")],
        )
        .await;
        return;
    }
    let Ok(message) = serde_json::from_slice::<Value>(&req.body) else {
        write_http(
            &mut stream,
            400,
            Some(&json_rpc_error(Value::Null, -32700, "Parse error")),
            &[],
        )
        .await;
        return;
    };
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let id = message.get("id").cloned();
    let session_header = req.headers.get("mcp-session-id").cloned();

    // initialize handshake (token already validated; no session yet).
    if method == "initialize" {
        let clean_field = |value: Option<&str>, max: usize, fallback: &str| -> String {
            let cleaned: String = value
                .unwrap_or("")
                .chars()
                .filter(|c| !c.is_control())
                .take(max)
                .collect();
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                fallback.to_string()
            } else {
                trimmed.to_string()
            }
        };
        let client_name = clean_field(
            message
                .pointer("/params/clientInfo/name")
                .and_then(Value::as_str),
            80,
            "unknown-client",
        );
        let client_version = clean_field(
            message
                .pointer("/params/clientInfo/version")
                .and_then(Value::as_str),
            40,
            "",
        );
        let requested_version = clean_field(
            message
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str),
            32,
            "2025-03-26",
        );
        // Suspending a session must not be bypassable by re-initializing with
        // the same token. Any suspended session blocks new sessions until the
        // user resumes it or revokes/replaces the token.
        let suspended_exists = {
            let st = shared.lock().unwrap();
            st.sessions
                .iter()
                .any(|s| s.grant_id == grant_id && s.suspended)
        };
        if suspended_exists {
            let id_val = id.clone().unwrap_or(Value::Null);
            {
                let mut st = shared.lock().unwrap();
                push_audit_for_grant(
                    &mut st,
                    Some(&grant_id),
                    None,
                    Some(client_name.clone()),
                    "initialize",
                    "Rejected: a session for this grant is suspended".into(),
                    false,
                );
            }
            write_http(
                &mut stream,
                403,
                Some(&json_rpc_error(
                    id_val,
                    -32001,
                    "An agent session for this grant is suspended. Resume it or remove the grant before starting a new session.",
                )),
                &[],
            )
            .await;
            return;
        }
        let session_id = random_session_id();
        let now = now_ms();
        {
            let mut st = shared.lock().unwrap();
            if st.sessions.len() >= MCP_MAX_SESSIONS {
                st.sessions.remove(0);
            }
            st.sessions.push(McpSessionView {
                session_id: session_id.clone(),
                grant_id: grant_id.clone(),
                grant_name: grant_name.clone(),
                client_name: client_name.clone(),
                client_version: client_version.clone(),
                connected_at_ms: now,
                last_seen_ms: now,
                call_count: 0,
                suspended: false,
                last_tool: None,
            });
            let client_label = if client_version.is_empty() {
                client_name.clone()
            } else {
                format!("{client_name} {client_version}")
            };
            push_audit_for_grant(
                &mut st,
                Some(&grant_id),
                Some(session_id.clone()),
                Some(client_label),
                "initialize",
                format!("Agent connected via grant '{grant_name}'"),
                true,
            );
        }
        let response = if let Some(id) = id {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": requested_version,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "ingall-firewall", "version": API_VERSION }
                }
            })
        } else {
            return;
        };
        write_http(
            &mut stream,
            200,
            Some(&response),
            &[("Mcp-Session-Id", &session_id)],
        )
        .await;
        return;
    }

    // Notifications do not need a response body.
    if id.is_none() {
        write_http(&mut stream, 202, None, &[]).await;
        return;
    }
    let id_value = id.unwrap_or(Value::Null);

    let Some(session_id) = session_header else {
        write_http(
            &mut stream,
            400,
            Some(&json_rpc_error(
                id_value,
                -32001,
                "Missing Mcp-Session-Id header; call initialize first",
            )),
            &[],
        )
        .await;
        return;
    };
    // Validate session and lock-suspended state.
    let session_info = {
        let st = shared.lock().unwrap();
        st.sessions
            .iter()
            .find(|s| s.session_id == session_id && s.grant_id == grant_id)
            .map(|s| {
                let label = if s.client_version.is_empty() {
                    s.client_name.clone()
                } else {
                    format!("{} {}", s.client_name, s.client_version)
                };
                (label, s.suspended)
            })
    };
    let Some((client_name, suspended)) = session_info else {
        write_http(
            &mut stream,
            404,
            Some(&json_rpc_error(
                id_value,
                -32001,
                "Unknown MCP session; call initialize",
            )),
            &[],
        )
        .await;
        return;
    };
    if suspended {
        {
            let mut st = shared.lock().unwrap();
            push_audit_for_grant(
                &mut st,
                Some(&grant_id),
                Some(session_id.clone()),
                Some(client_name.clone()),
                &method,
                "Rejected: session is suspended".into(),
                false,
            );
        }
        write_http(
            &mut stream,
            403,
            Some(&json_rpc_error(
                id_value,
                -32001,
                "Session suspended by user",
            )),
            &[],
        )
        .await;
        return;
    }

    let response = match method.as_str() {
        "ping" => json!({"jsonrpc": "2.0", "id": id_value, "result": {}}),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id_value,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let tool_name = message
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let args = message
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = call_tool(&tool_name, &args).await;
            let action = audit_action(&tool_name, &args);
            let (text, ok, detail) = match &result {
                Ok(value) => (
                    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()),
                    true,
                    audit_detail(&tool_name, &args, Some(value)),
                ),
                Err(err) => (
                    format!("Error: {err}"),
                    false,
                    format!("{err} ({})", summarize_args(&args)),
                ),
            };
            {
                let mut st = shared.lock().unwrap();
                if let Some(s) = st.sessions.iter_mut().find(|s| s.session_id == session_id) {
                    s.last_seen_ms = now_ms();
                    s.call_count = s.call_count.saturating_add(1);
                    s.last_tool = Some(action.clone());
                }
                push_audit_for_grant(
                    &mut st,
                    Some(&grant_id),
                    Some(session_id.clone()),
                    Some(client_name.clone()),
                    &action,
                    detail,
                    ok,
                );
            }
            json!({
                "jsonrpc": "2.0",
                "id": id_value,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": !ok
                }
            })
        }
        _ => {
            let mut st = shared.lock().unwrap();
            push_audit_for_grant(
                &mut st,
                Some(&grant_id),
                Some(session_id.clone()),
                Some(client_name.clone()),
                &method,
                "Unknown method".into(),
                false,
            );
            drop(st);
            json_rpc_error(id_value, -32601, "Method not found")
        }
    };

    // Update last_seen for non-tool-call requests.
    if method != "tools/call" {
        let mut st = shared.lock().unwrap();
        if let Some(s) = st.sessions.iter_mut().find(|s| s.session_id == session_id) {
            s.last_seen_ms = now_ms();
        }
    }
    write_http(&mut stream, 200, Some(&response), &[]).await;
}

fn tool_definitions() -> Value {
    let obj = |props: Value, required: Vec<&str>| {
        json!({
            "type": "object",
            "properties": props,
            "required": required,
            "additionalProperties": false
        })
    };
    json!([
        {
            "name": "ingall_status",
            "description": "Read daemon status, panic state, backend capabilities, rule/app counts and blocked-event count. Set include_diagnostics=true to include recent logs, active-flow/prompt counters and DB journal size.",
            "inputSchema": obj(json!({
                "include_diagnostics": {"type": "boolean", "description": "Include recent diagnostics and logs"}
            }), vec![])
        },
        {
            "name": "ingall_rules",
            "description": "Manage firewall rules with one tool. operation=list (default) returns all rules; operation=create creates a rule (requires name, scope, action, target); operation=toggle enables/disables a rule (requires rule_id, enabled); operation=delete removes a rule (requires rule_id). scope is app, bundle, domain, ip, cidr, country, port, listening_port or global. target is the app_id, bundle_id, domain, IP, CIDR, two-letter country code or port number (ignored for global). action is the rule action: allow, block or ask. direction defaults to outbound; priority defaults to 50; protocol defaults to any. For listening_port, localhost_only defaults to true.",
            "inputSchema": obj(json!({
                "operation": {"type": "string", "enum": ["list", "create", "toggle", "delete"], "description": "Operation to perform; defaults to list"},
                "rule_id": {"type": "string", "description": "Rule ID for toggle or delete"},
                "enabled": {"type": "boolean", "description": "Desired state for toggle"},
                "name": {"type": "string", "description": "Rule name for create"},
                "scope": {"type": "string", "enum": ["app", "bundle", "domain", "ip", "cidr", "country", "port", "listening_port", "global"]},
                "action": {"type": "string", "enum": ["allow", "block", "ask"], "description": "Rule action for create"},
                "target": {"type": "string", "description": "Match target for create"},
                "direction": {"type": "string", "enum": ["outbound", "inbound", "both"]},
                "priority": {"type": "integer", "minimum": 1, "maximum": 99},
                "protocol": {"type": "string", "enum": ["any", "tcp", "udp"]},
                "localhost_only": {"type": "boolean"}
            }), vec![])
        },
        {
            "name": "ingall_apps",
            "description": "Inspect or isolate applications. operation=list (default) returns known apps with app_id, display_name, bundle_id, signer, canonical_path, isolation state and signature mismatch flag. operation=isolate blocks the app by app_id; operation=restore removes isolation.",
            "inputSchema": obj(json!({
                "operation": {"type": "string", "enum": ["list", "isolate", "restore"], "description": "Operation to perform; defaults to list"},
                "app_id": {"type": "string", "description": "App ID for isolate or restore"}
            }), vec![])
        },
        {
            "name": "ingall_network",
            "description": "Inspect network activity and posture in one tool. view=flows returns active flows; view=ports returns listening ports; view=alerts returns blocked events; view=sweep runs the deterministic threat sweep; view=posture refreshes egress IP/location plus local route, VPN service, proxy, DNS and IPv4/IPv6 posture; view=scan (default) combines status, active flows, listening ports, recent alerts, threat findings and fresh connection posture. Use posture or scan to advise on VPN/proxy detection, IP leaks, timezone mismatch, DNS leaks or IPv6 bypass.",
            "inputSchema": obj(json!({
                "view": {"type": "string", "enum": ["flows", "ports", "alerts", "sweep", "posture", "scan"], "description": "Data view to return; defaults to scan"},
                "alerts_limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum alerts for alerts/scan; defaults to 50 for alerts and 20 for scan"}
            }), vec![])
        }
    ])
}

fn summarize_args(args: &Value) -> String {
    let Some(map) = args.as_object() else {
        return String::new();
    };
    if map.is_empty() {
        return "no arguments".to_string();
    }
    let mut parts: Vec<String> = Vec::new();
    for (k, v) in map {
        let val = match v {
            Value::String(s) => {
                let trimmed: String = s.chars().take(80).collect();
                trimmed
            }
            other => other.to_string(),
        };
        parts.push(format!("{k}={val}"));
        if parts.len() >= 4 {
            break;
        }
    }
    parts.join(", ")
}

fn audit_action(tool: &str, args: &Value) -> String {
    match tool {
        "ingall_rules" => format!("ingall_rules.{}", arg_operation(args, "list")),
        "ingall_apps" => format!("ingall_apps.{}", arg_operation(args, "list")),
        "ingall_network" => format!(
            "ingall_network.{}",
            arg_str(args, "view")
                .unwrap_or_else(|| "scan".to_string())
                .to_ascii_lowercase()
        ),
        "ingall_status" => {
            if args
                .get("include_diagnostics")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "ingall_status.diagnostics".to_string()
            } else {
                "ingall_status.read".to_string()
            }
        }
        other => other.to_string(),
    }
}

fn json_len(v: Option<&Value>, key: Option<&str>) -> usize {
    let value = match key {
        Some(k) => v.and_then(|root| root.get(k)),
        None => v,
    };
    value
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0)
}

fn json_string(v: Option<&Value>, key: &str) -> Option<String> {
    v.and_then(|root| root.get(key))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn rule_target_summary(args: &Value) -> String {
    let target = arg_str(args, "target").unwrap_or_default();
    if target.is_empty() {
        String::new()
    } else {
        format!(" target={target}")
    }
}

fn audit_detail(tool: &str, args: &Value, result: Option<&Value>) -> String {
    match (tool, result) {
        ("ingall_rules", Some(v)) => match arg_operation(args, "list").as_str() {
            "create" => {
                let name = json_string(Some(v), "name").unwrap_or_else(|| "?".into());
                let id = json_string(Some(v), "id").unwrap_or_else(|| "?".into());
                let scope = json_string(Some(v), "scope").unwrap_or_else(|| "?".into());
                let action = json_string(Some(v), "action").unwrap_or_else(|| "?".into());
                format!(
                    "Created rule '{}' ({}) scope={} action={}{}",
                    name,
                    id,
                    scope,
                    action,
                    rule_target_summary(args)
                )
            }
            "toggle" => {
                let name = json_string(Some(v), "name").unwrap_or_else(|| "rule".into());
                let id = json_string(Some(v), "id")
                    .or_else(|| arg_str(args, "rule_id"))
                    .unwrap_or_else(|| "?".into());
                let enabled = v
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .or_else(|| args.get("enabled").and_then(Value::as_bool))
                    .unwrap_or(false);
                format!("Rule '{}' ({}) enabled={}", name, id, enabled)
            }
            "delete" => format!(
                "Deleted rule {}",
                arg_str(args, "rule_id")
                    .or_else(|| json_string(Some(v), "id"))
                    .unwrap_or_else(|| "?".into())
            ),
            _ => format!("Listed {} rule(s)", json_len(Some(v), None)),
        },
        ("ingall_apps", Some(v)) => match arg_operation(args, "list").as_str() {
            "isolate" | "restore" => {
                let name = json_string(Some(v), "display_name").unwrap_or_else(|| "app".into());
                let id = json_string(Some(v), "app_id")
                    .or_else(|| arg_str(args, "app_id"))
                    .unwrap_or_else(|| "?".into());
                format!(
                    "{} app '{}' ({})",
                    if arg_operation(args, "list") == "isolate" {
                        "Isolated"
                    } else {
                        "Restored"
                    },
                    name,
                    id
                )
            }
            _ => format!("Listed {} app(s)", json_len(Some(v), None)),
        },
        ("ingall_network", Some(v)) => match arg_str(args, "view")
            .unwrap_or_else(|| "scan".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "flows" => format!("Viewed active flows ({})", json_len(Some(v), None)),
            "ports" => format!("Viewed listening ports ({})", json_len(Some(v), None)),
            "alerts" => format!("Viewed blocked alerts ({})", json_len(Some(v), None)),
            "sweep" => format!("Ran threat sweep ({} finding(s))", json_len(Some(v), None)),
            "posture" | "connection" | "integrity" => format!(
                "Checked connection posture: egress {} ({})",
                json_string(Some(v), "egressIp").unwrap_or_else(|| "unavailable".into()),
                json_string(Some(v), "city")
                    .or_else(|| json_string(Some(v), "countryCode"))
                    .unwrap_or_else(|| "unknown location".into())
            ),
            _ => format!(
                "Ran network scan: {} flow(s), {} port(s), {} alert(s), {} finding(s); egress {}",
                json_len(Some(v), Some("active_flows")),
                json_len(Some(v), Some("listening_ports")),
                json_len(Some(v), Some("alerts")),
                json_len(Some(v), Some("threat_sweep_findings")),
                v.get("connection_posture")
                    .and_then(|p| p.get("egressIp"))
                    .and_then(Value::as_str)
                    .unwrap_or("unavailable")
            ),
        },
        ("ingall_status", Some(_)) => {
            if args
                .get("include_diagnostics")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "Read daemon status and diagnostics".into()
            } else {
                "Read daemon status".into()
            }
        }
        (_, Some(_)) => summarize_args(args),
        (_, None) => summarize_args(args),
    }
}

async fn daemon_payload(command: IpcCommand) -> Result<Value, String> {
    let resp = send_daemon_command(command).await?;
    if !resp.ok {
        if let Some(err) = resp.error {
            return Err(format!("{}: {}", err.code, err.message));
        }
        return Err("Daemon returned an error".to_string());
    }
    match resp.data {
        Some(data) => {
            let value = serde_json::to_value(data).map_err(|e| e.to_string())?;
            Ok(value.get("payload").cloned().unwrap_or(value))
        }
        None => Ok(Value::Null),
    }
}

fn arg_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn req_str(args: &Value, key: &str) -> Result<String, String> {
    arg_str(args, key).ok_or_else(|| format!("Missing required string argument: {key}"))
}

fn parse_scope(raw: &str) -> Result<RuleScope, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "app" => Ok(RuleScope::App),
        "bundle" => Ok(RuleScope::Bundle),
        "domain" => Ok(RuleScope::Domain),
        "ip" => Ok(RuleScope::Ip),
        "cidr" => Ok(RuleScope::Cidr),
        "country" => Ok(RuleScope::Country),
        "port" => Ok(RuleScope::Port),
        "listening_port" => Ok(RuleScope::ListeningPort),
        "global" => Ok(RuleScope::Global),
        other => Err(format!("Unsupported scope: {other}")),
    }
}

fn parse_action(raw: &str) -> Result<RuleAction, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(RuleAction::Allow),
        "block" => Ok(RuleAction::Block),
        "ask" => Ok(RuleAction::Ask),
        other => Err(format!("Unsupported action: {other}")),
    }
}

fn parse_direction(raw: &str) -> Result<Direction, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "outbound" => Ok(Direction::Outbound),
        "inbound" => Ok(Direction::Inbound),
        "both" => Ok(Direction::Both),
        other => Err(format!("Unsupported direction: {other}")),
    }
}

fn parse_protocol(raw: &str) -> Result<Protocol, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "any" => Ok(Protocol::Any),
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        other => Err(format!("Unsupported protocol: {other}")),
    }
}

fn arg_operation(args: &Value, default: &str) -> String {
    arg_str(args, "operation")
        .or_else(|| {
            arg_str(args, "action").filter(|a| {
                matches!(
                    a.to_ascii_lowercase().as_str(),
                    "list" | "create" | "toggle" | "delete" | "isolate" | "restore"
                )
            })
        })
        .unwrap_or_else(|| default.to_string())
        .to_ascii_lowercase()
}

async fn call_tool(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "ingall_status" => {
            let status = daemon_payload(IpcCommand::GetStatus).await?;
            let include_diag = args
                .get("include_diagnostics")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if include_diag {
                let diagnostics = daemon_payload(IpcCommand::GetDiagnostics).await?;
                Ok(json!({ "status": status, "diagnostics": diagnostics }))
            } else {
                Ok(status)
            }
        }
        "ingall_apps" => {
            let action = arg_operation(args, "list");
            match action.as_str() {
                "list" => daemon_payload(IpcCommand::ListApps).await,
                "isolate" | "restore" => {
                    let app_id = req_str(args, "app_id")?;
                    let isolated = action == "isolate";
                    daemon_payload(IpcCommand::SetAppIsolation { app_id, isolated }).await
                }
                other => Err(format!("Unknown ingall_apps action: {other}")),
            }
        }
        "ingall_rules" => {
            let action = arg_operation(args, "list");
            match action.as_str() {
                "list" => daemon_payload(IpcCommand::ListRules).await,
                "toggle" => {
                    let rule_id = req_str(args, "rule_id")?;
                    let enabled = args
                        .get("enabled")
                        .and_then(Value::as_bool)
                        .ok_or_else(|| "Missing required boolean argument: enabled".to_string())?;
                    daemon_payload(IpcCommand::ToggleRule { rule_id, enabled }).await
                }
                "delete" => {
                    let rule_id = req_str(args, "rule_id")?;
                    daemon_payload(IpcCommand::DeleteRule { rule_id }).await
                }
                "create" => {
                    let rule_name = req_str(args, "name")?;
                    let scope = parse_scope(&req_str(args, "scope")?)?;
                    let rule_action = parse_action(&req_str(args, "action")?)?;
                    let direction = parse_direction(
                        &arg_str(args, "direction").unwrap_or_else(|| "outbound".into()),
                    )?;
                    let priority = args
                        .get("priority")
                        .and_then(Value::as_i64)
                        .unwrap_or(50)
                        .clamp(1, 99) as i32;
                    let protocol =
                        parse_protocol(&arg_str(args, "protocol").unwrap_or_else(|| "any".into()))?;
                    let target = arg_str(args, "target").unwrap_or_default();
                    let mut criteria = RuleMatch::default();
                    match scope {
                        RuleScope::App => {
                            if target.is_empty() {
                                return Err("target (app_id) is required for app scope".into());
                            }
                            criteria.app_id = Some(target);
                        }
                        RuleScope::Bundle => {
                            if target.is_empty() {
                                return Err(
                                    "target (bundle_id) is required for bundle scope".into()
                                );
                            }
                            criteria.bundle_id = Some(target);
                        }
                        RuleScope::Domain => {
                            if target.is_empty() {
                                return Err("target (domain) is required for domain scope".into());
                            }
                            criteria.domain = Some(target.to_ascii_lowercase());
                        }
                        RuleScope::Ip => {
                            if target.is_empty() {
                                return Err("target (IP) is required for ip scope".into());
                            }
                            criteria.ip = Some(target);
                        }
                        RuleScope::Cidr => {
                            if target.is_empty() {
                                return Err("target (CIDR) is required for cidr scope".into());
                            }
                            criteria.cidr = Some(target);
                        }
                        RuleScope::Country => {
                            let code = target.to_ascii_uppercase();
                            if code.len() != 2 || !code.chars().all(|c| c.is_ascii_alphabetic()) {
                                return Err(
                                    "target must be a two-letter country code for country scope"
                                        .into(),
                                );
                            }
                            criteria.country = Some(code);
                        }
                        RuleScope::Port | RuleScope::ListeningPort => {
                            let port = target.parse::<u16>().map_err(|_| {
                                "target must be a port number between 1 and 65535".to_string()
                            })?;
                            if port == 0 {
                                return Err(
                                    "target must be a port number between 1 and 65535".into()
                                );
                            }
                            criteria.port = Some(port);
                            if scope == RuleScope::ListeningPort {
                                criteria.localhost_only = args
                                    .get("localhost_only")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(true);
                            }
                        }
                        RuleScope::Global => {}
                    }
                    if protocol != Protocol::Any {
                        criteria.protocol = Some(protocol);
                    }
                    daemon_payload(IpcCommand::CreateRule {
                        name: rule_name,
                        priority,
                        scope,
                        action: rule_action,
                        direction,
                        match_criteria: criteria,
                    })
                    .await
                }
                other => Err(format!("Unknown ingall_rules action: {other}")),
            }
        }
        "ingall_network" => {
            let view = arg_str(args, "view")
                .unwrap_or_else(|| "scan".to_string())
                .to_ascii_lowercase();
            let alerts_limit = args
                .get("alerts_limit")
                .and_then(Value::as_u64)
                .map(|n| n.clamp(1, 500) as usize);
            match view.as_str() {
                "flows" => daemon_payload(IpcCommand::ListActiveFlows).await,
                "ports" => daemon_payload(IpcCommand::ListPorts).await,
                "alerts" => {
                    daemon_payload(IpcCommand::ListAlerts {
                        limit: alerts_limit.unwrap_or(50),
                    })
                    .await
                }
                "sweep" => daemon_payload(IpcCommand::RunThreatSweep).await,
                "posture" | "connection" | "integrity" => {
                    let loc = tauri::async_runtime::spawn_blocking(collect_local_location)
                        .await
                        .map_err(|e| format!("Location lookup failed: {e}"))?;
                    Ok(match loc {
                        Some(l) => serde_json::to_value(l).map_err(|e| e.to_string())?,
                        None => Value::Null,
                    })
                }
                "scan" | "all" => {
                    let status = daemon_payload(IpcCommand::GetStatus).await?;
                    let flows = daemon_payload(IpcCommand::ListActiveFlows).await?;
                    let ports = daemon_payload(IpcCommand::ListPorts).await?;
                    let alerts = daemon_payload(IpcCommand::ListAlerts {
                        limit: alerts_limit.unwrap_or(20),
                    })
                    .await?;
                    let findings = daemon_payload(IpcCommand::RunThreatSweep).await?;
                    let posture = tauri::async_runtime::spawn_blocking(collect_local_location)
                        .await
                        .ok()
                        .flatten()
                        .and_then(|l| serde_json::to_value(l).ok());
                    Ok(json!({
                        "status": status,
                        "active_flows": flows,
                        "listening_ports": ports,
                        "alerts": alerts,
                        "threat_sweep_findings": findings,
                        "connection_posture": posture
                    }))
                }
                other => Err(format!("Unknown ingall_network view: {other}")),
            }
        }
        other => Err(format!("Unknown tool: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_names_are_required_and_bounded() {
        assert!(validate_grant_name("  ").is_err());
        assert!(validate_grant_name("Claude Code on MacBook").is_ok());
        assert!(validate_grant_name(&"x".repeat(65)).is_err());
        assert!(validate_grant_name("bad\nname").is_err());
    }

    #[test]
    fn token_and_session_ids_are_unguessable_length_and_constant_time_eq_works() {
        let a = random_token();
        let b = random_token();
        assert!(a.len() >= 40);
        assert_ne!(a, b);
        assert!(constant_time_eq(&a, &a));
        assert!(!constant_time_eq(&a, &b));
        assert!(random_session_id().len() >= 20);
    }

    #[test]
    fn tool_definitions_include_core_read_write_and_scan_tools() {
        let tools = tool_definitions();
        let names: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        for expected in [
            "ingall_status",
            "ingall_rules",
            "ingall_apps",
            "ingall_network",
        ] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }
        assert_eq!(tools.as_array().unwrap().len(), 4);
        for tool in tools.as_array().unwrap() {
            assert!(tool.get("inputSchema").is_some());
            assert!(tool.get("description").is_some());
        }
    }

    #[test]
    fn rule_argument_parsers_validate_inputs() {
        assert!(matches!(
            parse_scope("listening_port"),
            Ok(RuleScope::ListeningPort)
        ));
        assert!(parse_scope("nonsense").is_err());
        assert!(matches!(parse_action("block"), Ok(RuleAction::Block)));
        assert!(matches!(parse_direction("both"), Ok(Direction::Both)));
        assert!(matches!(parse_protocol("udp"), Ok(Protocol::Udp)));
    }

    #[test]
    fn expired_grant_keeps_token_and_is_marked_inactive() {
        let mut st = McpState::default();
        st.grants.push(McpGrant {
            id: "grant-test".into(),
            name: "OpenCode".into(),
            token: "tok_still_kept".into(),
            created_at_ms: 1,
            expires_at_ms: 2,
            suspended: false,
            expired_logged: false,
        });
        let status = build_status_locked(&mut st);
        assert_eq!(status.grants.len(), 1);
        assert!(status.grants[0].expired);
        assert!(!status.grants[0].active);
        assert_eq!(status.grants[0].token, "tok_still_kept");
        assert_eq!(status.grants[0].name, "OpenCode");
        assert!(status.audit.iter().any(|a| a.tool == "grant_expired"));
    }

    #[test]
    fn audit_actions_and_details_identify_the_change() {
        let create_args = json!({
            "operation": "create",
            "name": "Block RU",
            "scope": "country",
            "action": "block",
            "target": "RU"
        });
        let created_rule = json!({
            "id": "rule-9f2a",
            "name": "Block RU",
            "scope": "country",
            "action": "block",
            "enabled": true
        });
        assert_eq!(
            audit_action("ingall_rules", &create_args),
            "ingall_rules.create"
        );
        let detail = audit_detail("ingall_rules", &create_args, Some(&created_rule));
        assert!(detail.contains("Created rule 'Block RU' (rule-9f2a)"));
        assert!(detail.contains("scope=country"));
        assert!(detail.contains("target=RU"));

        let posture = json!({"egressIp": "203.0.113.4", "city": "Toronto"});
        let posture_args = json!({"view": "posture"});
        assert_eq!(
            audit_action("ingall_network", &posture_args),
            "ingall_network.posture"
        );
        let detail = audit_detail("ingall_network", &posture_args, Some(&posture));
        assert!(detail.contains("egress 203.0.113.4"));
        assert!(detail.contains("Toronto"));

        let scan = json!({
            "active_flows": [1, 2],
            "listening_ports": [1],
            "alerts": [],
            "threat_sweep_findings": [1, 2, 3],
            "connection_posture": {"egressIp": "203.0.113.4"}
        });
        let scan_detail = audit_detail("ingall_network", &json!({"view": "scan"}), Some(&scan));
        assert!(scan_detail.contains("2 flow(s)"));
        assert!(scan_detail.contains("3 finding(s)"));
        assert!(scan_detail.contains("203.0.113.4"));
    }
}
