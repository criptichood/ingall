#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod mcp;

use base64::Engine as _;
use ingall_core::{IpcCommand, IpcRequestEnvelope, IpcResponseEnvelope, API_VERSION};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;

const DEFAULT_SOCKET_PATH: &str = "/tmp/ingalld.sock";
/// Linux systemd unit (`packaging/linux/ingalld.service`) listens here.
const LINUX_SYSTEMD_SOCKET_PATH: &str = "/run/ingall/ingalld.sock";
/// Windows service named pipe (`packaging/windows/install-service.ps1`).
#[cfg_attr(not(windows), allow(dead_code))]
const DEFAULT_PIPE_PATH: &str = r"\\.\pipe\ingalld";

/// Resolve the daemon socket: `INGALL_SOCKET`, then the dev default, then the
/// Linux systemd path. (Windows uses `DEFAULT_PIPE_PATH`.)
#[cfg_attr(not(unix), allow(dead_code))]
fn daemon_socket_candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(p) = std::env::var("INGALL_SOCKET") {
        if !p.trim().is_empty() {
            out.push(p);
        }
    }
    out.push(DEFAULT_SOCKET_PATH.to_string());
    out.push(LINUX_SYSTEMD_SOCKET_PATH.to_string());
    out
}

async fn daemon_roundtrip<S>(stream: S, command: IpcCommand) -> Result<IpcResponseEnvelope, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);

    let req = IpcRequestEnvelope {
        api_version: API_VERSION.to_string(),
        request_id: "desktop-ui".to_string(),
        command,
    };
    let mut encoded = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    encoded.push('\n');
    write_half
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    write_half.flush().await.map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_str::<IpcResponseEnvelope>(line.trim()).map_err(|e| e.to_string())
}

#[cfg(unix)]
pub(crate) async fn send_daemon_command(
    command: IpcCommand,
) -> Result<IpcResponseEnvelope, String> {
    let mut stream = None;
    let mut socket_path = String::new();
    let mut default_err: Option<String> = None;
    let mut last_err = String::from("no daemon socket candidates");
    for candidate in daemon_socket_candidates() {
        match UnixStream::connect(&candidate).await {
            Ok(s) => {
                stream = Some(s);
                socket_path = candidate;
                break;
            }
            Err(e) => {
                let msg = format!("Cannot connect to ingalld at {candidate}: {e}");
                if candidate == DEFAULT_SOCKET_PATH && default_err.is_none() {
                    default_err = Some(msg.clone());
                }
                last_err = msg;
            }
        }
    }
    // Report the primary (default) socket failure rather than the last fallback.
    let stream = stream.ok_or_else(|| default_err.unwrap_or(last_err))?;
    match daemon_roundtrip(stream, command).await {
        Ok(resp) => Ok(resp),
        Err(e) => Err(format!("IPC error on {socket_path}: {e}")),
    }
}

/// Windows: connect to the `ingalld` named pipe (`\\.\pipe\ingalld`).
#[cfg(windows)]
pub(crate) async fn send_daemon_command(
    command: IpcCommand,
) -> Result<IpcResponseEnvelope, String> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let pipe = std::env::var("INGALL_SOCKET")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_PIPE_PATH.to_string());
    let pipe = if pipe.starts_with(r"\\.\pipe\") {
        pipe
    } else {
        format!(r"\\.\pipe\{pipe}")
    };
    let stream = ClientOptions::new()
        .open(&pipe)
        .map_err(|e| format!("Cannot connect to ingalld at {pipe}: {e}"))?;
    daemon_roundtrip(stream, command).await
}

#[tauri::command]
async fn daemon_request(command: IpcCommand) -> Result<IpcResponseEnvelope, String> {
    send_daemon_command(command).await
}

/* --------------------------------------------------------------------------
App icons (macOS): resolve the outermost .app bundle for a binary path and
render its NSWorkspace icon to a 128x128 PNG data URL. Cached per bundle.
-------------------------------------------------------------------------- */
fn icon_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Return the path up to and including the first `.app` component, if any.
fn resolve_app_bundle(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut prefix: PathBuf = PathBuf::new();
    for comp in Path::new(path).components() {
        prefix.push(comp.as_os_str());
        if let std::path::Component::Normal(name) = comp {
            if name
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".app")
            {
                return prefix.to_string_lossy().to_string();
            }
        }
    }
    path.to_string()
}

#[tauri::command]
async fn get_app_icon(app: tauri::AppHandle, path: String) -> Result<Option<String>, String> {
    let bundle = resolve_app_bundle(&path);
    let is_app_bundle =
        bundle.to_ascii_lowercase().ends_with(".app") && Path::new(&bundle).exists();
    let key = if is_app_bundle { bundle.clone() } else { path };

    if let Ok(cache) = icon_cache().lock() {
        if let Some(cached) = cache.get(&key) {
            return Ok(cached.clone());
        }
    }

    let result = if is_app_bundle {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let bundle_for_main = bundle.clone();
        app.run_on_main_thread(move || {
            let data = render_app_icon(&bundle_for_main);
            let _ = tx.send(data);
        })
        .map_err(|e| e.to_string())?;
        rx.await.unwrap_or(None)
    } else {
        None
    };

    if let Ok(mut cache) = icon_cache().lock() {
        cache.insert(key, result.clone());
    }
    Ok(result)
}

fn png_data_url(png: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(png);
    format!("data:image/png;base64,{encoded}")
}

/// Read CFBundleIconFile / CFBundleIconName from an app bundle's Info.plist.
fn read_bundle_icon_name(bundle_path: &Path) -> Option<String> {
    let data = std::fs::read(bundle_path.join("Contents/Info.plist")).ok()?;
    let value = plist::Value::from_reader(std::io::Cursor::new(data)).ok()?;
    let dict = value.as_dictionary()?;
    for key in ["CFBundleIconFile", "CFBundleIconName"] {
        if let Some(plist::Value::String(name)) = dict.get(key) {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Extract the best PNG-encoded representation from an `.icns` file.
/// Preferred order favours ~128–256 px artwork (crisp at 2x, small payload).
fn extract_png_from_icns(bytes: &[u8]) -> Option<&[u8]> {
    const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 8 || &bytes[0..4] != b"icns" {
        return None;
    }
    let preferred: [&[u8; 4]; 11] = [
        b"ic07", // 128x128
        b"ic08", // 256x256
        b"ic13", // 256x256 @2x
        b"ic12", // 64x64
        b"ic09", // 512x512
        b"ic14", // 512x512 @2x
        b"ic11", // 32x32 @2x
        b"ic10", // 1024x1024
        b"icp6", // 64x64
        b"icp5", // 32x32
        b"icp4", // 16x16
    ];
    let mut chunks: Vec<(&[u8], &[u8])> = Vec::new();
    let mut pos = 8usize;
    while pos + 8 <= bytes.len() {
        let typ = &bytes[pos..pos + 4];
        let len = u32::from_be_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        if len < 8 || pos + len > bytes.len() {
            break;
        }
        let data = &bytes[pos + 8..pos + len];
        if data.len() > PNG_MAGIC.len() && &data[..PNG_MAGIC.len()] == PNG_MAGIC {
            chunks.push((typ, data));
        }
        pos += len;
    }
    for want in preferred {
        if let Some((_, data)) = chunks.iter().find(|(typ, _)| *typ == want) {
            return Some(data);
        }
    }
    chunks.first().map(|(_, data)| *data)
}

/// Resolve a PNG data URL for an app bundle from its .icns file, if possible.
fn render_icns_icon(bundle_path: &Path) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    if let Some(name) = read_bundle_icon_name(bundle_path) {
        candidates.push(name.clone());
        if !name.to_ascii_lowercase().ends_with(".icns") {
            candidates.push(format!("{name}.icns"));
        }
    }
    for fallback in ["AppIcon.icns", "app.icns", "icon.icns", "Icon.icns"] {
        candidates.push(fallback.to_string());
    }
    for name in candidates {
        let path = bundle_path.join("Contents/Resources").join(&name);
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if let Some(png) = extract_png_from_icns(&bytes) {
            return Some(png_data_url(png));
        }
    }
    None
}

fn render_app_icon(bundle_path: &str) -> Option<String> {
    let bundle = Path::new(bundle_path);
    if let Some(data) = render_icns_icon(bundle) {
        return Some(data);
    }
    render_workspace_icon(bundle_path)
}

#[cfg(target_os = "macos")]
fn render_workspace_icon(bundle_path: &str) -> Option<String> {
    use objc2::AllocAnyThread;
    use objc2_app_kit::{
        NSBitmapImageFileType, NSBitmapImageRep, NSDeviceRGBColorSpace, NSGraphicsContext, NSImage,
        NSWorkspace,
    };
    use objc2_foundation::{NSDictionary, NSPoint, NSRect, NSSize, NSString};

    const ICON_PX: isize = 128;
    let path_ns = NSString::from_str(bundle_path);

    unsafe {
        let workspace = NSWorkspace::sharedWorkspace();
        let image: objc2::rc::Retained<NSImage> = workspace.iconForFile(&path_ns);
        image.setSize(NSSize::new(ICON_PX as f64, ICON_PX as f64));

        let rep = NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
            NSBitmapImageRep::alloc(),
            std::ptr::null_mut(),
            ICON_PX,
            ICON_PX,
            8,
            4,
            true,
            false,
            NSDeviceRGBColorSpace,
            0,
            0,
        )?;

        let ctx = NSGraphicsContext::graphicsContextWithBitmapImageRep(&rep)?;
        NSGraphicsContext::saveGraphicsState_class();
        NSGraphicsContext::setCurrentContext(Some(&ctx));
        let rect = NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(ICON_PX as f64, ICON_PX as f64),
        );
        image.drawInRect(rect);
        NSGraphicsContext::restoreGraphicsState_class();

        let png = rep
            .representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new())?;
        let bytes = png.to_vec();
        if bytes.is_empty() {
            return None;
        }
        Some(png_data_url(&bytes))
    }
}

#[cfg(not(target_os = "macos"))]
fn render_workspace_icon(_bundle_path: &str) -> Option<String> {
    None
}

/* --------------------------------------------------------------------------
Local machine location: detect the public egress IP (so VPN / network changes
move the "This device" marker) via HTTPS lookup, then fall back to the system
time zone when offline. Source is reported to the UI.
-------------------------------------------------------------------------- */
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LocalLocation {
    lat: f64,
    lon: f64,
    country_code: Option<String>,
    timezone: String,
    city: Option<String>,
    egress_ip: Option<String>,
    source: Option<String>,
    region: Option<String>,
    asn: Option<String>,
    org: Option<String>,
    isp: Option<String>,
    hostname: Option<String>,
    system_timezone: Option<String>,
    system_country_code: Option<String>,
    default_route_interface: Option<String>,
    default_route_interface_v6: Option<String>,
    vpn_services: Vec<String>,
    system_proxy: Option<String>,
    dns_servers: Vec<String>,
}

fn parse_tab_coords(input: &str) -> Option<(f64, f64)> {
    let s = input.trim();
    if s.len() < 11 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[0] != b'+' && bytes[0] != b'-' {
        return None;
    }
    if bytes[5] != b'+' && bytes[5] != b'-' {
        return None;
    }
    let lat_sign = if bytes[0] == b'-' { -1.0 } else { 1.0 };
    let lat_deg: f64 = s[1..3].parse().ok()?;
    let lat_min: f64 = s[3..5].parse().ok()?;
    let lon_sign = if bytes[5] == b'-' { -1.0 } else { 1.0 };
    let lon_deg: f64 = s[6..9].parse().ok()?;
    let lon_min: f64 = s[9..11].parse().ok()?;
    Some((
        lat_sign * (lat_deg + lat_min / 60.0),
        lon_sign * (lon_deg + lon_min / 60.0),
    ))
}

fn system_timezone() -> Option<String> {
    let target = std::fs::read_link("/etc/localtime").ok()?;
    let full = target.to_string_lossy();
    let timezone = full.split("zoneinfo/").nth(1)?.trim().to_string();
    if timezone.is_empty() {
        None
    } else {
        Some(timezone)
    }
}

/// Offline approximation from the OS time zone. Used when the network lookup
/// fails, and as the base source for timezone/city display.
fn local_location() -> Option<LocalLocation> {
    let timezone = system_timezone()?;
    let tab = std::fs::read_to_string("/usr/share/zoneinfo/zone.tab")
        .or_else(|_| std::fs::read_to_string("/usr/share/zoneinfo/zone1970.tab"))
        .ok()?;
    for line in tab.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('\t');
        let country = parts.next().unwrap_or("").trim();
        let coords = parts.next().unwrap_or("").trim();
        let tz = parts.next().unwrap_or("").trim();
        if tz == timezone {
            let (lat, lon) = parse_tab_coords(coords)?;
            let city = timezone.rsplit('/').next().map(|s| s.replace('_', " "));
            return Some(LocalLocation {
                lat,
                lon,
                country_code: if country.is_empty() {
                    None
                } else {
                    Some(country.to_string())
                },
                timezone,
                city,
                egress_ip: None,
                source: Some("system_timezone".to_string()),
                region: None,
                asn: None,
                org: None,
                isp: None,
                hostname: None,
                system_timezone: None,
                system_country_code: None,
                default_route_interface: None,
                default_route_interface_v6: None,
                vpn_services: Vec::new(),
                system_proxy: None,
                dns_servers: Vec::new(),
            });
        }
    }
    None
}

fn fetch_public_json(url: &str) -> Option<serde_json::Value> {
    let out = std::process::Command::new("curl")
        .args([
            "-fsS",
            "-L",
            "--max-time",
            "3",
            "--connect-timeout",
            "2",
            "-H",
            "Accept: application/json",
            "-A",
            "IngallFirewall/0.1",
            url,
        ])
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

fn json_scalar_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn normalize_asn(raw: &str) -> String {
    let t = raw.trim();
    if t.to_ascii_uppercase().starts_with("AS") {
        format!("AS{}", t[2..].trim())
    } else {
        format!("AS{}", t)
    }
}

fn extract_asn(text: &str) -> Option<String> {
    for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == '(' || c == ')') {
        let token = token.trim();
        let upper = token.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("AS") {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return Some(format!("AS{rest}"));
            }
        }
    }
    None
}

/// Parse the common fields exposed by public IP geolocation services
/// (ipwho.is, ipinfo.io, ipapi.co).
fn parse_egress_json(v: &serde_json::Value) -> Option<LocalLocation> {
    if v.get("success").and_then(|s| s.as_bool()) == Some(false) {
        return None;
    }
    let mut lat = v
        .get("latitude")
        .and_then(|x| x.as_f64())
        .or_else(|| v.get("lat").and_then(|x| x.as_f64()));
    let mut lon = v
        .get("longitude")
        .and_then(|x| x.as_f64())
        .or_else(|| v.get("lon").and_then(|x| x.as_f64()));
    if lat.is_none() || lon.is_none() {
        if let Some(loc) = v.get("loc").and_then(|x| x.as_str()) {
            if let Some((a, b)) = loc.split_once(',') {
                lat = a.trim().parse::<f64>().ok();
                lon = b.trim().parse::<f64>().ok();
            }
        }
    }
    let lat = lat?;
    let lon = lon?;
    if !(-90.0..=90.0).contains(&lat)
        || !(-180.0..=180.0).contains(&lon)
        || !lat.is_finite()
        || !lon.is_finite()
    {
        return None;
    }
    let egress_ip = v
        .get("ip")
        .and_then(|x| x.as_str())
        .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
        .map(|ip| ip.to_string());
    let city = v
        .get("city")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let region = v
        .get("region")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let country_code = v
        .get("country_code")
        .and_then(|x| x.as_str())
        .or_else(|| v.get("country").and_then(|x| x.as_str()))
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2);
    let timezone = v
        .get("timezone")
        .and_then(|t| t.get("id").and_then(|x| x.as_str()).or_else(|| t.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(system_timezone)
        .unwrap_or_else(|| "UTC".to_string());
    let connection = v.get("connection");
    let org = connection
        .and_then(|c| c.get("org"))
        .and_then(json_scalar_string)
        .or_else(|| v.get("org").and_then(json_scalar_string))
        .or_else(|| v.get("asn_org").and_then(json_scalar_string));
    let isp = connection
        .and_then(|c| c.get("isp"))
        .and_then(json_scalar_string)
        .or_else(|| v.get("isp").and_then(json_scalar_string))
        .or_else(|| org.clone());
    let asn = connection
        .and_then(|c| c.get("asn"))
        .and_then(json_scalar_string)
        .map(|s| normalize_asn(&s))
        .or_else(|| {
            v.get("asn")
                .and_then(json_scalar_string)
                .map(|s| normalize_asn(&s))
        })
        .or_else(|| org.as_deref().and_then(extract_asn));
    let hostname = v
        .get("hostname")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some(LocalLocation {
        lat,
        lon,
        country_code,
        timezone,
        city,
        egress_ip,
        source: Some("network".to_string()),
        region,
        asn,
        org,
        isp,
        hostname,
        system_timezone: None,
        system_country_code: None,
        default_route_interface: None,
        default_route_interface_v6: None,
        vpn_services: Vec::new(),
        system_proxy: None,
        dns_servers: Vec::new(),
    })
}

/* --------------------------------------------------------------------------
System network posture: default routes (VPN tunnel detection), system
proxy (HTTP/SOCKS/PAC), connected native VPN services, and DNS resolvers.
-------------------------------------------------------------------------- */
#[derive(Debug, Default)]
struct NetworkContext {
    default_route_v4: Option<String>,
    default_route_v6: Option<String>,
    vpn_services: Vec<String>,
    system_proxy: Option<String>,
    dns_servers: Vec<String>,
}

fn cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

fn parse_route_interface(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("interface:") {
            let iface = rest.trim();
            if !iface.is_empty() {
                return Some(iface.to_string());
            }
        }
    }
    None
}

fn parse_scutil_nc_connected(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("(Connected)") {
            continue;
        }
        let name = line
            .split('"')
            .nth(1)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| line.trim());
        let name = name.to_string();
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

fn parse_proxy_output(text: &str) -> Option<String> {
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some((key, value)) = line.split_once(" : ") {
            let value = value.trim().trim_end_matches('{').trim();
            map.insert(key.trim().to_string(), value.to_string());
        }
    }
    let enabled = |key: &str| map.get(key).map(|v| v == "1").unwrap_or(false);
    let mut parts = Vec::new();
    if enabled("HTTPEnable") || enabled("HTTPSEnable") {
        if let Some(host) = map.get("HTTPProxy") {
            let port = map.get("HTTPPort").cloned().unwrap_or_default();
            parts.push(format!("HTTP {}:{}", host, port));
        }
    }
    if enabled("SOCKSEnable") {
        if let Some(host) = map.get("SOCKSProxy") {
            let port = map.get("SOCKSPort").cloned().unwrap_or_default();
            parts.push(format!("SOCKS {}:{}", host, port));
        }
    }
    if enabled("ProxyAutoConfigEnable") {
        parts.push("Auto (PAC)".to_string());
    }
    if enabled("ProxyAutoDiscoveryEnable") {
        parts.push("Auto discovery".to_string());
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" + "))
    }
}

fn parse_dns_servers(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let candidate = if let Some(rest) = line.strip_prefix("nameserver[") {
            rest.split_once(':').map(|(_, v)| v.trim())
        } else {
            line.strip_prefix("nameserver ").map(|rest| rest.trim())
        };
        let Some(raw) = candidate else { continue };
        let Some(ip) = raw.split_whitespace().next() else {
            continue;
        };
        if ip.parse::<std::net::IpAddr>().is_ok() && !out.iter().any(|x| x == ip) {
            out.push(ip.to_string());
        }
    }
    out
}

fn system_network_context() -> NetworkContext {
    let default_route_v4 = cmd_stdout("/sbin/route", &["-n", "get", "default"])
        .or_else(|| cmd_stdout("route", &["-n", "get", "default"]))
        .and_then(|out| parse_route_interface(&out));
    let default_route_v6 = cmd_stdout("/sbin/route", &["-n", "get", "-inet6", "default"])
        .or_else(|| cmd_stdout("route", &["-n", "get", "-inet6", "default"]))
        .and_then(|out| parse_route_interface(&out));
    let vpn_services = cmd_stdout("/usr/sbin/scutil", &["--nc", "list"])
        .or_else(|| cmd_stdout("scutil", &["--nc", "list"]))
        .map(|out| parse_scutil_nc_connected(&out))
        .unwrap_or_default();
    let system_proxy = cmd_stdout("/usr/sbin/scutil", &["--proxy"])
        .or_else(|| cmd_stdout("scutil", &["--proxy"]))
        .and_then(|out| parse_proxy_output(&out));
    let dns_servers = cmd_stdout("/usr/sbin/scutil", &["--dns"])
        .or_else(|| cmd_stdout("scutil", &["--dns"]))
        .map(|out| parse_dns_servers(&out))
        .filter(|list| !list.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/resolv.conf")
                .ok()
                .map(|s| parse_dns_servers(&s))
                .filter(|list| !list.is_empty())
        })
        .unwrap_or_default();
    NetworkContext {
        default_route_v4,
        default_route_v6,
        vpn_services,
        system_proxy,
        dns_servers,
    }
}

fn network_local_location() -> Option<LocalLocation> {
    // Query providers in parallel and take the first successful answer, so an
    // offline or filtered network falls back to the system timezone quickly.
    let (tx, rx) = std::sync::mpsc::channel();
    for url in [
        "https://ipwho.is/",
        "https://ipinfo.io/json",
        "https://ipapi.co/json/",
    ] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            if let Some(v) = fetch_public_json(url) {
                if let Some(loc) = parse_egress_json(&v) {
                    let _ = tx.send(loc);
                }
            }
        });
    }
    drop(tx);
    rx.recv_timeout(std::time::Duration::from_millis(3800)).ok()
}

/// Collect current egress location plus local VPN/proxy/DNS route posture.
/// Blocking (runs curl and system commands); call from a blocking thread.
pub(crate) fn collect_local_location() -> Option<LocalLocation> {
    let offline = local_location();
    let ctx = system_network_context();
    let mut loc = network_local_location().or_else(|| offline.clone())?;
    loc.system_timezone = offline
        .as_ref()
        .map(|o| o.timezone.clone())
        .or_else(system_timezone);
    loc.system_country_code = offline.as_ref().and_then(|o| o.country_code.clone());
    loc.default_route_interface = ctx.default_route_v4;
    loc.default_route_interface_v6 = ctx.default_route_v6;
    loc.vpn_services = ctx.vpn_services;
    loc.system_proxy = ctx.system_proxy;
    loc.dns_servers = ctx.dns_servers;
    Some(loc)
}

/// Refreshable egress location and system network posture: tries the public IP
/// lookup first so VPN changes are reflected, falling back to the system time
/// zone when offline, and always adds VPN/proxy/DNS/route context.
#[tauri::command]
async fn get_local_location() -> Option<LocalLocation> {
    tauri::async_runtime::spawn_blocking(collect_local_location)
        .await
        .ok()
        .flatten()
}

/// Validate an IANA timezone name against the system zoneinfo database.
fn valid_timezone(tz: &str) -> bool {
    let t = tz.trim();
    if t.is_empty() || t.len() > 100 || t != tz {
        return false;
    }
    if t.contains("..") || t.starts_with('/') || t.contains('\\') {
        return false;
    }
    if !t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
    {
        return false;
    }
    Path::new("/usr/share/zoneinfo").join(t).is_file()
}

/// Change the macOS (or Linux) system timezone after explicit user action.
/// macOS asks for administrator approval through the native password prompt.
#[tauri::command]
async fn set_system_timezone(timezone: String) -> Result<String, String> {
    if !valid_timezone(&timezone) {
        return Err("Unknown or invalid timezone".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || apply_system_timezone(&timezone))
        .await
        .map_err(|e| e.to_string())?
}

fn apply_system_timezone(timezone: &str) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let shell = format!(
            "/usr/sbin/systemsetup -settimezone {}",
            shell_single_quote(timezone)
        );
        let apple = format!(
            "do shell script \"{}\" with administrator privileges",
            applescript_escape(&shell)
        );
        let out = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(&apple)
            .output()
            .map_err(|e| format!("failed to open the authorization prompt: {e}"))?;
        if out.status.success() {
            Ok(format!("System timezone set to {timezone}"))
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if err.contains("-128") || err.to_lowercase().contains("cancel") {
                Err("Authorization was cancelled.".to_string())
            } else {
                Err(format!("Could not change timezone: {err}"))
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("pkexec")
            .args(["timedatectl", "set-timezone", timezone])
            .output()
            .map_err(|e| format!("Could not run timedatectl: {e}"))?;
        if out.status.success() {
            Ok(format!("System timezone set to {timezone}"))
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(format!("Could not change timezone: {err}"))
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = timezone;
        Err("Changing the system timezone is not supported on this platform yet.".to_string())
    }
}

/* --------------------------------------------------------------------------
In-app privileged setup: installs the background daemon + boot LaunchDaemon
+ PF anchor via the standard macOS administrator prompt. Uses the helper
script and daemon binary bundled inside the app (Contents/Resources).
-------------------------------------------------------------------------- */
fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[tauri::command]
fn install_protection() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let contents = exe
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| "unexpected executable layout".to_string())?;

    // Preferred: hand off to the native macOS Installer UI using the bundled
    // protection package. The user approves it in the standard installer
    // dialog; the app never sees or handles the administrator password.
    let pkg = contents.join("Resources/Ingall Protection.pkg");
    if pkg.is_file() {
        let status = std::process::Command::new("/usr/bin/open")
            .arg("-a")
            .arg("Installer")
            .arg(&pkg)
            .status()
            .map_err(|e| format!("failed to open Installer: {e}"))?;
        if !status.success() {
            return Err("macOS Installer could not be opened".to_string());
        }
        return Ok("Installer opened".to_string());
    }

    // Development fallback (bundle has no helper pkg): run the bundled setup
    // helper through the OS authorization prompt.
    let script = contents.join("Resources/helper-setup.sh");
    let daemon = contents.join("Resources/bin/ingalld");
    if !script.is_file() {
        return Err(format!(
            "Bundled helper script missing ({})",
            script.display()
        ));
    }
    if !daemon.is_file() {
        return Err(format!("Bundled daemon missing ({})", daemon.display()));
    }
    let shell = format!(
        "mkdir -p /Library/Logs/Ingall; /bin/bash {} {} >> /Library/Logs/Ingall/setup.log 2>&1",
        shell_single_quote(&script.to_string_lossy()),
        shell_single_quote(&daemon.to_string_lossy()),
    );
    let apple = format!(
        "do shell script \"{}\" with administrator privileges",
        applescript_escape(&shell)
    );
    let out = std::process::Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&apple)
        .output()
        .map_err(|e| format!("failed to open the authorization prompt: {e}"))?;
    if out.status.success() {
        Ok("Background protection installed".to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if err.contains("-128") || err.to_lowercase().contains("cancel") {
            Err("Authorization was cancelled.".to_string())
        } else {
            Err(format!("Authorization failed: {err}"))
        }
    }
}

/// Reveal a file/app path in the system file manager (Finder / Explorer / xdg-open).
#[tauri::command]
fn reveal_path(path: String) -> Result<(), String> {
    if path.trim().is_empty() || !std::path::Path::new(&path).exists() {
        return Err(format!("Path not found: {path}"));
    }
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/open")
            .args(["-R", &path])
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err("Finder could not reveal the path".into())
        }
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(format!("/select,{path}"))
            .status()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let dir = std::path::Path::new(&path)
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from(&path));
        std::process::Command::new("xdg-open")
            .arg(dir)
            .status()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Last lines of the installer / daemon logs, for the in-app "Protection log"
/// viewer (so failures can be copied without opening /Library/Logs manually).
#[tauri::command]
fn read_protection_log() -> String {
    let mut paths: Vec<String> = vec![
        "/Library/Logs/Ingall/setup.log".into(),
        "/Library/Logs/Ingall/ingalld.err.log".into(),
        "/Library/Logs/Ingall/ingalld.out.log".into(),
    ];
    if let Ok(home) = std::env::var("HOME") {
        paths.push(format!("{home}/Library/Logs/Ingall/ingalld.err.log"));
        paths.push(format!("{home}/Library/Logs/Ingall/ingalld.out.log"));
    }
    let mut out = String::new();
    for p in paths {
        if let Ok(content) = std::fs::read_to_string(&p) {
            if content.trim().is_empty() {
                continue;
            }
            let lines: Vec<&str> = content.lines().collect();
            let start = lines.len().saturating_sub(60);
            out.push_str(&format!(
                "== {p} (last {} of {} lines) ==\n",
                lines.len() - start,
                lines.len()
            ));
            out.push_str(&lines[start..].join("\n"));
            out.push_str("\n\n");
        }
    }
    if out.is_empty() {
        out.push_str("No protection logs found in /Library/Logs/Ingall or ~/Library/Logs/Ingall.");
    }
    out
}

/* --------------------------------------------------------------------------
Per-IP GeoIP/ASN enrichment for the destination map.
-------------------------------------------------------------------------- */
fn geoip_resolver() -> &'static ingall_geoip::GeoIpResolver {
    static RESOLVER: OnceLock<ingall_geoip::GeoIpResolver> = OnceLock::new();
    RESOLVER.get_or_init(ingall_geoip::GeoIpResolver::default)
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct IpGeo {
    ip: String,
    country_code: Option<String>,
    country_name: Option<String>,
    asn: Option<u32>,
    as_org: Option<String>,
    source: String,
}

#[tauri::command]
fn lookup_ips(ips: Vec<String>) -> Vec<IpGeo> {
    let resolver = geoip_resolver();
    let mut out = Vec::new();
    for raw in ips {
        let Ok(ip) = raw.parse::<std::net::IpAddr>() else {
            continue;
        };
        let Some(res) = resolver.lookup(ip) else {
            continue;
        };
        out.push(IpGeo {
            ip: raw,
            country_code: Some(res.country_code),
            country_name: Some(res.country_name),
            asn: res.asn,
            as_org: res.as_org,
            source: res.source,
        });
    }
    out
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let show_item =
                MenuItem::with_id(app, "show", "Open Ingall Firewall", true, None::<&str>)?;
            let panic_on = MenuItem::with_id(
                app,
                "panic_on",
                "Engage Panic Killswitch",
                true,
                None::<&str>,
            )?;
            let panic_off = MenuItem::with_id(
                app,
                "panic_off",
                "Restore Normal Firewall",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(
                app,
                "quit",
                "Quit UI (Daemon Keeps Enforcing)",
                true,
                None::<&str>,
            )?;

            let menu = Menu::with_items(app, &[&show_item, &panic_on, &panic_off, &quit_item])?;

            TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Ingall Firewall")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "panic_on" => {
                        tauri::async_runtime::spawn(async {
                            let _ =
                                send_daemon_command(IpcCommand::SetPanic { enabled: true }).await;
                        });
                    }
                    "panic_off" => {
                        tauri::async_runtime::spawn(async {
                            let _ =
                                send_daemon_command(IpcCommand::SetPanic { enabled: false }).await;
                        });
                    }
                    "quit" => {
                        // S6: Exiting UI never stops ingalld enforcement
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            daemon_request,
            get_app_icon,
            get_local_location,
            lookup_ips,
            install_protection,
            read_protection_log,
            reveal_path,
            set_system_timezone,
            mcp::mcp_create_grant,
            mcp::mcp_remove_grant,
            mcp::mcp_extend_grant,
            mcp::mcp_suspend_grant,
            mcp::mcp_status,
            mcp::mcp_suspend_session
        ])
        .run(tauri::generate_context!())
        .expect("error while running Ingall desktop shell");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_outermost_app_bundle() {
        assert_eq!(
            resolve_app_bundle("/Applications/Antigravity IDE.app/Contents/MacOS/Electron"),
            "/Applications/Antigravity IDE.app"
        );
        assert_eq!(
            resolve_app_bundle(
                "/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Versions/1/Helpers/Brave Browser Helper.app/Contents/MacOS/Brave Browser Helper"
            ),
            "/Applications/Brave Browser.app"
        );
        assert_eq!(
            resolve_app_bundle("/Applications/Safari.app"),
            "/Applications/Safari.app"
        );
        assert_eq!(resolve_app_bundle("/usr/bin/curl"), "/usr/bin/curl");
        assert_eq!(resolve_app_bundle(""), "");
    }

    #[test]
    fn parses_zone_tab_coordinates() {
        let (lat, lon) = parse_tab_coords("+0627+00324").expect("Lagos");
        assert!((lat - 6.45).abs() < 1e-9);
        assert!((lon - 3.4).abs() < 1e-9);

        let (lat, lon) = parse_tab_coords("-3352-15113").expect("Sydney");
        assert!((lat + 33.866_666_666_666_664).abs() < 1e-6);
        assert!((lon + 151.216_666_666_666_66).abs() < 1e-6);

        assert!(parse_tab_coords("bad").is_none());
        assert!(parse_tab_coords("1234+00324").is_none());
    }

    #[test]
    fn extracts_png_chunk_from_icns_and_prefers_128px() {
        let png_512 = [0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3];
        let png_128 = [0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 9, 9];
        let mut icns: Vec<u8> = Vec::new();
        icns.extend_from_slice(b"icns");
        icns.extend_from_slice(&0u32.to_be_bytes());
        for (typ, data) in [(b"ic09", &png_512[..]), (b"ic07", &png_128[..])] {
            icns.extend_from_slice(typ);
            icns.extend_from_slice(&((8 + data.len()) as u32).to_be_bytes());
            icns.extend_from_slice(data);
        }
        let total = icns.len() as u32;
        icns[4..8].copy_from_slice(&total.to_be_bytes());

        assert_eq!(extract_png_from_icns(&icns), Some(&png_128[..]));
        assert!(extract_png_from_icns(b"not an icns file").is_none());
    }

    #[test]
    fn reads_system_app_bundle_icon_if_present() {
        let safari = Path::new("/Applications/Safari.app");
        if let Some(name) = read_bundle_icon_name(safari) {
            assert!(!name.is_empty());
        }
        if let Some(data) = render_icns_icon(safari) {
            assert!(data.starts_with("data:image/png;base64,"));
            let png = base64::engine::general_purpose::STANDARD
                .decode(data.trim_start_matches("data:image/png;base64,"))
                .expect("valid base64");
            assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        }
    }

    #[test]
    fn lookup_ips_resolves_builtin_ranges() {
        let res = lookup_ips(vec!["104.18.10.66".into(), "not-an-ip".into()]);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].ip, "104.18.10.66");
        assert_eq!(res[0].country_code.as_deref(), Some("US"));
        assert_eq!(res[0].asn, Some(13335));
        assert_eq!(res[0].as_org.as_deref(), Some("Cloudflare, Inc."));
    }

    #[test]
    fn parses_public_egress_location_payloads() {
        let ipwho = serde_json::json!({
            "ip": "203.0.113.42",
            "success": true,
            "city": "Amsterdam",
            "country_code": "NL",
            "latitude": 52.374,
            "longitude": 4.8897,
            "timezone": {"id": "Europe/Amsterdam"}
        });
        let loc = parse_egress_json(&ipwho).expect("ipwho payload");
        assert_eq!(loc.egress_ip.as_deref(), Some("203.0.113.42"));
        assert_eq!(loc.country_code.as_deref(), Some("NL"));
        assert_eq!(loc.city.as_deref(), Some("Amsterdam"));
        assert_eq!(loc.timezone, "Europe/Amsterdam");
        assert_eq!(loc.source.as_deref(), Some("network"));
        assert_eq!(loc.timezone, "Europe/Amsterdam");
        assert!((loc.lat - 52.374).abs() < 1e-9);

        let ipinfo = serde_json::json!({
            "ip": "198.51.100.7",
            "city": "Tokyo",
            "country": "JP",
            "loc": "35.6895,139.6917",
            "timezone": "Asia/Tokyo"
        });
        let loc = parse_egress_json(&ipinfo).expect("ipinfo payload");
        assert_eq!(loc.country_code.as_deref(), Some("JP"));
        assert!((loc.lon - 139.6917).abs() < 1e-9);

        let failed = serde_json::json!({"success": false, "message": "invalid query"});
        assert!(parse_egress_json(&failed).is_none());

        let ipwho_org = serde_json::json!({
            "ip": "203.0.113.42",
            "success": true,
            "city": "Amsterdam",
            "region": "North Holland",
            "country_code": "NL",
            "latitude": 52.374,
            "longitude": 4.8897,
            "timezone": {"id": "Europe/Amsterdam"},
            "connection": {"asn": 64500, "org": "Example VPN Hosting BV", "isp": "Example ISP"}
        });
        let loc = parse_egress_json(&ipwho_org).expect("ipwho connection metadata");
        assert_eq!(loc.asn.as_deref(), Some("AS64500"));
        assert_eq!(loc.org.as_deref(), Some("Example VPN Hosting BV"));
        assert_eq!(loc.isp.as_deref(), Some("Example ISP"));
        assert_eq!(loc.region.as_deref(), Some("North Holland"));

        let ipinfo_org = serde_json::json!({
            "ip": "198.51.100.7",
            "city": "Tokyo",
            "region": "Tokyo",
            "country": "JP",
            "loc": "35.6895,139.6917",
            "timezone": "Asia/Tokyo",
            "org": "AS13335 Cloudflare, Inc."
        });
        let loc = parse_egress_json(&ipinfo_org).expect("ipinfo org parsing");
        assert_eq!(loc.asn.as_deref(), Some("AS13335"));
        assert_eq!(loc.org.as_deref(), Some("AS13335 Cloudflare, Inc."));
    }

    #[test]
    fn rejects_unsafe_timezone_names() {
        assert!(!valid_timezone(""));
        assert!(!valid_timezone("../../etc/passwd"));
        assert!(!valid_timezone("/etc/localtime"));
        assert!(!valid_timezone("America/Toronto; rm -rf /"));
        assert!(!valid_timezone("America Toronto"));
    }

    #[test]
    fn parses_system_network_posture_helpers() {
        let route = "   route to: default\n     gateway: 192.168.1.1\n  interface: utun4\n";
        assert_eq!(parse_route_interface(route).as_deref(), Some("utun4"));

        let nc = "* (Connected)     ABC (com.example.vpn) \"Work VPN\" [VPN:...]\n  (Disconnected)  DEF\n";
        assert_eq!(parse_scutil_nc_connected(nc), vec!["Work VPN".to_string()]);

        let proxy = "<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : 127.0.0.1\n  HTTPPort : 8080\n  SOCKSEnable : 1\n  SOCKSProxy : 127.0.0.1\n  SOCKSPort : 7890\n}\n";
        assert_eq!(
            parse_proxy_output(proxy).as_deref(),
            Some("HTTP 127.0.0.1:8080 + SOCKS 127.0.0.1:7890")
        );

        let dns = "DNS configuration\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : 1.1.1.1\n  nameserver[2] : 192.168.1.1\n";
        assert_eq!(
            parse_dns_servers(dns),
            vec!["192.168.1.1".to_string(), "1.1.1.1".to_string()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn socket_candidates_include_default_and_systemd_paths() {
        let c = daemon_socket_candidates();
        assert!(c.contains(&"/tmp/ingalld.sock".to_string()));
        assert!(c.contains(&"/run/ingall/ingalld.sock".to_string()));
    }

    #[test]
    fn quotes_paths_for_the_authorization_prompt() {
        assert_eq!(
            shell_single_quote("/Applications/Ingall Firewall.app/x"),
            "'/Applications/Ingall Firewall.app/x'"
        );
        assert_eq!(shell_single_quote("it's"), "'it'\\''s'");
        assert_eq!(applescript_escape("a \"b\" c"), "a \\\"b\\\" c");
    }

    #[test]
    fn local_location_returns_valid_coordinates() {
        if let Some(loc) = local_location() {
            assert!(loc.lat >= -90.0 && loc.lat <= 90.0, "lat {}", loc.lat);
            assert!(loc.lon >= -180.0 && loc.lon <= 180.0, "lon {}", loc.lon);
            assert!(!loc.timezone.is_empty());
        }
    }
}
