//! Real process → application identity resolution (macOS).
//!
//! `lsof` truncates process names to 9 characters and lists helper processes
//! (e.g. "Brave Browser Helper") as separate programs. This module resolves a
//! PID to its real executable (`proc_pidpath`), maps it to the outermost
//! `.app` bundle, and reads `CFBundleIdentifier` / display name from the
//! bundle's `Info.plist` so every helper of an app shares one identity.

use ingall_core::AppIdentity;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

/// Outermost `.app` bundle containing `path`, if the path is inside one.
pub fn bundle_root(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let mut prefix = PathBuf::new();
    for comp in Path::new(path).components() {
        prefix.push(comp.as_os_str());
        if let std::path::Component::Normal(name) = comp {
            if name
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".app")
            {
                return Some(prefix.to_string_lossy().into_owned());
            }
        }
    }
    None
}

pub fn slug(input: &str) -> String {
    let mut s = String::new();
    let mut last_dash = false;
    for c in input.trim().to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c);
            last_dash = false;
        } else if !last_dash {
            s.push('-');
            last_dash = true;
        }
    }
    let trimmed = s.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "unknown".into()
    } else {
        trimmed
    }
}

fn bundle_stem(bundle_path: &str) -> String {
    Path::new(bundle_path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| bundle_path.to_string())
}

#[derive(Debug, Clone, Default)]
struct BundleInfo {
    bundle_id: Option<String>,
    name: Option<String>,
}

fn info_cache() -> &'static Mutex<HashMap<String, BundleInfo>> {
    static CACHE: OnceLock<Mutex<HashMap<String, BundleInfo>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Read the bundle's Info.plist once (cached per bundle path).
fn bundle_info(bundle_path: &str) -> BundleInfo {
    if let Ok(cache) = info_cache().lock() {
        if let Some(info) = cache.get(bundle_path) {
            return info.clone();
        }
    }
    let plist = Path::new(bundle_path).join("Contents/Info.plist");
    let mut info = BundleInfo::default();
    if let Ok(out) = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(&plist)
        .output()
    {
        if out.status.success() {
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_slice::<serde_json::Value>(&out.stdout)
            {
                let get = |key: &str| {
                    map.get(key)
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                };
                info.bundle_id = get("CFBundleIdentifier");
                info.name = get("CFBundleDisplayName").or_else(|| get("CFBundleName"));
            }
        }
    }
    if let Ok(mut cache) = info_cache().lock() {
        cache.insert(bundle_path.to_string(), info.clone());
    }
    info
}

/// Identity for a command name without a live PID (e.g. a usage row whose
/// process already exited between samples).
pub fn cli_identity(command: &str, now_s: i64) -> AppIdentity {
    let trimmed = command.trim();
    let name = if trimmed.is_empty() {
        "unknown"
    } else {
        trimmed
    };
    AppIdentity {
        app_id: format!("app-{}", slug(name)),
        display_name: name.to_string(),
        canonical_path: format!("/proc/{name}"),
        bundle_id: None,
        code_requirement: None,
        signer: None,
        package_id: None,
        binary_hash: None,
        isolated: false,
        signature_mismatch: false,
        last_seen_ts: now_s,
    }
}

/// Build the canonical `AppIdentity` for a running process.
pub fn resolve_process(pid: u32, fallback_command: &str, now_s: i64) -> AppIdentity {
    let exec = crate::peer::resolve_executable_path(pid)
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| format!("/proc/{fallback_command}"));

    if let Some(bundle) = bundle_root(&exec) {
        let info = bundle_info(&bundle);
        let display_name = info.name.unwrap_or_else(|| bundle_stem(&bundle));
        let app_id = info
            .bundle_id
            .clone()
            .unwrap_or_else(|| format!("app-{}", slug(&display_name)));
        return AppIdentity {
            app_id,
            display_name,
            canonical_path: bundle,
            bundle_id: info.bundle_id,
            code_requirement: None,
            signer: None,
            package_id: None,
            binary_hash: None,
            isolated: false,
            signature_mismatch: false,
            last_seen_ts: now_s,
        };
    }

    // Command-line / loose executable (no .app bundle): identify by binary.
    identity_from_path(&exec, fallback_command, now_s)
}

/// Build an identity for a loose executable path (CLI binary, or a Windows
/// `.exe`). `canonical_path` is the executable so per-exe firewall rules
/// (Windows `program=` / Linux cgroup attribution) can target it directly.
pub fn identity_from_path(exec: &str, fallback_name: &str, now_s: i64) -> AppIdentity {
    if let Some(bundle) = bundle_root(exec) {
        let info = bundle_info(&bundle);
        let display_name = info.name.unwrap_or_else(|| bundle_stem(&bundle));
        let app_id = info
            .bundle_id
            .clone()
            .unwrap_or_else(|| format!("app-{}", slug(&display_name)));
        return AppIdentity {
            app_id,
            display_name,
            canonical_path: bundle,
            bundle_id: info.bundle_id,
            code_requirement: None,
            signer: None,
            package_id: None,
            binary_hash: None,
            isolated: false,
            signature_mismatch: false,
            last_seen_ts: now_s,
        };
    }
    let file_name = Path::new(exec)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty());
    let raw = file_name.unwrap_or_else(|| {
        let c = fallback_name.trim();
        if c.is_empty() {
            "unknown".into()
        } else {
            c.to_string()
        }
    });
    // Windows executables end in .exe: display without the extension.
    let display = raw
        .strip_suffix(".exe")
        .or_else(|| raw.strip_suffix(".EXE"))
        .unwrap_or(&raw)
        .to_string();
    AppIdentity {
        app_id: format!("app-{}", slug(&display)),
        display_name: display,
        canonical_path: exec.to_string(),
        bundle_id: None,
        code_requirement: None,
        signer: None,
        package_id: None,
        binary_hash: None,
        isolated: false,
        signature_mismatch: false,
        last_seen_ts: now_s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_root_finds_outermost_app_for_helpers() {
        assert_eq!(
            bundle_root("/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Versions/1/Helpers/Brave Browser Helper.app/Contents/MacOS/Brave Browser Helper"),
            Some("/Applications/Brave Browser.app".to_string())
        );
        assert_eq!(
            bundle_root("/Applications/Safari.app/Contents/MacOS/Safari"),
            Some("/Applications/Safari.app".to_string())
        );
        assert_eq!(bundle_root("/usr/bin/curl"), None);
        assert_eq!(bundle_root(""), None);
    }

    #[test]
    fn slug_normalizes_names() {
        assert_eq!(slug("Brave Browser"), "brave-browser");
        assert_eq!(slug("node (dev server)"), "node-dev-server");
        assert_eq!(slug("  "), "unknown");
    }

    #[test]
    fn resolves_own_process_to_a_binary_identity() {
        let id = resolve_process(std::process::id(), "test", 1);
        assert!(!id.app_id.is_empty());
        assert!(!id.display_name.is_empty());
        assert!(id.canonical_path.starts_with('/'));
    }

    #[test]
    fn resolves_a_real_system_app_when_present() {
        let safari = "/Applications/Safari.app/Contents/MacOS/Safari";
        if !Path::new(safari).exists() {
            return;
        }
        // Use a fake pid (0) with fallback resolution: bundle info still parses.
        let info = bundle_info("/Applications/Safari.app");
        assert_eq!(info.bundle_id.as_deref(), Some("com.apple.Safari"));
        assert_eq!(info.name.as_deref(), Some("Safari"));
    }
}
