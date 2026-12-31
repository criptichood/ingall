use crate::{ApplyPolicyReport, FirewallBackend, OsNetError};
use ingall_core::{
    BackendCapabilities, CompiledPolicy, DaemonSettings, FlowContext, ListeningPort,
    NativeFirewallStatus, PolicyDecision, Protocol, Rule, RuleAction, RuleScope,
};
#[cfg(target_os = "windows")]
use ingall_core::{NativeFirewallMode, NativeFirewallRule};
use ingall_geoip::GeoIpResolver;
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::{Mutex, RwLock};

const RULES_GROUP: &str = "Ingall Rules";
const APPS_GROUP: &str = "Ingall Apps";
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const PROBE_GROUP: &str = "Ingall Probe";

/// Windows backend: Windows Defender Firewall (WFP under the hood) programmed
/// through `netsh advfirewall`.
///
/// * Rule-based blocks (panic, port/protocol, IP/CIDR, country, default-block)
///   become firewall rules in the `Ingall Rules` group (rebuilt on every apply).
/// * Per-application isolation becomes per-executable outbound + inbound block
///   rules in the `Ingall Apps` group: when the monitor sees a blocked flow it
///   calls `enforce_process`, which resolves the PID's executable path and adds
///   `program=<exe>` block rules — the TinyWall/WFP `ALE_APP_ID` model, using
///   the OS firewall rather than a custom driver.
///
/// Requires elevation (the daemon runs as the `IngallFirewallService` service
/// under LocalSystem). The planned in-process WFP Stage A sublayer can replace
/// the netsh driver later; capabilities are reported honestly either way.
pub struct WindowsBackend {
    policy: RwLock<CompiledPolicy>,
    active_flows: RwLock<HashMap<String, FlowContext>>,
    active: bool,
    applied_apps: Mutex<HashSet<String>>,
}

impl Default for WindowsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsBackend {
    pub fn new() -> Self {
        let initial = CompiledPolicy::compile(DaemonSettings::default(), &[], vec![])
            .expect("default policy must compile");
        Self {
            policy: RwLock::new(initial),
            active_flows: RwLock::new(HashMap::new()),
            active: detect_firewall_driver(),
            applied_apps: Mutex::new(HashSet::new()),
        }
    }

    fn netsh(args: &[&str]) -> Result<(), String> {
        let out = Command::new("netsh")
            .arg("advfirewall")
            .args(args)
            .output()
            .map_err(|e| format!("failed to run netsh: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "netsh {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    fn delete_group(group: &str) {
        let _ = Self::netsh(&[
            "firewall",
            "delete",
            "rule",
            "name=all",
            &format!("group={group}"),
        ]);
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    fn add_rule(group: &str, name: &str, dir: &str, extra: &[String]) -> Result<(), String> {
        let mut args: Vec<String> = vec![
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name={name}"),
            format!("dir={dir}"),
            "action=block".into(),
            "enable=yes".into(),
            "profile=any".into(),
            format!("group={group}"),
        ];
        args.extend(extra.iter().cloned());
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        Self::netsh(&refs)
    }
}

fn detect_firewall_driver() -> bool {
    #[cfg(target_os = "windows")]
    {
        // Probe: adding a disabled rule proves we are elevated and netsh works.
        let add = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Ingall Probe",
                "dir=out",
                "action=block",
                "program=C:\\Windows\\System32\\__ingall_probe__.exe",
                "enable=no",
                &format!("group={PROBE_GROUP}"),
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=all",
                &format!("group={PROBE_GROUP}"),
            ])
            .output();
        add
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

fn proto_arg(proto: Option<Protocol>) -> &'static str {
    match proto {
        Some(Protocol::Tcp) => "protocol=TCP",
        Some(Protocol::Udp) => "protocol=UDP",
        _ => "protocol=any",
    }
}

/// Compile the policy into `netsh advfirewall firewall add rule` argument sets.
/// Returned `Vec<Vec<String>>` holds the arguments after `firewall add rule`.
pub fn render_windows_firewall_rules(
    settings: &DaemonSettings,
    rules: &[Rule],
    geo: &GeoIpResolver,
) -> (Vec<Vec<String>>, Vec<String>) {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    let mut seq = 0usize;
    let mut push = |dir: &str, extra: Vec<String>, out: &mut Vec<Vec<String>>| {
        seq += 1;
        let mut v = vec![
            format!("name=Ingall {seq:04}"),
            format!("dir={dir}"),
            "action=block".into(),
            "enable=yes".into(),
            "profile=any".into(),
            format!("group={RULES_GROUP}"),
        ];
        v.extend(extra);
        out.push(v);
    };

    if settings.panic_mode {
        // Note: Windows Firewall block rules override allow rules, so DHCP/NDP
        // exemptions cannot be expressed here; document the difference.
        unsupported.push(
            "panic killswitch on Windows blocks all programs in/out; loopback is not filtered by Windows Firewall, DHCP/NDP exemptions are not expressible".into(),
        );
        push("out", vec!["protocol=any".into()], &mut out);
        push("in", vec!["protocol=any".into()], &mut out);
        return (out, unsupported);
    }

    for rule in rules {
        if !rule.enabled || rule.action != RuleAction::Block {
            continue;
        }
        let m = &rule.match_criteria;
        let proto = proto_arg(m.protocol).to_string();
        let dirs: Vec<&str> = match rule.direction {
            ingall_core::Direction::Outbound => vec!["out"],
            ingall_core::Direction::Inbound => vec!["in"],
            ingall_core::Direction::Both => vec!["out", "in"],
        };
        match rule.scope {
            RuleScope::Global => {
                for d in dirs {
                    push(d, vec![proto.clone()], &mut out);
                }
            }
            RuleScope::ListeningPort => {
                let Some(port) = m.port else {
                    unsupported.push(format!("rule '{}': listening_port without port", rule.name));
                    continue;
                };
                push(
                    "in",
                    vec![proto.clone(), format!("localport={port}")],
                    &mut out,
                );
            }
            RuleScope::Port => {
                let Some(port) = m.port else {
                    unsupported.push(format!("rule '{}': port rule without port", rule.name));
                    continue;
                };
                for d in dirs {
                    let port_arg = if d == "out" {
                        format!("remoteport={port}")
                    } else {
                        format!("localport={port}")
                    };
                    push(d, vec![proto.clone(), port_arg], &mut out);
                }
            }
            RuleScope::Ip => {
                let Some(ip) = m.ip.as_deref() else {
                    unsupported.push(format!("rule '{}': ip rule without ip", rule.name));
                    continue;
                };
                for d in dirs {
                    push(d, vec![proto.clone(), format!("remoteip={ip}")], &mut out);
                }
            }
            RuleScope::Cidr => {
                let Some(cidr) = m.cidr.as_deref() else {
                    unsupported.push(format!("rule '{}': cidr rule without cidr", rule.name));
                    continue;
                };
                for d in dirs {
                    push(d, vec![proto.clone(), format!("remoteip={cidr}")], &mut out);
                }
            }
            RuleScope::Country => {
                let Some(code) = m.country.as_deref() else {
                    unsupported.push(format!(
                        "rule '{}': country rule without country",
                        rule.name
                    ));
                    continue;
                };
                let nets = geo.cidrs_for_country(code);
                if nets.is_empty() {
                    unsupported.push(format!(
                        "rule '{}': no builtin CIDR table for country {}",
                        rule.name,
                        code.to_uppercase()
                    ));
                    continue;
                }
                for d in dirs {
                    for net in &nets {
                        push(d, vec![proto.clone(), format!("remoteip={net}")], &mut out);
                    }
                }
            }
            RuleScope::App | RuleScope::Bundle => {
                // Dynamic per-executable rules added by enforce_process().
            }
            RuleScope::Domain => {
                unsupported.push(format!(
                    "rule '{}': domain rules are matched per observed connection, not in Windows Firewall",
                    rule.name
                ));
            }
        }
    }
    if settings.default_policy == RuleAction::Block {
        push("out", vec!["protocol=any".into()], &mut out);
    }
    (out, unsupported)
}

/// Resolve a PID to its executable path (used for per-app firewall rules).
#[cfg(target_os = "windows")]
fn resolve_exe_path(pid: u32) -> Option<String> {
    let script = format!("(Get-Process -Id {pid} -ErrorAction SilentlyContinue).Path");
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() || !path.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    Some(path)
}

impl Drop for WindowsBackend {
    fn drop(&mut self) {
        if self.active {
            Self::delete_group(RULES_GROUP);
            Self::delete_group(APPS_GROUP);
        }
    }
}

impl FirewallBackend for WindowsBackend {
    fn capabilities(&self) -> BackendCapabilities {
        let on_windows = cfg!(target_os = "windows");
        let live = self.active;
        BackendCapabilities {
            backend_name: if live {
                "windows-firewall".to_string()
            } else if on_windows {
                "windows-observe".to_string()
            } else {
                "windows-stub".to_string()
            },
            os: "windows".to_string(),
            live_packet_enforcement: live,
            tcp_v4: live,
            tcp_v6: live,
            udp_v4: live,
            udp_v6: live,
            direction_outbound: live,
            direction_inbound: live,
            // Windows Firewall rules block new and existing connections for the
            // program, but the daemon cannot revoke sockets it already tracks.
            existing_flow_revoke: false,
            byte_accounting: false,
            process_attribution: on_windows,
            native_firewall_observe: on_windows,
            native_firewall_coexist: on_windows,
            listening_ports_observe: on_windows,
        }
    }

    fn apply_policy(&self, policy: &CompiledPolicy) -> Result<ApplyPolicyReport, OsNetError> {
        {
            let mut guard = self
                .policy
                .write()
                .map_err(|_| OsNetError::BackendFailure("policy lock poisoned".into()))?;
            *guard = policy.clone();
        }
        let mut applied = 0usize;
        if self.active {
            let geo = GeoIpResolver::default();
            let (rule_sets, unsupported) =
                render_windows_firewall_rules(&policy.settings, &policy.rules, &geo);
            for note in &unsupported {
                tracing::info!(target: "ingall::wfp", "{note}");
            }
            Self::delete_group(RULES_GROUP);
            for args in &rule_sets {
                let mut full: Vec<String> = vec!["firewall".into(), "add".into(), "rule".into()];
                full.extend(args.iter().cloned());
                let refs: Vec<&str> = full.iter().map(|s| s.as_str()).collect();
                Self::netsh(&refs).map_err(OsNetError::BackendFailure)?;
                applied += 1;
            }
            // Per-app rules are re-learned by the monitor within one tick.
            Self::delete_group(APPS_GROUP);
            if let Ok(mut set) = self.applied_apps.lock() {
                set.clear();
            }
            tracing::info!(target: "ingall::wfp", rules = applied, "Windows Firewall rules applied");
        }
        let mut active = self
            .active_flows
            .write()
            .map_err(|_| OsNetError::BackendFailure("flows lock poisoned".into()))?;
        let before = active.len();
        active.retain(|_, flow| policy.evaluate(flow).action != RuleAction::Block);
        Ok(ApplyPolicyReport {
            applied_rules: if applied > 0 {
                applied
            } else {
                policy.rules.len()
            },
            revoked_active_flows: before - active.len(),
        })
    }

    fn evaluate_flow(&self, flow: &FlowContext) -> Result<PolicyDecision, OsNetError> {
        let guard = self
            .policy
            .read()
            .map_err(|_| OsNetError::BackendFailure("policy lock poisoned".into()))?;
        Ok(guard.evaluate(flow))
    }

    fn register_active_flow(&self, flow: FlowContext) -> Result<(), OsNetError> {
        let mut active = self
            .active_flows
            .write()
            .map_err(|_| OsNetError::BackendFailure("flows lock poisoned".into()))?;
        active.insert(flow.flow_id.clone(), flow);
        Ok(())
    }

    fn active_flow_ids(&self) -> Result<Vec<String>, OsNetError> {
        let active = self
            .active_flows
            .read()
            .map_err(|_| OsNetError::BackendFailure("flows lock poisoned".into()))?;
        Ok(active.keys().cloned().collect())
    }

    fn enforcement_active(&self) -> bool {
        self.active
    }

    fn enforce_process(&self, app_key: &str, pid: u32) -> Result<bool, OsNetError> {
        if !self.active || pid == 0 {
            return Ok(false);
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (app_key, pid);
            Ok(false)
        }
        #[cfg(target_os = "windows")]
        {
            let Some(exe) = resolve_exe_path(pid) else {
                return Ok(false);
            };
            let key = format!("{app_key}|{}", exe.to_ascii_lowercase());
            if let Ok(set) = self.applied_apps.lock() {
                if set.contains(&key) {
                    return Ok(false);
                }
            }
            let slug: String = app_key
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                .collect();
            for dir in ["out", "in"] {
                Self::add_rule(
                    APPS_GROUP,
                    &format!("Ingall App {slug} {dir}"),
                    dir,
                    &[format!("program={exe}"), "protocol=any".into()],
                )
                .map_err(OsNetError::BackendFailure)?;
            }
            if let Ok(mut set) = self.applied_apps.lock() {
                set.insert(key);
            }
            Ok(true)
        }
    }

    fn enforcement_summary(&self) -> Option<String> {
        if self.active {
            Some(format!(
                "enforcement=windows-firewall groups='{RULES_GROUP}','{APPS_GROUP}'"
            ))
        } else {
            Some(
                "enforcement=observe-only reason=elevated netsh/Windows Firewall unavailable"
                    .into(),
            )
        }
    }

    fn observe_native_firewall(&self) -> Result<NativeFirewallStatus, OsNetError> {
        #[cfg(not(target_os = "windows"))]
        {
            Err(OsNetError::Unsupported(
                "WindowsBackend native firewall observation requires Windows".into(),
            ))
        }

        #[cfg(target_os = "windows")]
        {
            let mut rules = Vec::new();
            let mut notes = vec![
                "Ingall programs Windows Firewall rules in the `Ingall Rules` / `Ingall Apps` groups only; Defender Firewall profiles are never modified.".into(),
            ];
            if !self.active {
                notes.push(
                    "Observe-only: daemon is not elevated or netsh is unavailable; no firewall rules are applied."
                        .into(),
                );
            }
            if let Ok(out) = Command::new("netsh")
                .args(["advfirewall", "show", "allprofiles", "state"])
                .output()
            {
                let s = String::from_utf8_lossy(&out.stdout);
                rules.push(NativeFirewallRule {
                    source: "windows-defender-firewall".into(),
                    owner: "microsoft".into(),
                    target: "allprofiles".into(),
                    action: if s.contains("ON") {
                        "enabled"
                    } else {
                        "disabled"
                    }
                    .into(),
                    enabled: s.contains("ON"),
                    ingall_owned: false,
                });
            }
            if let Ok(out) = Command::new("netsh")
                .args([
                    "advfirewall",
                    "firewall",
                    "show",
                    "rule",
                    &format!("group={RULES_GROUP}"),
                ])
                .output()
            {
                if out.status.success() && !out.stdout.is_empty() {
                    rules.push(NativeFirewallRule {
                        source: "windows-firewall".into(),
                        owner: "ingall".into(),
                        target: format!("group {RULES_GROUP}"),
                        action: "managed rules".into(),
                        enabled: true,
                        ingall_owned: true,
                    });
                }
            }
            Ok(NativeFirewallStatus {
                mode: NativeFirewallMode::Coexist,
                alf_enabled: None,
                pf_accessible: false,
                extension_activated: self.active,
                rules,
                notes,
            })
        }
    }

    fn list_listening_ports(&self) -> Result<Vec<ListeningPort>, OsNetError> {
        #[cfg(not(target_os = "windows"))]
        {
            Err(OsNetError::Unsupported(
                "WindowsBackend listening port scan requires Windows".into(),
            ))
        }

        #[cfg(target_os = "windows")]
        {
            let mut ports = Vec::new();
            if let Ok(out) = Command::new("netstat").args(["-ano", "-p", "TCP"]).output() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 5 && cols[3] == "LISTENING" {
                        if let Some((addr, port_s)) = cols[1].rsplit_once(':') {
                            if let Ok(port) = port_s.parse::<u16>() {
                                let bind_addr = addr.trim_matches(&['[', ']'][..]).to_string();
                                let exposed = bind_addr == "0.0.0.0"
                                    || bind_addr == "::"
                                    || (!bind_addr.starts_with("127.") && bind_addr != "::1");
                                ports.push(ListeningPort {
                                    protocol: Protocol::Tcp,
                                    bind_addr,
                                    port,
                                    pid: cols[4].parse().unwrap_or(0),
                                    process_name: format!("pid-{}", cols[4]),
                                    exposed,
                                });
                            }
                        }
                    }
                }
            }
            Ok(ports)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ingall_core::{Direction, RuleMatch, RuleSource};

    fn rule(name: &str, scope: RuleScope, direction: Direction, m: RuleMatch) -> Rule {
        Rule {
            id: format!("rule-{name}"),
            name: name.into(),
            enabled: true,
            priority: 10,
            scope,
            action: RuleAction::Block,
            direction,
            match_criteria: m,
            source: RuleSource::User,
            created_ts: 0,
            updated_ts: 0,
        }
    }

    #[test]
    fn renders_netsh_rules_for_ports_ips_and_default_block() {
        let settings = DaemonSettings {
            default_policy: RuleAction::Block,
            ..Default::default()
        };
        let rules = vec![
            rule(
                "block-443-tcp",
                RuleScope::Port,
                Direction::Outbound,
                RuleMatch {
                    port: Some(443),
                    protocol: Some(Protocol::Tcp),
                    ..Default::default()
                },
            ),
            rule(
                "local-5173",
                RuleScope::ListeningPort,
                Direction::Inbound,
                RuleMatch {
                    port: Some(5173),
                    localhost_only: true,
                    ..Default::default()
                },
            ),
            rule(
                "block-cidr",
                RuleScope::Cidr,
                Direction::Outbound,
                RuleMatch {
                    cidr: Some("185.220.100.0/22".into()),
                    ..Default::default()
                },
            ),
        ];
        let (sets, unsupported) =
            render_windows_firewall_rules(&settings, &rules, &GeoIpResolver::default());
        assert!(unsupported.is_empty(), "{unsupported:?}");
        let flat: Vec<String> = sets.iter().flat_map(|v| v.iter().cloned()).collect();
        assert!(flat.iter().any(|s| s == "protocol=TCP"));
        assert!(flat.iter().any(|s| s == "remoteport=443"));
        assert!(flat.iter().any(|s| s == "localport=5173"));
        assert!(flat.iter().any(|s| s == "remoteip=185.220.100.0/22"));
        assert!(flat.iter().any(|s| s == &format!("group={RULES_GROUP}")));
        // default block: unconditional outbound block
        assert!(sets.iter().any(|v| v.contains(&"dir=out".to_string())
            && !v.iter().any(|x| x.starts_with("remoteport="))
            && v.contains(&"protocol=any".to_string())));
    }

    #[test]
    fn renders_panic_rules() {
        let settings = DaemonSettings {
            panic_mode: true,
            ..Default::default()
        };
        let (sets, unsupported) =
            render_windows_firewall_rules(&settings, &[], &GeoIpResolver::default());
        assert_eq!(sets.len(), 2);
        assert!(sets[0].contains(&"dir=out".to_string()));
        assert!(sets[1].contains(&"dir=in".to_string()));
        assert_eq!(unsupported.len(), 1);
    }

    #[test]
    fn reports_observe_only_on_non_windows_hosts() {
        #[cfg(not(target_os = "windows"))]
        {
            let b = WindowsBackend::new();
            let caps = b.capabilities();
            assert!(!caps.live_packet_enforcement);
            assert_eq!(caps.backend_name, "windows-stub");
            assert!(matches!(
                b.observe_native_firewall(),
                Err(OsNetError::Unsupported(_))
            ));
        }
    }
}
