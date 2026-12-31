use crate::pf::PfEnforcer;
use crate::{ApplyPolicyReport, FirewallBackend, OsNetError};
use ingall_core::{
    BackendCapabilities, CompiledPolicy, DaemonSettings, FlowContext, ListeningPort,
    NativeFirewallMode, NativeFirewallRule, NativeFirewallStatus, PolicyDecision, Protocol,
    RuleAction,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::process::Command;
use std::sync::RwLock;

/// macOS backend.
///
/// Enforcement engines, in order of preference:
/// 1. Signed `NEFilterDataProvider` System Extension (exact per-process filtering).
/// 2. PF anchor engine (`com.ingall.firewall`) driven by the root `ingalld`
///    LaunchDaemon: real kernel blocking for panic mode, IP/CIDR/country,
///    port/protocol rules and per-destination blocks learned for isolated apps.
/// 3. Observe-only bridge (unprivileged dev runs) — reports `live_packet_enforcement: false`
///    and never pretends a block was enforced.
pub struct MacOsBackend {
    policy: RwLock<CompiledPolicy>,
    active_flows: RwLock<HashMap<String, FlowContext>>,
    extension_activated: bool,
    pf: PfEnforcer,
}

impl Default for MacOsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsBackend {
    pub fn new() -> Self {
        let initial = CompiledPolicy::compile(DaemonSettings::default(), &[], vec![])
            .expect("default policy must compile");
        let extension_activated = detect_ingall_system_extension();
        let pf = PfEnforcer::probe();
        Self {
            policy: RwLock::new(initial),
            active_flows: RwLock::new(HashMap::new()),
            extension_activated,
            pf,
        }
    }

    fn pf_enforcing(&self) -> bool {
        self.pf.is_active() && self.pf.is_healthy() && !self.extension_activated
    }
}

fn detect_ingall_system_extension() -> bool {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("/usr/bin/systemextensionsctl")
            .arg("list")
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return text.contains("com.ingall.firewall.netext")
                && text.contains("[activated enabled]");
        }
    }
    false
}

/// True when a listening socket is reachable from other machines: wildcard
/// binds (`*`, `0.0.0.0`, `::`) or a globally routable address. Loopback,
/// link-local (fe80::/10, 169.254/16) and multicast are local-only.
fn bind_exposed(addr: &str) -> bool {
    let a = addr.trim_matches(|c| c == '[' || c == ']');
    if a == "*" || a == "0.0.0.0" || a == "::" {
        return true;
    }
    match a.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            !(v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_multicast())
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}

impl FirewallBackend for MacOsBackend {
    fn capabilities(&self) -> BackendCapabilities {
        let ne = self.extension_activated;
        let pf = self.pf_enforcing();
        let live = ne || pf;
        BackendCapabilities {
            backend_name: if ne {
                "macos-ne".to_string()
            } else if pf {
                "macos-pf".to_string()
            } else if self.pf.is_active() {
                // Root PF engine present but the last ruleset apply failed.
                "macos-pf-error".to_string()
            } else {
                "macos-ne-bridge".to_string()
            },
            os: "macos".to_string(),
            live_packet_enforcement: live,
            // PF ruleset covers IPv4 + IPv6 and TCP + UDP; the NE advertises the same.
            tcp_v4: live,
            tcp_v6: live,
            udp_v4: live,
            udp_v6: live,
            direction_outbound: live,
            direction_inbound: live,
            existing_flow_revoke: live,
            byte_accounting: ne,
            process_attribution: true,
            native_firewall_observe: true,
            native_firewall_coexist: true,
            listening_ports_observe: true,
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

        let mut pf_rules = 0usize;
        if self.pf.is_active() && !self.extension_activated {
            let report = self.pf.apply(policy)?;
            pf_rules = report.rule_count;
            for note in &report.unsupported {
                tracing::info!(target: "ingall::pf", "{note}");
            }
            tracing::info!(
                target: "ingall::pf",
                rules = report.rule_count,
                isolated_ips = report.isolated_ips,
                "PF anchor com.ingall.firewall applied"
            );
        }

        let mut active = self
            .active_flows
            .write()
            .map_err(|_| OsNetError::BackendFailure("flows lock poisoned".into()))?;
        let before = active.len();
        active.retain(|_, flow| policy.evaluate(flow).action != RuleAction::Block);
        let revoked = before - active.len();

        Ok(ApplyPolicyReport {
            applied_rules: if pf_rules > 0 {
                pf_rules
            } else {
                policy.rules.len()
            },
            revoked_active_flows: revoked,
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

    fn observe_native_firewall(&self) -> Result<NativeFirewallStatus, OsNetError> {
        let mut rules = Vec::new();
        let mut notes = Vec::new();
        let mut alf_enabled = None;
        let mut pf_accessible = false;

        #[cfg(target_os = "macos")]
        {
            if let Ok(out) = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
                .arg("--getglobalstate")
                .output()
            {
                let s = String::from_utf8_lossy(&out.stdout);
                if s.contains("State = 1") || s.contains("State = 2") {
                    alf_enabled = Some(true);
                } else if s.contains("State = 0") {
                    alf_enabled = Some(false);
                }
            }

            if let Ok(out) = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
                .arg("--listapps")
                .output()
            {
                let s = String::from_utf8_lossy(&out.stdout);
                let mut current_target: Option<String> = None;
                for line in s.lines() {
                    let trimmed = line.trim();
                    if let Some((_, rest)) = trimmed.split_once(" : ") {
                        current_target = Some(rest.trim().to_string());
                    } else if trimmed.starts_with('(') {
                        if let Some(target) = current_target.take() {
                            let action = trimmed
                                .trim_start_matches('(')
                                .trim_end_matches(')')
                                .to_string();
                            rules.push(NativeFirewallRule {
                                source: "macos-alf".into(),
                                owner: "apple-alf".into(),
                                target,
                                action,
                                enabled: alf_enabled.unwrap_or(false),
                                ingall_owned: false,
                            });
                        }
                    }
                }
            }

            if let Ok(out) = Command::new("/sbin/pfctl").args(["-s", "info"]).output() {
                pf_accessible = out.status.success();
                if !pf_accessible {
                    notes.push("PF (/dev/pf) requires root privileges for inspection; run ingalld via launchd for PF coexistence.".into());
                }
            }

            if self.pf.is_active() {
                notes.push(format!(
                    "Ingall PF anchor (com.ingall.firewall) is active: kernel packet blocking enforced by ingalld ({} isolated destination IPs).",
                    self.pf.isolated_ip_count()
                ));
                rules.push(NativeFirewallRule {
                    source: "pf-anchor".into(),
                    owner: "com.ingall.firewall".into(),
                    target: "anchor com.ingall.firewall".into(),
                    action: "Loaded (ingall-owned)".into(),
                    enabled: true,
                    ingall_owned: true,
                });
            } else if let Some(reason) = self.pf.inactive_reason() {
                notes.push(format!(
                    "PF enforcement is inactive ({reason}); the UI is observe-only until ingalld runs as root."
                ));
            }

            if !self.extension_activated {
                notes.push("Swift Network Extension (com.ingall.firewall.netext) is not activated on this host; exact per-process filtering requires Apple Developer ID + Network Extension entitlement — PF anchor provides packet-level enforcement in the meantime.".into());
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            return Err(OsNetError::Unsupported(
                "MacOsBackend requires macOS".into(),
            ));
        }

        Ok(NativeFirewallStatus {
            mode: NativeFirewallMode::Coexist,
            alf_enabled,
            pf_accessible,
            extension_activated: self.extension_activated,
            rules,
            notes,
        })
    }

    fn enforcement_active(&self) -> bool {
        self.extension_activated || self.pf_enforcing()
    }

    fn enforce_process(&self, _app_key: &str, _pid: u32) -> Result<bool, OsNetError> {
        // PF has no process match; app isolation uses the destination table.
        Ok(false)
    }

    fn enforce_destination(&self, app_key: &str, ip: IpAddr) -> Result<bool, OsNetError> {
        if self.extension_activated || !self.pf.is_active() {
            return Ok(false);
        }
        self.pf.add_isolated_ip(app_key, ip)
    }

    fn enforcement_summary(&self) -> Option<String> {
        if self.extension_activated {
            Some("enforcement=network-extension status=active".into())
        } else if self.pf.is_active() && self.pf.is_healthy() {
            Some(format!(
                "enforcement=pf anchor=com.ingall.firewall isolated_ips={}",
                self.pf.isolated_ip_count()
            ))
        } else if let Some(err) = self.pf.last_error() {
            Some(format!("enforcement=pf-error {err}"))
        } else if self.pf.is_active() {
            Some("enforcement=pf-not-applied-yet".into())
        } else {
            Some(format!(
                "enforcement=observe-only reason={}",
                self.pf
                    .inactive_reason()
                    .unwrap_or("no privileged enforcement engine available")
            ))
        }
    }

    fn list_listening_ports(&self) -> Result<Vec<ListeningPort>, OsNetError> {
        #[cfg(not(target_os = "macos"))]
        {
            return Err(OsNetError::Unsupported(
                "MacOsBackend listening port scan requires macOS".into(),
            ));
        }

        #[cfg(target_os = "macos")]
        {
            // `-F` gives machine-readable fields with the *full* command name
            // (the default table truncates e.g. ControlCenter to "ControlCe").
            let out = Command::new("/usr/sbin/lsof")
                .args(["-nP", "-iTCP", "-sTCP:LISTEN", "-FpcnPT"])
                .output()
                .map_err(|e| OsNetError::BackendFailure(format!("failed to invoke lsof: {e}")))?;

            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut ports: Vec<ListeningPort> = Vec::new();
            let mut pid: u32 = 0;
            let mut process_name = String::new();
            for line in stdout.lines() {
                let Some((tag, value)) = line.split_at_checked(1) else {
                    continue;
                };
                match tag {
                    "p" => {
                        pid = value.parse::<u32>().unwrap_or(0);
                        process_name.clear();
                    }
                    "c" => process_name = value.to_string(),
                    "f" => {
                        // New file descriptor; nothing to do until n arrives.
                    }
                    "n" => {
                        // value looks like "127.0.0.1:5173", "*:7000" or "[::1]:8080".
                        let Some((addr_part, port_part)) = value.rsplit_once(':') else {
                            continue;
                        };
                        let Ok(port) = port_part.parse::<u16>() else {
                            continue;
                        };
                        let bind_addr = addr_part
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .to_string();
                        let exposed = bind_exposed(&bind_addr);
                        // lsof lists one entry per socket: IPv4 + IPv6 duplicates
                        // (e.g. Control Center on :5000) collapse to one row per
                        // (protocol, pid, port); a wildcard binding wins over loopback.
                        if let Some(existing) = ports
                            .iter_mut()
                            .find(|p| p.port == port && p.pid == pid && p.protocol == Protocol::Tcp)
                        {
                            if exposed && !existing.exposed {
                                existing.exposed = true;
                                existing.bind_addr = bind_addr;
                            }
                        } else {
                            ports.push(ListeningPort {
                                protocol: Protocol::Tcp,
                                bind_addr,
                                port,
                                pid,
                                process_name: process_name.clone(),
                                exposed,
                            });
                        }
                    }
                    _ => {}
                }
            }
            Ok(ports)
        }
    }
}
