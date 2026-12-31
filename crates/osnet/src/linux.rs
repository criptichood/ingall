use crate::{ApplyPolicyReport, FirewallBackend, OsNetError};
use ingall_core::{
    BackendCapabilities, CompiledPolicy, DaemonSettings, FlowContext, ListeningPort,
    NativeFirewallStatus, PolicyDecision, Protocol, Rule, RuleAction, RuleScope,
};
#[cfg(target_os = "linux")]
use ingall_core::{NativeFirewallMode, NativeFirewallRule};
use ingall_geoip::GeoIpResolver;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::{Mutex, RwLock};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const CGROUP_BASE: &str = "/sys/fs/cgroup/ingall";

/// Linux backend: nftables table `inet ingall_firewall` (rule-based kernel
/// blocking: panic, port/protocol, IP/CIDR, country, default-block) plus
/// per-application isolation through cgroup v2: isolated applications' PIDs are
/// moved into `/sys/fs/cgroup/ingall/<app>` and nftables matches their sockets
/// with `socket cgroupv2 level 2 "ingall/<app>" drop` (Linux >= 5.13).
///
/// The eBPF (`aya`) enforcer from the original design is not implemented yet;
/// the cgroup + nftables route needs no extra crates and blocks entire apps at
/// the packet layer. Requires root (CAP_NET_ADMIN) and the `nft` binary.
pub struct LinuxBackend {
    policy: RwLock<CompiledPolicy>,
    active_flows: RwLock<HashMap<String, FlowContext>>,
    active: bool,
    ebpf_available: bool,
    applied_cgroups: Mutex<HashSet<String>>,
}

impl Default for LinuxBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxBackend {
    pub fn new() -> Self {
        let initial = CompiledPolicy::compile(DaemonSettings::default(), &[], vec![])
            .expect("default policy must compile");
        Self {
            policy: RwLock::new(initial),
            active_flows: RwLock::new(HashMap::new()),
            active: detect_nft_enforcer(),
            ebpf_available: detect_ebpf_capability(),
            applied_cgroups: Mutex::new(HashSet::new()),
        }
    }

    fn load_nft(&self, script: &str) -> Result<(), OsNetError> {
        // Replace our own table only; foreign tables/chains are untouched (S7).
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "ingall_firewall"])
            .output();
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| OsNetError::BackendFailure(format!("failed to run nft: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| OsNetError::BackendFailure(format!("nft stdin: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| OsNetError::BackendFailure(format!("nft wait: {e}")))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(OsNetError::BackendFailure(format!(
                "nft rejected the Ingall ruleset: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }

    /// Drop cgroups for apps that are no longer isolated, returning their
    /// processes to the root cgroup first.
    fn prune_cgroups(&self, isolated_app_ids: &HashSet<String>) {
        let wanted: HashSet<String> = isolated_app_ids.iter().map(|a| cgroup_slug(a)).collect();
        let mut applied = match self.applied_cgroups.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        applied.retain(|slug| wanted.contains(slug));
        let Ok(entries) = std::fs::read_dir(CGROUP_BASE) else {
            return;
        };
        for entry in entries.flatten() {
            let slug = entry.file_name().to_string_lossy().into_owned();
            if wanted.contains(&slug) {
                continue;
            }
            let dir = entry.path();
            if let Ok(pids) = std::fs::read_to_string(dir.join("cgroup.procs")) {
                for pid in pids.split_whitespace() {
                    let _ = std::fs::write(format!("{CGROUP_ROOT}/cgroup.procs"), pid);
                }
            }
            let _ = std::fs::remove_dir(&dir);
            applied.remove(&slug);
        }
    }
}

fn cgroup_slug(app_id: &str) -> String {
    let s: String = app_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if s.is_empty() {
        "app".into()
    } else {
        s
    }
}

fn detect_nft_enforcer() -> bool {
    #[cfg(target_os = "linux")]
    {
        let is_root = unsafe { libc::geteuid() == 0 };
        is_root
            && Command::new("nft")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// True when the kernel has what an eBPF enforcer would need (BTF, cgroup v2, root).
/// Capability probe only — the eBPF path is not implemented; enforcement here is nftables.
fn detect_ebpf_capability() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new("/sys/kernel/btf/vmlinux").exists()
            && std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
            && unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn l4_proto(proto: Option<Protocol>) -> &'static str {
    match proto {
        Some(Protocol::Tcp) => "meta l4proto tcp",
        Some(Protocol::Udp) => "meta l4proto udp",
        _ => "meta l4proto { tcp, udp }",
    }
}

fn push_addr_rules(
    out: &mut Vec<String>,
    inp: &mut Vec<String>,
    rule: &Rule,
    addr: &str,
    l4: &str,
) {
    let ip: IpAddr = match addr.parse() {
        Ok(ip) => ip,
        Err(_) => {
            // CIDR: decide family by presence of ':'.
            let family = if addr.contains(':') { "ip6" } else { "ip" };
            match rule.direction {
                ingall_core::Direction::Outbound => {
                    out.push(format!("{l4} {family} daddr {addr} drop"))
                }
                ingall_core::Direction::Inbound => {
                    inp.push(format!("{l4} {family} saddr {addr} drop"))
                }
                ingall_core::Direction::Both => {
                    out.push(format!("{l4} {family} daddr {addr} drop"));
                    inp.push(format!("{l4} {family} saddr {addr} drop"));
                }
            }
            return;
        }
    };
    let family = match ip {
        IpAddr::V4(_) => "ip",
        IpAddr::V6(_) => "ip6",
    };
    match rule.direction {
        ingall_core::Direction::Outbound => out.push(format!("{l4} {family} daddr {addr} drop")),
        ingall_core::Direction::Inbound => inp.push(format!("{l4} {family} saddr {addr} drop")),
        ingall_core::Direction::Both => {
            out.push(format!("{l4} {family} daddr {addr} drop"));
            inp.push(format!("{l4} {family} saddr {addr} drop"));
        }
    }
}

/// Pure compiler: `(settings, rules, isolated app ids) -> nftables script`.
/// Exposed for tests; loaded with `nft -f -` as table `inet ingall_firewall`.
pub fn render_linux_nft_rules(
    settings: &DaemonSettings,
    rules: &[Rule],
    geo: &GeoIpResolver,
    isolated_app_ids: &HashSet<String>,
) -> (String, Vec<String>) {
    let mut out_lines: Vec<String> = vec!["oifname \"lo\" accept".into()];
    let mut in_lines: Vec<String> = vec!["iifname \"lo\" accept".into()];
    let mut unsupported: Vec<String> = Vec::new();

    if settings.panic_mode {
        if settings.panic_allow_dhcp_ndp {
            out_lines.push("udp sport 68 udp dport 67 accept".into());
            out_lines.push("udp sport 67 udp dport 68 accept".into());
            out_lines.push(
                "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept"
                    .into(),
            );
            in_lines.push("udp sport 67 udp dport 68 accept".into());
            in_lines.push("udp sport 68 udp dport 67 accept".into());
            in_lines.push(
                "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept"
                    .into(),
            );
        }
        out_lines.push("drop".into());
        in_lines.push("drop".into());
    } else {
        // Per-app isolation: cgroup-matched sockets.
        let mut apps: Vec<&String> = isolated_app_ids.iter().collect();
        apps.sort();
        for app_id in apps {
            let path = format!("ingall/{}", cgroup_slug(app_id));
            out_lines.push(format!("socket cgroupv2 level 2 \"{path}\" drop"));
            in_lines.push(format!("socket cgroupv2 level 2 \"{path}\" drop"));
        }

        for rule in rules {
            if !rule.enabled || rule.action != RuleAction::Block {
                continue;
            }
            let m = &rule.match_criteria;
            let l4 = l4_proto(m.protocol);
            match rule.scope {
                RuleScope::Global => {
                    match rule.direction {
                        ingall_core::Direction::Outbound => out_lines.push(format!("{l4} drop")),
                        ingall_core::Direction::Inbound => in_lines.push(format!("{l4} drop")),
                        ingall_core::Direction::Both => {
                            out_lines.push(format!("{l4} drop"));
                            in_lines.push(format!("{l4} drop"));
                        }
                    };
                }
                RuleScope::ListeningPort => {
                    let Some(port) = m.port else {
                        unsupported
                            .push(format!("rule '{}': listening_port without port", rule.name));
                        continue;
                    };
                    in_lines.push(format!("{l4} dport {port} drop"));
                }
                RuleScope::Port => {
                    let Some(port) = m.port else {
                        unsupported.push(format!("rule '{}': port rule without port", rule.name));
                        continue;
                    };
                    match rule.direction {
                        ingall_core::Direction::Outbound => {
                            out_lines.push(format!("{l4} dport {port} drop"))
                        }
                        ingall_core::Direction::Inbound => {
                            in_lines.push(format!("{l4} dport {port} drop"))
                        }
                        ingall_core::Direction::Both => {
                            out_lines.push(format!("{l4} dport {port} drop"));
                            in_lines.push(format!("{l4} dport {port} drop"));
                        }
                    };
                }
                RuleScope::Ip => {
                    let Some(ip) = m.ip.as_deref() else {
                        unsupported.push(format!("rule '{}': ip rule without ip", rule.name));
                        continue;
                    };
                    push_addr_rules(&mut out_lines, &mut in_lines, rule, ip, l4);
                }
                RuleScope::Cidr => {
                    let Some(cidr) = m.cidr.as_deref() else {
                        unsupported.push(format!("rule '{}': cidr rule without cidr", rule.name));
                        continue;
                    };
                    push_addr_rules(&mut out_lines, &mut in_lines, rule, cidr, l4);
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
                    for net in nets {
                        push_addr_rules(&mut out_lines, &mut in_lines, rule, &net, l4);
                    }
                }
                RuleScope::App | RuleScope::Bundle => {
                    // Handled dynamically: blocked PIDs are moved into an
                    // `ingall/<app>` cgroup by enforce_process().
                }
                RuleScope::Domain => {
                    unsupported.push(format!(
                        "rule '{}': domain rules are matched per observed connection, not in nftables",
                        rule.name
                    ));
                }
            }
        }
        if settings.default_policy == RuleAction::Block {
            out_lines.push("meta l4proto { tcp, udp } drop".into());
        }
    }

    let mut script = String::new();
    script.push_str("# Ingall Firewall — managed nftables table. Generated by ingalld.\n");
    script.push_str("table inet ingall_firewall {\n");
    script.push_str("  chain output {\n    type filter hook output priority 0; policy accept;\n");
    for l in &out_lines {
        script.push_str("    ");
        script.push_str(l);
        script.push('\n');
    }
    script
        .push_str("  }\n  chain input {\n    type filter hook input priority 0; policy accept;\n");
    for l in &in_lines {
        script.push_str("    ");
        script.push_str(l);
        script.push('\n');
    }
    script.push_str("  }\n}\n");
    (script, unsupported)
}

impl Drop for LinuxBackend {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("nft")
                .args(["delete", "table", "inet", "ingall_firewall"])
                .output();
        }
    }
}

impl FirewallBackend for LinuxBackend {
    fn capabilities(&self) -> BackendCapabilities {
        let on_linux = cfg!(target_os = "linux");
        let live = self.active;
        BackendCapabilities {
            backend_name: if live {
                "linux-nft".to_string()
            } else if on_linux {
                "linux-observe".to_string()
            } else {
                "linux-stub".to_string()
            },
            os: "linux".to_string(),
            live_packet_enforcement: live,
            tcp_v4: live,
            tcp_v6: live,
            udp_v4: live,
            udp_v6: live,
            direction_outbound: live,
            direction_inbound: live,
            existing_flow_revoke: live,
            byte_accounting: false,
            process_attribution: on_linux,
            native_firewall_observe: on_linux,
            native_firewall_coexist: on_linux,
            listening_ports_observe: on_linux,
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
        let mut nft_rules = 0usize;
        if self.active {
            let geo = GeoIpResolver::default();
            let (script, unsupported) = render_linux_nft_rules(
                &policy.settings,
                &policy.rules,
                &geo,
                &policy.isolated_app_ids,
            );
            for note in &unsupported {
                tracing::info!(target: "ingall::nft", "{note}");
            }
            self.load_nft(&script)?;
            nft_rules = script
                .lines()
                .filter(|l| l.trim().ends_with("drop") || l.trim().ends_with("accept"))
                .count();
            self.prune_cgroups(&policy.isolated_app_ids);
            tracing::info!(target: "ingall::nft", rules = nft_rules, "nftables table inet ingall_firewall applied");
        }
        let mut active = self
            .active_flows
            .write()
            .map_err(|_| OsNetError::BackendFailure("flows lock poisoned".into()))?;
        let before = active.len();
        active.retain(|_, flow| policy.evaluate(flow).action != RuleAction::Block);
        Ok(ApplyPolicyReport {
            applied_rules: if nft_rules > 0 {
                nft_rules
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
        let slug = cgroup_slug(app_key);
        let dir = format!("{CGROUP_BASE}/{slug}");
        std::fs::create_dir_all(&dir)
            .map_err(|e| OsNetError::BackendFailure(format!("cannot create cgroup {dir}: {e}")))?;
        let procs = format!("{dir}/cgroup.procs");
        let pid_s = pid.to_string();
        if let Ok(existing) = std::fs::read_to_string(&procs) {
            if existing.split_whitespace().any(|p| p == pid_s) {
                return Ok(false);
            }
        }
        std::fs::write(&procs, &pid_s).map_err(|e| {
            OsNetError::BackendFailure(format!("cannot move pid {pid} to {dir}: {e}"))
        })?;
        if let Ok(mut applied) = self.applied_cgroups.lock() {
            applied.insert(slug);
        }
        Ok(true)
    }

    fn enforcement_summary(&self) -> Option<String> {
        if self.active {
            Some("enforcement=nftables table=inet ingall_firewall per_app=cgroupv2".into())
        } else {
            Some(format!(
                "enforcement=observe-only reason=nft/root unavailable or not Linux (ebpf_available={})",
                self.ebpf_available
            ))
        }
    }

    fn observe_native_firewall(&self) -> Result<NativeFirewallStatus, OsNetError> {
        #[cfg(not(target_os = "linux"))]
        {
            Err(OsNetError::Unsupported(
                "LinuxBackend native firewall observation requires Linux".into(),
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let mut rules = Vec::new();
            let mut notes = Vec::new();

            if let Ok(out) = Command::new("nft").args(["list", "tables"]).output() {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            let owned = trimmed.contains("ingall_firewall");
                            rules.push(NativeFirewallRule {
                                source: "nftables".into(),
                                owner: if owned {
                                    "ingall"
                                } else {
                                    "system/third-party"
                                }
                                .into(),
                                target: trimmed.to_string(),
                                action: "table".into(),
                                enabled: true,
                                ingall_owned: owned,
                            });
                        }
                    }
                } else {
                    notes.push("nftables inspection requires CAP_NET_ADMIN/root.".into());
                }
            }

            if !self.active {
                notes.push(
                    "Ingall nftables enforcement needs root and the `nft` binary; running observe-only."
                        .into(),
                );
            } else {
                notes.push(
                    "Per-app isolation uses cgroup v2 + `socket cgroupv2` matching (Linux >= 5.13).".into(),
                );
            }
            if !self.ebpf_available {
                notes.push(
                    "eBPF enforcer (aya) not implemented; nftables + cgroup v2 is used instead."
                        .into(),
                );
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
        #[cfg(not(target_os = "linux"))]
        {
            Err(OsNetError::Unsupported(
                "LinuxBackend listening port scan requires Linux".into(),
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let mut ports = Vec::new();
            if let Ok(out) = Command::new("ss").args(["-tlnpH"]).output() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    // `ss -tlnpH`: State Recv-Q Send-Q Local:Port Peer:Port Process
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() < 4 {
                        continue;
                    }
                    let local = cols[3];
                    if let Some((addr, port_s)) = local.rsplit_once(':') {
                        if let Ok(port) = port_s.parse::<u16>() {
                            let bind_addr = addr.trim_matches(&['[', ']'][..]).to_string();
                            let exposed = bind_addr == "*"
                                || bind_addr == "0.0.0.0"
                                || bind_addr == "::"
                                || (!bind_addr.starts_with("127.") && bind_addr != "::1");
                            let (pid, process_name) = parse_ss_process(&line);
                            ports.push(ListeningPort {
                                protocol: Protocol::Tcp,
                                bind_addr,
                                port,
                                pid,
                                process_name,
                                exposed,
                            });
                        }
                    }
                }
            }
            Ok(ports)
        }
    }
}

/// Extract `("name",pid=123` from an `ss -p` process column:
/// `users:(("node",pid=7712,fd=22),("node",pid=7713,fd=9))`.
#[cfg(target_os = "linux")]
fn parse_ss_process(line: &str) -> (u32, String) {
    let Some(rest) = line.split("((\"").nth(1) else {
        return (0, "unknown".into());
    };
    let name = rest.split('"').next().unwrap_or("unknown");
    let pid = line
        .split("pid=")
        .nth(1)
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    (pid, name.to_string())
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
    fn renders_nft_ruleset_for_ports_cidrs_and_apps() {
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
            rule(
                "block-ip-both",
                RuleScope::Ip,
                Direction::Both,
                RuleMatch {
                    ip: Some("203.0.113.9".into()),
                    protocol: Some(Protocol::Udp),
                    ..Default::default()
                },
            ),
        ];
        let mut isolated = HashSet::new();
        isolated.insert("app-brave-browser".to_string());
        let (script, unsupported) = render_linux_nft_rules(
            &DaemonSettings::default(),
            &rules,
            &GeoIpResolver::default(),
            &isolated,
        );
        assert!(unsupported.is_empty(), "{unsupported:?}");
        assert!(script.contains("table inet ingall_firewall"));
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("meta l4proto tcp dport 443 drop"));
        assert!(script.contains("meta l4proto { tcp, udp } dport 5173 drop"));
        assert!(script.contains("meta l4proto { tcp, udp } ip daddr 185.220.100.0/22 drop"));
        assert!(script.contains("meta l4proto udp ip daddr 203.0.113.9 drop"));
        assert!(script.contains("meta l4proto udp ip saddr 203.0.113.9 drop"));
        assert!(script.contains("socket cgroupv2 level 2 \"ingall/app-brave-browser\" drop"));
        assert_eq!(script.matches("chain output").count(), 1);
    }

    #[test]
    fn renders_nft_panic_ruleset() {
        let settings = DaemonSettings {
            panic_mode: true,
            ..Default::default()
        };
        let (script, _) =
            render_linux_nft_rules(&settings, &[], &GeoIpResolver::default(), &HashSet::new());
        assert!(script.contains("udp sport 68 udp dport 67 accept"));
        assert!(script.contains("icmpv6 type"));
        // Last rule in both chains is an unconditional drop.
        let drops = script.lines().filter(|l| l.trim() == "drop").count();
        assert_eq!(drops, 2, "{script}");
    }

    #[test]
    fn default_block_and_domain_note() {
        let settings = DaemonSettings {
            default_policy: RuleAction::Block,
            ..Default::default()
        };
        let rules = vec![rule(
            "dom",
            RuleScope::Domain,
            Direction::Outbound,
            RuleMatch {
                domain: Some("*.ads.example".into()),
                ..Default::default()
            },
        )];
        let (script, unsupported) = render_linux_nft_rules(
            &settings,
            &rules,
            &GeoIpResolver::default(),
            &HashSet::new(),
        );
        assert!(script.contains("meta l4proto { tcp, udp } drop"));
        assert_eq!(unsupported.len(), 1);
    }
}
