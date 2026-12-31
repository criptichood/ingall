//! macOS PF (pfctl) packet-enforcement engine.
//!
//! `ingalld` runs as a root LaunchDaemon; this module compiles the active
//! policy into PF rules inside an Ingall-owned anchor (`com.ingall.firewall`)
//! so blocks are enforced by the kernel instead of only being observed:
//!
//! * panic killswitch (all traffic except loopback / DHCP / NDP)
//! * blocked IP / CIDR / country rules (builtin GeoIP CIDR table)
//! * blocked outbound/inbound ports and protocols
//! * isolated applications: per-destination IPs learned from that app's
//!   connections are added to the `<ingall_isolated_ips>` table (PF cannot
//!   match processes directly; exact per-process filtering needs the signed
//!   Network Extension).
//!
//! Unknown rules (com.apple anchors, other tools) are never modified: the
//! main ruleset is only given one extra `anchor "com.ingall.firewall"` line
//! ahead of the Apple anchors, generated from `/etc/pf.conf` at runtime.

use crate::OsNetError;
use ingall_core::{CompiledPolicy, DaemonSettings, Protocol, Rule, RuleAction, RuleScope};
use ingall_geoip::GeoIpResolver;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

pub const ANCHOR: &str = "com.ingall.firewall";
pub const ISOLATED_TABLE: &str = "ingall_isolated_ips";
const PFCTL: &str = "/sbin/pfctl";
const PF_CONF: &str = "/etc/pf.conf";
/// Persisted copy of the anchor ruleset, loaded by `/etc/pf.conf` at boot so
/// the last applied policy is enforced from early boot, before ingalld starts.
pub const PERSISTED_ANCHOR_FILE: &str = "/etc/pf.anchors/com.ingall.firewall";

#[derive(Debug, Clone)]
pub struct PfReport {
    pub rule_count: usize,
    pub isolated_ips: usize,
    /// Rules that cannot be expressed as PF packet rules (reported in logs).
    pub unsupported: Vec<String>,
}

pub struct PfEnforcer {
    active: bool,
    inactive_reason: Option<String>,
    main_ruleset_ready: Mutex<bool>,
    /// True after at least one successful `apply()` in this process.
    applied_once: AtomicBool,
    /// Last apply error (kept so capabilities/status can report it honestly).
    last_error: Mutex<Option<String>>,
    /// destination ip -> app keys that caused it to be blocked
    isolated_ips: Mutex<HashMap<IpAddr, HashSet<String>>>,
}

impl PfEnforcer {
    /// Probe whether this process can drive PF (requires euid 0 + `/dev/pf`).
    pub fn probe() -> Self {
        let mut active = false;
        let mut reason = None;
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            reason = Some("ingalld is not running as root".to_string());
        } else {
            match Command::new(PFCTL).args(["-s", "info"]).output() {
                Ok(out) if out.status.success() => active = true,
                Ok(out) => {
                    reason = Some(format!(
                        "pfctl -s info failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ))
                }
                Err(e) => reason = Some(format!("pfctl unavailable: {e}")),
            }
        }
        Self {
            active,
            inactive_reason: reason,
            main_ruleset_ready: Mutex::new(false),
            applied_once: AtomicBool::new(false),
            last_error: Mutex::new(None),
            isolated_ips: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn inactive_reason(&self) -> Option<&str> {
        self.inactive_reason.as_deref()
    }

    /// True only when PF is available AND the last apply succeeded.
    pub fn is_healthy(&self) -> bool {
        self.active
            && self.applied_once.load(Ordering::Relaxed)
            && self.last_error.lock().map(|g| g.is_none()).unwrap_or(false)
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    fn record_result(&self, res: &Result<PfReport, OsNetError>) {
        match res {
            Ok(_) => {
                self.applied_once.store(true, Ordering::Relaxed);
                if let Ok(mut g) = self.last_error.lock() {
                    *g = None;
                }
            }
            Err(e) => {
                if let Ok(mut g) = self.last_error.lock() {
                    *g = Some(e.to_string());
                }
            }
        }
    }

    /// Compile + load the Ingall anchor ruleset and reconcile isolated IPs.
    pub fn apply(&self, policy: &CompiledPolicy) -> Result<PfReport, OsNetError> {
        let res = self.apply_inner(policy);
        self.record_result(&res);
        res
    }

    fn apply_inner(&self, policy: &CompiledPolicy) -> Result<PfReport, OsNetError> {
        if !self.active {
            return Err(OsNetError::Unsupported(
                self.inactive_reason
                    .clone()
                    .unwrap_or_else(|| "PF enforcer inactive".into()),
            ));
        }
        let geo = GeoIpResolver::default();
        let (rules, unsupported) = render_anchor_rules(&policy.settings, &policy.rules, &geo);

        // Make sure the main ruleset references our anchor (once per PF epoch).
        self.ensure_main_anchor()?;
        self.load_anchor(&rules)?;

        // Drop IPs that belonged only to apps that are no longer isolated.
        let isolated = self.prune_isolated_ips(&policy.isolated_app_ids)?;
        Ok(PfReport {
            rule_count: rules.lines().filter(|l| is_rule_line(l)).count(),
            isolated_ips: isolated,
            unsupported,
        })
    }

    /// Add a destination IP to the kernel block table for an isolated app.
    /// Returns `Ok(true)` when the IP was newly added.
    pub fn add_isolated_ip(&self, app_key: &str, ip: IpAddr) -> Result<bool, OsNetError> {
        if !self.active {
            return Ok(false);
        }
        let added = {
            let mut map = self
                .isolated_ips
                .lock()
                .map_err(|_| OsNetError::BackendFailure("pf lock poisoned".into()))?;
            let owners = map.entry(ip).or_default();
            let was_empty = owners.is_empty();
            owners.insert(app_key.to_string());
            was_empty
        };
        if added {
            self.table_op("-T", "add", ip)?;
        }
        Ok(added)
    }

    /// Number of destination IPs currently in the isolated table.
    pub fn isolated_ip_count(&self) -> usize {
        self.isolated_ips.lock().map(|m| m.len()).unwrap_or(0)
    }

    fn table_op(&self, flag: &str, arg: &str, ip: IpAddr) -> Result<(), OsNetError> {
        let out = Command::new(PFCTL)
            .args(["-a", ANCHOR, "-t", ISOLATED_TABLE, flag, arg])
            .arg(ip.to_string())
            .output()
            .map_err(|e| OsNetError::BackendFailure(format!("pfctl table op failed: {e}")))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(OsNetError::BackendFailure(format!(
                "pfctl {flag} {ip} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }

    fn prune_isolated_ips(&self, isolated_app_ids: &HashSet<String>) -> Result<usize, OsNetError> {
        let mut to_remove: Vec<IpAddr> = Vec::new();
        {
            let mut map = self
                .isolated_ips
                .lock()
                .map_err(|_| OsNetError::BackendFailure("pf lock poisoned".into()))?;
            map.retain(|ip, owners| {
                owners.retain(|a| isolated_app_ids.contains(a));
                if owners.is_empty() {
                    to_remove.push(*ip);
                    false
                } else {
                    true
                }
            });
        }
        for ip in &to_remove {
            let _ = self.table_op("-T", "delete", *ip);
        }
        Ok(self.isolated_ips.lock().map(|m| m.len()).unwrap_or(0))
    }

    fn load_anchor(&self, rules: &str) -> Result<(), OsNetError> {
        let mut child = Command::new(PFCTL)
            .args(["-a", ANCHOR, "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| OsNetError::BackendFailure(format!("failed to run pfctl: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(rules.as_bytes())
                .map_err(|e| OsNetError::BackendFailure(format!("pfctl stdin: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| OsNetError::BackendFailure(format!("pfctl wait: {e}")))?;
        if out.status.success() {
            // Persist for boot-time loading by /etc/pf.conf (best effort; the
            // live anchor is already active even if this write fails).
            if let Some(dir) = std::path::Path::new(PERSISTED_ANCHOR_FILE).parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(PERSISTED_ANCHOR_FILE, rules);
            Ok(())
        } else {
            Err(OsNetError::BackendFailure(format!(
                "PF rejected the Ingall ruleset: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }

    /// Load the main ruleset = one `anchor "com.ingall.firewall"` line placed
    /// ahead of the stock `/etc/pf.conf` anchors (so Ingall quick rules win,
    /// while every other anchor stays untouched). Only done once: re-flushing
    /// the main ruleset would drop anchors installed by system services.
    fn ensure_main_anchor(&self) -> Result<(), OsNetError> {
        {
            let ready = self
                .main_ruleset_ready
                .lock()
                .map_err(|_| OsNetError::BackendFailure("pf lock poisoned".into()))?;
            if *ready {
                return Ok(());
            }
        }
        // Already referenced by the running ruleset?
        if let Ok(out) = Command::new(PFCTL).args(["-s", "rules"]).output() {
            if out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .any(|l| l.trim() == format!("anchor \"{ANCHOR}\""))
            {
                if let Ok(mut ready) = self.main_ruleset_ready.lock() {
                    *ready = true;
                }
                return Ok(());
            }
        }

        let base = std::fs::read_to_string(PF_CONF)
            .map_err(|e| OsNetError::BackendFailure(format!("cannot read {PF_CONF}: {e}")))?;
        // The installer adds a managed block to /etc/pf.conf referencing the
        // anchor and its persisted file, so boot-time PF already enforces the
        // last policy before ingalld starts. In that case just reload pf.conf
        // (which also loads the persisted anchor) instead of rewriting it.
        let combined = if base.lines().any(|l| {
            l.trim() == format!("anchor \"{ANCHOR}\"")
                || l.trim() == format!("anchor \"{ANCHOR}/*\"")
        }) {
            base
        } else {
            format!("# Generated at runtime by ingalld: stock {PF_CONF} plus the Ingall anchor.\nanchor \"{ANCHOR}\"\n{base}")
        };
        let mut child = Command::new(PFCTL)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| OsNetError::BackendFailure(format!("failed to run pfctl: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(combined.as_bytes())
                .map_err(|e| OsNetError::BackendFailure(format!("pfctl stdin: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| OsNetError::BackendFailure(format!("pfctl wait: {e}")))?;
        if !out.status.success() {
            return Err(OsNetError::BackendFailure(format!(
                "pfctl could not reference the Ingall anchor: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        // Keep PF enabled for the lifetime of this daemon (reference counted).
        let _ = Command::new(PFCTL).arg("-E").output();
        if let Ok(mut ready) = self.main_ruleset_ready.lock() {
            *ready = true;
        }
        Ok(())
    }
}

fn is_rule_line(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty() && !t.starts_with('#') && !t.starts_with("table ")
}

fn proto_kw(proto: Option<Protocol>) -> &'static str {
    match proto {
        Some(Protocol::Tcp) => "tcp",
        Some(Protocol::Udp) => "udp",
        _ => "{ tcp udp }",
    }
}

fn direction_lines(rule: &Rule, action: &str, target: &str, proto: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let addr_out = format!("from any to {target}");
    let addr_in = format!("from {target} to any");
    match rule.direction {
        ingall_core::Direction::Outbound => {
            lines.push(format!("{action} out quick proto {proto} {addr_out}"))
        }
        ingall_core::Direction::Inbound => {
            lines.push(format!("{action} in quick proto {proto} {addr_in}"))
        }
        ingall_core::Direction::Both => {
            lines.push(format!("{action} out quick proto {proto} {addr_out}"));
            lines.push(format!("{action} in quick proto {proto} {addr_in}"));
        }
    }
    lines
}

/// Pure compiler: `(settings, rules) -> (anchor ruleset text, unsupported notes)`.
/// Exposed for tests and `pfctl -n -f` syntax validation.
pub fn render_anchor_rules(
    settings: &DaemonSettings,
    rules: &[Rule],
    geo: &GeoIpResolver,
) -> (String, Vec<String>) {
    let mut lines: Vec<String> = vec![
        "# Ingall Firewall — managed PF anchor. Generated by ingalld; edits are overwritten."
            .into(),
        format!("table <{ISOLATED_TABLE}> persist"),
    ];
    let mut unsupported: Vec<String> = Vec::new();

    // Loopback is always exempt from enforcement (local IPC, dev servers).
    if settings.panic_allow_loopback || !settings.panic_mode {
        lines.push("pass quick on lo0 all".into());
    }

    if settings.panic_mode {
        if settings.panic_allow_dhcp_ndp {
            lines.push("pass quick proto udp from any port 68 to any port 67".into());
            lines.push("pass quick proto udp from any port 67 to any port 68".into());
            lines.push("pass quick proto ipv6-icmp from any to any".into());
            lines.push("pass quick proto icmp6 from any to any".into());
        }
        lines.push("block drop quick all".into());
        return (lines.join("\n") + "\n", unsupported);
    }

    let mut isolated_app_rules = false;

    for rule in rules {
        if !rule.enabled || rule.action != RuleAction::Block {
            continue;
        }
        let m = &rule.match_criteria;
        let proto = proto_kw(m.protocol);
        match rule.scope {
            RuleScope::Global => {
                lines.extend(direction_lines(rule, "block drop", "any", proto));
            }
            RuleScope::ListeningPort => {
                let Some(port) = m.port else {
                    unsupported.push(format!("rule '{}': listening_port without port", rule.name));
                    continue;
                };
                // Inbound only; loopback was already passed above.
                lines.push(format!(
                    "block return in quick proto {proto} from any to any port = {port}"
                ));
            }
            RuleScope::Port => {
                let Some(port) = m.port else {
                    unsupported.push(format!("rule '{}': port rule without port", rule.name));
                    continue;
                };
                let target = format!("any port = {port}");
                lines.extend(direction_lines(rule, "block return", &target, proto));
            }
            RuleScope::Ip => {
                let Some(ip) = m.ip.as_deref() else {
                    unsupported.push(format!("rule '{}': ip rule without ip", rule.name));
                    continue;
                };
                lines.extend(direction_lines(rule, "block return", ip, proto));
            }
            RuleScope::Cidr => {
                let Some(cidr) = m.cidr.as_deref() else {
                    unsupported.push(format!("rule '{}': cidr rule without cidr", rule.name));
                    continue;
                };
                lines.extend(direction_lines(rule, "block return", cidr, proto));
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
                        "rule '{}': no builtin CIDR table for country {} (install a GeoLite2 .mmdb or use app/IP rules)",
                        rule.name,
                        code.to_uppercase()
                    ));
                    continue;
                }
                for net in nets {
                    lines.extend(direction_lines(rule, "block return", &net, proto));
                }
            }
            RuleScope::App | RuleScope::Bundle => {
                // PF cannot match processes. App/bundle blocks are enforced on
                // each observed connection (the monitor adds the destination
                // IP to <ingall_isolated_ips> when the policy blocks a flow).
                isolated_app_rules = true;
            }
            RuleScope::Domain => {
                unsupported.push(format!(
                    "rule '{}': domain rules are matched per connection (dest_host), not in the PF packet ruleset",
                    rule.name
                ));
            }
        }
    }

    // The isolated destination table is always referenced; the monitor fills
    // it dynamically for isolated apps / app-scoped block rules.
    let _ = isolated_app_rules;
    lines.push(format!(
        "block return out quick from any to <{ISOLATED_TABLE}>"
    ));

    if settings.default_policy == RuleAction::Block {
        lines.push("block drop out quick proto { tcp udp } from any to any".into());
    }

    (lines.join("\n") + "\n", unsupported)
}

/// Parse a `pfctl -n -f -` check of generated rules (used by tests).
pub fn check_ruleset_syntax(rules: &str) -> Result<(), String> {
    let mut child = Command::new(PFCTL)
        .args(["-n", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(rules.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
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

    fn sample_rules() -> Vec<Rule> {
        vec![
            rule(
                "block-port-443",
                RuleScope::Port,
                Direction::Outbound,
                RuleMatch {
                    port: Some(443),
                    protocol: Some(Protocol::Tcp),
                    ..Default::default()
                },
            ),
            rule(
                "localhost-only-5173",
                RuleScope::ListeningPort,
                Direction::Inbound,
                RuleMatch {
                    port: Some(5173),
                    localhost_only: true,
                    ..Default::default()
                },
            ),
            rule(
                "block-tor",
                RuleScope::Cidr,
                Direction::Outbound,
                RuleMatch {
                    cidr: Some("185.220.100.0/22".into()),
                    ..Default::default()
                },
            ),
            rule(
                "block-one-ip",
                RuleScope::Ip,
                Direction::Both,
                RuleMatch {
                    ip: Some("203.0.113.9".into()),
                    protocol: Some(Protocol::Udp),
                    ..Default::default()
                },
            ),
            rule(
                "block-rouble",
                RuleScope::Country,
                Direction::Outbound,
                RuleMatch {
                    country: Some("RU".into()),
                    ..Default::default()
                },
            ),
            rule(
                "block-brave-app",
                RuleScope::App,
                Direction::Both,
                RuleMatch {
                    app_id: Some("com.brave.Browser".into()),
                    ..Default::default()
                },
            ),
        ]
    }

    #[test]
    fn renders_panic_killswitch_with_exemptions() {
        let settings = DaemonSettings {
            panic_mode: true,
            ..Default::default()
        };
        let (rules, _) = render_anchor_rules(&settings, &[], &GeoIpResolver::default());
        assert!(rules.contains("pass quick on lo0 all"));
        assert!(rules.contains("pass quick proto udp from any port 68 to any port 67"));
        assert!(rules.contains("pass quick proto ipv6-icmp from any to any"));
        assert!(rules.contains("block drop quick all"));
        // Last rule is the kill-all drop.
        let last = rules.lines().rfind(|l| is_rule_line(l)).unwrap();
        assert_eq!(last, "block drop quick all");
        check_ruleset_syntax(&rules).expect("panic ruleset must be valid PF syntax");
    }

    #[test]
    fn renders_port_cidr_ip_country_and_isolated_rules() {
        let settings = DaemonSettings::default();
        let (rules, unsupported) =
            render_anchor_rules(&settings, &sample_rules(), &GeoIpResolver::default());
        assert!(rules.contains("pass quick on lo0 all"));
        assert!(rules.contains("block return out quick proto tcp from any to any port = 443"));
        assert!(
            rules.contains("block return in quick proto { tcp udp } from any to any port = 5173")
        );
        assert!(
            rules.contains("block return out quick proto { tcp udp } from any to 185.220.100.0/22")
        );
        assert!(rules.contains("block return out quick proto udp from any to 203.0.113.9"));
        assert!(rules.contains("block return in quick proto udp from 203.0.113.9 to any"));
        // RU has builtin ranges → at least one CIDR rule
        assert!(
            rules.contains("block return out quick proto { tcp udp } from any to 5.255.255.0/24")
        );
        assert!(rules.contains(&format!(
            "block return out quick from any to <{ISOLATED_TABLE}>"
        )));
        assert_eq!(unsupported.len(), 0, "unsupported: {unsupported:?}");
        check_ruleset_syntax(&rules).expect("anchor ruleset must be valid PF syntax");
    }

    #[test]
    fn renders_default_block_and_unhides_unrepresentable_rules() {
        let settings = DaemonSettings {
            default_policy: RuleAction::Block,
            ..Default::default()
        };
        let domain = rule(
            "block-ads",
            RuleScope::Domain,
            Direction::Outbound,
            RuleMatch {
                domain: Some("*.ads.example".into()),
                ..Default::default()
            },
        );
        let (rules, unsupported) =
            render_anchor_rules(&settings, &[domain], &GeoIpResolver::default());
        assert!(rules.contains("block drop out quick proto { tcp udp } from any to any"));
        assert_eq!(unsupported.len(), 1);
        assert!(unsupported[0].contains("domain"));
        check_ruleset_syntax(&rules).unwrap();
    }
}
