use crate::model::{
    AppIdentity, DaemonSettings, DecisionStage, Direction, FlowContext, PolicyDecision, Rule,
    RuleAction, RuleScope,
};
use ipnet::IpNet;
use std::collections::HashSet;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("rule '{0}' has an invalid CIDR: {1}")]
    InvalidCidr(String, String),
    #[error("rule '{0}' has an invalid IP address: {1}")]
    InvalidIp(String, String),
    #[error("rule '{0}' has an empty name")]
    EmptyName(String),
}

#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub settings: DaemonSettings,
    pub isolated_app_ids: HashSet<String>,
    pub isolated_bundle_ids: HashSet<String>,
    pub quarantined_app_ids: HashSet<String>,
    pub rules: Vec<Rule>,
}

impl CompiledPolicy {
    pub fn compile(
        settings: DaemonSettings,
        apps: &[AppIdentity],
        rules: Vec<Rule>,
    ) -> Result<Self, PolicyError> {
        for r in &rules {
            validate_rule(r)?;
        }

        let mut isolated_app_ids = HashSet::new();
        let mut isolated_bundle_ids = HashSet::new();
        let mut quarantined_app_ids = HashSet::new();

        for app in apps {
            if app.isolated {
                isolated_app_ids.insert(app.app_id.clone());
                if let Some(ref b) = app.bundle_id {
                    isolated_bundle_ids.insert(b.clone());
                }
            }
            if app.signature_mismatch {
                quarantined_app_ids.insert(app.app_id.clone());
            }
        }

        // Deterministic ordering: priority ASC, explicit Block before Allow/Ask at equal priority, then id ASC.
        let mut sorted = rules;
        sorted.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| action_precedence(a.action).cmp(&action_precedence(b.action)))
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(Self {
            settings,
            isolated_app_ids,
            isolated_bundle_ids,
            quarantined_app_ids,
            rules: sorted,
        })
    }

    /// Evaluate a flow through the deterministic 6-stage pipeline (§4 of IMPLEMENTATION_PLAN.md).
    pub fn evaluate(&self, flow: &FlowContext) -> PolicyDecision {
        // Stage 1: Panic killswitch / strict isolation
        if self.settings.panic_mode {
            if self.settings.panic_allow_loopback && flow.is_loopback {
                return PolicyDecision {
                    action: RuleAction::Allow,
                    stage: DecisionStage::PanicKillswitch,
                    matched_rule_id: None,
                    matched_rule_name: Some("Panic Loopback Exemption".to_string()),
                    reason: "Loopback IPC exempt during panic killswitch".to_string(),
                    rule_snapshot_json: None,
                };
            }
            if self.settings.panic_allow_dhcp_ndp && flow.is_dhcp_ndp {
                return PolicyDecision {
                    action: RuleAction::Allow,
                    stage: DecisionStage::PanicKillswitch,
                    matched_rule_id: None,
                    matched_rule_name: Some("Panic DHCP/NDP Exemption".to_string()),
                    reason: "DHCP/NDP exempt during panic killswitch".to_string(),
                    rule_snapshot_json: None,
                };
            }
            return PolicyDecision {
                action: RuleAction::Block,
                stage: DecisionStage::PanicKillswitch,
                matched_rule_id: Some("system:panic-killswitch".to_string()),
                matched_rule_name: Some("Panic Killswitch".to_string()),
                reason: "All non-exempt traffic blocked by Panic Killswitch".to_string(),
                rule_snapshot_json: None,
            };
        }

        // Stage 2: Explicit app/bundle isolation (including process tree / ancestors & signature quarantine)
        if self.is_flow_isolated_or_quarantined(flow) {
            // Check for an explicitly flagged admin isolation exception
            if let Some(exc) = self.rules.iter().find(|r| {
                r.enabled
                    && r.action == RuleAction::Allow
                    && r.match_criteria.admin_isolation_exception
                    && rule_matches_flow(r, flow)
            }) {
                return PolicyDecision {
                    action: RuleAction::Allow,
                    stage: DecisionStage::AppIsolation,
                    matched_rule_id: Some(exc.id.clone()),
                    matched_rule_name: Some(exc.name.clone()),
                    reason: format!(
                        "Allowed by explicit admin isolation exception '{}'",
                        exc.name
                    ),
                    rule_snapshot_json: serde_json::to_string(exc).ok(),
                };
            }

            return PolicyDecision {
                action: RuleAction::Block,
                stage: DecisionStage::AppIsolation,
                matched_rule_id: Some("system:app-isolation".to_string()),
                matched_rule_name: Some("App/Bundle Isolation".to_string()),
                reason: "Blocked because application, bundle, or ancestor process is isolated or signature-quarantined".to_string(),
                rule_snapshot_json: None,
            };
        }

        // Stage 3: Inbound listening-port rules
        if flow.direction == Direction::Inbound {
            for rule in self
                .rules
                .iter()
                .filter(|r| r.enabled && r.scope == RuleScope::ListeningPort)
            {
                if rule_matches_flow(rule, flow) {
                    if rule.match_criteria.localhost_only {
                        if flow.is_loopback {
                            return PolicyDecision {
                                action: RuleAction::Allow,
                                stage: DecisionStage::InboundListeningPort,
                                matched_rule_id: Some(rule.id.clone()),
                                matched_rule_name: Some(rule.name.clone()),
                                reason: "Inbound loopback allowed by localhost_only port rule"
                                    .to_string(),
                                rule_snapshot_json: serde_json::to_string(rule).ok(),
                            };
                        } else {
                            return PolicyDecision {
                                action: RuleAction::Block,
                                stage: DecisionStage::InboundListeningPort,
                                matched_rule_id: Some(rule.id.clone()),
                                matched_rule_name: Some(rule.name.clone()),
                                reason:
                                    "Non-loopback inbound connection blocked by localhost_only rule"
                                        .to_string(),
                                rule_snapshot_json: serde_json::to_string(rule).ok(),
                            };
                        }
                    }
                    return PolicyDecision {
                        action: rule.action,
                        stage: DecisionStage::InboundListeningPort,
                        matched_rule_id: Some(rule.id.clone()),
                        matched_rule_name: Some(rule.name.clone()),
                        reason: format!("Matched inbound listening-port rule '{}'", rule.name),
                        rule_snapshot_json: serde_json::to_string(rule).ok(),
                    };
                }
            }
        }

        // Stage 4: Geo / CIDR / IP directional blocks
        for rule in self.rules.iter().filter(|r| {
            r.enabled
                && r.action == RuleAction::Block
                && matches!(
                    r.scope,
                    RuleScope::Country | RuleScope::Cidr | RuleScope::Ip
                )
        }) {
            if rule_matches_flow(rule, flow) {
                return PolicyDecision {
                    action: RuleAction::Block,
                    stage: DecisionStage::GeoCidrBlock,
                    matched_rule_id: Some(rule.id.clone()),
                    matched_rule_name: Some(rule.name.clone()),
                    reason: format!("Blocked by Geo/CIDR/IP rule '{}'", rule.name),
                    rule_snapshot_json: serde_json::to_string(rule).ok(),
                };
            }
        }

        // Stage 5: Ordered custom rules (priority asc, deny before allow, id asc)
        for rule in self
            .rules
            .iter()
            .filter(|r| r.enabled && r.scope != RuleScope::ListeningPort)
        {
            if rule_matches_flow(rule, flow) {
                return PolicyDecision {
                    action: rule.action,
                    stage: DecisionStage::CustomRule,
                    matched_rule_id: Some(rule.id.clone()),
                    matched_rule_name: Some(rule.name.clone()),
                    reason: format!("Matched rule '{}' (priority {})", rule.name, rule.priority),
                    rule_snapshot_json: serde_json::to_string(rule).ok(),
                };
            }
        }

        // Stage 6: Default policy
        PolicyDecision {
            action: self.settings.default_policy,
            stage: DecisionStage::DefaultPolicy,
            matched_rule_id: None,
            matched_rule_name: Some("Default Policy".to_string()),
            reason: format!(
                "No specific rule matched; applied default policy ({:?})",
                self.settings.default_policy
            ),
            rule_snapshot_json: None,
        }
    }

    fn is_flow_isolated_or_quarantined(&self, flow: &FlowContext) -> bool {
        if let Some(ref app_id) = flow.app_id {
            if self.isolated_app_ids.contains(app_id) || self.quarantined_app_ids.contains(app_id) {
                return true;
            }
        }
        if let Some(ref bundle_id) = flow.bundle_id {
            if self.isolated_bundle_ids.contains(bundle_id) {
                return true;
            }
        }
        for ancestor in &flow.ancestor_app_ids {
            if self.isolated_app_ids.contains(ancestor)
                || self.quarantined_app_ids.contains(ancestor)
            {
                return true;
            }
        }
        false
    }
}

fn action_precedence(action: RuleAction) -> u8 {
    match action {
        RuleAction::Block => 0,
        RuleAction::Ask => 1,
        RuleAction::Allow => 2,
    }
}

pub fn validate_rule(rule: &Rule) -> Result<(), PolicyError> {
    if rule.name.trim().is_empty() {
        return Err(PolicyError::EmptyName(rule.id.clone()));
    }
    if let Some(ref cidr) = rule.match_criteria.cidr {
        cidr.parse::<IpNet>()
            .map_err(|_| PolicyError::InvalidCidr(rule.id.clone(), cidr.clone()))?;
    }
    if let Some(ref ip) = rule.match_criteria.ip {
        ip.parse::<IpAddr>()
            .map_err(|_| PolicyError::InvalidIp(rule.id.clone(), ip.clone()))?;
    }
    Ok(())
}

fn rule_matches_flow(rule: &Rule, flow: &FlowContext) -> bool {
    if !rule.direction.matches(flow.direction) {
        return false;
    }
    let m = &rule.match_criteria;
    if let Some(proto) = m.protocol {
        if !proto.matches(flow.protocol) {
            return false;
        }
    }
    if let Some(port) = m.port {
        if port != flow.dest_port {
            return false;
        }
    }
    if let Some(ref app_id) = m.app_id {
        let direct = flow.app_id.as_deref() == Some(app_id.as_str());
        let ancestor = flow.ancestor_app_ids.iter().any(|a| a == app_id);
        if !direct && !ancestor {
            return false;
        }
    }
    if let Some(ref bundle_id) = m.bundle_id {
        if flow.bundle_id.as_deref() != Some(bundle_id.as_str()) {
            return false;
        }
    }
    if let Some(ref country) = m.country {
        match flow.country.as_deref() {
            Some(c) if c.eq_ignore_ascii_case(country) => {}
            _ => return false,
        }
    }
    if let Some(ref ip_str) = m.ip {
        match ip_str.parse::<IpAddr>() {
            Ok(target_ip) if target_ip == flow.dest_ip => {}
            _ => return false,
        }
    }
    if let Some(ref cidr_str) = m.cidr {
        match cidr_str.parse::<IpNet>() {
            Ok(net) if net.contains(&flow.dest_ip) => {}
            _ => return false,
        }
    }
    if let Some(ref domain_pat) = m.domain {
        let Some(ref host) = flow.dest_host else {
            return false;
        };
        if !domain_matches(domain_pat, host) {
            return false;
        }
    }
    true
}

fn domain_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let h = host.trim().to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        h == p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, RuleMatch, RuleSource};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sample_flow(ip: IpAddr, proto: Protocol) -> FlowContext {
        FlowContext {
            flow_id: "flow-1".into(),
            direction: Direction::Outbound,
            protocol: proto,
            dest_ip: ip,
            dest_port: 443,
            dest_host: Some("api.example.com".into()),
            country: Some("US".into()),
            pid: 1001,
            ppid: 1,
            app_id: Some("app-curl".into()),
            bundle_id: Some("com.apple.curl".into()),
            ancestor_app_ids: vec![],
            is_loopback: ip.is_loopback(),
            is_dhcp_ndp: false,
        }
    }

    fn make_rule(
        id: &str,
        priority: i32,
        scope: RuleScope,
        action: RuleAction,
        m: RuleMatch,
    ) -> Rule {
        Rule {
            id: id.into(),
            name: format!("Rule {id}"),
            enabled: true,
            priority,
            scope,
            action,
            direction: Direction::Outbound,
            match_criteria: m,
            source: RuleSource::User,
            created_ts: 1,
            updated_ts: 1,
        }
    }

    #[test]
    fn test_s1_app_and_child_isolation_blocks_tcp_udp_v4_v6() {
        let app = AppIdentity {
            app_id: "app-isolated".into(),
            display_name: "UntrustedApp".into(),
            canonical_path: "/Applications/Untrusted.app".into(),
            bundle_id: Some("com.example.untrusted".into()),
            code_requirement: None,
            signer: None,
            package_id: None,
            binary_hash: None,
            isolated: true,
            signature_mismatch: false,
            last_seen_ts: 1,
        };
        let policy = CompiledPolicy::compile(DaemonSettings::default(), &[app], vec![]).unwrap();

        for (ip, proto) in [
            (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Protocol::Tcp),
            (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Protocol::Udp),
            (
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                Protocol::Tcp,
            ),
            (
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                Protocol::Udp,
            ),
        ] {
            // Child helper launched by isolated app (living-off-the-land curl)
            let mut child_flow = sample_flow(ip, proto);
            child_flow.app_id = Some("app-curl".into());
            child_flow.ancestor_app_ids = vec!["app-isolated".into()];

            let dec = policy.evaluate(&child_flow);
            assert_eq!(dec.action, RuleAction::Block);
            assert_eq!(dec.stage, DecisionStage::AppIsolation);
        }
    }

    #[test]
    fn test_panic_killswitch_blocks_external_allows_loopback() {
        let settings = DaemonSettings {
            panic_mode: true,
            ..Default::default()
        };
        let policy = CompiledPolicy::compile(settings, &[], vec![]).unwrap();

        let ext = sample_flow(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), Protocol::Udp);
        assert_eq!(policy.evaluate(&ext).action, RuleAction::Block);
        assert_eq!(policy.evaluate(&ext).stage, DecisionStage::PanicKillswitch);

        let lo = sample_flow(IpAddr::V4(Ipv4Addr::LOCALHOST), Protocol::Tcp);
        assert_eq!(policy.evaluate(&lo).action, RuleAction::Allow);
    }

    #[test]
    fn test_deny_beats_allow_at_equal_priority() {
        let allow_r = make_rule(
            "a-allow",
            10,
            RuleScope::Domain,
            RuleAction::Allow,
            RuleMatch {
                domain: Some("*.example.com".into()),
                ..Default::default()
            },
        );
        let block_r = make_rule(
            "z-block",
            10,
            RuleScope::Domain,
            RuleAction::Block,
            RuleMatch {
                domain: Some("*.example.com".into()),
                ..Default::default()
            },
        );
        let policy =
            CompiledPolicy::compile(DaemonSettings::default(), &[], vec![allow_r, block_r])
                .unwrap();

        let flow = sample_flow(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), Protocol::Tcp);
        let dec = policy.evaluate(&flow);
        assert_eq!(dec.action, RuleAction::Block);
        assert_eq!(dec.matched_rule_id.as_deref(), Some("z-block"));
    }

    #[test]
    fn test_s4_signature_mismatch_quarantines_app() {
        let app = AppIdentity {
            app_id: "app-tampered".into(),
            display_name: "Tampered".into(),
            canonical_path: "/usr/local/bin/tampered".into(),
            bundle_id: None,
            code_requirement: Some("identifier com.example.good".into()),
            signer: None,
            package_id: None,
            binary_hash: None,
            isolated: false,
            signature_mismatch: true,
            last_seen_ts: 1,
        };
        let policy = CompiledPolicy::compile(DaemonSettings::default(), &[app], vec![]).unwrap();
        let mut flow = sample_flow(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Protocol::Tcp);
        flow.app_id = Some("app-tampered".into());
        assert_eq!(policy.evaluate(&flow).action, RuleAction::Block);
        assert_eq!(policy.evaluate(&flow).stage, DecisionStage::AppIsolation);
    }

    #[test]
    fn test_inbound_localhost_only_rule() {
        let mut r = make_rule(
            "port-5432",
            5,
            RuleScope::ListeningPort,
            RuleAction::Block,
            RuleMatch {
                port: Some(5432),
                localhost_only: true,
                ..Default::default()
            },
        );
        r.direction = Direction::Inbound;
        let policy = CompiledPolicy::compile(DaemonSettings::default(), &[], vec![r]).unwrap();

        let mut remote_in = sample_flow(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), Protocol::Tcp);
        remote_in.direction = Direction::Inbound;
        remote_in.dest_port = 5432;
        assert_eq!(policy.evaluate(&remote_in).action, RuleAction::Block);

        let mut local_in = sample_flow(IpAddr::V4(Ipv4Addr::LOCALHOST), Protocol::Tcp);
        local_in.direction = Direction::Inbound;
        local_in.dest_port = 5432;
        assert_eq!(policy.evaluate(&local_in).action, RuleAction::Allow);
    }
}
