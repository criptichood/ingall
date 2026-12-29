use crate::{ApplyPolicyReport, FirewallBackend, OsNetError};
use ingall_core::{
    BackendCapabilities, CompiledPolicy, DaemonSettings, FlowContext, ListeningPort,
    NativeFirewallMode, NativeFirewallRule, NativeFirewallStatus, PolicyDecision, Protocol,
    RuleAction,
};
use std::collections::HashMap;
use std::sync::RwLock;

/// Deterministic in-memory reference backend for CI and conformance testing.
pub struct SyntheticBackend {
    policy: RwLock<CompiledPolicy>,
    active_flows: RwLock<HashMap<String, FlowContext>>,
}

impl Default for SyntheticBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SyntheticBackend {
    pub fn new() -> Self {
        let initial = CompiledPolicy::compile(DaemonSettings::default(), &[], vec![])
            .expect("default policy must compile");
        Self {
            policy: RwLock::new(initial),
            active_flows: RwLock::new(HashMap::new()),
        }
    }
}

impl FirewallBackend for SyntheticBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            backend_name: "synthetic".to_string(),
            os: std::env::consts::OS.to_string(),
            live_packet_enforcement: true,
            tcp_v4: true,
            tcp_v6: true,
            udp_v4: true,
            udp_v6: true,
            direction_outbound: true,
            direction_inbound: true,
            existing_flow_revoke: true,
            byte_accounting: true,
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

        // Re-evaluate all active flows and revoke any newly blocked flows (S1)
        let mut active = self
            .active_flows
            .write()
            .map_err(|_| OsNetError::BackendFailure("flows lock poisoned".into()))?;
        let before = active.len();
        active.retain(|_, flow| policy.evaluate(flow).action != RuleAction::Block);
        let revoked = before - active.len();

        Ok(ApplyPolicyReport {
            applied_rules: policy.rules.len(),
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
        Ok(NativeFirewallStatus {
            mode: NativeFirewallMode::Coexist,
            alf_enabled: Some(false),
            pf_accessible: true,
            extension_activated: true,
            rules: vec![NativeFirewallRule {
                source: "synthetic-native".into(),
                owner: "system".into(),
                target: "/usr/sbin/cupsd".into(),
                action: "allow_incoming".into(),
                enabled: true,
                ingall_owned: false,
            }],
            notes: vec!["Synthetic backend running deterministic coexistence model".into()],
        })
    }

    fn list_listening_ports(&self) -> Result<Vec<ListeningPort>, OsNetError> {
        Ok(vec![ListeningPort {
            protocol: Protocol::Tcp,
            bind_addr: "127.0.0.1".into(),
            port: 5432,
            pid: 999,
            process_name: "postgres".into(),
            exposed: false,
        }])
    }
}
