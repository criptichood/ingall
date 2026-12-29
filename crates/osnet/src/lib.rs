pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
pub mod pf;
pub mod synthetic;
pub mod windows;

use ingall_core::{
    BackendCapabilities, CompiledPolicy, FlowContext, ListeningPort, NativeFirewallStatus,
    PolicyDecision,
};
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OsNetError {
    #[error("capability unsupported on this backend: {0}")]
    Unsupported(String),
    #[error("backend operation failed: {0}")]
    BackendFailure(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyPolicyReport {
    pub applied_rules: usize,
    pub revoked_active_flows: usize,
}

/// Core OS enforcement & observation contract.
/// Every backend exposes a capability manifest and returns `OsNetError::Unsupported`
/// instead of silently downgrading (§2 of IMPLEMENTATION_PLAN.md).
pub trait FirewallBackend: Send + Sync {
    fn capabilities(&self) -> BackendCapabilities;

    /// Transactionally apply a compiled policy snapshot and revoke any active flows
    /// that are now denied (where supported).
    fn apply_policy(&self, policy: &CompiledPolicy) -> Result<ApplyPolicyReport, OsNetError>;

    /// Evaluate a flow through the backend's active policy (used by synthetic & bridge tests).
    fn evaluate_flow(&self, flow: &FlowContext) -> Result<PolicyDecision, OsNetError>;

    /// Track an active flow (for existing-flow revocation verification).
    fn register_active_flow(&self, flow: FlowContext) -> Result<(), OsNetError>;

    /// List currently active flows known to the backend.
    fn active_flow_ids(&self) -> Result<Vec<String>, OsNetError>;

    /// Observe native OS firewall rules without modifying unknown rules (S7).
    fn observe_native_firewall(&self) -> Result<NativeFirewallStatus, OsNetError>;

    /// Observe host listening TCP/UDP ports.
    fn list_listening_ports(&self) -> Result<Vec<ListeningPort>, OsNetError>;

    /// True when this backend is actively dropping packets (kernel enforcement,
    /// not just observing). Backends that only observe return `false`.
    fn enforcement_active(&self) -> bool {
        false
    }

    /// Enforce the active policy against one destination observed for a blocked
    /// flow (used for per-app blocks where the packet layer cannot match
    /// processes, e.g. PF destination tables). Returns `Ok(true)` when newly
    /// enforced. Backends without such a mechanism return `Ok(false)`.
    fn enforce_destination(&self, _app_key: &str, _ip: IpAddr) -> Result<bool, OsNetError> {
        Ok(false)
    }

    /// Enforce the active policy for a whole process observed as blocked:
    /// Linux moves the PID into a per-app cgroup matched by nftables; Windows
    /// adds a Windows Firewall outbound/inbound block rule for the executable.
    /// macOS/PF cannot match processes and returns `Ok(false)`.
    fn enforce_process(&self, _app_key: &str, _pid: u32) -> Result<bool, OsNetError> {
        Ok(false)
    }

    /// Human-readable summary of the enforcement engine for logs.
    fn enforcement_summary(&self) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod conformance_tests {
    use super::synthetic::SyntheticBackend;
    use super::FirewallBackend;
    use ingall_core::{
        AppIdentity, CompiledPolicy, DaemonSettings, Direction, FlowContext, Protocol, RuleAction,
    };
    use std::net::{IpAddr, Ipv4Addr};

    fn run_conformance_suite(backend: &dyn FirewallBackend) {
        let caps = backend.capabilities();
        assert!(!caps.backend_name.is_empty());

        // S7: Native firewall observation preserves non-Ingall rules untouched
        let native = backend.observe_native_firewall().unwrap();
        assert!(
            native.rules.iter().all(|r| !r.ingall_owned),
            "default observe must not fabricate or clobber native rules"
        );

        // S1: Existing-flow revocation when app is isolated
        if caps.existing_flow_revoke {
            let base_policy =
                CompiledPolicy::compile(DaemonSettings::default(), &[], vec![]).unwrap();
            backend.apply_policy(&base_policy).unwrap();

            let flow = FlowContext {
                flow_id: "active-flow-1".into(),
                direction: Direction::Outbound,
                protocol: Protocol::Tcp,
                dest_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                dest_port: 443,
                dest_host: Some("example.com".into()),
                country: Some("US".into()),
                pid: 4242,
                ppid: 1,
                app_id: Some("app-target".into()),
                bundle_id: Some("com.example.target".into()),
                ancestor_app_ids: vec![],
                is_loopback: false,
                is_dhcp_ndp: false,
            };
            assert_eq!(
                backend.evaluate_flow(&flow).unwrap().action,
                RuleAction::Allow
            );
            backend.register_active_flow(flow.clone()).unwrap();
            assert_eq!(backend.active_flow_ids().unwrap().len(), 1);

            // Isolate app and re-apply policy -> existing flow MUST be revoked
            let isolated_app = AppIdentity {
                app_id: "app-target".into(),
                display_name: "Target".into(),
                canonical_path: "/Applications/Target.app".into(),
                bundle_id: Some("com.example.target".into()),
                code_requirement: None,
                signer: None,
                package_id: None,
                binary_hash: None,
                isolated: true,
                signature_mismatch: false,
                last_seen_ts: 1,
            };
            let next_policy =
                CompiledPolicy::compile(DaemonSettings::default(), &[isolated_app], vec![])
                    .unwrap();
            let report = backend.apply_policy(&next_policy).unwrap();
            assert_eq!(report.revoked_active_flows, 1);
            assert!(backend.active_flow_ids().unwrap().is_empty());
            assert_eq!(
                backend.evaluate_flow(&flow).unwrap().action,
                RuleAction::Block
            );
        }
    }

    #[test]
    fn synthetic_backend_passes_conformance() {
        let backend = SyntheticBackend::new();
        run_conformance_suite(&backend);
    }

    #[test]
    fn non_native_backends_report_unsupported_honestly() {
        #[cfg(target_os = "macos")]
        {
            let linux = super::linux::LinuxBackend::new();
            assert!(!linux.capabilities().live_packet_enforcement);
            assert!(matches!(
                linux.observe_native_firewall(),
                Err(super::OsNetError::Unsupported(_))
            ));

            let win = super::windows::WindowsBackend::new();
            assert!(!win.capabilities().live_packet_enforcement);
            assert!(matches!(
                win.observe_native_firewall(),
                Err(super::OsNetError::Unsupported(_))
            ));
        }
    }
}
