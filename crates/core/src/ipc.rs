use crate::model::{
    ActiveFlow, AppIdentity, BlockedEvent, DaemonSettings, DaemonStatus, DiagnosticsSnapshot,
    Direction, FlowContext, ListeningPort, NativeFirewallStatus, PendingPrompt, PolicyDecision,
    PolicyExport, PromptDecision, Protocol, Rule, RuleAction, RuleJournalEntry, RuleMatch,
    RuleScope, ThreatFinding, ThroughputSample, UsageHourly,
};
use serde::{Deserialize, Serialize};

pub const API_VERSION: &str = "v1";
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRole {
    ReadOnly,
    Operator,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<u32>,
    pub executable_path: Option<String>,
    pub role: PeerRole,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcRequestEnvelope {
    pub api_version: String,
    pub request_id: String,
    pub command: IpcCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcCommand {
    GetStatus,
    ListApps,
    SetAppIsolation {
        app_id: String,
        isolated: bool,
    },
    ListRules,
    CreateRule {
        name: String,
        priority: i32,
        scope: RuleScope,
        action: RuleAction,
        direction: Direction,
        match_criteria: RuleMatch,
    },
    ToggleRule {
        rule_id: String,
        enabled: bool,
    },
    DeleteRule {
        rule_id: String,
    },
    SetPanic {
        enabled: bool,
    },
    ListAlerts {
        limit: usize,
    },
    ClearAlerts,
    ListPorts,
    ListUsage {
        hours: u32,
    },
    GetNativeFirewall,
    GetSettings,
    UpdateSettings {
        settings: DaemonSettings,
    },
    DryRunFlow {
        flow: FlowContext,
    },
    SimulateFlow {
        flow: FlowContext,
        app_name: String,
        binary_path: String,
        bytes: u64,
    },
    ListActiveFlows,
    GetThroughputHistory,
    ListPendingPrompts,
    DecidePrompt {
        prompt_id: String,
        decision: PromptDecision,
    },
    ExportPolicy,
    ImportPolicy {
        rules: Vec<Rule>,
        dry_run: bool,
    },
    ListJournal {
        limit: usize,
    },
    RunThreatSweep,
    GetDiagnostics,
}

impl IpcCommand {
    pub fn required_role(&self) -> PeerRole {
        match self {
            IpcCommand::GetStatus
            | IpcCommand::ListApps
            | IpcCommand::ListRules
            | IpcCommand::ListAlerts { .. }
            | IpcCommand::ListPorts
            | IpcCommand::ListUsage { .. }
            | IpcCommand::GetNativeFirewall
            | IpcCommand::GetSettings
            | IpcCommand::DryRunFlow { .. }
            | IpcCommand::ListActiveFlows
            | IpcCommand::GetThroughputHistory
            | IpcCommand::ListPendingPrompts
            | IpcCommand::ExportPolicy
            | IpcCommand::ListJournal { .. }
            | IpcCommand::RunThreatSweep
            | IpcCommand::GetDiagnostics => PeerRole::ReadOnly,

            IpcCommand::SetAppIsolation { .. }
            | IpcCommand::CreateRule { .. }
            | IpcCommand::ToggleRule { .. }
            | IpcCommand::DeleteRule { .. }
            | IpcCommand::SetPanic { .. }
            | IpcCommand::ClearAlerts
            | IpcCommand::UpdateSettings { .. }
            | IpcCommand::SimulateFlow { .. }
            | IpcCommand::DecidePrompt { .. }
            | IpcCommand::ImportPolicy { .. } => PeerRole::Operator,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponseEnvelope {
    pub api_version: String,
    pub request_id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<IpcResponseData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcResponseData {
    Status(DaemonStatus),
    Apps(Vec<AppIdentity>),
    App(AppIdentity),
    Rules(Vec<Rule>),
    Rule(Rule),
    Deleted {
        id: String,
    },
    PanicState {
        enabled: bool,
        revoked_flows: usize,
    },
    Alerts(Vec<BlockedEvent>),
    AlertsCleared {
        removed: usize,
    },
    Ports(Vec<ListeningPort>),
    Usage(Vec<UsageHourly>),
    NativeFirewall(NativeFirewallStatus),
    Settings(DaemonSettings),
    Decision(PolicyDecision),
    Simulated {
        decision: PolicyDecision,
        protocol: Protocol,
    },
    ActiveFlows(Vec<ActiveFlow>),
    Throughput(Vec<ThroughputSample>),
    Prompts(Vec<PendingPrompt>),
    PromptResolved {
        prompt_id: String,
        action: RuleAction,
        created_rule_id: Option<String>,
    },
    ExportedPolicy(PolicyExport),
    ImportResult {
        imported: usize,
        skipped: usize,
        errors: Vec<String>,
        dry_run: bool,
    },
    Journal(Vec<RuleJournalEntry>),
    SweepFindings(Vec<ThreatFinding>),
    Diagnostics(DiagnosticsSnapshot),
}
