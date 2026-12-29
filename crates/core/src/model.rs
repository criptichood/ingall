use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Any,
}

impl Protocol {
    pub fn matches(self, other: Protocol) -> bool {
        self == Protocol::Any || other == Protocol::Any || self == other
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outbound,
    Inbound,
    Both,
}

impl Direction {
    pub fn matches(self, flow_dir: Direction) -> bool {
        self == Direction::Both || flow_dir == Direction::Both || self == flow_dir
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Block,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    App,
    Bundle,
    Domain,
    Ip,
    Cidr,
    Country,
    Port,
    ListeningPort,
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSource {
    User,
    Imported,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIdentity {
    pub app_id: String,
    pub display_name: String,
    pub canonical_path: String,
    pub bundle_id: Option<String>,
    pub code_requirement: Option<String>,
    pub signer: Option<String>,
    pub package_id: Option<String>,
    pub binary_hash: Option<String>,
    pub isolated: bool,
    pub signature_mismatch: bool,
    pub last_seen_ts: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub cidr: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<Protocol>,
    #[serde(default)]
    pub localhost_only: bool,
    #[serde(default)]
    pub admin_isolation_exception: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub scope: RuleScope,
    pub action: RuleAction,
    pub direction: Direction,
    pub match_criteria: RuleMatch,
    pub source: RuleSource,
    pub created_ts: i64,
    pub updated_ts: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowContext {
    pub flow_id: String,
    pub direction: Direction,
    pub protocol: Protocol,
    pub dest_ip: IpAddr,
    pub dest_port: u16,
    pub dest_host: Option<String>,
    pub country: Option<String>,
    pub pid: u32,
    pub ppid: u32,
    pub app_id: Option<String>,
    pub bundle_id: Option<String>,
    #[serde(default)]
    pub ancestor_app_ids: Vec<String>,
    #[serde(default)]
    pub is_loopback: bool,
    #[serde(default)]
    pub is_dhcp_ndp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStage {
    PanicKillswitch,
    AppIsolation,
    InboundListeningPort,
    GeoCidrBlock,
    CustomRule,
    DefaultPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub action: RuleAction,
    pub stage: DecisionStage,
    pub matched_rule_id: Option<String>,
    pub matched_rule_name: Option<String>,
    pub reason: String,
    pub rule_snapshot_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedEvent {
    pub id: Option<i64>,
    pub ts_ms: i64,
    pub flow_id: Option<String>,
    pub direction: Direction,
    pub pid: u32,
    pub ppid: u32,
    pub app_id: Option<String>,
    pub app_name: String,
    pub binary_path: String,
    pub binary_hash: Option<String>,
    pub signer: Option<String>,
    pub dest_host: Option<String>,
    pub dest_ip: String,
    pub dest_port: u16,
    pub proto: Protocol,
    pub country: Option<String>,
    pub rule_id: Option<String>,
    pub rule_snapshot_json: Option<String>,
    pub severity: String,
    pub bytes: Option<u64>,
    pub packets: u64,
    pub dedup_count: u64,
    pub first_ts_ms: Option<i64>,
    pub last_ts_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageHourly {
    pub bucket_ts: i64,
    pub app_id: String,
    pub app_name: String,
    pub proto: Protocol,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPort {
    pub protocol: Protocol,
    pub bind_addr: String,
    pub port: u16,
    pub pid: u32,
    pub process_name: String,
    pub exposed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeFirewallMode {
    Observe,
    Coexist,
    Manage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeFirewallRule {
    pub source: String,
    pub owner: String,
    pub target: String,
    pub action: String,
    pub enabled: bool,
    pub ingall_owned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeFirewallStatus {
    pub mode: NativeFirewallMode,
    pub alf_enabled: Option<bool>,
    pub pf_accessible: bool,
    pub extension_activated: bool,
    pub rules: Vec<NativeFirewallRule>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub backend_name: String,
    pub os: String,
    pub live_packet_enforcement: bool,
    pub tcp_v4: bool,
    pub tcp_v6: bool,
    pub udp_v4: bool,
    pub udp_v6: bool,
    pub direction_outbound: bool,
    pub direction_inbound: bool,
    pub existing_flow_revoke: bool,
    pub byte_accounting: bool,
    pub process_attribution: bool,
    pub native_firewall_observe: bool,
    pub native_firewall_coexist: bool,
    pub listening_ports_observe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonSettings {
    pub default_policy: RuleAction,
    pub panic_mode: bool,
    pub panic_allow_loopback: bool,
    pub panic_allow_dhcp_ndp: bool,
    pub prompt_timeout_secs: u64,
    pub native_firewall_mode: NativeFirewallMode,
    pub retention_days: u32,
}

impl Default for DaemonSettings {
    fn default() -> Self {
        Self {
            default_policy: RuleAction::Allow,
            panic_mode: false,
            panic_allow_loopback: true,
            panic_allow_dhcp_ndp: true,
            prompt_timeout_secs: 15,
            native_firewall_mode: NativeFirewallMode::Coexist,
            retention_days: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPrompt {
    pub prompt_id: String,
    pub flow: FlowContext,
    pub app_name: String,
    pub created_ts_ms: i64,
    pub expires_ts_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptDecision {
    AllowOnce,
    AlwaysAllow,
    BlockOnce,
    AlwaysBlock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveFlow {
    pub flow_id: String,
    pub app_id: Option<String>,
    pub app_name: String,
    pub direction: Direction,
    pub protocol: Protocol,
    pub dest_ip: String,
    pub dest_port: u16,
    pub dest_host: Option<String>,
    pub country: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub started_ts_ms: i64,
    pub last_seen_ts_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppThroughput {
    pub app_name: String,
    pub bytes_in_per_sec: u64,
    pub bytes_out_per_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThroughputSample {
    pub ts_ms: i64,
    pub bytes_in_per_sec: u64,
    pub bytes_out_per_sec: u64,
    pub blocked_per_sec: u64,
    pub per_app: Vec<AppThroughput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleJournalEntry {
    pub id: i64,
    pub ts_ms: i64,
    pub operation: String,
    pub target_id: String,
    pub before_json: Option<String>,
    pub after_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatFinding {
    pub id: String,
    pub severity: String, // "critical" | "high" | "medium" | "low"
    pub category: String, // "exposed_port" | "signature_mismatch" | "beacon_pattern" | "bypass_guard"
    pub title: String,
    pub detail: String,
    pub app_name: String,
    pub pid: Option<u32>,
    pub remediation: String,
    pub ts_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyExport {
    pub schema_version: String,
    pub exported_ts: i64,
    pub settings: DaemonSettings,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsSnapshot {
    pub daemon_version: String,
    pub api_version: String,
    pub uptime_secs: u64,
    pub db_journal_entries: u64,
    pub active_flows: usize,
    pub pending_prompts: usize,
    pub recent_logs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub api_version: String,
    pub pid: u32,
    pub uptime_secs: u64,
    pub panic_mode: bool,
    pub default_policy: RuleAction,
    pub active_rules_count: usize,
    pub isolated_apps_count: usize,
    pub blocked_events_count: u64,
    pub capabilities: BackendCapabilities,
}
