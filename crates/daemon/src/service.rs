use chrono::Utc;
use ingall_core::{
    ActiveFlow, AppIdentity, AppThroughput, BlockedEvent, CompiledPolicy, DaemonStatus,
    DiagnosticsSnapshot, Direction, IpcCommand, IpcError, IpcRequestEnvelope, IpcResponseData,
    IpcResponseEnvelope, PeerIdentity, PendingPrompt, PolicyExport, PromptDecision, Protocol, Rule,
    RuleAction, RuleMatch, RuleScope, RuleSource, ThreatFinding, ThroughputSample, API_VERSION,
};
use ingall_geoip::GeoIpResolver;
use ingall_osnet::FirewallBackend;
use ingall_storage::Storage;
use ingall_sweep::run_deterministic_sweep;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Bounded telemetry channel capacity (S5: drops telemetry under flood, never blocks verdicts).
const TELEMETRY_QUEUE_CAPACITY: usize = 256;
const MAX_ACTIVE_FLOWS: usize = 200;
const MAX_THROUGHPUT_SAMPLES: usize = 3600;
const MAX_PENDING_PROMPTS: usize = 64;
const MAX_RECENT_LOGS: usize = 100;

pub struct DaemonService {
    storage: Arc<Mutex<Storage>>,
    backend: Arc<dyn FirewallBackend>,
    geoip: GeoIpResolver,
    started_at: Instant,
    telemetry_tx: mpsc::Sender<BlockedEvent>,
    active_flows: Mutex<Vec<ActiveFlow>>,
    throughput_history: Mutex<VecDeque<ThroughputSample>>,
    pending_prompts: Mutex<HashMap<String, PendingPrompt>>,
    recent_logs: Mutex<VecDeque<String>>,
}

impl DaemonService {
    pub fn new(storage: Storage, backend: Arc<dyn FirewallBackend>) -> Result<Self, String> {
        let storage = Arc::new(Mutex::new(storage));

        // Retention: drop blocked-alert history older than settings.retention_days.
        {
            let guard = storage
                .lock()
                .map_err(|_| "storage lock poisoned".to_string())?;
            if let Ok(settings) = guard.get_settings() {
                let cutoff = Utc::now().timestamp_millis()
                    - settings.retention_days.max(1) as i64 * 86_400_000;
                let _ = guard.prune_blocked_events(cutoff);
            }
        }

        // Ensure baseline host apps exist if DB is brand new (real macOS system binaries)
        {
            let guard = storage
                .lock()
                .map_err(|_| "storage lock poisoned".to_string())?;
            if guard.list_apps().map_err(|e| e.to_string())?.is_empty() {
                let now = Utc::now().timestamp();
                for (id, name, path, bundle) in [
                    ("app-curl", "curl", "/usr/bin/curl", Some("com.apple.curl")),
                    (
                        "app-safari",
                        "Safari",
                        "/Applications/Safari.app/Contents/MacOS/Safari",
                        Some("com.apple.Safari"),
                    ),
                    ("app-ssh", "ssh", "/usr/bin/ssh", Some("com.apple.openssh")),
                    (
                        "app-python3",
                        "python3",
                        "/usr/bin/python3",
                        Some("com.apple.python3"),
                    ),
                ] {
                    let _ = guard.upsert_app(&AppIdentity {
                        app_id: id.into(),
                        display_name: name.into(),
                        canonical_path: path.into(),
                        bundle_id: bundle.map(String::from),
                        code_requirement: None,
                        signer: Some("Apple System".into()),
                        package_id: None,
                        binary_hash: None,
                        isolated: false,
                        signature_mismatch: false,
                        last_seen_ts: now,
                    });
                }
            }
        }

        // Bounded background telemetry writer (S5: off verdict hot path)
        let (telemetry_tx, mut telemetry_rx) =
            mpsc::channel::<BlockedEvent>(TELEMETRY_QUEUE_CAPACITY);
        let storage_bg = Arc::clone(&storage);
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move {
                while let Some(ev) = telemetry_rx.recv().await {
                    if let Ok(guard) = storage_bg.lock() {
                        let _ = guard.record_blocked_event(&ev);
                    }
                }
            });
        }

        let svc = Self {
            storage,
            backend,
            geoip: GeoIpResolver::default(),
            started_at: Instant::now(),
            telemetry_tx,
            active_flows: Mutex::new(Vec::new()),
            throughput_history: Mutex::new(VecDeque::with_capacity(MAX_THROUGHPUT_SAMPLES)),
            pending_prompts: Mutex::new(HashMap::new()),
            recent_logs: Mutex::new(VecDeque::with_capacity(MAX_RECENT_LOGS)),
        };
        svc.push_log("ingalld initialized and loaded persisted policy");
        // Compile & apply persisted policy immediately on startup (S2 / S6 recovery).
        // A failed apply (e.g. rejected firewall rules) must NOT take the control
        // plane down: keep serving IPC/telemetry and surface the error in logs so
        // the UI can stay connected and show the problem instead of going offline.
        if let Err(e) = svc.recompile_and_apply() {
            let msg = format!("Initial policy apply failed (daemon kept running): {e}");
            tracing::error!("{msg}");
            svc.push_log(msg);
        }
        Ok(svc)
    }

    pub(crate) fn push_log(&self, msg: impl Into<String>) {
        if let Ok(mut logs) = self.recent_logs.lock() {
            if logs.len() >= MAX_RECENT_LOGS {
                logs.pop_front();
            }
            logs.push_back(format!(
                "[{}] {}",
                Utc::now().format("%H:%M:%S"),
                msg.into()
            ));
        }
    }

    pub fn recompile_and_apply(&self) -> Result<usize, String> {
        let (settings, apps, rules) = {
            let guard = self
                .storage
                .lock()
                .map_err(|_| "storage lock poisoned".to_string())?;
            let settings = guard.get_settings().map_err(|e| e.to_string())?;
            let apps = guard.list_apps().map_err(|e| e.to_string())?;
            let rules = guard.list_rules().map_err(|e| e.to_string())?;
            (settings, apps, rules)
        };
        let compiled =
            CompiledPolicy::compile(settings, &apps, rules).map_err(|e| e.to_string())?;
        let rule_count = compiled.rules.len();
        let report = match self.backend.apply_policy(&compiled) {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("Policy apply failed: {e}");
                self.push_log(msg.clone());
                return Err(msg);
            }
        };
        if let Some(summary) = self.backend.enforcement_summary() {
            self.push_log(format!(
                "Policy applied ({} active rule(s)); {}",
                rule_count, summary
            ));
        }

        // Sync tracked active flows with backend's surviving flow set
        if let Ok(surviving) = self.backend.active_flow_ids() {
            if let Ok(mut flows) = self.active_flows.lock() {
                flows.retain(|f| surviving.contains(&f.flow_id));
            }
        }
        Ok(report.revoked_active_flows)
    }

    /// Expire timed-out prompts fail-closed (block) and log them (§4 / S6).
    fn reap_expired_prompts(&self) {
        let now_ms = Utc::now().timestamp_millis();
        let mut expired = Vec::new();
        if let Ok(mut prompts) = self.pending_prompts.lock() {
            prompts.retain(|_, p| {
                if p.expires_ts_ms <= now_ms {
                    expired.push(p.clone());
                    false
                } else {
                    true
                }
            });
        }
        for p in expired {
            self.push_log(format!(
                "Prompt {} timed out fail-closed (blocked {}:{} for {})",
                p.prompt_id, p.flow.dest_ip, p.flow.dest_port, p.app_name
            ));
            let ev = BlockedEvent {
                id: None,
                ts_ms: now_ms,
                flow_id: Some(p.flow.flow_id.clone()),
                direction: p.flow.direction,
                pid: p.flow.pid,
                ppid: p.flow.ppid,
                app_id: p.flow.app_id.clone(),
                app_name: p.app_name.clone(),
                binary_path: p.app_name.clone(),
                binary_hash: None,
                signer: None,
                dest_host: p.flow.dest_host.clone(),
                dest_ip: p.flow.dest_ip.to_string(),
                dest_port: p.flow.dest_port,
                proto: p.flow.protocol,
                country: p.flow.country.clone(),
                rule_id: Some("system:prompt-timeout".into()),
                rule_snapshot_json: None,
                severity: "medium".into(),
                bytes: None,
                packets: 1,
                dedup_count: 1,
                first_ts_ms: None,
                last_ts_ms: None,
            };
            self.record_blocked_nonblocking(ev);
        }
    }

    /// Enqueue telemetry without ever blocking the verdict path (S5).
    pub fn record_blocked_nonblocking(&self, ev: BlockedEvent) {
        if self.telemetry_tx.try_send(ev.clone()).is_err() {
            if let Ok(guard) = self.storage.try_lock() {
                let _ = guard.record_blocked_event(&ev);
            }
        }
    }

    pub fn lookup_country(&self, ip: std::net::IpAddr) -> Option<String> {
        self.geoip.lookup(ip).map(|g| g.country_code)
    }

    /// Map a freshly discovered process to the durable `AppIdentity` row.
    /// Existing rows are matched by app id, bundle id, canonical path or
    /// shared `.app` bundle (so identity upgrades keep isolation state and the
    /// operator's earlier selection). Returns the effective identity and
    /// whether the stored row changed (policy must be recompiled).
    pub fn resolve_or_register_app(&self, candidate: AppIdentity) -> (AppIdentity, bool) {
        let Ok(guard) = self.storage.lock() else {
            return (candidate, false);
        };
        let apps = guard.list_apps().unwrap_or_default();
        let cand_bundle = crate::apps::bundle_root(&candidate.canonical_path);
        let existing = apps.iter().find(|a| {
            a.app_id == candidate.app_id
                || (a.bundle_id.is_some() && a.bundle_id == candidate.bundle_id)
                || a.canonical_path == candidate.canonical_path
                || (cand_bundle.is_some()
                    && crate::apps::bundle_root(&a.canonical_path) == cand_bundle)
        });
        if let Some(found) = existing {
            let mut resolved = found.clone();
            let mut changed = false;
            if resolved.display_name != candidate.display_name {
                resolved.display_name = candidate.display_name.clone();
                changed = true;
            }
            if resolved.bundle_id != candidate.bundle_id {
                resolved.bundle_id = candidate.bundle_id.clone();
                changed = true;
            }
            if resolved.canonical_path != candidate.canonical_path {
                resolved.canonical_path = candidate.canonical_path.clone();
                changed = true;
            }
            if changed {
                let _ = guard.upsert_app(&resolved);
            }
            return (resolved, changed);
        }
        let _ = guard.upsert_app(&candidate);
        (candidate, false)
    }

    /// True when the backend is actually dropping packets (root PF anchor or
    /// the signed Network Extension), false for observe-only dev runs.
    pub fn enforcement_active(&self) -> bool {
        self.backend.enforcement_active()
    }

    /// Ask the backend to enforce the active policy for a whole process
    /// observed as blocked (Linux cgroup / Windows per-exe firewall rule).
    pub fn enforce_process(&self, app_key: &str, pid: u32) -> Result<bool, String> {
        self.backend
            .enforce_process(app_key, pid)
            .map_err(|e| e.to_string())
    }

    /// Ask the backend to enforce the active policy against one destination
    /// observed for a blocked flow. Returns Ok(true) when newly enforced.
    pub fn enforce_destination(
        &self,
        app_key: &str,
        ip: std::net::IpAddr,
    ) -> Result<bool, String> {
        self.backend
            .enforce_destination(app_key, ip)
            .map_err(|e| e.to_string())
    }

    pub fn evaluate_live_flow(
        &self,
        flow: &ingall_core::FlowContext,
    ) -> ingall_core::PolicyDecision {
        self.backend
            .evaluate_flow(flow)
            .unwrap_or_else(|_| ingall_core::PolicyDecision {
                action: RuleAction::Allow,
                stage: ingall_core::DecisionStage::DefaultPolicy,
                matched_rule_id: None,
                matched_rule_name: Some("Default Policy".into()),
                reason: "Fallback decision".into(),
                rule_snapshot_json: None,
            })
    }

    pub fn ensure_discovered_app(&self, app: AppIdentity) {
        if let Ok(guard) = self.storage.lock() {
            let exists = guard
                .list_apps()
                .ok()
                .map(|apps| apps.iter().any(|a| a.app_id == app.app_id))
                .unwrap_or(false);
            if !exists {
                let _ = guard.upsert_app(&app);
            }
        }
    }

    pub fn replace_live_flows(&self, flows: Vec<ActiveFlow>) {
        if let Ok(mut guard) = self.active_flows.lock() {
            *guard = flows.into_iter().take(MAX_ACTIVE_FLOWS).collect();
        }
    }

    pub fn push_throughput_sample(&self, sample: ThroughputSample) {
        if let Ok(mut hist) = self.throughput_history.lock() {
            if hist.len() >= MAX_THROUGHPUT_SAMPLES {
                hist.pop_front();
            }
            hist.push_back(sample);
        }
    }

    pub fn record_live_usage(
        &self,
        ts: i64,
        app_id: &str,
        app_name: &str,
        proto: Protocol,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        if let Ok(guard) = self.storage.lock() {
            let _ = guard.record_usage(ts, app_id, app_name, proto, bytes_in, bytes_out);
        }
    }

    pub fn seed_os_usage_baseline(
        &self,
        ts: i64,
        app_id: &str,
        app_name: &str,
        proto: Protocol,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        if let Ok(guard) = self.storage.lock() {
            let _ = guard.seed_usage_baseline(ts, app_id, app_name, proto, bytes_in, bytes_out);
        }
    }

    pub fn handle_request(
        &self,
        req: IpcRequestEnvelope,
        peer: &PeerIdentity,
    ) -> IpcResponseEnvelope {
        if req.api_version != API_VERSION {
            return err_resp(
                req.request_id,
                "UNSUPPORTED_API_VERSION",
                format!(
                    "Expected API version '{API_VERSION}', got '{}'",
                    req.api_version
                ),
            );
        }

        let required = req.command.required_role();
        if peer.role < required {
            return err_resp(
                req.request_id,
                "FORBIDDEN",
                format!(
                    "Peer role {:?} is insufficient for this command (requires {:?})",
                    peer.role, required
                ),
            );
        }

        self.reap_expired_prompts();

        match self.dispatch(req.command) {
            Ok(data) => IpcResponseEnvelope {
                api_version: API_VERSION.to_string(),
                request_id: req.request_id,
                ok: true,
                data: Some(data),
                error: None,
            },
            Err((code, msg)) => err_resp(req.request_id, code, msg),
        }
    }

    fn dispatch(&self, cmd: IpcCommand) -> Result<IpcResponseData, (&'static str, String)> {
        match cmd {
            IpcCommand::GetStatus => {
                let guard = self
                    .storage
                    .lock()
                    .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                let settings = guard
                    .get_settings()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                let rules = guard
                    .list_rules()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                let apps = guard
                    .list_apps()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                let blocked_count = guard
                    .count_blocked_events()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;

                Ok(IpcResponseData::Status(DaemonStatus {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    api_version: API_VERSION.to_string(),
                    pid: std::process::id(),
                    uptime_secs: self.started_at.elapsed().as_secs(),
                    panic_mode: settings.panic_mode,
                    default_policy: settings.default_policy,
                    active_rules_count: rules.iter().filter(|r| r.enabled).count(),
                    isolated_apps_count: apps.iter().filter(|a| a.isolated).count(),
                    blocked_events_count: blocked_count,
                    capabilities: self.backend.capabilities(),
                }))
            }
            IpcCommand::ListApps => {
                let guard = self
                    .storage
                    .lock()
                    .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                let apps = guard
                    .list_apps()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                Ok(IpcResponseData::Apps(apps))
            }
            IpcCommand::SetAppIsolation { app_id, isolated } => {
                let app = {
                    let guard = self
                        .storage
                        .lock()
                        .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                    guard
                        .set_app_isolation(&app_id, isolated)
                        .map_err(|e| ("NOT_FOUND", e.to_string()))?
                };
                self.recompile_and_apply()
                    .map_err(|e| ("POLICY_ERROR", e))?;
                self.push_log(format!(
                    "App '{}' isolation set to {}",
                    app.display_name, isolated
                ));
                Ok(IpcResponseData::App(app))
            }
            IpcCommand::ListRules => {
                let guard = self
                    .storage
                    .lock()
                    .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                let rules = guard
                    .list_rules()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                Ok(IpcResponseData::Rules(rules))
            }
            IpcCommand::CreateRule {
                name,
                priority,
                scope,
                action,
                direction,
                match_criteria,
            } => {
                let now = Utc::now().timestamp();
                let rule = Rule {
                    id: format!("rule-{}", Uuid::new_v4()),
                    name,
                    enabled: true,
                    priority,
                    scope,
                    action,
                    direction,
                    match_criteria,
                    source: RuleSource::User,
                    created_ts: now,
                    updated_ts: now,
                };
                ingall_core::validate_rule(&rule)
                    .map_err(|e| ("VALIDATION_ERROR", e.to_string()))?;
                {
                    let mut guard = self
                        .storage
                        .lock()
                        .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                    guard
                        .upsert_rule(&rule)
                        .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                }
                self.recompile_and_apply()
                    .map_err(|e| ("POLICY_ERROR", e))?;
                self.push_log(format!("Created rule '{}' ({:?})", rule.name, rule.action));
                Ok(IpcResponseData::Rule(rule))
            }
            IpcCommand::ToggleRule { rule_id, enabled } => {
                let rule = {
                    let mut guard = self
                        .storage
                        .lock()
                        .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                    guard
                        .toggle_rule(&rule_id, enabled)
                        .map_err(|e| ("NOT_FOUND", e.to_string()))?
                };
                self.recompile_and_apply()
                    .map_err(|e| ("POLICY_ERROR", e))?;
                Ok(IpcResponseData::Rule(rule))
            }
            IpcCommand::DeleteRule { rule_id } => {
                {
                    let mut guard = self
                        .storage
                        .lock()
                        .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                    guard
                        .delete_rule(&rule_id)
                        .map_err(|e| ("NOT_FOUND", e.to_string()))?;
                }
                self.recompile_and_apply()
                    .map_err(|e| ("POLICY_ERROR", e))?;
                Ok(IpcResponseData::Deleted { id: rule_id })
            }
            IpcCommand::SetPanic { enabled } => {
                {
                    let guard = self
                        .storage
                        .lock()
                        .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                    let mut settings = guard
                        .get_settings()
                        .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                    settings.panic_mode = enabled;
                    guard
                        .save_settings(&settings)
                        .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                    let cutoff = Utc::now().timestamp_millis()
                        - settings.retention_days.max(1) as i64 * 86_400_000;
                    let _ = guard.prune_blocked_events(cutoff);
                }
                let revoked = self
                    .recompile_and_apply()
                    .map_err(|e| ("POLICY_ERROR", e))?;
                self.push_log(format!(
                    "Panic killswitch {} ({} active flows revoked)",
                    if enabled { "ENGAGED" } else { "disengaged" },
                    revoked
                ));
                Ok(IpcResponseData::PanicState {
                    enabled,
                    revoked_flows: revoked,
                })
            }
            IpcCommand::ListAlerts { limit } => {
                let guard = self
                    .storage
                    .lock()
                    .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                let alerts = guard
                    .list_blocked_events(limit.clamp(1, 500))
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                Ok(IpcResponseData::Alerts(alerts))
            }
            IpcCommand::ClearAlerts => {
                let guard = self
                    .storage
                    .lock()
                    .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                let removed = guard
                    .clear_blocked_events()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                Ok(IpcResponseData::AlertsCleared { removed })
            }
            IpcCommand::ListPorts => {
                let ports = self
                    .backend
                    .list_listening_ports()
                    .map_err(|e| ("BACKEND_ERROR", e.to_string()))?;
                Ok(IpcResponseData::Ports(ports))
            }
            IpcCommand::ListUsage { hours } => {
                let guard = self
                    .storage
                    .lock()
                    .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                let usage = guard
                    .list_usage(hours.clamp(1, 24 * 365))
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                Ok(IpcResponseData::Usage(usage))
            }
            IpcCommand::GetNativeFirewall => {
                let status = self
                    .backend
                    .observe_native_firewall()
                    .map_err(|e| ("BACKEND_ERROR", e.to_string()))?;
                Ok(IpcResponseData::NativeFirewall(status))
            }
            IpcCommand::GetSettings => {
                let guard = self
                    .storage
                    .lock()
                    .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                let settings = guard
                    .get_settings()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                Ok(IpcResponseData::Settings(settings))
            }
            IpcCommand::UpdateSettings { settings } => {
                {
                    let guard = self
                        .storage
                        .lock()
                        .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                    guard
                        .save_settings(&settings)
                        .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                }
                self.recompile_and_apply()
                    .map_err(|e| ("POLICY_ERROR", e))?;
                self.push_log("Daemon settings updated and policy recompiled");
                Ok(IpcResponseData::Settings(settings))
            }
            IpcCommand::DryRunFlow { mut flow } => {
                if flow.country.is_none() {
                    flow.country = self.geoip.lookup(flow.dest_ip).map(|g| g.country_code);
                }
                let decision = self
                    .backend
                    .evaluate_flow(&flow)
                    .map_err(|e| ("BACKEND_ERROR", e.to_string()))?;
                Ok(IpcResponseData::Decision(decision))
            }
            IpcCommand::SimulateFlow {
                mut flow,
                app_name,
                binary_path,
                bytes,
            } => {
                if flow.country.is_none() {
                    flow.country = self.geoip.lookup(flow.dest_ip).map(|g| g.country_code);
                }
                let decision = self
                    .backend
                    .evaluate_flow(&flow)
                    .map_err(|e| ("BACKEND_ERROR", e.to_string()))?;
                let proto = flow.protocol;
                let now_ms = Utc::now().timestamp_millis();

                match decision.action {
                    RuleAction::Block => {
                        let ev = BlockedEvent {
                            id: None,
                            ts_ms: now_ms,
                            flow_id: Some(flow.flow_id.clone()),
                            direction: flow.direction,
                            pid: flow.pid,
                            ppid: flow.ppid,
                            app_id: flow.app_id.clone(),
                            app_name: app_name.clone(),
                            binary_path,
                            binary_hash: None,
                            signer: None,
                            dest_host: flow.dest_host.clone(),
                            dest_ip: flow.dest_ip.to_string(),
                            dest_port: flow.dest_port,
                            proto: flow.protocol,
                            country: flow.country.clone(),
                            rule_id: decision.matched_rule_id.clone(),
                            rule_snapshot_json: decision.rule_snapshot_json.clone(),
                            severity: "high".into(),
                            bytes: Some(bytes),
                            packets: 1,
                            dedup_count: 1,
                            first_ts_ms: None,
                            last_ts_ms: None,
                        };
                        if let Ok(guard) = self.storage.lock() {
                            let _ = guard.record_blocked_event(&ev);
                        }
                        self.record_throughput_sample(now_ms, &app_name, 0, 0, 1);
                    }
                    RuleAction::Ask => {
                        let timeout_secs = self
                            .storage
                            .lock()
                            .ok()
                            .and_then(|g| g.get_settings().ok())
                            .map(|s| s.prompt_timeout_secs)
                            .unwrap_or(15);
                        if let Ok(mut prompts) = self.pending_prompts.lock() {
                            if prompts.len() < MAX_PENDING_PROMPTS {
                                let prompt_id = format!("prompt-{}", Uuid::new_v4());
                                prompts.insert(
                                    prompt_id.clone(),
                                    PendingPrompt {
                                        prompt_id,
                                        flow: flow.clone(),
                                        app_name: app_name.clone(),
                                        created_ts_ms: now_ms,
                                        expires_ts_ms: now_ms + (timeout_secs as i64 * 1000),
                                    },
                                );
                            }
                        }
                    }
                    RuleAction::Allow => {
                        let _ = self.backend.register_active_flow(flow.clone());
                        let (bin, bout) = match flow.direction {
                            Direction::Inbound => (bytes, 0),
                            Direction::Outbound | Direction::Both => (0, bytes),
                        };
                        if let Ok(mut flows) = self.active_flows.lock() {
                            if flows.len() >= MAX_ACTIVE_FLOWS {
                                flows.remove(0);
                            }
                            flows.push(ActiveFlow {
                                flow_id: flow.flow_id.clone(),
                                app_id: flow.app_id.clone(),
                                app_name: app_name.clone(),
                                direction: flow.direction,
                                protocol: flow.protocol,
                                dest_ip: flow.dest_ip.to_string(),
                                dest_port: flow.dest_port,
                                dest_host: flow.dest_host.clone(),
                                country: flow.country.clone(),
                                bytes_in: bin,
                                bytes_out: bout,
                                started_ts_ms: now_ms,
                                last_seen_ts_ms: now_ms,
                            });
                        }
                        self.record_throughput_sample(now_ms, &app_name, bin, bout, 0);
                        if let Ok(guard) = self.storage.lock() {
                            let _ = guard.record_usage(
                                Utc::now().timestamp(),
                                flow.app_id.as_deref().unwrap_or("unknown"),
                                &app_name,
                                if proto == Protocol::Any {
                                    Protocol::Tcp
                                } else {
                                    proto
                                },
                                bin,
                                bout,
                            );
                        }
                    }
                }
                Ok(IpcResponseData::Simulated {
                    decision,
                    protocol: proto,
                })
            }
            IpcCommand::ListActiveFlows => {
                let flows = self
                    .active_flows
                    .lock()
                    .map_err(|_| ("INTERNAL", "active_flows lock poisoned".into()))?
                    .clone();
                Ok(IpcResponseData::ActiveFlows(flows))
            }
            IpcCommand::GetThroughputHistory => {
                let hist: Vec<ThroughputSample> = self
                    .throughput_history
                    .lock()
                    .map_err(|_| ("INTERNAL", "throughput lock poisoned".into()))?
                    .iter()
                    .cloned()
                    .collect();
                Ok(IpcResponseData::Throughput(hist))
            }
            IpcCommand::ListPendingPrompts => {
                let prompts: Vec<PendingPrompt> = self
                    .pending_prompts
                    .lock()
                    .map_err(|_| ("INTERNAL", "prompts lock poisoned".into()))?
                    .values()
                    .cloned()
                    .collect();
                Ok(IpcResponseData::Prompts(prompts))
            }
            IpcCommand::DecidePrompt {
                prompt_id,
                decision,
            } => {
                let prompt = {
                    let mut prompts = self
                        .pending_prompts
                        .lock()
                        .map_err(|_| ("INTERNAL", "prompts lock poisoned".into()))?;
                    prompts.remove(&prompt_id).ok_or((
                        "NOT_FOUND",
                        format!("prompt {prompt_id} not found or expired"),
                    ))?
                };
                let (action, persist_rule) = match decision {
                    PromptDecision::AllowOnce => (RuleAction::Allow, false),
                    PromptDecision::AlwaysAllow => (RuleAction::Allow, true),
                    PromptDecision::BlockOnce => (RuleAction::Block, false),
                    PromptDecision::AlwaysBlock => (RuleAction::Block, true),
                };
                let mut created_rule_id = None;
                if persist_rule {
                    let now = Utc::now().timestamp();
                    let rule_id = format!("rule-{}", Uuid::new_v4());
                    let rule = Rule {
                        id: rule_id.clone(),
                        name: format!(
                            "{} {} → {}:{}",
                            if action == RuleAction::Allow {
                                "Allow"
                            } else {
                                "Block"
                            },
                            prompt.app_name,
                            prompt
                                .flow
                                .dest_host
                                .as_deref()
                                .unwrap_or(&prompt.flow.dest_ip.to_string()),
                            prompt.flow.dest_port
                        ),
                        enabled: true,
                        priority: 25,
                        scope: if prompt.flow.dest_host.is_some() {
                            RuleScope::Domain
                        } else {
                            RuleScope::Ip
                        },
                        action,
                        direction: prompt.flow.direction,
                        match_criteria: RuleMatch {
                            app_id: prompt.flow.app_id.clone(),
                            domain: prompt.flow.dest_host.clone(),
                            ip: if prompt.flow.dest_host.is_none() {
                                Some(prompt.flow.dest_ip.to_string())
                            } else {
                                None
                            },
                            port: Some(prompt.flow.dest_port),
                            protocol: Some(prompt.flow.protocol),
                            ..Default::default()
                        },
                        source: RuleSource::User,
                        created_ts: now,
                        updated_ts: now,
                    };
                    {
                        let mut guard = self
                            .storage
                            .lock()
                            .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                        guard
                            .upsert_rule(&rule)
                            .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                    }
                    self.recompile_and_apply()
                        .map_err(|e| ("POLICY_ERROR", e))?;
                    created_rule_id = Some(rule_id);
                }
                Ok(IpcResponseData::PromptResolved {
                    prompt_id,
                    action,
                    created_rule_id,
                })
            }
            IpcCommand::ExportPolicy => {
                let guard = self
                    .storage
                    .lock()
                    .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                let settings = guard
                    .get_settings()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                let rules = guard
                    .list_rules()
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                Ok(IpcResponseData::ExportedPolicy(PolicyExport {
                    schema_version: API_VERSION.to_string(),
                    exported_ts: Utc::now().timestamp(),
                    settings,
                    rules,
                }))
            }
            IpcCommand::ImportPolicy { rules, dry_run } => {
                let mut imported = 0;
                let mut skipped = 0;
                let mut errors = Vec::new();
                for mut r in rules {
                    if let Err(e) = ingall_core::validate_rule(&r) {
                        skipped += 1;
                        errors.push(e.to_string());
                        continue;
                    }
                    r.source = RuleSource::Imported;
                    if !dry_run {
                        let mut guard = self
                            .storage
                            .lock()
                            .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                        guard
                            .upsert_rule(&r)
                            .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                    }
                    imported += 1;
                }
                if !dry_run && imported > 0 {
                    self.recompile_and_apply()
                        .map_err(|e| ("POLICY_ERROR", e))?;
                }
                Ok(IpcResponseData::ImportResult {
                    imported,
                    skipped,
                    errors,
                    dry_run,
                })
            }
            IpcCommand::ListJournal { limit } => {
                let guard = self
                    .storage
                    .lock()
                    .map_err(|_| ("INTERNAL", "storage lock poisoned".into()))?;
                let entries = guard
                    .list_journal(limit.clamp(1, 200))
                    .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
                Ok(IpcResponseData::Journal(entries))
            }
            IpcCommand::RunThreatSweep => Ok(IpcResponseData::SweepFindings(
                self.compute_deterministic_sweep(),
            )),
            IpcCommand::GetDiagnostics => {
                let journal_entries = self
                    .storage
                    .lock()
                    .ok()
                    .and_then(|g| g.journal_count().ok())
                    .unwrap_or(0);
                let active_flows = self.active_flows.lock().map(|f| f.len()).unwrap_or(0);
                let pending_prompts = self.pending_prompts.lock().map(|p| p.len()).unwrap_or(0);
                let recent_logs = self
                    .recent_logs
                    .lock()
                    .map(|l| l.iter().cloned().collect())
                    .unwrap_or_default();
                Ok(IpcResponseData::Diagnostics(DiagnosticsSnapshot {
                    daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                    api_version: API_VERSION.to_string(),
                    uptime_secs: self.started_at.elapsed().as_secs(),
                    db_journal_entries: journal_entries,
                    active_flows,
                    pending_prompts,
                    recent_logs,
                }))
            }
        }
    }

    fn record_throughput_sample(
        &self,
        ts_ms: i64,
        app_name: &str,
        bytes_in: u64,
        bytes_out: u64,
        blocked: u64,
    ) {
        if let Ok(mut hist) = self.throughput_history.lock() {
            if hist.len() >= MAX_THROUGHPUT_SAMPLES {
                hist.pop_front();
            }
            hist.push_back(ThroughputSample {
                ts_ms,
                bytes_in_per_sec: bytes_in,
                bytes_out_per_sec: bytes_out,
                blocked_per_sec: blocked,
                per_app: vec![AppThroughput {
                    app_name: app_name.to_string(),
                    bytes_in_per_sec: bytes_in,
                    bytes_out_per_sec: bytes_out,
                }],
            });
        }
    }

    /// Deterministic Threat Sweep heuristics (delegated to `ingall-sweep`).
    fn compute_deterministic_sweep(&self) -> Vec<ThreatFinding> {
        let mut ports = self.backend.list_listening_ports().unwrap_or_default();
        let native_fw = self.backend.observe_native_firewall().ok();
        let (apps, alerts, rules) = self
            .storage
            .lock()
            .map(|g| {
                (
                    g.list_apps().unwrap_or_default(),
                    g.list_blocked_events(100).unwrap_or_default(),
                    g.list_rules().unwrap_or_default(),
                )
            })
            .unwrap_or_default();

        // Ports already covered by an enabled localhost-only inbound rule are
        // mitigated and must not keep showing up as exposed-port findings.
        let restricted_ports: std::collections::HashSet<u16> = rules
            .iter()
            .filter(|r| {
                r.enabled
                    && r.action == RuleAction::Block
                    && r.scope == RuleScope::ListeningPort
                    && r.match_criteria.localhost_only
            })
            .filter_map(|r| r.match_criteria.port)
            .collect();
        for p in &mut ports {
            if restricted_ports.contains(&p.port) {
                p.exposed = false;
            }
        }

        run_deterministic_sweep(&apps, &ports, &alerts, native_fw.as_ref())
    }
}

fn err_resp(request_id: String, code: &str, message: String) -> IpcResponseEnvelope {
    IpcResponseEnvelope {
        api_version: API_VERSION.to_string(),
        request_id,
        ok: false,
        data: None,
        error: Some(IpcError {
            code: code.to_string(),
            message,
            details: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ingall_core::{DaemonSettings, FlowContext, PeerRole};
    use ingall_osnet::synthetic::SyntheticBackend;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_service() -> DaemonService {
        let store = Storage::open_in_memory().unwrap();
        let backend = Arc::new(SyntheticBackend::new());
        DaemonService::new(store, backend).unwrap()
    }

    fn operator_peer() -> PeerIdentity {
        PeerIdentity {
            uid: 501,
            gid: 20,
            pid: Some(100),
            executable_path: Some("/usr/local/bin/ingall".into()),
            role: PeerRole::Operator,
        }
    }

    #[test]
    fn test_s3_readonly_peer_cannot_mutate_policy() {
        let svc = make_service();
        let readonly_peer = PeerIdentity {
            uid: 9999,
            gid: 9999,
            pid: Some(12345),
            executable_path: Some("/tmp/untrusted".into()),
            role: PeerRole::ReadOnly,
        };
        let req = IpcRequestEnvelope {
            api_version: API_VERSION.into(),
            request_id: "req-1".into(),
            command: IpcCommand::SetPanic { enabled: true },
        };
        let resp = svc.handle_request(req, &readonly_peer);
        assert!(!resp.ok);
        assert_eq!(resp.error.unwrap().code, "FORBIDDEN");
    }

    #[test]
    fn test_s1_s6_panic_revokes_active_flows_and_persists() {
        let svc = make_service();
        let op = operator_peer();

        let flow = FlowContext {
            flow_id: "f-live-1".into(),
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            dest_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dest_port: 443,
            dest_host: Some("one.one.one.one".into()),
            country: Some("US".into()),
            pid: 555,
            ppid: 1,
            app_id: Some("app-curl".into()),
            bundle_id: Some("com.apple.curl".into()),
            ancestor_app_ids: vec![],
            is_loopback: false,
            is_dhcp_ndp: false,
        };

        let sim = svc.handle_request(
            IpcRequestEnvelope {
                api_version: API_VERSION.into(),
                request_id: "r1".into(),
                command: IpcCommand::SimulateFlow {
                    flow: flow.clone(),
                    app_name: "curl".into(),
                    binary_path: "/usr/bin/curl".into(),
                    bytes: 1024,
                },
            },
            &op,
        );
        assert!(sim.ok);

        let panic_resp = svc.handle_request(
            IpcRequestEnvelope {
                api_version: API_VERSION.into(),
                request_id: "r2".into(),
                command: IpcCommand::SetPanic { enabled: true },
            },
            &op,
        );
        assert!(panic_resp.ok);
        match panic_resp.data.unwrap() {
            IpcResponseData::PanicState {
                enabled,
                revoked_flows,
            } => {
                assert!(enabled);
                assert_eq!(revoked_flows, 1);
            }
            _ => panic!("expected PanicState"),
        }
    }

    #[test]
    fn test_phase2_ask_prompt_always_block_creates_rule() {
        let svc = make_service();
        let op = operator_peer();

        let settings = DaemonSettings {
            default_policy: RuleAction::Ask,
            ..Default::default()
        };
        svc.handle_request(
            IpcRequestEnvelope {
                api_version: API_VERSION.into(),
                request_id: "s1".into(),
                command: IpcCommand::UpdateSettings { settings },
            },
            &op,
        );

        let flow = FlowContext {
            flow_id: "f-ask-1".into(),
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            dest_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dest_port: 443,
            dest_host: Some("unknown.example".into()),
            country: Some("US".into()),
            pid: 777,
            ppid: 1,
            app_id: Some("app-curl".into()),
            bundle_id: None,
            ancestor_app_ids: vec![],
            is_loopback: false,
            is_dhcp_ndp: false,
        };

        svc.handle_request(
            IpcRequestEnvelope {
                api_version: API_VERSION.into(),
                request_id: "s2".into(),
                command: IpcCommand::SimulateFlow {
                    flow,
                    app_name: "curl".into(),
                    binary_path: "/usr/bin/curl".into(),
                    bytes: 256,
                },
            },
            &op,
        );

        let list = svc.handle_request(
            IpcRequestEnvelope {
                api_version: API_VERSION.into(),
                request_id: "s3".into(),
                command: IpcCommand::ListPendingPrompts,
            },
            &op,
        );
        let prompt_id = match list.data.unwrap() {
            IpcResponseData::Prompts(ps) => {
                assert_eq!(ps.len(), 1);
                ps[0].prompt_id.clone()
            }
            _ => panic!("expected Prompts"),
        };

        let resolved = svc.handle_request(
            IpcRequestEnvelope {
                api_version: API_VERSION.into(),
                request_id: "s4".into(),
                command: IpcCommand::DecidePrompt {
                    prompt_id,
                    decision: PromptDecision::AlwaysBlock,
                },
            },
            &op,
        );
        assert!(resolved.ok);
        match resolved.data.unwrap() {
            IpcResponseData::PromptResolved {
                action,
                created_rule_id,
                ..
            } => {
                assert_eq!(action, RuleAction::Block);
                assert!(created_rule_id.is_some());
            }
            _ => panic!("expected PromptResolved"),
        }
    }

    #[test]
    fn test_phase2_policy_export_and_dry_run_import() {
        let svc = make_service();
        let op = operator_peer();

        let exp = svc.handle_request(
            IpcRequestEnvelope {
                api_version: API_VERSION.into(),
                request_id: "e1".into(),
                command: IpcCommand::ExportPolicy,
            },
            &op,
        );
        assert!(exp.ok);

        let bad_rule = Rule {
            id: "bad-1".into(),
            name: "".into(),
            enabled: true,
            priority: 10,
            scope: RuleScope::Cidr,
            action: RuleAction::Block,
            direction: Direction::Outbound,
            match_criteria: RuleMatch {
                cidr: Some("not-a-cidr".into()),
                ..Default::default()
            },
            source: RuleSource::User,
            created_ts: 1,
            updated_ts: 1,
        };
        let imp = svc.handle_request(
            IpcRequestEnvelope {
                api_version: API_VERSION.into(),
                request_id: "e2".into(),
                command: IpcCommand::ImportPolicy {
                    rules: vec![bad_rule],
                    dry_run: true,
                },
            },
            &op,
        );
        assert!(imp.ok);
        match imp.data.unwrap() {
            IpcResponseData::ImportResult {
                imported,
                skipped,
                dry_run,
                ..
            } => {
                assert_eq!(imported, 0);
                assert_eq!(skipped, 1);
                assert!(dry_run);
            }
            _ => panic!("expected ImportResult"),
        }
    }

    #[test]
    fn test_ipc_security_unknown_fields_and_version_mismatch_rejected() {
        let svc = make_service();
        let op = operator_peer();

        // Unknown field in IPC envelope must be rejected (deny_unknown_fields)
        let bad_json = r#"{"api_version":"v1","request_id":"1","command":{"type":"get_status"},"extra_injected":true}"#;
        assert!(serde_json::from_str::<IpcRequestEnvelope>(bad_json).is_err());

        // Unsupported API version must be rejected cleanly
        let resp = svc.handle_request(
            IpcRequestEnvelope {
                api_version: "v999".into(),
                request_id: "v-err".into(),
                command: IpcCommand::GetStatus,
            },
            &op,
        );
        assert!(!resp.ok);
        assert_eq!(resp.error.unwrap().code, "UNSUPPORTED_API_VERSION");
    }
}
