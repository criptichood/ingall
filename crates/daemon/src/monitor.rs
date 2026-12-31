use crate::service::DaemonService;
use chrono::Utc;
use ingall_core::{
    ActiveFlow, AppIdentity, AppThroughput, BlockedEvent, Direction, FlowContext, Protocol,
    RuleAction, ThroughputSample,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, warn};

/// Spawn the live telemetry + enforcement sampler on macOS.
///
/// Every second it reads:
/// * real per-process byte counters (`nettop`) for throughput accounting, and
/// * real TCP/UDP sockets (`lsof -F`) attributed to applications via
///   `proc_pidpath` → `.app` bundle → `CFBundleIdentifier` (see `apps.rs`).
///
/// Each connection is evaluated against the compiled policy. Allowed flows
/// become active flows. Blocked flows are recorded, and when a root PF anchor
/// is active the destination is added to `<ingall_isolated_ips>` so the kernel
/// drops it immediately (PF cannot match processes, so the destination set is
/// learned from the app's own sockets).
pub fn spawn_macos_live_monitor(service: Arc<DaemonService>) {
    #[cfg(target_os = "macos")]
    {
        tokio::spawn(async move {
            let mut prev_nettop: HashMap<String, (u64, u64)> = HashMap::new();
            let mut last_tick: Option<std::time::Instant> = None;
            // 1-second cadence: the UI interpolates continuously between samples,
            // so finer samples make the live waveform feel like a stream.
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let tick_at = std::time::Instant::now();
                let dt_ms = last_tick
                    .map(|prev| tick_at.duration_since(prev).as_millis().max(1) as u64)
                    .unwrap_or(1000);
                last_tick = Some(tick_at);
                let svc = Arc::clone(&service);
                let prev_snapshot = prev_nettop.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let nettop = sample_macos_nettop();
                    let conns = sample_macos_connections();
                    (nettop, conns)
                })
                .await;

                match res {
                    Ok((nettop, conns)) => {
                        ingest_sample(&svc, &prev_snapshot, &nettop, conns, dt_ms);
                        prev_nettop = nettop;
                    }
                    Err(e) => {
                        warn!(error = %e, "macOS live monitor tick failed");
                    }
                }
            }
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = service;
    }
}

#[cfg(target_os = "macos")]
fn sample_macos_nettop() -> HashMap<String, (u64, u64)> {
    let mut map = HashMap::new();
    let Ok(out) = std::process::Command::new("/usr/bin/nettop")
        .args(["-P", "-L", "1", "-J", "bytes_in,bytes_out", "-x"])
        .output()
    else {
        return map;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 3 {
            continue;
        }
        let proc_key = parts[0].trim();
        if proc_key.is_empty() {
            continue;
        }
        let bin = parts[1].trim().parse::<u64>().unwrap_or(0);
        let bout = parts[2].trim().parse::<u64>().unwrap_or(0);
        map.insert(proc_key.to_string(), (bin, bout));
    }
    map
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawConn {
    pid: u32,
    command: String,
    protocol: Protocol,
    dest_ip: IpAddr,
    dest_port: u16,
    is_loopback: bool,
}

/// Parse the remote endpoint of an `lsof -F n` name field (`local->remote`).
#[cfg(target_os = "macos")]
fn parse_remote_endpoint(name: &str) -> Option<(IpAddr, u16)> {
    let (_, remote) = name.split_once("->")?;
    let (ip_part, port_part) = if let Some(rest) = remote.strip_prefix('[') {
        let (ip, port) = rest.split_once("]:")?;
        (ip, port)
    } else {
        remote.rsplit_once(':')?
    };
    let ip_clean = ip_part.split('%').next().unwrap_or(ip_part);
    let ip = ip_clean.parse::<IpAddr>().ok()?;
    let port = port_part.parse::<u16>().ok()?;
    Some((ip, port))
}

/// Non-routable / local-only destinations that shouldn't be tracked as
/// internet flows (loopback, unspecified, multicast, link-local).
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn is_local_only(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Parse `lsof +c 0 -nP -i -F pcnPT` field output into connections.
#[cfg(target_os = "macos")]
fn parse_lsof_field_output(text: &str) -> Vec<RawConn> {
    let mut out = Vec::new();
    let mut pid = 0u32;
    let mut command = String::new();
    let mut proto = Protocol::Any;
    let mut name: Option<String> = None;
    let mut state: Option<String> = None;

    let flush = |out: &mut Vec<RawConn>,
                 pid: u32,
                 command: &str,
                 proto: Protocol,
                 name: &Option<String>,
                 state: &Option<String>| {
        if pid == 0 {
            return;
        }
        let Some(n) = name.as_deref() else {
            return;
        };
        // Only established TCP sessions or connected UDP sockets carry a peer.
        if proto == Protocol::Tcp && state.as_deref() != Some("ESTABLISHED") {
            return;
        }
        let Some((dest_ip, dest_port)) = parse_remote_endpoint(n) else {
            return;
        };
        out.push(RawConn {
            pid,
            command: command.to_string(),
            protocol: proto,
            dest_ip,
            dest_port,
            is_loopback: is_local_only(dest_ip),
        });
    };

    for line in text.lines() {
        let mut chars = line.chars();
        let Some(tag) = chars.next() else { continue };
        let value = chars.as_str();
        match tag {
            'p' => {
                flush(&mut out, pid, &command, proto, &name, &state);
                pid = value.trim().parse::<u32>().unwrap_or(0);
                command.clear();
                proto = Protocol::Any;
                name = None;
                state = None;
            }
            'c' => command = value.to_string(),
            'f' => {
                flush(&mut out, pid, &command, proto, &name, &state);
                proto = Protocol::Any;
                name = None;
                state = None;
            }
            'P' => {
                proto = match value.trim() {
                    "TCP" | "TCP6" => Protocol::Tcp,
                    "UDP" | "UDP6" => Protocol::Udp,
                    _ => Protocol::Any,
                }
            }
            'n' => name = Some(value.to_string()),
            'T' => {
                if let Some(st) = value.strip_prefix("ST=") {
                    state = Some(st.to_string());
                }
            }
            _ => {}
        }
    }
    flush(&mut out, pid, &command, proto, &name, &state);
    out
}

#[cfg(target_os = "macos")]
fn sample_macos_connections() -> Vec<RawConn> {
    let Ok(out) = std::process::Command::new("/usr/sbin/lsof")
        .args(["+c", "0", "-nP", "-i", "-F", "pcnPT"])
        .output()
    else {
        return Vec::new();
    };
    parse_lsof_field_output(&String::from_utf8_lossy(&out.stdout))
}

/// Resolve (and cache per tick) the durable app identity for a process. Helpers
/// inside the same `.app` bundle share one identity with the main app.
#[cfg(target_os = "macos")]
fn resolve_cached(
    service: &DaemonService,
    cache: &mut HashMap<u32, AppIdentity>,
    needs_recompile: &mut bool,
    pid: u32,
    fallback_command: &str,
    now_s: i64,
) -> AppIdentity {
    if let Some(a) = cache.get(&pid) {
        return a.clone();
    }
    let candidate = if pid > 0 {
        crate::apps::resolve_process(pid, fallback_command, now_s)
    } else {
        crate::apps::cli_identity(fallback_command, now_s)
    };
    let (effective, identity_changed) = service.resolve_or_register_app(candidate);
    if identity_changed {
        *needs_recompile = true;
    }
    cache.insert(pid, effective.clone());
    effective
}

#[cfg(target_os = "macos")]
fn ingest_sample(
    service: &DaemonService,
    prev_nettop: &HashMap<String, (u64, u64)>,
    curr_nettop: &HashMap<String, (u64, u64)>,
    conns: Vec<RawConn>,
    dt_ms: u64,
) {
    let dt_ms = dt_ms.max(1);
    let per_sec = |bytes: u64| -> u64 { (bytes.saturating_mul(1000)) / dt_ms };
    let now_ms = Utc::now().timestamp_millis();
    let now_s = Utc::now().timestamp();

    // Per-pid identity cache shared by usage accounting and flow attribution,
    // so totals and flows use the same resolved app (bundle) identity.
    let mut resolved_by_pid: HashMap<u32, AppIdentity> = HashMap::new();
    let mut needs_recompile = false;

    // 1. Compute real per-process & aggregate bytes/sec delta (tick-sized window).
    // The first tick only records the cumulative counters as the baseline: the
    // nettop counters are "since boot", so recording them as usage would dump
    // arbitrary lifetime totals into the current hour. Usage accrues from real
    // deltas from the second tick onward.
    let initial_baseline = prev_nettop.is_empty();
    let mut total_in_delta = 0u64;
    let mut total_out_delta = 0u64;
    let mut per_app_rates: HashMap<String, (u64, u64)> = HashMap::new();
    let mut app_totals_by_pid: HashMap<u32, (u64, u64)> = HashMap::new();

    for (key, &(curr_in, curr_out)) in curr_nettop {
        // key format: "ProcessName.PID"
        let (proc_name, pid) = match key.rsplit_once('.') {
            Some((n, p)) => (n.to_string(), p.parse::<u32>().unwrap_or(0)),
            None => (key.clone(), 0),
        };
        if pid > 0 {
            app_totals_by_pid.insert(pid, (curr_in, curr_out));
        }
        if initial_baseline {
            continue;
        }
        if let Some(&(prev_in, prev_out)) = prev_nettop.get(key) {
            let din = curr_in.saturating_sub(prev_in);
            let dout = curr_out.saturating_sub(prev_out);
            if din > 0 || dout > 0 {
                let app = resolve_cached(
                    service,
                    &mut resolved_by_pid,
                    &mut needs_recompile,
                    pid,
                    &proc_name,
                    now_s,
                );
                total_in_delta = total_in_delta.saturating_add(din);
                total_out_delta = total_out_delta.saturating_add(dout);
                let entry = per_app_rates
                    .entry(app.display_name.clone())
                    .or_insert((0, 0));
                entry.0 = entry.0.saturating_add(din);
                entry.1 = entry.1.saturating_add(dout);
                service.record_live_usage(
                    now_s,
                    &app.app_id,
                    &app.display_name,
                    Protocol::Tcp,
                    din,
                    dout,
                );
            }
        }
    }

    // 2. Process real sockets: evaluate policy and enforce on blocked
    //    destinations when a packet engine is active.
    let mut live_flows = Vec::new();
    let mut blocked_this_tick = 0u64;
    let mut seen_flows: HashSet<String> = HashSet::new();
    let mut enforcement_logs: Vec<String> = Vec::new();

    for c in conns {
        if c.is_loopback {
            continue;
        }
        let flow_id = format!(
            "live-{}-{}-{}-{}",
            c.pid,
            c.dest_ip,
            c.dest_port,
            proto_tag(c.protocol)
        );
        if !seen_flows.insert(flow_id.clone()) {
            continue;
        }

        // Resolve (or reuse) the app identity for this pid; helpers inside the
        // same .app bundle share one identity with the main app.
        let app = resolve_cached(
            service,
            &mut resolved_by_pid,
            &mut needs_recompile,
            c.pid,
            &c.command,
            now_s,
        );

        let country = service.lookup_country(c.dest_ip);
        let flow_ctx = FlowContext {
            flow_id: flow_id.clone(),
            direction: Direction::Outbound,
            protocol: c.protocol,
            dest_ip: c.dest_ip,
            dest_port: c.dest_port,
            dest_host: None,
            country: country.clone(),
            pid: c.pid,
            ppid: 1,
            app_id: Some(app.app_id.clone()),
            bundle_id: app.bundle_id.clone(),
            ancestor_app_ids: vec![],
            is_loopback: false,
            is_dhcp_ndp: false,
        };

        let decision = service.evaluate_live_flow(&flow_ctx);
        if decision.action == RuleAction::Block {
            blocked_this_tick += 1;

            // Kernel enforcement. Backends that can match processes (Linux
            // cgroup, Windows per-exe firewall rule) block the whole process;
            // PF (macOS) has no process match and learns destination IPs.
            if service.enforcement_active() {
                match service.enforce_process(&app.app_id, c.pid) {
                    Ok(true) => enforcement_logs.push(format!(
                        "blocked process pid {} ({}) via {}",
                        c.pid,
                        app.display_name,
                        decision.matched_rule_name.as_deref().unwrap_or("policy")
                    )),
                    Ok(false) => {}
                    Err(e) => enforcement_logs.push(format!(
                        "process enforcement error for {} (pid {}): {e}",
                        app.display_name, c.pid
                    )),
                }
                match service.enforce_destination(&app.app_id, c.dest_ip) {
                    Ok(true) => enforcement_logs.push(format!(
                        "PF blocked destination {}:{} for {} ({})",
                        c.dest_ip,
                        c.dest_port,
                        app.display_name,
                        decision.matched_rule_name.as_deref().unwrap_or("policy")
                    )),
                    Ok(false) => {}
                    Err(e) => enforcement_logs.push(format!(
                        "PF enforcement error for {} ({}): {e}",
                        app.display_name, c.dest_ip
                    )),
                }
            }

            service.record_blocked_nonblocking(BlockedEvent {
                id: None,
                ts_ms: now_ms,
                flow_id: Some(flow_id),
                direction: Direction::Outbound,
                pid: c.pid,
                ppid: 1,
                app_id: Some(app.app_id.clone()),
                app_name: app.display_name.clone(),
                binary_path: app.canonical_path.clone(),
                binary_hash: None,
                signer: app.signer.clone(),
                dest_host: None,
                dest_ip: c.dest_ip.to_string(),
                dest_port: c.dest_port,
                proto: c.protocol,
                country,
                rule_id: decision.matched_rule_id,
                rule_snapshot_json: decision.rule_snapshot_json,
                severity: "high".into(),
                bytes: None,
                packets: 1,
                dedup_count: 1,
                first_ts_ms: None,
                last_ts_ms: None,
            });
        } else {
            let (bin, bout) = app_totals_by_pid.get(&c.pid).copied().unwrap_or((0, 0));
            live_flows.push(ActiveFlow {
                flow_id,
                app_id: Some(app.app_id.clone()),
                app_name: app.display_name.clone(),
                direction: Direction::Outbound,
                protocol: c.protocol,
                dest_ip: c.dest_ip.to_string(),
                dest_port: c.dest_port,
                dest_host: None,
                country,
                bytes_in: bin,
                bytes_out: bout,
                started_ts_ms: now_ms,
                last_seen_ts_ms: now_ms,
            });
        }
    }

    // Identity upgrades (e.g. helper binaries now mapped to their .app bundle)
    // must be republished to the compiled policy so isolation covers the bundle.
    if needs_recompile {
        if let Err(e) = service.recompile_and_apply() {
            service.push_log(format!("Policy recompile after app discovery failed: {e}"));
        }
    }
    for msg in enforcement_logs {
        service.push_log(msg);
    }

    // Update live active flows snapshot
    service.replace_live_flows(live_flows);

    // Push real throughput sample, normalized by the actual elapsed tick time.
    let per_app: Vec<AppThroughput> = per_app_rates
        .into_iter()
        .map(|(app_name, (bin, bout))| AppThroughput {
            app_name,
            bytes_in_per_sec: per_sec(bin),
            bytes_out_per_sec: per_sec(bout),
        })
        .collect();

    let in_bps = per_sec(total_in_delta);
    let out_bps = per_sec(total_out_delta);
    service.push_throughput_sample(ThroughputSample {
        ts_ms: now_ms,
        bytes_in_per_sec: in_bps,
        bytes_out_per_sec: out_bps,
        blocked_per_sec: blocked_this_tick,
        per_app,
    });

    debug!(in_bps, out_bps, dt_ms, "ingested live macOS network sample");
}

#[cfg(target_os = "macos")]
fn proto_tag(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Any => "any",
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn parses_lsof_field_stream_for_tcp_and_udp() {
        let sample = "\
p4242
cBrave Browser Helper
f10
PTCP
n192.168.1.10:51234->142.250.72.14:443
TST=ESTABLISHED
f11
PTCP
n127.0.0.1:3000
TST=LISTEN
f12
PUDP
n192.168.1.10:5353->8.8.8.8:53
p99
ccurl
f3
PTCP
n[fe80::1]:50000->[2001:4860:4860::8888]:443
TST=ESTABLISHED
";
        let conns = parse_lsof_field_output(sample);
        assert_eq!(conns.len(), 3, "{conns:?}");
        assert_eq!(conns[0].pid, 4242);
        assert_eq!(conns[0].command, "Brave Browser Helper");
        assert_eq!(conns[0].protocol, Protocol::Tcp);
        assert_eq!(conns[0].dest_ip, "142.250.72.14".parse::<IpAddr>().unwrap());
        assert_eq!(conns[0].dest_port, 443);
        assert!(!conns[0].is_loopback);

        assert_eq!(conns[1].protocol, Protocol::Udp);
        assert_eq!(conns[1].dest_ip, "8.8.8.8".parse::<IpAddr>().unwrap());
        assert_eq!(conns[1].dest_port, 53);

        assert_eq!(conns[2].pid, 99);
        assert_eq!(conns[2].command, "curl");
        assert_eq!(
            conns[2].dest_ip,
            "2001:4860:4860::8888".parse::<IpAddr>().unwrap()
        );
        assert_eq!(conns[2].dest_port, 443);
    }

    #[test]
    fn parses_remote_endpoints() {
        assert_eq!(
            parse_remote_endpoint("10.0.0.2:5555->1.1.1.1:443"),
            Some(("1.1.1.1".parse().unwrap(), 443))
        );
        assert_eq!(
            parse_remote_endpoint("[fe80::1]:5->[2606:4700::1111]:443"),
            Some(("2606:4700::1111".parse().unwrap(), 443))
        );
        assert_eq!(parse_remote_endpoint("*:8080"), None);
        assert_eq!(parse_remote_endpoint("127.0.0.1:80"), None);
    }
}

/* ==========================================================================
Platform monitor dispatcher + Linux / Windows telemetry
========================================================================== */
pub fn spawn_platform_monitor(service: Arc<DaemonService>) {
    #[cfg(target_os = "macos")]
    {
        spawn_macos_live_monitor(service);
    }
    #[cfg(target_os = "linux")]
    {
        spawn_linux_live_monitor(service);
    }
    #[cfg(target_os = "windows")]
    {
        spawn_windows_live_monitor(service);
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = service;
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[derive(Debug, Clone)]
struct SimpleConn {
    pid: u32,
    /// Executable name or full path hint (for identity resolution).
    command: String,
    protocol: Protocol,
    dest_ip: IpAddr,
    dest_port: u16,
}

/// Parse `local->peer` / `peer` endpoints like `1.2.3.4:443`, `[2001:db8::1]:443`.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn parse_host_port(endpoint: &str) -> Option<(IpAddr, u16)> {
    let ep = endpoint.trim();
    let (ip_part, port_part) = if let Some(rest) = ep.strip_prefix('[') {
        let (ip, port) = rest.split_once("]:")?;
        (ip, port)
    } else {
        ep.rsplit_once(':')?
    };
    let ip_clean = ip_part.split('%').next().unwrap_or(ip_part);
    let ip = ip_clean.parse::<IpAddr>().ok()?;
    let port = port_part.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((ip, port))
}

/// Shared evaluation loop for the simple monitors (Linux `ss`, Windows `netstat`).
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn ingest_simple(
    service: &DaemonService,
    conns: Vec<SimpleConn>,
    total_in_delta: u64,
    total_out_delta: u64,
    dt_ms: u64,
    now_ms: i64,
    now_s: i64,
) {
    let dt_ms = dt_ms.max(1);
    let per_sec = |bytes: u64| -> u64 { (bytes.saturating_mul(1000)) / dt_ms };
    let mut resolved_by_pid: HashMap<u32, AppIdentity> = HashMap::new();
    let mut needs_recompile = false;
    let mut live_flows = Vec::new();
    let mut blocked_this_tick = 0u64;
    let mut seen: HashSet<String> = HashSet::new();
    let mut logs: Vec<String> = Vec::new();

    for c in conns {
        if is_local_only(c.dest_ip) {
            continue;
        }
        let flow_id = format!(
            "live-{}-{}-{}-{}",
            c.pid,
            c.dest_ip,
            c.dest_port,
            proto_tag(c.protocol)
        );
        if !seen.insert(flow_id.clone()) {
            continue;
        }
        let app = if let Some(a) = resolved_by_pid.get(&c.pid) {
            a.clone()
        } else {
            let candidate = if c.pid > 0 {
                crate::apps::resolve_process(c.pid, &c.command, now_s)
            } else if c.command.contains('/') || c.command.contains('\\') {
                crate::apps::identity_from_path(&c.command, &c.command, now_s)
            } else {
                crate::apps::cli_identity(&c.command, now_s)
            };
            let (effective, changed) = service.resolve_or_register_app(candidate);
            if changed {
                needs_recompile = true;
            }
            resolved_by_pid.insert(c.pid, effective.clone());
            effective
        };
        let country = service.lookup_country(c.dest_ip);
        let flow_ctx = FlowContext {
            flow_id: flow_id.clone(),
            direction: Direction::Outbound,
            protocol: c.protocol,
            dest_ip: c.dest_ip,
            dest_port: c.dest_port,
            dest_host: None,
            country: country.clone(),
            pid: c.pid,
            ppid: 1,
            app_id: Some(app.app_id.clone()),
            bundle_id: app.bundle_id.clone(),
            ancestor_app_ids: vec![],
            is_loopback: false,
            is_dhcp_ndp: false,
        };
        let decision = service.evaluate_live_flow(&flow_ctx);
        if decision.action == RuleAction::Block {
            blocked_this_tick += 1;
            if service.enforcement_active() {
                match service.enforce_process(&app.app_id, c.pid) {
                    Ok(true) => logs.push(format!(
                        "enforced block for {} (pid {}, {}:{}): {}",
                        app.display_name,
                        c.pid,
                        c.dest_ip,
                        c.dest_port,
                        decision.matched_rule_name.as_deref().unwrap_or("policy")
                    )),
                    Ok(false) => {}
                    Err(e) => logs.push(format!(
                        "enforcement error for {} (pid {}): {e}",
                        app.display_name, c.pid
                    )),
                }
            }
            service.record_blocked_nonblocking(BlockedEvent {
                id: None,
                ts_ms: now_ms,
                flow_id: Some(flow_id),
                direction: Direction::Outbound,
                pid: c.pid,
                ppid: 1,
                app_id: Some(app.app_id.clone()),
                app_name: app.display_name.clone(),
                binary_path: app.canonical_path.clone(),
                binary_hash: None,
                signer: None,
                dest_host: None,
                dest_ip: c.dest_ip.to_string(),
                dest_port: c.dest_port,
                proto: c.protocol,
                country,
                rule_id: decision.matched_rule_id,
                rule_snapshot_json: decision.rule_snapshot_json,
                severity: "high".into(),
                bytes: None,
                packets: 1,
                dedup_count: 1,
                first_ts_ms: None,
                last_ts_ms: None,
            });
        } else {
            live_flows.push(ActiveFlow {
                flow_id,
                app_id: Some(app.app_id.clone()),
                app_name: app.display_name.clone(),
                direction: Direction::Outbound,
                protocol: c.protocol,
                dest_ip: c.dest_ip.to_string(),
                dest_port: c.dest_port,
                dest_host: None,
                country,
                bytes_in: 0,
                bytes_out: 0,
                started_ts_ms: now_ms,
                last_seen_ts_ms: now_ms,
            });
        }
    }

    if needs_recompile {
        if let Err(e) = service.recompile_and_apply() {
            service.push_log(format!("Policy recompile after app discovery failed: {e}"));
        }
    }
    for m in logs {
        service.push_log(m);
    }
    service.replace_live_flows(live_flows);
    service.push_throughput_sample(ThroughputSample {
        ts_ms: now_ms,
        bytes_in_per_sec: per_sec(total_in_delta),
        bytes_out_per_sec: per_sec(total_out_delta),
        blocked_per_sec: blocked_this_tick,
        per_app: Vec::new(),
    });
    let _ = debug!(
        in_bps = per_sec(total_in_delta),
        out_bps = per_sec(total_out_delta),
        dt_ms,
        "network telemetry sample"
    );
}

/* ---- Linux: `ss -tunapH` sockets + /proc/net/dev byte counters ---- */
#[cfg(target_os = "linux")]
fn sample_linux_sockets() -> Vec<SimpleConn> {
    let Ok(out) = std::process::Command::new("ss").args(["-tunapH"]).output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut conns = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let proto = match cols[0] {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => continue,
        };
        if proto == Protocol::Tcp && cols[1] != "ESTAB" && cols[1] != "ESTABLISHED" {
            continue;
        }
        let Some((dest_ip, dest_port)) = parse_host_port(cols[4]) else {
            continue;
        };
        if proto == Protocol::Udp && dest_ip.is_unspecified() {
            continue;
        }
        // Process: users:(("name",pid=123,fd=4),...)
        let mut pid = 0u32;
        let mut command = String::from("unknown");
        if let Some(idx) = line.find("users:((") {
            let rest = &line[idx + 8..];
            if let Some(name) = rest.split('"').next() {
                command = name.to_string();
            }
            if let Some(p) = rest.split("pid=").nth(1) {
                pid = p
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse()
                    .unwrap_or(0);
            }
        }
        conns.push(SimpleConn {
            pid,
            command,
            protocol: proto,
            dest_ip,
            dest_port,
        });
    }
    conns
}

#[cfg(target_os = "linux")]
fn sample_linux_dev_bytes() -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() >= 9 {
            rx = rx.saturating_add(fields[0].parse::<u64>().unwrap_or(0));
            tx = tx.saturating_add(fields[8].parse::<u64>().unwrap_or(0));
        }
    }
    (rx, tx)
}

#[cfg(target_os = "linux")]
pub fn spawn_linux_live_monitor(service: Arc<DaemonService>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut prev: Option<(u64, u64)> = None;
        let mut last_tick: Option<std::time::Instant> = None;
        loop {
            interval.tick().await;
            let dt_ms = last_tick
                .map(|p| {
                    std::time::Instant::now()
                        .duration_since(p)
                        .as_millis()
                        .max(1) as u64
                })
                .unwrap_or(1000);
            last_tick = Some(std::time::Instant::now());
            let svc = Arc::clone(&service);
            let res = tokio::task::spawn_blocking(move || {
                (sample_linux_sockets(), sample_linux_dev_bytes())
            })
            .await;
            match res {
                Ok((conns, (rx, tx))) => {
                    let (din, dout) = prev
                        .map(|(prx, ptx)| (rx.saturating_sub(prx), tx.saturating_sub(ptx)))
                        .unwrap_or((0, 0));
                    prev = Some((rx, tx));
                    let now = chrono::Utc::now();
                    ingest_simple(
                        &svc,
                        conns,
                        din,
                        dout,
                        dt_ms,
                        now.timestamp_millis(),
                        now.timestamp(),
                    );
                }
                Err(e) => warn!(error = %e, "Linux live monitor tick failed"),
            }
        }
    });
}

/* ---- Windows: `netstat -ano` sockets + PowerShell process path lookup ---- */
#[cfg(target_os = "windows")]
fn windows_process_paths(pids: &[u32]) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if pids.is_empty() {
        return map;
    }
    let ids: Vec<String> = pids.iter().map(|p| p.to_string()).collect();
    let script = format!(
        "Get-Process -Id {} -ErrorAction SilentlyContinue | ForEach-Object {{ \"$($_.Id)|$($_.Path)\" }}",
        ids.join(",")
    );
    if let Ok(out) = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some((id, path)) = line.trim().split_once('|') {
                if let (Ok(pid), true) = (id.parse::<u32>(), !path.is_empty()) {
                    map.insert(pid, path.to_string());
                }
            }
        }
    }
    map
}

#[cfg(target_os = "windows")]
fn sample_windows_sockets() -> Vec<SimpleConn> {
    let Ok(out) = std::process::Command::new("netstat")
        .args(["-ano"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut raw: Vec<(u32, Protocol, IpAddr, u16)> = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let (proto, foreign, pid_s) = match cols[0] {
            "TCP" if cols.len() >= 5 && cols[3] == "ESTABLISHED" => {
                (Protocol::Tcp, cols[2], cols[4])
            }
            "UDP" if cols.len() >= 4 => (Protocol::Udp, cols[2], cols[3]),
            _ => continue,
        };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        if foreign.starts_with("*:") || foreign == "*:*" || foreign.ends_with(":0") {
            continue;
        }
        if let Some((ip, port)) = parse_host_port(foreign) {
            if !ip.is_unspecified() {
                raw.push((pid, proto, ip, port));
            }
        }
    }
    let mut pids: Vec<u32> = raw.iter().map(|r| r.0).collect();
    pids.sort_unstable();
    pids.dedup();
    let paths = windows_process_paths(&pids);
    raw.into_iter()
        .map(|(pid, protocol, dest_ip, dest_port)| SimpleConn {
            pid,
            command: paths
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| format!("pid-{pid}")),
            protocol,
            dest_ip,
            dest_port,
        })
        .collect()
}

#[cfg(target_os = "windows")]
pub fn spawn_windows_live_monitor(service: Arc<DaemonService>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_tick: Option<std::time::Instant> = None;
        loop {
            interval.tick().await;
            let dt_ms = last_tick
                .map(|p| {
                    std::time::Instant::now()
                        .duration_since(p)
                        .as_millis()
                        .max(1) as u64
                })
                .unwrap_or(1000);
            last_tick = Some(std::time::Instant::now());
            let svc = Arc::clone(&service);
            let res = tokio::task::spawn_blocking(sample_windows_sockets).await;
            match res {
                Ok(conns) => {
                    let now = chrono::Utc::now();
                    // Per-app throughput needs ETW/IP-Helper counters (not wired yet);
                    // flows, policy evaluation and blocking work without it.
                    ingest_simple(
                        &svc,
                        conns,
                        0,
                        0,
                        dt_ms,
                        now.timestamp_millis(),
                        now.timestamp(),
                    );
                }
                Err(e) => warn!(error = %e, "Windows live monitor tick failed"),
            }
        }
    });
}
