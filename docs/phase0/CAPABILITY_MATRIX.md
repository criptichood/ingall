# Phase 0 Capability Matrix & Empirical Spike Results

Measured on **macOS 15.7.5 (Build 24G624, x86_64)** on 2026-12-28.

## Empirical Spike Findings (macOS)

| Probe | Command / Mechanism | Result | Implication |
|---|---|---|---|
| Application Firewall (ALF) | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` & `--listapps` | Succeeds unprivileged (`State = 0`, 7 app entries listed) | Real native firewall `Observe` works immediately without root |
| Packet Filter (PF) | `pfctl -s info` | `/dev/pf: Permission denied` as unprivileged user | PF inspect/anchor management requires root daemon (`ingalld`); graceful degradation when unprivileged |
| Listening Sockets | `lsof -nP -iTCP -sTCP:LISTEN` | Succeeds; returns PID, process, IPv4/IPv6 bind addr/port | Real open-port inventory works immediately |
| Code Signature Verification | `codesign -dv --entitlements - /usr/bin/curl` | Succeeds; returns `Identifier`, `TeamIdentifier`, `CodeDirectory`, `Format` | Real macOS `AppIdentity` resolution works immediately |
| Code Signing Identities | `security find-identity -v -p codesigning` | `0 valid identities found` | Local dev host cannot activate a signed `NEFilterDataProvider` System Extension yet; Swift extension builds and tests cleanly, while live enforcement awaits Developer ID + Network Extension entitlement |
| System Extensions | `systemextensionsctl list` | Succeeds; lists active/pending extensions | Daemon can detect whether `com.ingall.firewall.netext` is activated and report accurate readiness |

## Backend Capability Manifest

| Capability | `SyntheticBackend` (CI/Test) | `MacOsBackend` (Unsigned Dev) | `MacOsBackend` (+ Signed NE Extension) | `LinuxBackend` (Phase 3) | `WindowsBackend` (Phase 3) |
|---|---|---|---|---|---|
| `tcp_v4` / `tcp_v6` | Yes | Bridge-ready (`Unsupported` without ext) | Yes | Yes (eBPF) | Yes (WFP) |
| `udp_v4` / `udp_v6` | Yes | Bridge-ready (`Unsupported` without ext) | Yes | Yes (eBPF) | Yes (WFP) |
| `direction_outbound` / `direction_inbound` | Yes | Bridge-ready | Yes | Yes | Yes |
| `existing_flow_revoke` | Yes | `Unsupported` without ext | Yes (`pause`/`drop` via data callback) | Yes (sock_ops) | Stage B callout |
| `byte_accounting` | Yes | `Unsupported` without ext | Yes (data callback counters) | Yes (cgroup skb) | Stage B callout |
| `process_attribution` | Yes | Yes (`codesign`/PID) | Yes (audit token + `SecCode`) | Yes (cgroup/exec) | Yes (ALE/callout) |
| `native_firewall_observe` | Yes (simulated) | **Yes (real ALF + PF when root)** | **Yes** | Yes (nftables/ufw) | Yes (WFP/Defender) |
| `native_firewall_coexist` | Yes | **Yes (PF anchor namespace)** | **Yes** | Yes (dedicated table) | Yes (WFP sublayer) |
| `listening_ports_observe` | Yes | **Yes (real `lsof`/sockets)** | **Yes** | Yes (`/proc/net`) | Yes (IP Helper) |
