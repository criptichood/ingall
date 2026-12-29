# Cross-platform parity status (macOS / Linux / Windows)

Updated after implementing the Linux and Windows backends and Windows IPC transport.
**These platform paths are compile-checked for their targets where possible but have not
been run on real Linux or Windows machines in this session.**

## What is implemented now

### Shared (all OSes)
- Domain model, 6-stage policy engine (panic → app isolation → listening ports → geo/CIDR/IP → custom rules → default), protocol/port matching (`crates/core`)
- SQLite storage, journal, alerts, usage (`crates/storage`), offline GeoIP (`crates/geoip`), threat sweep (`crates/sweep`)
- Daemon control plane (`crates/daemon/src/service.rs`), 1 s monitor + enforcement wiring (`crates/daemon/src/monitor.rs`)
- Desktop UI (`apps/desktop/src`) — neutral wording; protection banner only on macOS

### macOS (`macos-pf` / `macos-ne-bridge`)
- PF anchor `com.ingall.firewall`: panic, port/**, protocol**, IP/CIDR, country, default-block; app isolation = destination-IP table (best effort — PF has no process match)
- Identity via `.app` bundle + `CFBundleIdentifier`; usage attributed to resolved app identity (helper processes merged)
- Installer `.pkg` + in-app Installer hand-off; LaunchDaemon + persisted anchor for boot-time protection
- Exact per-app enforcement: **paused** — needs paid Apple Developer Program (Network Extension)

### Linux (`LinuxBackend`, `linux-nft`)
Implemented in `crates/osnet/src/linux.rs` (cross-compile checked for `x86_64-unknown-linux-gnu`, unit-tested compiler):
- **nftables table `inet ingall_firewall`** with output/input chains (priority 0, policy accept; loopback always accepted):
  panic killswitch (DHCP + ICMPv6 NDP exemptions), port/protocol block, IP/CIDR/country block (builtin GeoIP ranges), default-block. Loaded with `nft -f -`; only our own table is deleted/replaced (S7).
- **Per-application isolation via cgroup v2 + nftables**: on a blocked flow the monitor calls `enforce_process(app_id, pid)`; the daemon creates `/sys/fs/cgroup/ingall/<app_id>`, moves the PID into `cgroup.procs`, and the nftables rules match `socket cgroupv2 level 2 "ingall/<app_id>" drop` in both chains (Linux ≥ 5.13). This blocks the entire app process, all protocols/destinations. Cgroups are pruned when apps are un-isolated / on policy re-apply.
- Telemetry monitor: `ss -tunapH` for TCP/UDP flows with PIDs, `/proc/net/dev` for total throughput; blocked events + enforcement logs. App identity via `/proc/<pid>/exe`.
- **Still missing on Linux:** per-app throughput/usage (needs eBPF or socket byte counters), the planned `aya` eBPF enforcer (cgroup+nftables replaces it for now), `.deb`/`.rpm` packaging, uninstall script, systemd service already present (`packaging/linux/ingalld.service`).

### Windows (`WindowsBackend`, `windows-firewall`)
Implemented in `crates/osnet/src/windows.rs` (cross-compile checked for `x86_64-pc-windows-gnu`, unit-tested compiler):
- **Windows Defender Firewall rules via `netsh advfirewall`** (WFP underneath, no driver):
  `Ingall Rules` group rebuilt on every policy apply — panic (block all in/out), port/protocol rules, IP/CIDR/country rules (`remoteip=`), default-block.
  `Ingall Apps` group — **per-executable outbound + inbound block rules** (`program=<exe>`), added when the monitor observes a blocked flow (`enforce_process` resolves the PID's executable via PowerShell `Get-Process`). This is the TinyWall model: blocks the whole app at the WFP app-id layer, all protocols.
- Telemetry monitor: `netstat -ano` for TCP/UDP flows with PIDs + PowerShell process path lookup; blocked events + enforcement logs.
- **Named-pipe IPC:** daemon listens on `\\.\pipe\ingalld` (`tokio::net::windows::named_pipe`), peer identity via `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW`; CLI and Tauri shell connect to `\\.\pipe\ingalld` (or `INGALL_SOCKET`).
- **Still missing on Windows:** per-app throughput/usage and total throughput counters (needs IP Helper / ETW), in-process WFP Stage A sublayer (replaces netsh driver later), `.msi`/installer, process start-time validation for PID reuse (cache key is pid|exe), UDP listening ports, loopback/DHCP exemption nuance for panic mode (Windows block rules override allow rules).

## Cross-platform work queue (remaining)

1. Real-hardware verification on Ubuntu LTS (cgroup v2, nft ≥ 1.0) and Windows 11 (elevated service): rules load, per-app block works, un-isolate restores access.
2. Linux: per-app throughput/usage via eBPF (`aya`) or socket accounting; `.deb`/`.rpm` + uninstall script.
3. Windows: per-app throughput via IP Helper / ETW; `GetExtendedTcpTable`/`GetExtendedUdpTable` instead of netstat; MSI installer.
4. Re-enable CI (`.github/workflows/ci.yml.disabled` → `ci.yml`) once both platforms are tested.

## Platform-neutral notes

- Daemon endpoint: `INGALL_SOCKET` → `/tmp/ingalld.sock` → `/run/ingall/ingalld.sock` (macOS/Linux); `\\.\pipe\ingalld` (Windows).
- The "Enable protection…" banner is shown only when `status.capabilities.os === "macos"`; other OSes show that privileged setup is not implemented there yet.
- macOS enforcement is paused; Linux/Windows were chosen as the paths that can do per-app blocking without paid entitlements.
