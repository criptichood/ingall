# Ingall Firewall

A macOS application firewall: a Tauri + React desktop app, a privileged Rust control-plane daemon (`ingalld`), a deterministic policy engine, and (planned) a signed `NEFilterDataProvider` System Extension for per-process packet filtering.

> **Read this first:** per-application enforcement on macOS has a hard platform constraint (paid Apple Developer Program required for Network Extension). See [Known limitations](#known-limitations) below, [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for the full explanation, and [`docs/CROSS_PLATFORM.md`](docs/CROSS_PLATFORM.md) for the macOS / Linux / Windows parity status. macOS enforcement work is currently paused; Linux (eBPF) and Windows (WFP) are the intended platforms for true per-app blocking.

## Repository layout

```
crates/                Rust workspace
  core/                  domain model, 6-stage policy engine, IPC types
  storage/               SQLite (WAL) storage + rule journal
  osnet/                 OS backends: macos (PF anchor + observation), synthetic, linux/windows stubs
  daemon/                ingalld — control-plane daemon, 1 s telemetry monitor, IPC server
  cli/                   ingall command-line client
  geoip/                 offline CIDR/ASN country lookup (optional .mmdb)
  sweep/                 deterministic threat-sweep heuristics
apps/desktop/          Tauri v2 shell + React 19 / TypeScript UI (the single UI source of truth)
native/macos-extension/  Swift NEFilterDataProvider System Extension scaffold (requires signing)
packaging/             launchd / systemd / polkit / Windows service manifests, release checklist
scripts/               build, package, install, uninstall
docs/                  architecture and limitation documents
```

## Build & run (macOS)

```sh
make dmg            # frontend + Tauri release app + ingalld + .dmg + .pkg
make install-macos  # build, stop old processes, install /Applications/Ingall Firewall.app + daemon
make verify         # version, fmt, clippy, tests, UI build, Tauri check, Swift self-test
```

Build outputs (`apps/desktop/src-tauri/target/release/bundle/`):

- `macos/Ingall Firewall.app` — the app (also bundles `Contents/Resources/Ingall Protection.pkg`, the root daemon payload used by the in-app **Enable protection…** button)
- `dmg/Ingall Firewall_<version>_<arch>.dmg`
- `pkg/Ingall Firewall_<version>_<arch>.pkg` — full installer (app + root daemon + LaunchDaemon + PF anchor), installed through the standard macOS Installer with one administrator approval
- `pkg-helper/Ingall Protection.pkg` — protection-only package embedded in the app

## Enforcement modes

| Mode | How it is reached | What it does |
|---|---|---|
| **Linux** (`linux-nft`) | root daemon + `nft` binary | nftables table `inet ingall_firewall` (panic, port/protocol, IP/CIDR/country, default-block) and **per-application isolation via cgroup v2 + `socket cgroupv2`** (PIDs of isolated apps are moved into `/sys/fs/cgroup/ingall/<app>`). Requires Linux >= 5.13. Compiled and unit-tested for the rule compiler; not yet run on a real Linux host. |
| **Windows** (`windows-firewall`) | elevated service + `netsh advfirewall` | Windows Defender Firewall rules (WFP underneath) in `Ingall Rules` (panic, port/protocol, IP/CIDR/country, default-block) and `Ingall Apps` (**per-executable outbound + inbound block rules** — the TinyWall-style app-id model, no driver needed). Compiled and unit-tested for the rule compiler; not yet run on a real Windows host. |
| **Network Extension** (`macos-ne`) | Signed System Extension (requires Apple Developer Program) | Per-process/per-flow verdicts (TCP/UDP/QUIC, helpers by code identity), app + protocol + port + domain + IP rules. Not yet wired/shipped. |
| **PF anchor** (`macos-pf`) | Installer pkg, or **Enable protection…** in the app (root LaunchDaemon `com.ingall.firewall.daemon`) | Kernel packet blocking via PF anchor `com.ingall.firewall`: panic killswitch, **port + protocol** rules, IP/CIDR/country rules, default-block. App isolation is **best-effort destination-IP blocking** (see limitations). Starts at boot, persists policy in `/etc/pf.anchors/com.ingall.firewall`; existing `/etc/pf.conf` rules are preserved. |
| **Observe-only** (`macos-ne-bridge`) | Per-user daemon without root (development) | Records blocked events and shows them in the UI, but never drops packets. Reported honestly as `live_packet_enforcement: false`. |

Logs: `~/Library/Logs/Ingall/` (user mode) or `/Library/Logs/Ingall/` (root daemon; `setup.log`, `ingalld.out.log`), plus Settings → *View full log* (last 100 policy/enforcement log lines).

## Known limitations

### Per-application enforcement needs an Apple Developer ID and Network Extension entitlement

macOS does not expose a free, built-in per-application outbound firewall:

- **PF (`pfctl`)** filters packets by address, port, protocol, interface, or socket owner **UID/GID** (`user`/`group` rules). It cannot match a process/bundle. Every app you launch runs as your UID, so `user <you>` blocks all of your traffic, not one app.
- **Application Firewall (`socketfilterfw --blockapp`)** matches an app bundle but only blocks **incoming** connections.
- **TinyWall**-style per-app protocol blocking exists on Windows because the Windows Filtering Platform (WFP) supports application-ID conditions in the kernel. The macOS equivalent is the **Network Extension** framework (`NEFilterDataProvider`), which can only be activated by an app signed with a Developer ID certificate carrying the `com.apple.developer.networking.networkextension` entitlement (and `com.apple.developer.system-extension.install` on the containing app).
  - Developer ID requires a **paid Apple Developer Program membership (US $99/year)**. The entitlement itself is self-service (no separate Apple review form) but only available to paid members. There is no free path: a free Apple ID only provides local development signing without restricted entitlements.
- Until the signed extension is built, app isolation in `macos-pf` mode is heuristic: the 1 s monitor learns the destination IPs of the isolated app's sockets and adds them to the PF table `<ingall_isolated_ips>`. Existing connections to those IPs are reset and reconnects blocked, but new IPs (CDNs, proxies, region switches, IPv6 rotation) can pass for up to one monitor tick before being blocked. It is not a true "block this app on all protocols" guarantee.
- macOS `sandbox-exec` (Seatbelt) is the only built-in, free mechanism that can deny all network access to an entire app process tree (`(deny network*)`): the app must be relaunched inside the sandbox profile, and apps launched normally from Finder/Dock bypass it unless a privileged watcher re-applies it. It is deprecated API and not currently integrated.

See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for details and the path to completing Network Extension enforcement if a Developer ID becomes available.

### Other limitations

- GeoIP is offline and country-level only (small builtin CIDR table; install a GeoLite2 `.mmdb` for real coverage). Country blocking is best-effort by IP.
- Domain rules are matched per observed connection (`lsof` metadata has no SNI/hostname), not in the PF packet ruleset.
- Connecting to `/tmp/ingalld.sock` never requires the GUI to be privileged: the UI is an operator over peer-verified Unix credentials; the daemon keeps enforcing if the UI exits.
- Everything in `apps/desktop` is ad-hoc signed for local testing; a public release needs Developer ID signing + notarization.

## Platform status & source builds

- **macOS:** UI, observability, data-usage tracking, and PF rule enforcement (panic, port/protocol, IP/CIDR/country) work. Exact per-application blocking is **not possible without a paid Apple Developer Program membership** (Network Extension entitlement + Developer ID); app isolation stays best-effort destination-IP blocking. macOS enforcement work is paused. See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).
- **Linux / Windows:** enforcement backends and IPC are implemented in source but have **not been run on real machines yet**. Build from source with the standard Rust toolchain (`cargo build --release -p ingall-daemon -p ingall-cli`) and the Tauri desktop app in `apps/desktop/` (`npm ci && npm run build`; Tauri CLI for the shell). Linux: run `ingalld` as root with `nft` installed; Windows: install the service with `packaging/windows/install-service.ps1` (elevated). Status matrix: [`docs/CROSS_PLATFORM.md`](docs/CROSS_PLATFORM.md).
- **CI:** the GitHub Actions workflow is intentionally disabled (`.github/workflows/ci.yml.disabled`) until Linux/Windows are tested; re-enable by renaming it back to `ci.yml`.

## Development

- App UI: `cd apps/desktop && npm run typecheck && npm run build` (Vite dev server: `npm run dev`, Windows/Tauri only).
- Rust: `cargo test --workspace`; the Tauri crate is separate (`cd apps/desktop/src-tauri && cargo check && cargo test`).
- Generated PF rules are syntax-checked in unit tests with `/sbin/pfctl -n -f -` (works unprivileged).
