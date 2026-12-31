# Ingall Firewall

[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/macOS-Tauri%202%20%2B%20Rust-111827)
![Status](https://img.shields.io/badge/status-early%20release-orange)

A macOS application firewall with a Tauri + React desktop UI and a privileged Rust daemon (`ingalld`). It runs kernel packet filtering through a PF anchor, exposes live traffic and per-app usage, flags exposure in a threat sweep, and offers optional local MCP access for agents.

<p align="center">
  <img src="assets/screenshots/dashboard.png" alt="Ingall Firewall dashboard with usage by app, host, and traffic type" width="100%">
</p>

## Features

- **Kernel PF enforcement:** panic killswitch, IP/CIDR, country, port + protocol, default-block rules.
- **Visibility:** live flows, destination map, open ports, per-app usage, and per-app duration/host breakdowns.
- **App control:** application inventory with signing checks, signature mismatch warnings, and best-effort app isolation.
- **Threat sweep:** grouped exposed ports, signature mismatches, blocked bursts, and bypass checks.
- **Connection integrity:** egress IP, VPN/proxy detection, timezone alignment, DNS, and IPv4/IPv6 route checks.
- **Local agent MCP:** named, expiring grants for local agents with per-grant tokens, suspend/resume, and activity audit.
- **Boot persistence:** macOS installer registers a root `LaunchDaemon` and PF anchor that come back after reboot.

## Screenshots

<p align="center">
  <img src="assets/screenshots/live-traffic.png" alt="Live traffic view with bandwidth chart and flow stream" width="49%">
  &nbsp;
  <img src="assets/screenshots/applications.png" alt="Applications view with app identity and isolation controls" width="49%">
</p>

<p align="center"><sub>Live traffic and Applications</sub></p>

## Quick start

Build and install on macOS:

```sh
make dmg
open apps/desktop/src-tauri/target/release/bundle/pkg/*.pkg
```

The `.pkg` installer asks for an administrator password once and installs the app, root daemon, boot `LaunchDaemon`, and PF anchor. Use the in-app **Settings -> Update / repair protection...** action to refresh the privileged daemon from the package bundled inside the app. It never downloads from the internet.

For a build-only check:

```sh
make verify
```

## Platform support

| Platform | Status |
| --- | --- |
| macOS | PF enforcement and desktop UI active. Exact per-app blocking requires a paid Apple Developer ID and Network Extension entitlement. |
| Linux | nftables + cgroup backend implemented and rule-tested; not yet verified on a real Linux host. |
| Windows | `netsh advfirewall` backend implemented and rule-tested; not yet verified on a real Windows host. |

See [`docs/CROSS_PLATFORM.md`](docs/CROSS_PLATFORM.md) for the backend matrix.

## Local agent access (MCP)

Use the **MCP access** page to create one named grant per agent. Each grant has its own token, expiry, extend, suspend, and remove controls. Credentials are hidden until revealed, and expired grants keep their token so extending time resumes the same agent configuration.

The endpoint binds to `127.0.0.1` only and is off until a grant exists. Four grouped tools are exposed: `ingall_status`, `ingall_rules`, `ingall_apps`, and `ingall_network`. Actions and denials are recorded under **Logs -> MCP activity**.

## Limitations

- True per-app blocking on macOS needs a paid Apple Developer Program membership, Developer ID signing, and a Network Extension entitlement. PF enforcement covers packet rules; app isolation is best-effort destination-IP blocking.
- GeoIP is offline and country-level only. Domain and Allow rules are not enforced at the packet layer on macOS.
- Linux and Windows backends have not yet been run on real machines.
- Public distribution needs Developer ID signing and notarization.

Full details: [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).

## Project structure

```
crates/          Rust workspace: core, storage, osnet, daemon, cli, geoip, sweep
apps/desktop/    Tauri v2 shell + React 19 / TypeScript UI
native/          macOS Network Extension scaffold
packaging/       launchd, systemd, polkit, Windows service manifests
scripts/         build, package, install, uninstall
docs/            limitations, cross-platform notes, architecture
assets/          README screenshots
```

## Development

```sh
cargo test --workspace
cd apps/desktop && npm run typecheck && npm run build
```

The Tauri shell lives in `apps/desktop/src-tauri`; PF rule generation is syntax-checked in tests with `/sbin/pfctl -n -f -`. Daemon logs are in `~/Library/Logs/Ingall/` (user mode) or `/Library/Logs/Ingall/` (root daemon).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Third-party attributions are listed in [`NOTICE.md`](NOTICE.md).
