# Ingall Firewall

A macOS application firewall with a Tauri + React desktop UI and a privileged Rust control-plane daemon (`ingalld`). It combines packet-level blocking with flow observation, per-app usage accounting, and a deterministic threat sweep.

**Read first:** On macOS, true per-application blocking needs a paid Apple Developer Program membership and a signed Network Extension entitlement. The current macOS backend uses a kernel PF anchor for IP, CIDR, country, port, protocol, and panic rules, with best-effort destination-IP isolation for apps. See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for the full explanation and [`docs/CROSS_PLATFORM.md`](docs/CROSS_PLATFORM.md) for Linux and Windows status.

## Screenshots

### Dashboard

Per-app, host, and traffic-type usage for the selected window, with icon-colored bars and direct links to app details.

![Ingall Firewall dashboard showing data usage and per-application bars](assets/screenshots/dashboard.png)

### Live traffic

Live per-application bandwidth and flow stream, with top talkers scrolling in a fixed-height panel.

![Ingall Firewall live traffic view showing bandwidth by application and active flows](assets/screenshots/live-traffic.png)

### Applications

Application inventory with signing details, per-app network access, isolation controls, and recent blocked connections.

![Ingall Firewall applications view with app list, identity panel, and isolation controls](assets/screenshots/applications.png)

## Repository layout

```
crates/                Rust workspace
  core/                  domain model, policy engine, IPC types
  storage/               SQLite (WAL) storage and rule journal
  osnet/                 OS backends (macOS PF, Linux nftables, Windows firewall)
  daemon/                ingalld, telemetry monitor, IPC server
  cli/                   ingall command-line client
  geoip/                 offline CIDR / ASN country lookup
  sweep/                 deterministic threat-sweep heuristics
apps/desktop/          Tauri v2 shell + React 19 / TypeScript UI
native/macos-extension/  Swift Network Extension scaffold (signing required)
packaging/             launchd, systemd, polkit, Windows service manifests
scripts/               build, package, install, uninstall
docs/                  architecture, limitations, cross-platform notes
```

## Build and run (macOS)

```sh
make dmg            # frontend, Tauri release app, ingalld, .dmg, and .pkg
make install-macos  # stop old processes, install the app and background daemon
make verify         # format, clippy, tests, UI build, Tauri check
```

Build outputs under `apps/desktop/src-tauri/target/release/bundle/`:

- `macos/Ingall Firewall.app` (includes the protection package used by the in-app enable-protection action)
- `dmg/Ingall Firewall_<version>_<arch>.dmg`
- `pkg/Ingall Firewall_<version>_<arch>.pkg` (full installer for app, root daemon, LaunchDaemon, and PF anchor)
- `pkg-helper/Ingall Protection.pkg` (updates or repairs the root daemon only)

## Enforcement backends

| Backend | Mode | What it enforces |
|---|---|---|
| `macos-pf` | Root daemon with PF anchor | Panic, port with protocol, IP, CIDR, country, default-block; best-effort destination-IP isolation for apps. |
| `macos-ne` | Signed Network Extension (not shipped) | Full per-app, per-protocol, per-port flow verdicts. Requires paid Apple Developer signing. |
| `macos-ne-bridge` | User daemon without root | Observe-only: records events, never claims packet enforcement. |
| `linux-nft` | Root daemon with nftables | Panic, port/protocol, IP, CIDR, country, default-block, and per-app cgroup isolation. Compiled and tested; not yet run on a real Linux host. |
| `windows-firewall` | Elevated service with `netsh advfirewall` | Panic, port/protocol, IP, CIDR, country, default-block, and per-executable rules. Compiled and tested; not yet run on a real Windows host. |

For full enforcement details and caveats, see [`docs/CROSS_PLATFORM.md`](docs/CROSS_PLATFORM.md) and [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).

## Known limitations

- macOS per-app enforcement needs a paid Developer ID and Network Extension entitlement; PF cannot match processes.
- PF app isolation is best-effort: new destination IPs can pass briefly before the monitor adds them to the PF table.
- GeoIP is offline and country-level only. Domain rules and `Allow` rules are not enforced at the packet layer on macOS.
- Linux and Windows backends are implemented in source but have not been tested on real machines yet.
- The app is locally signed for development; public distribution needs Developer ID signing and notarization.

The complete write-up lives in [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).

## Local agent access (MCP)

The **MCP access** page manages multiple named grants, one per agent (for example OpenCode, Antigravity, Claude Code). Each grant has its own random bearer token and expiry (15 minutes up to 30 days, or custom), and can be extended, suspended/resumed, or removed independently. Credentials are hidden by default and can be revealed temporarily while copying config. When a grant expires its requests are rejected, but its name, token, and session history are retained in memory so adding time resumes the same agent configuration without reconfiguring it. Removing a grant revokes its token; removing the last grant stops the local listener. Four grouped tools expose status/diagnostics (`ingall_status`), rule list/create/toggle/delete (`ingall_rules`), app list/isolate/restore (`ingall_apps`), and network flows, ports, alerts, threat sweep, connection posture or a combined scan (`ingall_network`). Timezone changes stay in the UI with the native administrator prompt.

Security: MCP is off by default and can only be created from the app UI; there is no CLI flag, URL handler, or background trigger. Every request needs the grant bearer token (256-bit random, memory only, constant-time compare), Host must be localhost/127.0.0.1, browser origins are rejected, and responses are marked no-store. Suspending a grant blocks all requests using its token; suspending an agent session also blocks new initialize attempts for that grant until resumed or removed. Each grant records which reported client ran which action in the **Logs → MCP activity** view (rule changes, scans, posture checks, denials, session events), and diagnostics export includes the audit. Audit and grants are in-memory for the current app session. No cloud AI client is embedded.

## Development

- UI: `cd apps/desktop && npm run typecheck && npm run build`
- Rust workspace: `cargo test --workspace`
- Tauri shell: `cd apps/desktop/src-tauri && cargo check && cargo test`
- PF rules are syntax-checked in tests with `/sbin/pfctl -n -f -`.

Logs are written to `~/Library/Logs/Ingall/` in user mode and `/Library/Logs/Ingall/` for the root daemon (`setup.log`, `ingalld.out.log`, `ingalld.err.log`).
