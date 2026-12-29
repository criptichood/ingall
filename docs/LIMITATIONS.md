# macOS enforcement limitations (per-application blocking and the Developer ID requirement)

This project aims to block network access per application. On macOS that runs into a
platform constraint that no unsigned/open-source-free tool can fully bypass. This
document explains what is possible today, what is not, and what a future developer needs
in order to finish true per-app enforcement.

## What the app enforces today without a paid Apple Developer account

The privileged daemon (`ingalld`, installed as a root LaunchDaemon by the `.pkg` or the
in-app **Enable protection…** Installer hand-off) compiles the active policy into a PF
anchor (`com.ingall.firewall`). Kernel packet rules can express:

| Policy | Enforced by PF? | Notes |
|---|---|---|
| Panic killswitch | Yes | `block drop quick all` with loopback/DHCP/NDP exemptions |
| Block port (in/out/both) | Yes | e.g. `block return out quick proto tcp from any to any port = 443` |
| Block protocol (TCP / UDP / any) | Yes | combined with port, IP, CIDR or global rules |
| Block IP / CIDR | Yes | outbound and/or inbound |
| Block country | Partial | only the builtin CIDR ranges for that country; install a GeoLite2 `.mmdb` for real coverage |
| Default policy = block | Yes | blocks all non-loopback outbound TCP/UDP |
| Isolate / block an application | **No (best-effort only)** | see below |
| Block a domain | **No** | domain rules are matched per observed connection, not in PF |

Without root, `ingalld` runs as a per-user LaunchAgent in **observe-only** mode: it
records blocked events for the UI but never claims to have dropped packets
(`live_packet_enforcement: false`).

### Why isolated apps are only "best-effort"

PF filter rules match addresses, ports, protocols, interfaces and socket-owner
UID/GID (`user`/`group` — the effective UID stored on the socket). PF has **no process
or bundle match**. Every application launched by the logged-in user runs as the same
UID, so a `user` rule cannot separate Brave from Safari.

The daemon therefore approximates isolation: every second the monitor (`crates/daemon/src/monitor.rs`)
attributes sockets to applications (PID → `proc_pidpath` → outermost `.app` bundle →
`CFBundleIdentifier`), evaluates the policy, and for blocked destinations adds the IP to
the PF table `<ingall_isolated_ips>` (`block return out quick from any to <table>`).

Consequences:

* Existing connections to a learned IP are reset within ~1 s; reconnects to known IPs
  are blocked while the app stays isolated.
* A destination IP the app has never used can slip through for up to one monitor tick.
* CDNs, proxies, region switching and IP rotation defeat this over time: it is a
  destination-IP block, not an application block.
* The macOS Application Firewall (`/usr/libexec/ApplicationFirewall/socketfilterfw --blockapp`)
  can block per app, but only for **incoming** connections.

## Why per-application blocking needs a Developer ID

On Windows, TinyWall blocks applications at the protocol level because the Windows
Filtering Platform (WFP) supports application-identity conditions in the kernel. On
macOS the only supported equivalent is the **Network Extension** framework:

* `NEFilterDataProvider` receives per-flow verdict requests with the source app's audit
  token; `SecCodeCopyGuestWithAttributes` maps it to the bundle/signing identity, and the
  extension returns allow/drop per flow (TCP, UDP, QUIC, IPv4/IPv6). That gives true
  per-app, per-protocol, per-port blocking, including helper processes.
* The containing app needs the `com.apple.developer.system-extension.install`
  entitlement and the extension needs `com.apple.developer.networking.networkextension`
  with `content-filter-provider-systemextension`.
* These entitlements are only available through a **paid Apple Developer Program
  membership (US $99/year, individual or organization)**. They are self-service
  (enable the capabilities on the App ID and use a Developer ID provisioning profile)
  — there is no separate Apple approval review for Network Extension — but a free Apple
  ID cannot obtain them, and a Developer ID certificate is also needed to sign and
  notarize the app and its system extension for distribution.
* After installing the signed app, macOS shows the standard System Extension approval
  prompt once (System Settings → Privacy & Security); after approval it stays active
  across reboots.

The repository already contains the design and scaffold for this path:

* ADR-001 (`docs/phase0/ADR-001-architecture-and-identifiers.md`) — architecture and
  identifiers (`com.ingall.firewall.netext`)
* `native/macos-extension/` — Swift package with `IngallFilterDataProvider` and
  `PolicyCacheEvaluator` (per-flow evaluation of panic mode, isolated bundles, blocked
  IPs/domains)
* `crates/osnet/src/macos.rs` — `extension_activated` detection and capabilities report

Still to implement once signing is available:

1. Policy push from `ingalld` to the extension (shared App Group container or IPC) and
   the extension's rule evaluator for the full rule model (app/bundle, protocol, port,
   IP/CIDR/country, direction).
2. Packaging the processed extension inside
   `Ingall Firewall.app/Contents/Library/SystemExtensions/`, Developer ID signing with
   provisioning profiles, notarization (`notarytool`) and stapling, Developer ID
   Installer-signed `.pkg`.
3. Activation via `OSSystemExtensionManager` with user-approval handling and extension
   status reporting back to the daemon/UI.
4. Reporting per-flow blocks to the daemon so the alert log reflects real per-app blocks.

## The only built-in free alternative: `sandbox-exec` (not integrated)

macOS's Seatbelt sandbox (`/usr/bin/sandbox-exec`) can deny network access to a whole
process tree at the kernel level with a profile such as:

```
(version 1)
(allow default)
(deny network*)
```

Verified on this project's dev machine: a process launched under that profile cannot open
network connections even to loopback, and children (browser helpers) inherit the sandbox.

How it could be used for app isolation without a Developer ID:

* When the user isolates an app, terminate it and relaunch its executable under
  `sandbox-exec -p '<profile with deny network>'` (optionally allow loopback).
* Watch for the app being reopened normally (LaunchServices) and re-apply, or alert.

Caveats: the app must be restarted; state is lost; launches from Finder/Dock are not
intercepted by the sandbox unless a watcher enforces it; `sandbox-exec` is deprecated
(though still present on macOS 15); it blocks all protocols including raw sockets; and
some apps fail to start cleanly without network permissions. It is not currently
implemented — it is the one no-cost path to "block the entire app" if the paid
Network Extension route is not wanted.

## Third-party open-source tools considered

* **LuLu** (Objective-See, GPL-3.0): per-app outbound firewall on macOS, but it uses the
  same Network Extension API and is signed by its own developer with a paid account. It
  is GUI-driven with no supported CLI for another app to command per-app blocks; we
  cannot ship or drive it programmatically.
* **Little Snitch**: commercial, closed source, CLI/scripting limited.
* **Murus / Vallum**: PF front-ends; they inherit PF's lack of process matching.
* **OpenSnitch** (eBPF), **TinyWall** (WFP), **Fort Firewall** (WFP): Linux/Windows only.
* **socketfilterfw**: built-in, per-app, but incoming connections only.

There is therefore no free drop-in dependency that provides per-application outbound
blocking on macOS; the options are the signed Network Extension, a `sandbox-exec`
relaunch model, or honest best-effort destination blocking with PF.

## Platform comparison: why Linux and Windows are better targets for per-app blocking

| Platform | Per-app enforcement primitive | Cost / privilege | Notes |
|---|---|---|---|
| **Linux** | eBPF (cgroup / LSM `socket_connect`/`socket_sendmsg` hooks, `BPF_CGROUP_INET_EGRESS`), or nftables + cgroups | Free, open; root service (already planned in Phase 3: `LinuxBackend` with `aya` eBPF) | Exact per-process/cgroup allow/deny, all protocols, works for any process started under a scope/cgroup; OpenSnitch demonstrates the approach. `nftables` alone matches cgroup/id, not process name, without eBPF. |
| **Windows** | Windows Filtering Platform (WFP) filters with `FWPM_CONDITION_ALE_APP_ID` (app path/package id), managed from a user-mode service — exactly what TinyWall does | Free SDK; no driver needed for Stage A (Stage B kernel callout driver would need WHQL/attestation if deeper inspection is ever required) | Per-application allow/block at kernel level, per protocol/port/direction, persistent service, no paid developer account. |
| **macOS** | **Network Extension** `NEFilterDataProvider` (per-flow verdict with audit token → code identity) | **Paid Apple Developer Program ($99/yr)** + Developer ID + Network Extension entitlement | PF/pfctl has no process match; Application Firewall is inbound-only; `sandbox-exec` requires relaunching the app and is bypassed by normal launches. |

The implementation plan already anticipated this: Phase 3 leaves `LinuxBackend` and
`WindowsBackend` as trait stubs with honest capabilities, and macOS was chosen first
mainly for the vertical slice. If true per-app blocking is the priority and an Apple
Developer account is not on the table, porting the enforcement backend to Linux (eBPF)
or Windows (WFP Stage A) is the sensible path; the daemon's policy engine, IPC, storage,
rule model, telemetry monitor and the desktop UI are OS-independent and carry over.

## Alternatives considered and rejected

* **Redirecting an app's traffic to a dead-end local proxy.** Only works for apps that
  honour proxy settings (Chromium-based browsers can be launched with `--proxy-server`,
  or the system proxy can be set), so non-proxy-aware apps, QUIC/UDP traffic and raw
  sockets bypass it; a system-wide proxy affects every app, not one; per-app proxy
  flags require launching the app with those flags; and a proxy is a configuration
  hint the app/user can override, not a security boundary. A *transparent* redirect
  would need PF `rdr` (root) and still cannot tell which process owns the connection —
  the same limitation as the PF destination table. Not a reliable isolation mechanism.
* **`sandbox-exec` relaunch.** Verified to block a whole process tree at kernel level
  for free, but applies only to processes launched under the sandbox; opening the app
  normally from Finder/Dock bypasses it unless a watcher constantly kills/relaunches;
  the API is deprecated. Not implemented.
* **Third-party helpers (LuLu, Little Snitch, Murus/Vallum).** LuLu uses the same
  paid-entitlement Network Extension and has no scriptable per-app CLI; Little Snitch is
  commercial; PF front-ends inherit PF's process-match limitation.

## Enforcement persistence (independent of the UI)

Enforcement in this codebase does not depend on the desktop app remaining open:

* The UI never holds privileges: it only sends IPC commands/lists state over a
  peer-verified Unix socket.
* The root `ingalld` LaunchDaemon (`KeepAlive`, `RunAtLoad`) applies the compiled policy
  to the PF anchor on every policy change and re-applies the persisted DB policy at
  boot, before user login.
* `ingalld` persists the compiled anchor to `/etc/pf.anchors/com.ingall.firewall` and
  enables PF (`pfctl -E`); `/etc/pf.conf` loads that anchor at boot, so rules survive
  daemon restarts and reboots without the UI or any password prompt.
* Quitting the desktop UI leaves the daemon and the kernel rules in place (S6 in
  `IMPLEMENTATION_PLAN.md`).

## Status note

macOS enforcement work is **paused** at this point: the only path to exact per-app
blocking here is the paid Developer ID / Network Extension route, which is not planned
for this hobby project. The cross-platform state (what works, what is stubbed, and the
ordered work queue for Windows named-pipe IPC + WFP Stage A and Linux eBPF) is tracked
in [`CROSS_PLATFORM.md`](CROSS_PLATFORM.md).
