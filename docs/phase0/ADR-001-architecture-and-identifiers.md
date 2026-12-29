# ADR-001: Product Identity, Primary OS & Core Architecture

- **Status:** Accepted (Phase 0 Exit Gate)
- **Date:** 2026-12-28

## Decisions

1. **Product Name & Identifiers**
   - Product name: **Ingall**
   - Reverse-DNS base: `com.ingall.firewall`
   - Daemon binary & launchd label: `ingalld` (`com.ingall.firewall.daemon`)
   - CLI binary: `ingall`
   - macOS System Extension bundle ID: `com.ingall.firewall.netext`
   - Desktop app bundle ID: `com.ingall.firewall.desktop`
   - Unified SemVer across Rust workspace, Tauri app, CLI, and native extensions: `0.1.0`

2. **Primary OS for Phase 1 Vertical Slice**
   - **macOS** (minimum target: macOS 14 Sonoma / tested on macOS 15.7.5 x86_64)
   - Primary native enforcement component: Swift `NEFilterDataProvider` System Extension (`native/macos-extension/`).
   - Native firewall coexistence: macOS Application Firewall (`socketfilterfw`) read-only observe + PF anchor coexistence (`com.ingall.firewall/*` anchor namespace; never modifies unknown rules).
   - CI/development reference backend: deterministic `SyntheticBackend` in `crates/osnet` implementing the exact same `FirewallBackend` trait and conformance suite.
   - **Signing Gate Finding (Spike):** Local dev host has `0 valid identities found` for Apple Developer ID / Network Extension entitlement. Therefore:
     - `native/macos-extension/` implements the full `NEFilterDataProvider` + policy cache + fail-safe + IPC client in Swift and builds cleanly with Swift 6.1.2.
     - On unsigned dev hosts, `MacOsBackend` operates in `ObserveAndBridge` mode (real ALF inventory, real listening-socket inspection, real peer-verified IPC, real extension-protocol bridge) and explicitly reports `BackendCapabilities` with `live_packet_enforcement: false` until the signed System Extension is activated. It never fakes enforcement.

3. **Default Outbound Policy**
   - Default policy for unmatched outbound traffic: **`allow`** (lowest onboarding friction; explicit rules, app/bundle isolation, geo/CIDR blocks, listening-port rules, and panic killswitch enforce denies).
   - Users can switch default policy to `ask` (15s fail-closed block timeout) or `block` (strict allowlist) via settings.
   - Loopback (`127.0.0.1`, `::1`) is excluded from byte accounting and panic killswitch blocks by default so IPC and local services stay reachable; configurable in strict mode.

4. **Control Plane vs Data Path Split**
   - Rust (`crates/core`, `crates/storage`, `crates/osnet`, `crates/daemon`, `crates/cli`) owns policy compilation, deterministic evaluation, transactional rule journaling, identity/lineage tracking, SQLite WAL storage, and authenticated IPC.
   - Native OS components own packet/flow verdicts. Backends expose a runtime `BackendCapabilities` manifest and return typed `OsNetError::Unsupported` for unavailable capabilities.
