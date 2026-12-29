# Implementation Plan — Ingall (Working Codename)

> **Status:** In Progress — **Phases 0, 1, 2, 4, 5 (deterministic) complete & locally verified; Phase 3 & 6 partially complete (scaffolding/manifests done; live kernel enforcement, `.mmdb` GeoIP, CI VM matrix, and signing remaining)**
> **Product Identity (Locked in ADR-001):** `Ingall` (`com.ingall.firewall`, `ingalld`, `ingall`, `com.ingall.firewall.netext`, v`0.1.0`)
> **Target Platforms:** macOS (Primary — Sonoma 14+, verified on 15.7.5), Linux (x64 & arm64), Windows (x64)
> **Tech Stack:** Rust Workspace (Core + Privileged Daemon + CLI) + Tauri v2 (Thin Shell) + React 19 / TypeScript UI + native OS enforcement components (macOS Swift `NEFilterDataProvider` System Extension; Linux `aya` eBPF; Windows WFP service + signed callout driver where required)
> **UI/UX Implementation:** `apps/desktop/` is the single source of truth for the UI — `src/App.tsx` shell, `src/views/*` (11 views), `src/components/{WaveChart,WorldMap}.tsx`, `src/ui.tsx` shared primitives, design tokens in `src/styles.css`, and brand/icon assets in `src-tauri/icons/` and `public/logo.svg`. (The design prototype has been retired and removed.)

### Current Progress Snapshot (Updated 2026-12-28)

| Phase | Status | Done | Remaining |
|---|---|---|---|
| **Phase 0 — Spikes & Gate** | **DONE** | ADRs (`docs/phase0/`), Threat Model, macOS 15.7.5 empirical capability matrix, product/default-policy decisions | — |
| **Phase 1 — Primary OS Vertical Slice** | **DONE** | Rust workspace (`core`, `storage`, `osnet`, `daemon`, `cli`), 6-stage policy engine, SQLite WAL + journal, peer-verified UDS IPC, `SyntheticBackend` + `MacOsBackend`, Swift `NEFilterDataProvider` + `PolicyCacheEvaluator` | Live signed extension activation & extension↔daemon live socket sync |
| **Phase 2 — Complete Control Plane** | **DONE (Core)** | Active flows, throughput history, fail-closed `ask` prompts + TTL, rule import/export/dry-run, journal history, redacted diagnostics, `crates/geoip` offline CIDR/ASN resolver + `.mmdb` metadata, direct `libproc` `proc_pidpath` peer verification in `peer.rs`, CLI commands | Push streaming (optional replacement for 5s UI poll); signed `.mmdb` auto-updater |
| **Phase 3 — Linux & Windows Backends** | **PARTIAL** | `LinuxBackend` & `WindowsBackend` traits, honest capabilities, `Unsupported` contracts, observe helpers, `--backend auto` | Actual `aya` eBPF kernel programs & Linux VM CI; Win32 WFP `Fwpm*` calls & Stage B C/C++ WDK driver |
| **Phase 4 — Full 11-View UI Port** | **DONE** | All 11 views in React 19/TS + Tauri v2 with the shared design tokens, strict CSP, HiDPI wave canvas, offline SVG map, pending prompt bar, system tray with Panic Killswitch & crash-independent Quit | Interactive macOS UI testing (ready to spin up next); automated UI E2E tests |
| **Phase 5 — Threat Sweep & Optional LLM** | **DONE** | Dedicated `crates/sweep` crate with deduplicated exposed ports, signature quarantine, LOLBin & burst detection, plus off-by-default redacted LLM prompt builder | Optional live provider HTTP client if BYOK LLM is enabled in v1 |
| **Phase 6 — Hardening, Packaging & Release** | **PARTIAL** | `launchd`/`systemd`/`polkit`/Windows service manifests, `NOTICE.md`, `LICENSE`, `rust-toolchain.toml`, `.github/workflows/ci.yml`, `RELEASE_CHECKLIST.md`, unified SemVer script (`scripts/check-versions.sh`), `make verify` | `cargo-deny`/`cargo-audit`/fuzzing, Apple Developer ID + notarized `.dmg`, Linux `.deb`/`.rpm`, Windows `.msi`/WHQL, `SHA256SUMS.txt` |

---

## 0. Review Decisions (Read Before Coding)

This plan is **not implementation-ready until Phase 0 is complete**. Key decisions from the security review:

1. **No single Rust hot path across OSes.** Verdicts run in OS-native enforcement components. Rust owns the control plane: policy compilation, identity/lineage tracking, storage, APIs, CLI, daemon orchestration, and test harnesses. Do not repeat "zero GC pauses in Rust" for the data path.
2. **One backend cannot pretend to be another.** Each OS backend exposes capabilities and returns explicit `Unsupported` errors where a feature does not exist. No lowest-common-denominator `FirewallBackend` that fakes parity.
3. **No user-readable bearer-token file as primary auth.** `0600` files readable by the logged-in user are readable by every process that user runs. Primary auth is OS-native IPC with peer credentials (see §6).
4. **UI crash must not disable enforcement.** Remove the fail-open `--parent-pid` lifecycle from the security path.
5. **Prove enforcement, including existing-flow termination and bypass resistance, on one OS before building three backends and 11 views.**
6. **Native firewall support is explicit product scope** (observe/import/coexist/manage), not an afterthought; never overwrite unknown rules.
7. **AI is optional and separated.** Process lineage/bundle integrity is core enforcement; threat heuristics are deterministic; LLM explanations are opt-in, off by default, and never auto-block.

---

## 1. Threat Model, Actors & Non-Goals

### Actors / trust boundaries
- Untrusted/ordinary user apps (the main thing being controlled).
- Console user (can operate UI; may be non-admin).
- Local administrator / root (can disable any host firewall; explicitly trusted for installation/administration).
- Tauri UI (runs unprivileged, talks to daemon over authenticated IPC).
- Privileged daemon (`ingalld`, root/SYSTEM).
- OS enforcement component (macOS system extension, Linux eBPF programs, Windows service/driver).
- OS native firewall (PF/Application Firewall, nftables/UFW/firewalld, Windows Defender Firewall), VPN clients, containers/VM networking.
- Update channel, GeoIP data source, optional LLM provider.

### In scope
- Enforcing per-app/process-tree allow/block/ask policy on TCP and UDP over IPv4/IPv6 for host processes.
- Blocking both new and already-established flows when policy requires it (capability-dependent; verified per OS).
- Recording blocked-flow metadata and per-app directional byte usage.
- Non-silent telemetry to the user; showing why/when an app was blocked.
- Detecting local-proxy, child-helper, and living-off-the-land bypass patterns.
- Surviving daemon/UI/extension crashes, upgrades, and reboot without silently disabling enforcement.
- Coexisting safely with native OS firewall rules and VPNs.

### Explicit non-goals / limits (must be stated in docs and UI)
- A non-admin local process that can read/use an **allowed** app or allowed local proxy can potentially relay data through it. Full prevention requires default-deny allowlisting and strict loopback policy.
- Domain/SNI/GeoIP blocking is best-effort: QUIC, ECH, DoH/DoT, CDNs/shared IPs, VPN tunnels, and hardcoded IPs can bypass it. Enforcement is fundamentally IP/protocol/process based.
- Blocking does not defeat root/admin, kernel compromise, or an attacker who can unload signed system components.
- VM/container guest processes are out of scope for host-process attribution unless explicitly added per platform; host sees the hypervisor/container runtime.
- "Non-silent" means telemetry to the user; the blocked app normally sees a timeout unless an OS-specific reject behavior is explicitly selected.
- Optional LLM/BYOK explanations are not an enforcement mechanism.

### Security requirements (must each map to an automated test)
- S1: Isolated app + child processes cannot complete outbound connections over TCP/UDP v4/v6; existing flows are revoked.
- S2: Rule changes and panic killswitch are transactional/idempotent and survive crash/reboot per defined policy.
- S3: Unprivileged local processes cannot read auth secrets or mutate policy without OS authorization.
- S4: Tampered/untrusted binaries cannot impersonate UI/CLI peers.
- S5: Telemetry loss/backpressure never weakens blocking.
- S6: Daemon/UI crash does not fail open while policy is active.
- S7: Firewall does not clobber native/third-party/Docker/VPN rules.

---

## 2. OS Enforcement Architecture & Capability Matrix

**Principle:** smallest possible native enforcement component; policy compiled centrally in Rust; every backend has a capability manifest checked at runtime and in tests.

| Capability | macOS | Linux | Windows |
|---|---|---|---|
| Primary primitive | `NEFilterDataProvider` System Extension (Swift) | eBPF (`aya`) cgroup/sock_addr/LSM hooks; optional nftables fallback | User-mode WFP filters/Windows Firewall APIs (Stage A); WFP callout driver (Stage B) |
| Privilege | System extension, user-approved, signed/notarized | Root daemon + kernel eBPF | Service (LocalSystem) + driver if Stage B |
| App/process attribution | Network Extension flow metadata + audit token/SecCode; validate exactly what `NEFilterFlow` exposes | `bpf_get_current_pid_tgid`, cgroup ID, exec/fork tracepoints; handle PID reuse/races | WFP ALE app ID/package ID; kernel callout for PID/lineage; validate Stage A limits |
| Direction | Flow direction supported | cgroup hooks for connect/send; ingress accounting needs separate design | WFP ALE connect/accept + callout for data |
| Existing-flow revoke | Validate in spike (flow verdicts vs data drop); otherwise document gap | eBPF socket ops/nftables drop; validate | WFP reauthorization/callout; validate |
| Byte accounting | Validate via data callbacks; measure overhead accurately | eBPF cgroup skb/socket counters | Callout needed for accurate per-flow bytes (Stage B); Stage A ETW estimate only |
| Domain/SNI/DNS | Parse DNS/ClientHello opportunistically; ECH/QUIC limits | eBPF parsing at socket layer; same limits | Callout or proxy needed; same limits |
| Protocol coverage | TCP/UDP, v4/v6; raw/ICMP limited | TCP/UDP, v4/v6; raw/ICMP/other explicit policy | TCP/UDP, v4/v6; ICMP/raw limited |
| Build/signing gate | Network Extension entitlement (Apple approval), Developer ID, notarization, system extension embedding/approval | Kernel feature matrix; no signing gate | Driver signing/attestation (Stage B); service signing (Stage A) |

### Per-OS notes
- **macOS:** `NEFilterDataProvider` is a Network Extension; entitlement approval and system-extension activation UX are schedule risks. Verify what flow metadata/hostname actually appears and whether existing flows can be terminated. Swift extension stays minimal; policy cache must be signed/validated and fail-safe when daemon is unreachable. Confirm IPC allowed between extension and daemon.
- **Linux:** Define minimum kernel/distro matrix (cgroup v2, BTF, required BPF hooks). eBPF is the single verdict owner; nftables is used only for coexistence or explicit fallback mode with reduced capabilities — never two silent verdict owners. Handle namespaces/containers and non-TCP/UDP explicitly. `aya` preferred; pin CO-RE requirements; test in VM with representative kernels (Ubuntu LTS, Fedora, Debian).
- **Windows:** Stage A uses user-mode WFP filter management/Windows Firewall APIs for path/package-based blocking (no driver). Stage B adds a signed KMDF/WFP callout driver written in C/C++/WDK for process lineage, deep inspection, accurate byte accounting, and existing-flow control. Do not claim `windows-rs` user mode provides callouts. Driver signing, Secure Boot, and driver update/rollback are Phase 0 decisions.

### Backend contract
- `BackendCapabilities` query (protocols, directions, existing-flow revoke, byte counting, inspection, process attribution, native firewall integration).
- Operations return typed `Unsupported` rather than silently downgrading.
- A **shared backend conformance suite** runs against every real backend and synthetic.
- Control-plane components: policy compiler/validator, rule journal/transaction manager, flow/event bus, identity resolver, usage aggregator, prompt manager.

---

## 3. App Identity, Process Lineage & Rule Identity

Define a canonical `AppIdentity` per OS:
- **macOS:** bundle identifier + designated code requirement/team ID; executable path as display; verify with `SecCode`; runtime PID tied to audit token, not PID alone.
- **Linux:** canonicalized path + device/inode/hash for unsigned binaries; cgroup/systemd unit when available; interpreters/scripts represented as interpreter + script path/args where observable; document that script identity is weak at packet layer.
- **Windows:** signed publisher/file identity for PE; package/SID for MSIX/UWP; service identity; path fallback with warning.

Rules persist **stable identity**, not raw SHA of a single build. Updates must keep matching when signature/designated requirement still matches; signature mismatch flags/quarantines rule rather than silently allowing. Hash changes are surfaced, not used as the only key.

Process lineage:
- Track parent → child at exec/fork (OS hooks/events, not `/proc` polling alone) with bounded history and PID-reuse protection.
- Bundle-wide isolation covers helpers/XPC services/child binaries launched by the blocked app; explicit, auditable exceptions only.
- Handle interpreters and living-off-the-land children (`curl`, `python3`, `nc`, shells). Flag, don't rely on process name only.
- TOCTOU: resolve identity at connect/exec time; never trust path after user-writable replacement. Symlinks resolved safely.

---

## 4. Policy Engine Semantics

Rule fields: id, name, enabled, priority, scope (app/bundle/domain/IP/CIDR/country/port/direction/protocol), action (`allow`/`block`/`ask`), direction (`inbound`/`outbound`/`both`), identity requirement, expiry/created/updated, source (`user`/`imported`/`system`), metadata.

### Evaluation order (deterministic)
1. **Panic killswitch / strict isolation** — terminal block for non-exempt traffic; explicit, minimal system exceptions (e.g., loopback IPC, optionally DHCP/NDP) documented and configurable.
2. **Explicit app/bundle isolation** — denies app tree; only explicitly flagged admin exceptions can bypass, and UI must show them.
3. **Inbound listening-port rules** — `localhost_only` / `block_inbound`.
4. **Geo/CIDR directional blocks** — independent inbound/outbound; v4/v6 both required.
5. **Ordered custom rules** — sorted by `(priority asc, id asc)`; within a stage, explicit deny wins over allow at equal priority; first match is terminal. Show effective decision + matching rule in UI/API.
6. **Default policy** — `allow`, `block`, or `ask` (product default TBD; document safe default).

Every decision must be explainable from stored rule snapshot; unknown/conflicting inputs fail closed for block/isolation modes.

### Ask/prompt semantics
- Dedup per flow/signature; bounded pending queue; global rate limit.
- Prompt available only while authenticated UI is alive; timeout (default 15s, configurable) resolves to safe default (`block`) and is logged.
- "Allow once" applies to one flow/connection (not all future retries); expiry/TTL explicit. "Always allow" creates a normal editable rule.
- If UI is dead/crashed, daemon keeps existing policy and blocks/denies new prompts according to timeout; it does not exit.
- Prompt delivery path is independent of renderer crash if feasible; validate in Phase 0.

### Rule changes & existing connections
- On rule/panic/isolation change, re-evaluate active flows and request termination of newly denied flows where backend capabilities allow; record termination results and unsupported gaps.
- Apply changes transactionally: validate/compile → snapshot → apply → verify → commit journal; rollback on failure.
- Include import/export/dry-run validation and deterministic diff preview.

### DNS / domain / protocol limits
- Central DNS handling design required before claiming domain filtering: identify whether queries are attributable to app (system resolver may hide origin). Strict mode may intercept/block DoH/DoT/QUIC; normal mode documents limitations.
- GeoIP: MaxMind GeoLite2/ASN license/attribution; update mechanism signed, offline fallback, freshness displayed; never block license/update failures silently.
- IPv4/IPv6 parity tests; NAT64/DNS64; mapped addresses.
- Monitoring vs enforcement: exposed port discovery is informational; firewall controls inbound acceptance only.

---

## 5. Native Firewall Integration & Coexistence

Add an explicit OS firewall integration module + UI/API:
- **Observe:** read-only inventory of native rules (macOS PF/Application Firewall; Linux UFW/firewalld/nftables; Windows Defender Firewall), source/owner, enabled state.
- **Import:** one-way copy selected rules into Ingall policy with provenance and warning on unsupported fields.
- **Coexist (default):** Ingall owns a dedicated nftables table / WFP sublayer/weight / filter config; never edits or deletes unknown rules. Survive VPN/Docker/MDM updates.
- **Manage (explicit opt-in):** Ingall becomes authoritative; snapshot + rollback; admin confirmation; never automatic.
- Show effective precedence when native and Ingall rules combine; note native blocks may lack process/SNI/byte metadata.
- Ownership tags + journal for every rule Ingall creates; boot/uninstall cleanup only touches owned rules.
- Phase 0 verifies third-party/products coexistence on each OS; Linux nftables interactions with firewalld/ufw/Docker are high-risk.

---

## 6. Secure IPC, Privilege, Hardening & Updates

### IPC / authorization
- **Reject user-readable bearer-token file as primary auth.**
- Primary transport: OS-native IPC with peer verification:
  - macOS: XPC/Mach service or Unix socket + audit token/code-signature requirement validation.
  - Linux: Unix socket + `SO_PEERCRED`/pidfd + executable/code verification; peer authorization via polkit/D-Bus or explicit root-configured group; avoid PID-only checks.
  - Windows: named pipe ACL + `GetNamedPipeClientProcessId`/impersonation + service SID; verify client image/signature.
- Roles: read-only UI/CLI vs privileged mutations; define which actions require admin authorization (install, policy change, driver/extension updates, manage mode). Never rely on `Origin`/`Host` alone for native processes.
- If loopback HTTP is retained for internal/dev use: explicit `127.0.0.1` bind (test IPv6 not bound), versioned `/api/v1`, strict origin/host checks, auth, body limits, rate limits, no TRACE, constant-time token compare, no token in URL/log/argv, one-time SSE ticket. It is not the production trust boundary.
- UI/crash rule: daemon keeps enforcing; UI reconnect is safe; only explicit authenticated quit/uninstall removes enforcement.

### Daemon hardening
- Root-owned immutable install paths and binaries; absolute paths; no `osascript`/shell interpolation; no `pkexec` dependency for normal operation (install/use OS service managers: `SMAppService`/launchd, systemd, Windows Service).
- No loading config/plugins/libraries from user-writable dirs; safe file ops (`O_NOFOLLOW`, `O_EXCL`, atomic rename, strict permissions); drop privileges for non-required work; systemd/launchd/service sandboxing where supported.
- Bound memory/queues/maps; resource exhaustion or telemetry flood must not affect verdict path.
- Log sanitization; no payload capture by default; no secrets in logs.

### Tauri/UI hardening
- Strict CSP, minimal Tauri capabilities/allowlist, no remote content/CDN/fonts/assets, no shell plugin, validate all command inputs; no tokens/secrets exposed to webview JS if avoidable; signed updater.
- UI crash/upgrade must not create privilege escalation or policy weakness.

### Updates & lifecycle
- Signed, notarized/app-attested binaries and packages; signed auto-updates (Tauri updater signature + OS installer signatures); version compatibility matrix across UI/daemon/extension/driver; atomic upgrade/rollback; minimum compatible versions; lock out downgrade attacks.
- Uninstall removes extension, driver, service, launch agents, sockets, and Ingall-owned rules; leaves native/user rules untouched.
- Windows driver updates require signed driver package and service handling.

### Data protection & privacy
- DB/log files: per-user/dedicated service permissions, safe location, optional encryption at rest (key in OS keychain/DPAPI); retention/max size/vacuum/secure deletion; export/clear; settings affect retention.
- Treat flow metadata, DNS names, app names, and blocked history as sensitive.
- LLM/BYOK: off by default; explicit consent per feature; show exactly what metadata leaves device; redact; key in OS keychain/credential store; provider calls tracked/allowlisted; all external strings treated as untrusted prompt input; never let LLM verdict block automatically.

---

## 7. Data Contracts & Persistence (`crates/core` + `crates/storage`)

Separate: domain types, persistence models, API DTOs, event schemas. Rust domain types are shared only by Rust consumers; generate TS types (e.g., `ts-rs`/`specta`/OpenAPI) and define versioned protobuf/JSON/C ABI contract for Swift/Windows driver. Version every persisted/API schema.

SQLite (WAL) with migrations (`PRAGMA user_version`), single writer/batched flushes, corruption recovery, retention/vacuum, configurable path, strict permissions/encryption option.

### Core tables (initial)
```sql
-- apps: canonical identity, display, source metadata
app_identity (
  app_id TEXT PRIMARY KEY,        -- stable internal ID
  canonical_path TEXT NOT NULL,
  bundle_id TEXT,                 -- macOS
  code_requirement TEXT,          -- macOS designated requirement/team ID
  signer TEXT,                    -- Windows publisher/package ID
  package_id TEXT,
  last_seen_ts INTEGER NOT NULL,
  record_json TEXT NOT NULL
);

rule (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  priority INTEGER NOT NULL,
  scope TEXT NOT NULL,
  action TEXT NOT NULL,           -- allow|block|ask
  direction TEXT NOT NULL,        -- inbound|outbound|both
  match_json TEXT NOT NULL,
  source TEXT NOT NULL,           -- user|imported|system
  created_ts INTEGER NOT NULL,
  updated_ts INTEGER NOT NULL
);

usage_hourly (
  bucket_ts INTEGER NOT NULL,     -- UTC hour epoch (truncated to 3600s)
  app_id TEXT NOT NULL,
  app_name TEXT NOT NULL,
  proto TEXT NOT NULL,            -- 'TCP' | 'UDP'
  bytes_in INTEGER NOT NULL,      -- Download
  bytes_out INTEGER NOT NULL,     -- Upload
  PRIMARY KEY (bucket_ts, app_id, proto)
);
CREATE INDEX idx_usage_hourly_ts ON usage_hourly(bucket_ts);

blocked_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  flow_id TEXT,
  direction TEXT NOT NULL,
  pid INTEGER NOT NULL,
  ppid INTEGER NOT NULL,
  app_id TEXT,
  app_name TEXT NOT NULL,
  binary_path TEXT NOT NULL,
  binary_hash TEXT,
  signer TEXT,
  dest_host TEXT,
  dest_ip TEXT NOT NULL,
  dest_port INTEGER NOT NULL,
  proto TEXT NOT NULL,
  country TEXT,
  rule_id TEXT,
  rule_snapshot_json TEXT,        -- explanation even if rule later deleted
  severity TEXT NOT NULL,
  bytes INTEGER,
  packets INTEGER NOT NULL DEFAULT 1,
  dedup_count INTEGER NOT NULL DEFAULT 1,
  first_ts_ms INTEGER,
  last_ts_ms INTEGER
);
```
Add `settings`, `rule_journal`/transactions, `native_firewall_snapshot` (or keep snapshots out of DB), `alerts`/ack state, migration metadata. Event storm handling: coalesce repeated drops by flow/rule into `dedup_count`; bounded in-memory queue; SQLite flush off hot path.

Usage semantics documented: payload vs wire bytes, retransmits, loopback excluded by default, tunneled/container caveats, UTC storage vs local calendar ranges (DST/boundaries tested), retention pruning.

IDs: UUID/ULID strings; timestamps ms UTC for events, hour epoch for rollups.

---

## 8. API & Event Contracts

Primary transport: authenticated OS IPC (§6). If local HTTP is used for dev/test, versioned `/api/v1` with auth. Contracts generated/checked for TS/Swift/Rust; deny unknown fields; pagination/filtering; ETags/optimistic concurrency; error model `{code,message,details}` without stack traces/secrets.

Endpoints/operations must cover all 11 views, including:
- Status/health/version/capabilities; panic on/off; diagnostics/logs (redacted); settings get/patch; data clear/export/retention.
- Apps list/detail/identity override; isolate/un-isolate; bundle tree; allow/block actions.
- Rules CRUD, reorder, validate/dry-run, import/export, effective-decision explain; rule journal/rollback.
- Geo rules/countries/CIDR; directions; GeoIP status/freshness/update.
- Ports/listening sockets + inspect; inbound rules.
- Flows/live connections; destinations/top destinations; dashboard summary; per-app throughput samples; flow metadata only (no payload).
- Usage query by range/timezone/proto/app/direction; aggregation endpoints; export.
- Alerts list/detail/ack/clear/pause; allow-once/modify-rule actions; blocked attempts replay.
- Pending prompts list/decide; prompt timeout config; SSE/stream events.
- Native firewall inventory/import/coexist/manage status; readiness warnings.
- Sweep findings (deterministic), lineage events, optional LLM explanation action + consent state.
- Docs/help content versioned with app.

Streaming: live SSE/WS must authenticate; native `EventSource` cannot set Authorization header, so use fetch streaming/WebSocket with authenticated ticket or IPC; define event schema version, resume/`Last-Event-ID`, backpressure/drop policy, sampling rates (e.g., 4–10 Hz UI samples, 1 Hz status) and coalescing. Draft vs confirmed flows; never call metadata a "packet stream" unless payload capture exists (out of default scope).

Prompt window protocol: authenticated daemon ↔ UI; pending prompt TTL/id; dedup; explicit deny on timeout/absence; idempotent decision IDs.

---

## 9. Repository & Workspace Layout (Target)

```text
ingall/
├── Cargo.toml                     # Rust workspace (excludes apps/desktop/src-tauri)
├── Makefile                       # Unified build/test/lint/package targets (created Phase 1)
├── IMPLEMENTATION_PLAN.md
├── crates/
│   ├── core/                      # Domain, policy engine, identity/lineage models, API DTOs
│   ├── osnet/                     # Backend traits + capability manifests
│   │   ├── src/macos.rs           #   bridge to Swift system extension IPC
│   │   ├── src/linux.rs           #   aya eBPF + nftables coexistence + /proc scanner
│   │   ├── src/windows.rs         #   WFP service API + Stage B driver IPC + TCP/UDP tables
│   │   └── src/synthetic.rs       #   deterministic reference backend for CI
│   ├── storage/                   # SQLite WAL, migrations, rollups, journal
│   ├── geoip/                     # mmdb CIDR/ASN lookup, signed updates, licensing
│   ├── sweep/                     # Deterministic lineage/beacon heuristics; optional LLM adapter separate
│   ├── daemon/                    # Control plane, policy compiler/tx, IPC server, event bus
│   └── cli/                       # `ingall` CLI (probe, ports, apps, usage, rules, dry-run)
├── native/
│   ├── macos-extension/           # Swift System Extension (NEFilterDataProvider) + IPC
│   └── windows-driver/            # C/C++/WDK WFP callout driver (Stage B; decision in Phase 0)
├── apps/
│   └── desktop/                   # Tauri v2 thin shell + React 19 + TS + Tailwind
│       ├── src/                   #   11 app views (React 19 / TS)
│       └── src-tauri/             #   Tray, killswitch shortcut, service/extension lifecycle
└── packaging/
    ├── macos/                     # Xcode/extension embedding, signing, notarization, .dmg
    ├── linux/                     # .deb/.rpm (service/helper), systemd, polkit; AppImage not primary privileged path
    └── windows/                   # .msi/.exe, service registration, driver package, cleanup
```

Tauri shell does not run as root; it talks to installed service/extension. Elevation is via OS installers/service managers (`SMAppService`/launchd, systemd/polkit, UAC/MSI), not `osascript`/`pkexec` per launch.

---

## 10. Phased Implementation Roadmap (with Exit Criteria)

### Phase 0 — Feasibility Spikes & Design Gate (before product code) — **[DONE]**
Deliverables: updated threat model, platform support matrix, capability matrix with measured results, decision records (ADRs), and OS spikes where needed.
- macOS spike: entitlement/approval path + timeline; load minimal `NEFilterDataProvider`; verify attribution, TCP/UDP v4/v6 blocking, existing-flow behavior, byte counts, metadata availability, extension↔daemon IPC, crash behavior, system extension packaging.
- Linux spike: eBPF attach on Ubuntu LTS + one non-Ubuntu distro; TCP/UDP v4/v6 deny, existing flow drop, byte counters, lineage, nftables coexistence (firewalld/ufw/Docker), namespace behavior.
- Windows spike: Stage A user-mode WFP/Windows Firewall rules (path/package) + monitoring via ETW; determine exact Stage B callout driver scope, signing cost/timeline, existing-flow control, byte accounting, service+dDriver IPC.
- IPC/auth spike: peer verification on all OSes; renderer-independent prompt path; crash/reconnect behavior.
- Native firewall inventory/coexist spike; packaging/signing pipeline proof.
- **Exit gate:** choose primary OS; confirm existing-flow enforcement and complete-block definition; accept remaining limitations in docs; only then scaffold workspace.

### Phase 1 — Vertical Slice on Primary OS — **[DONE]**
- Rust workspace (`core`, `storage`, `osnet` with synthetic + primary backend, `daemon`, `cli`).
- Policy compiler + deterministic evaluation + transactions/journal; app identity/lineage; panic/isolation with existing-flow revocation.
- Real backend enforcement + blocked-flow telemetry + basic usage; fail-safe persistence/recovery; native firewall observe/coexist; OS IPC with peer verification.
- Minimal UI (dashboard, firewall controls, alerts, panic) and CLI (`probe`, `apps`, `ports`, `usage`, `rules`, `dry-run`).
- Tests: unit/property/fuzz, backend conformance, E2E bypass suite on primary OS, crash/reboot tests, performance baseline.
- **Exit:** primary OS S1–S7 verified by automated tests; stop-the-line bugs zero.

### Phase 2 — Complete Control Plane & Monitoring — **[MOSTLY DONE]**
- Full rule management, prompt semantics/timeouts, geo/CIDR + signed GeoIP updates, directional inbound/outbound, listening ports, usage rollups/timezones/retention, alerts/ack/clear, settings/diagnostics, API versioning, SSE/stream auth + backpressure, import/export/dry-run.
- **Exit:** API/UI contract parity for implemented views; no telemetry loss affecting enforcement; soak/perf targets met.

### Phase 3 — Additional OS Backends (sequential) — **[PARTIAL]**
- Second OS end-to-end with real OS tests then third; each must pass shared conformance + bypass suites in VM CI; gaps published in capability matrix rather than hidden.
- Windows Stage A then Stage B driver if approved; macOS extension approval resolved.
- **Exit:** all three backends pass conformance; documented unsupported features.

### Phase 4 — Full 11-View UI Port — **[DONE]**
- Maintain the app's design tokens/layout/behavior in React 19/TS; all 11 views wired to real APIs, including prompt window, settings, docs, maps offline assets, monitor waves/flow metadata.
- No mock data in production; accessibility, keyboard, HiDPI, empty/error/loading states; Tauri hardening.
- **Exit:** UI review + UI E2E tests; no remote assets/secrets in webview.

### Phase 5 — Threat Sweep Heuristics & Optional LLM — **[PARTIAL]**
- Deterministic lineage/living-off-the-land/beacon detector, exposed-port correlation, false-positive controls, explainability; tune thresholds.
- Optional BYOK/local LLM explanation layer with consent/redaction/keychain; separate module, off by default.
- **Exit:** heuristics run offline with local fixtures; LLM failure/absence never affects enforcement; privacy review passed.

### Phase 6 — Security Hardening, Packaging & Release — **[PARTIAL]**
- Full `production-audit` style review; update signing/rollback; 3-OS lockstep packaging with unified SemVer (`Cargo.toml`, `package.json`, `tauri.conf.json`, driver/extension versions); CI VM matrix; release checklist; `SHA256SUMS.txt`.
- Uninstall/cleanup, upgrade version skew, docs/limitations/attribution/licenses.
- **Exit:** release verification gate (§11) passes; install/upgrade/uninstall on clean VMs for each OS.

---

## 11. Verification Gate

### Commands (once workspace exists)
```bash
# Rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warningsy check
cargo audit

# Frontend
(cd apps/desktop && npm ci && npm run typecheck && npm run lint && npm test -- --run && npm run build)

# Tauri shell
(cd apps/desktop/src-tauri && cargo check)
```
Add task runner/Makefile targets and CI equivalents; pin toolchain (`rust-toolchain.toml`) and lockfiles.

### Required test suites
- **Policy properties:** exhaustive/property-based precedence/conflict resolution, rule compilation, explanation snapshots.
- **Backend conformance:** shared suite against synthetic + each real backend in VM CI (macOS VM with signed extension, Linux VMs multiple kernels, Windows VM with test-signed driver). Synthetic alone is not release evidence.
- **Bypass/E2E matrix:** real binaries (curl/Python/socket tools/browser-like QUIC/DoH), TCP/UDP, IPv4/IPv6, existing vs new flows, child helpers, interpreters, renamed/copied binary, symlink, PID reuse race, loopback proxy, VPN, containers/WSL, raw/ICMP (document unsupported), user-writable path replacement, signature change.
- **IPC/security probes (automated):** missing/wrong/rotated credentials, peer-signature spoofing, Origin/Host/rebind, CSRF/replay, IPv4/IPv6 bind exposure, token file/symlink attacks, request size/rate limits, SSE auth, local unprivileged process attempting mutation.
- **Lifecycle:** SIGKILL daemon/UI/extension, reboot, upgrade/downgrade/version skew, uninstall cleanup, native firewall rules untouched, killswitch recovery, journal rollback.
- **Performance/soak:** flow setup latency, CPU/memory/battery at target throughput, event flood, long-running soak, no SQLite/UI work in verdict path; define numeric budgets in Phase 0/1.
- **Fuzzing:** IPC/API parsers, rule import, DNS/SNI/TLS parsing, netlink/native message boundaries.

### Manual release probes
- Unauthenticated/unauthorized IPC or loopback request → rejected.
- Spoofed Origin/Host → rejected.
- Panic killswitch engage/restore leaves zero orphaned Ingall rules on crash/reboot.
- Native/third-party/Docker/VPN rules preserved.

---

## 12. Packaging, Signing & Updates

- **macOS:** Xcode build pipeline embeds/signs system extension, notarizes with Developer ID, `.dmg`; `SMAppService`/activation UX; entitlement approval tracked as external dependency; universal binary.
- **Linux:** privileged daemon/helper ships as `.deb`/`.rpm` with systemd unit (sandboxing), polkit policy, eBPF load path; AppImage cannot carry persistent privileged components — treat as UI-only if ever supported.
- **Windows:** `.msi`/`.exe` with service registration, firewall cleanup, custom actions; Stage B driver package signing and update/rollback; UAC at install, not every launch.
- Unified SemVer across workspace/packages/extensions/drivers; signed update feed; compatibility matrix + rollback; never let stale extension/driver run with incompatible policy schema.
- Open-source/licensing notices for GeoLite2 attribution, map assets, and Rust/JS dependencies.

---

## 13. Open Decisions / Phase 0 Inputs

- [x] Final product name and reverse-DNS/bundle/service identifiers: **Ingall** (`com.ingall.firewall`, `ingalld`, `ingall`, `com.ingall.firewall.netext`).
- [x] Primary OS for vertical slice and minimum supported OS/kernel versions: **macOS** (14 Sonoma+; verified on 15.7.5).
- [ ] Windows Stage B kernel driver in v1 scope, and signing/attestation budget/timeline.
- [ ] macOS entitlement/Apple approval timeline; fallback if unavailable (currently `Observe & Bridge` mode until signed).
- [x] Default policy (`allow`), loopback exempt during panic, strict app/bundle/ancestor isolation.
- [x] Domain/SNI/GeoIP filtering documented as best-effort in UI & docs.
- [ ] LLM feature vendor/BYOK scope and privacy posture (optional Phase 5 adapter still unbuilt; deterministic Threat Sweep is live).
- [x] Repo to add: `LICENSE`, `NOTICE.md`, `rust-toolchain.toml`, `.github/workflows/ci.yml` added.
