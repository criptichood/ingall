# Phase 0 Threat Model & Exit Gate

## Security Requirements Mapped to Automated Tests (S1–S7)

| ID | Requirement | Verification Test |
|---|---|---|
| **S1** | Isolated app + child processes cannot complete outbound TCP/UDP v4/v6; existing flows revoked | `crates/core` policy tests + `crates/osnet` conformance suite (`test_s1_isolation_and_existing_flow_revoke`) |
| **S2** | Rule changes & panic killswitch are transactional/idempotent and survive crash/reboot | `crates/storage` journal rollback + `crates/daemon` restart recovery tests |
| **S3** | Unprivileged local processes cannot read auth secrets or mutate policy without OS authorization | `crates/daemon` IPC peer-cred & role enforcement tests (no `0600` bearer token file) |
| **S4** | Tampered/untrusted binaries cannot impersonate UI/CLI peers | `crates/core` `AppIdentity` signature mismatch quarantine + IPC peer executable verification |
| **S5** | Telemetry loss/backpressure never weakens blocking | `crates/daemon` bounded event bus drop test proving verdict path remains unaffected |
| **S6** | Daemon/UI crash does not fail open while policy is active | `crates/daemon` UI disconnect & prompt fail-closed timeout test; persistent SQLite policy reload |
| **S7** | Firewall does not clobber native/third-party/Docker/VPN rules | `crates/osnet` native firewall observe/coexist ownership-tag test |

## Explicit Non-Goals (Documented in UI & Docs)
- Root/local-admin compromise or unloading signed system components is out of scope.
- Domain/SNI/GeoIP blocking is best-effort (QUIC, ECH, DoH/DoT, shared CDN IPs, VPN tunnels can bypass).
- Relaying traffic through an explicitly allowed local app or proxy requires strict allowlisting/loopback rules.
- Optional LLM explanations (Phase 5) are off by default and never auto-block.

## Phase 0 Exit Gate Sign-Off
- [x] Product name and reverse-DNS identifiers locked (`Ingall`, `com.ingall.firewall`).
- [x] Primary OS chosen (`macOS` + `SyntheticBackend` for CI).
- [x] Default outbound policy locked (`allow`, with `ask`/`block` supported).
- [x] Empirical macOS spikes run and recorded in `CAPABILITY_MATRIX.md`.
- [x] IPC peer-verification architecture locked in `ADR-002`.
- **Gate Status: PASSED — Ready for Phase 1 Vertical Slice.**
