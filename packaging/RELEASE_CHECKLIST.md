# Phase 6 Release & Security Verification Checklist

## Automated Gates
- [ ] `bash scripts/check-versions.sh` passes (unified SemVer across Cargo, npm, Tauri).
- [ ] `cargo test --workspace` passes with zero warnings.
- [ ] `cd apps/desktop && npm run typecheck && npm run build` passes.
- [ ] `cd apps/desktop/src-tauri && cargo check` passes.
- [ ] `cd native/macos-extension && swift build && swift run ingall-filter-selftest` passes.

## Signing & Packaging Gates
- [ ] macOS: Sign app bundle + `com.ingall.firewall.netext` System Extension with Apple Developer ID & approved Network Extension entitlement; notarize `.dmg` via `notarytool`.
- [ ] Linux: Build `.deb`/`.rpm` installing `ingalld`, `ingalld.service`, and `com.ingall.firewall.policy`; verify on Ubuntu LTS + Fedora VMs with `nftables`/Docker coexistence.
- [ ] Windows: Sign `ingalld.exe`, desktop `.msi`, and (if Stage B enabled) KMDF/WFP callout driver via Microsoft WHQL/Attestation.
- [ ] Generate and sign `SHA256SUMS.txt` for all release artifacts.

## Manual Release Probes (§11)
- [ ] Unprivileged local process attempting policy mutation over IPC → rejected (`FORBIDDEN`).
- [ ] Unknown JSON fields / invalid API version over IPC → rejected (`BAD_REQUEST` / `UNSUPPORTED_API_VERSION`).
- [ ] Panic killswitch engage/restore leaves zero orphaned Ingall rules on daemon restart.
- [ ] Native/third-party/Docker/VPN firewall rules remain untouched after install & uninstall.

## Local macOS build & install (ad-hoc signed, for testing)
- `make dmg` → `scripts/package-macos.sh`: builds the frontend, the Tauri release shell with the production frontend embedded (`--features tauri/custom-protocol`), and `ingalld`; produces:
  - `apps/desktop/src-tauri/target/release/bundle/macos/Ingall Firewall.app`
  - `apps/desktop/src-tauri/target/release/bundle/dmg/Ingall Firewall_<version>_<arch>.dmg`
  - `target/release/ingalld`
- `make install-macos` → runs `make dmg`, then `scripts/install-macos.sh`:
  - installs `/Applications/Ingall Firewall.app`
  - installs `~/Library/Application Support/Ingall/bin/ingalld`
  - writes the per-user LaunchAgent `~/Library/LaunchAgents/com.ingall.firewall.daemon.plist` (daemon socket `/tmp/ingalld.sock`, db `~/Library/Application Support/Ingall/ingall.db`, logs `~/Library/Logs/Ingall/`)
  - restarts the daemon and verifies it answers `get_status`
- Launch from a GUI session with `open "/Applications/Ingall Firewall.app"`.
- This is an ad-hoc signed local package, not the notarized Developer ID release.
