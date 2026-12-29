# ADR-002: Secure IPC, Peer Verification & Crash Independence

- **Status:** Accepted (Phase 0 Exit Gate)
- **Date:** 2026-12-28

## Decisions

1. **Reject User-Readable Bearer-Token Files**
   - `0600` bearer-token files readable by the console user are readable by any untrusted process running as that user and are **rejected** as primary auth.

2. **OS-Native Peer-Verified IPC (Primary Transport)**
   - **macOS:** Unix Domain Socket (`ingalld.sock`, mode `0660`) with kernel-verified peer identity via `LOCAL_PEERCRED` (UID/GID), `LOCAL_PEERPID` (PID), and executable/code-signature verification (`SecCode` / `codesign` / `proc_pidpath`).
   - **Linux (Phase 3):** Unix Domain Socket with `SO_PEERCRED` / pidfd + executable verification and polkit/group authorization.
   - **Windows (Phase 3):** Named Pipe with strict DACL + `GetNamedPipeClientProcessId` + Authenticode/service SID check.
   - Every IPC connection is classified into a `PeerIdentity { uid, gid, pid, executable_path, role }`:
     - `ReadOnly`: status, apps, rules, alerts, usage, ports, native firewall inventory.
     - `Operator`: policy mutations, isolate/unisolate, panic toggle, prompt decisions (requires matching UID/authorized group or admin/root).
     - `Admin`: manage-mode native firewall takeover, uninstall/cleanup, extension policy overrides (requires root/admin).

3. **No Fail-Open UI Coupling**
   - `ingalld` never monitors UI PID to exit on UI crash.
   - If the Tauri desktop UI crashes or is killed, `ingalld` and the enforcement backend continue enforcing the active compiled policy snapshot.
   - Pending `ask` prompts time out fail-closed (`block`) after the configured TTL (default 15s) when no authenticated UI is connected.

4. **Protocol Framing & Hardening**
   - Newline-delimited JSON-RPC / versioned envelope (`api_version: "v1"`) over Unix Domain Socket.
   - Hard maximum frame size (1 MiB) enforced before deserialization.
   - Unknown fields rejected (`#[serde(deny_unknown_fields)]`) on all mutation requests.
   - Redacted error responses `{ code, message, details }` with no stack traces or secrets.
