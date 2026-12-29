#!/usr/bin/env bash
# Install the built Ingall Firewall.app into /Applications and install/restart
# ingalld so the app has a real daemon to talk to.
#
# When an administrator is available (running from a terminal with sudo, or as
# root), ingalld is installed as a root LaunchDaemon so the PF anchor
# (com.ingall.firewall) can enforce real packet blocking. Otherwise it falls
# back to a per-user LaunchAgent, which is observe-only (it reports
# live_packet_enforcement=false instead of pretending blocks work).
#
# Prerequisite: bash scripts/package-macos.sh (or `make install-macos`).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_NAME="Ingall Firewall"
APP_SRC="${ROOT}/apps/desktop/src-tauri/target/release/bundle/macos/${APP_NAME}.app"
APP_DST="/Applications/${APP_NAME}.app"
DAEMON_SRC="${ROOT}/target/release/ingalld"
SOCKET_PATH="/tmp/ingalld.sock"
LABEL="com.ingall.firewall.daemon"
UID_NUM="$(id -u)"
HOME_DIR="${HOME}"

if [[ ! -d "${APP_SRC}" ]]; then
  echo "Missing ${APP_SRC}. Run 'make dmg' (or 'make install-macos') first." >&2
  exit 1
fi
if [[ ! -x "${DAEMON_SRC}" ]]; then
  echo "Missing ${DAEMON_SRC}. Run 'make dmg' (or 'make install-macos') first." >&2
  exit 1
fi

# --- Decide whether we can install the privileged (enforcing) daemon --------
SUDO=""
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  SUDO=""
elif sudo -n true 2>/dev/null; then
  SUDO="sudo -n"
elif [[ -t 0 && -t 1 ]] && sudo -v 2>/dev/null; then
  SUDO="sudo"
fi
PRIVILEGED=0
[[ "${EUID:-$(id -u)}" -eq 0 || -n "${SUDO}" ]] && PRIVILEGED=1
# Root background protection installed and we have no admin rights in this run:
# update the app bundle only; the root daemon/socket must stay untouched.
ROOT_PROTECTED=0
if [[ "${PRIVILEGED}" -eq 0 && -f "/Library/LaunchDaemons/${LABEL}.plist" ]]; then
  ROOT_PROTECTED=1
fi


pids_matching() {
  ps -axo pid=,command= | awk -v pat="$1" 'index($0, pat) && !/awk/ {print $1}'
}

echo "==> Stopping running Ingall Firewall / ingalld"
APP_PIDS="$(pids_matching "${APP_NAME}.app/Contents/MacOS/ingall-desktop-tauri")"
[[ -n "${APP_PIDS}" ]] && kill ${APP_PIDS} 2>/dev/null || true
if [[ "${ROOT_PROTECTED}" -eq 1 ]]; then
  echo "    root background daemon left running (protection stays active)"
else
  launchctl bootout "gui/${UID_NUM}/${LABEL}" >/dev/null 2>&1 || true
  if [[ "${PRIVILEGED}" -eq 1 ]]; then
    ${SUDO} launchctl bootout "system/${LABEL}" >/dev/null 2>&1 || true
  fi
  DAEMON_PIDS="$(ps -axo pid=,command= | awk '{
    cmd = substr($0, index($0, $2));
    if (cmd ~ /(^|\/)ingalld( |$)/) print $1;
  }')"
  for pid in ${DAEMON_PIDS}; do
    kill "${pid}" 2>/dev/null || true
    if [[ "${PRIVILEGED}" -eq 1 ]]; then ${SUDO} kill "${pid}" 2>/dev/null || true; fi
  done
  for _ in $(seq 1 25); do
    [[ -z "$(pids_matching "/ingalld ")" ]] && break
    sleep 0.1
  done
  rm -f "${SOCKET_PATH}" 2>/dev/null || true
fi

echo "==> Installing ${APP_DST}"
rm -rf "${APP_DST}"
ditto "${APP_SRC}" "${APP_DST}"

# If the privileged (enforcing) daemon is already installed, an unprivileged
# run updates the app only and never replaces the root daemon with the
# observe-only user LaunchAgent.
if [[ "${ROOT_PROTECTED}" -eq 1 ]]; then
  echo
  echo "App updated: ${APP_DST}"
  echo "NOTE: root background protection is already installed; the root daemon was left untouched."
  echo "      To update it as well, run: sudo bash scripts/install-macos.sh"
  exit 0
fi

status_payload() {
  python3 - "${SOCKET_PATH}" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall((json.dumps({"api_version": "v1", "request_id": "install", "command": {"type": "get_status"}}) + "\n").encode())
buf = b""
while not buf.endswith(b"\n"):
    chunk = s.recv(65536)
    if not chunk:
        break
    buf += chunk
s.close()
resp = json.loads(buf.decode())
if not resp.get("ok"):
    sys.exit("ingalld status check failed: %s" % resp.get("error"))
p = resp["data"]["payload"]
print("%s|%s|%s|%s" % (p["version"], p["pid"], p["capabilities"]["backend_name"], p["capabilities"]["live_packet_enforcement"]))
PY
}

if [[ "${PRIVILEGED}" -eq 1 ]]; then
  SYS_DIR="/Library/Application Support/Ingall"
  BIN="${SYS_DIR}/bin/ingalld"
  DB="${SYS_DIR}/ingall.db"
  LOG_DIR="/Library/Logs/Ingall"
  echo "==> Installing privileged daemon (PF packet enforcement) via helper-setup.sh"
  # Same root setup script the .pkg postinstall and the in-app "Enable protection" prompt use.
  ${SUDO} bash "${ROOT}/scripts/helper-setup.sh" "${DAEMON_SRC}" "${UID_NUM}" 2>&1 | sed 's/^/    /'
else
  SUPPORT_DIR="${HOME_DIR}/Library/Application Support/Ingall"
  BIN="${SUPPORT_DIR}/bin/ingalld"
  DB="${SUPPORT_DIR}/ingall.db"
  LOG_DIR="${HOME_DIR}/Library/Logs/Ingall"
  AGENT_PLIST="${HOME_DIR}/Library/LaunchAgents/${LABEL}.plist"

  echo "==> Installing ingalld (per-user, observe-only) -> ${BIN}"
  mkdir -p "${SUPPORT_DIR}/bin" "${LOG_DIR}"
  install -m 755 "${DAEMON_SRC}" "${BIN}"

  python3 - "${AGENT_PLIST}" "${LABEL}" "${BIN}" "${SOCKET_PATH}" "${DB}" "${LOG_DIR}" <<'PY'
import plistlib, sys
path, label, exe, sock, db, log_dir = sys.argv[1:7]
plist = {
    "Label": label,
    "ProgramArguments": [exe, "--socket", sock, "--db", db, "--backend", "auto"],
    "RunAtLoad": True,
    "KeepAlive": True,
    "StandardOutPath": f"{log_dir}/ingalld.out.log",
    "StandardErrorPath": f"{log_dir}/ingalld.err.log",
}
with open(path, "wb") as fh:
    plistlib.dump(plist, fh)
PY
  echo "    LaunchAgent written: ${AGENT_PLIST}"

  echo "==> Starting ingalld"
  if launchctl bootstrap "gui/${UID_NUM}" "${AGENT_PLIST}" >/dev/null 2>&1; then
    echo "    daemon started via launchd (${LABEL})"
  else
    echo "    launchctl not available in this shell; starting ingalld directly in the background"
    ( "${BIN}" --socket "${SOCKET_PATH}" --db "${DB}" --backend auto >> "${LOG_DIR}/ingalld.out.log" 2>&1 & )
  fi
fi

for _ in $(seq 1 60); do
  [[ -S "${SOCKET_PATH}" ]] && break
  sleep 0.1
done
if [[ ! -S "${SOCKET_PATH}" ]]; then
  echo "ingalld did not create ${SOCKET_PATH}; check logs in ${LOG_DIR}" >&2
  exit 1
fi

for _ in $(seq 1 30); do
  STATUS="$(status_payload 2>/dev/null || true)"
  [[ -n "${STATUS}" ]] && break
  sleep 0.2
done
if [[ -z "${STATUS:-}" ]]; then
  echo "ingalld is not answering on ${SOCKET_PATH}; check logs in ${LOG_DIR}" >&2
  exit 1
fi
IFS='|' read -r D_VER D_PID D_BACKEND D_ENFORCE <<< "${STATUS}"
echo "    ingalld ${D_VER} online (pid ${D_PID}, backend ${D_BACKEND})"

echo
echo "Installed:"
echo "  App:     ${APP_DST}"
echo "  Daemon:  ${BIN}"
echo "  Socket:  ${SOCKET_PATH}"
echo "  DB:      ${DB}"
echo "  Logs:    ${LOG_DIR}/ingalld.out.log"
echo
if [[ "${D_ENFORCE}" == "True" || "${D_ENFORCE}" == "true" ]]; then
  echo "Enforcement: ACTIVE (${D_BACKEND}) — blocks are enforced by the kernel."
else
  echo "Enforcement: OBSERVE-ONLY (${D_BACKEND}) — blocks are recorded but NOT dropped."
  if [[ "${PRIVILEGED}" -eq 0 ]]; then
    echo "  Run 'sudo bash scripts/install-macos.sh' from a terminal to install the privileged PF daemon."
  else
    echo "  The daemon is not root or PF is unavailable; see ${LOG_DIR}/ingalld.out.log."
  fi
fi
echo
echo "Open the app from Finder/Spotlight, or run:"
echo "  open \"${APP_DST}\""
