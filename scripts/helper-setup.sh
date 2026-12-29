#!/bin/bash
# Installs / updates Ingall's privileged background protection (root required).
#
# Called by:
#   * the .pkg postinstall script (Installer asks for an administrator password)
#   * the app's "Enable protection" button via an OS authorization prompt
#   * scripts/install-macos.sh when run with sudo
#
# Idempotent. Installs:
#   /Library/Application Support/Ingall/bin/ingalld   (root daemon)
#   /Library/LaunchDaemons/com.ingall.firewall.daemon.plist (starts at boot)
#   /Library/Application Support/Ingall/operator_uid  (console user = UI operator)
#   /etc/pf.anchors/com.ingall.firewall + a managed block in /etc/pf.conf
#   /etc/pf.conf.ingall.bak (one-time backup of the stock pf.conf)
#
# Existing rules in /etc/pf.conf and the com.apple PF anchors are preserved.
set -uo pipefail

DAEMON_SRC="${1:-/Library/Application Support/Ingall/bin/ingalld}"
OPERATOR_UID="${2:-}"
SYS_DIR="/Library/Application Support/Ingall"
BIN="${SYS_DIR}/bin/ingalld"
DB="${SYS_DIR}/ingall.db"
LOG_DIR="/Library/Logs/Ingall"
PLIST="/Library/LaunchDaemons/com.ingall.firewall.daemon.plist"
LABEL="com.ingall.firewall.daemon"
SOCKET="/tmp/ingalld.sock"
PF_CONF="/etc/pf.conf"
PF_BACKUP="/etc/pf.conf.ingall.bak"
PF_ANCHOR_FILE="/etc/pf.anchors/com.ingall.firewall"
PF_BEGIN="# >>> ingall firewall >>>"
PF_END="# <<< ingall firewall <<<"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "helper-setup.sh must run as root" >&2
  exit 1
fi

# The operator is the logged-in console user (or the owner of the installed
# app), never root: the UI talks to the root daemon with operator rights.
if [[ -z "${OPERATOR_UID}" ]]; then
  OPERATOR_UID="$(stat -f %u /dev/console 2>/dev/null || true)"
fi
if [[ -z "${OPERATOR_UID}" || "${OPERATOR_UID}" == "0" || "${OPERATOR_UID}" == "4294967295" ]]; then
  OPERATOR_UID="$(stat -f %u "/Applications/Ingall Firewall.app" 2>/dev/null || true)"
fi
if [[ -z "${OPERATOR_UID}" || "${OPERATOR_UID}" == "0" || "${OPERATOR_UID}" == "4294967295" ]]; then
  OPERATOR_UID="501"
fi

echo "[helper-setup] $(date '+%Y-%m-%d %H:%M:%S') daemon=${DAEMON_SRC} operator_uid=${OPERATOR_UID}"

mkdir -p "${SYS_DIR}/bin" "${LOG_DIR}" /etc/pf.anchors

# --- Stop existing daemons (root service and any legacy per-user agent) ------
launchctl bootout "system/${LABEL}" >/dev/null 2>&1 || true
launchctl bootout "gui/${OPERATOR_UID}/${LABEL}" >/dev/null 2>&1 || true
OP_NAME="$(dscl . -list /Users UniqueID 2>/dev/null | awk -v u="${OPERATOR_UID}" '$2==u {print $1; exit}')"
if [[ -n "${OP_NAME}" ]]; then
  OP_HOME="$(dscl . -read "/Users/${OP_NAME}" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
  if [[ -n "${OP_HOME}" ]]; then
    rm -f "${OP_HOME}/Library/LaunchAgents/${LABEL}.plist"
  fi
fi
# Stop only real ingalld daemon processes. Never match the shell running this
# script: its command line ends with the daemon path argument, which a naive
# substring match would select (self-kill — caused a silent partial install).
SELF_SKIP=" $$ "
_p=$$
while [[ "${_p}" != "1" && -n "${_p}" ]]; do
  _p="$(ps -o ppid= -p "${_p}" 2>/dev/null | tr -d ' ')"
  [[ -n "${_p}" ]] && SELF_SKIP="${SELF_SKIP}${_p} "
done
for pid in $(ps -axo pid=,command= | awk -v skip="${SELF_SKIP}" '
  {
    pid = $1;
    if (index(skip, " " pid " ")) next;
    cmd = $0;
    sub(/^[ \t]*[0-9]+[ \t]+/, "", cmd);
    # argv[0] must be the ingalld binary itself (covers the path with spaces).
    if (cmd ~ /^\/Library\/Application Support\/Ingall\/bin\/ingalld( |$)/) { print pid; next; }
    if (cmd ~ /^([^ ]*\/)?ingalld( |$)/) print pid;
  }'); do
  kill "${pid}" 2>/dev/null || true
done
sleep 0.6
rm -f "${SOCKET}"
echo "[helper-setup] stopped old daemons; stale socket removed"

# --- Install daemon binary ---------------------------------------------------
DAEMON_REAL="$(cd "$(dirname "${DAEMON_SRC}")" 2>/dev/null && pwd)/$(basename "${DAEMON_SRC}")"
if [[ ! -f "${DAEMON_REAL}" ]]; then
  echo "[helper-setup] daemon binary not found: ${DAEMON_SRC}" >&2
  exit 1
fi
if [[ "${DAEMON_REAL}" != "${BIN}" ]]; then
  install -m 755 "${DAEMON_REAL}" "${BIN}" || exit 1
else
  chmod 755 "${BIN}"
fi
chown root:wheel "${BIN}"
echo "[helper-setup] daemon binary installed at ${BIN}"

# Seed the root DB from the legacy per-user DB once (keeps rules/isolation).
if [[ -n "${OP_HOME:-}" && ! -f "${DB}" && -f "${OP_HOME}/Library/Application Support/Ingall/ingall.db" ]]; then
  install -m 600 -o root -g wheel "${OP_HOME}/Library/Application Support/Ingall/ingall.db" "${DB}" || true
fi

printf '%s\n' "${OPERATOR_UID}" > "${SYS_DIR}/operator_uid"
chown root:wheel "${SYS_DIR}/operator_uid"
chmod 644 "${SYS_DIR}/operator_uid"

# --- LaunchDaemon (starts at boot, before the user logs in) ------------------
cat > "${PLIST}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${BIN}</string>
    <string>--socket</string><string>${SOCKET}</string>
    <string>--db</string><string>${DB}</string>
    <string>--backend</string><string>auto</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>INGALL_OPERATOR_UID</key><string>${OPERATOR_UID}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${LOG_DIR}/ingalld.out.log</string>
  <key>StandardErrorPath</key><string>${LOG_DIR}/ingalld.err.log</string>
</dict>
</plist>
EOF
chown root:wheel "${PLIST}"
chmod 644 "${PLIST}"
echo "[helper-setup] LaunchDaemon written: ${PLIST}"

# --- PF integration: managed block at the top of /etc/pf.conf ----------------
# Keeps every existing rule; only adds the Ingall anchor reference ahead of
# the Apple anchors so Ingall's quick rules are evaluated first.
if ! grep -qF "${PF_BEGIN}" "${PF_CONF}" 2>/dev/null; then
  if [[ -f "${PF_CONF}" && ! -f "${PF_BACKUP}" ]]; then
    cp "${PF_CONF}" "${PF_BACKUP}"
    chown root:wheel "${PF_BACKUP}"
    chmod 644 "${PF_BACKUP}"
  fi
  TMP_PF="$(mktemp /tmp/ingall-pf.XXXXXX)"
  {
    printf '%s\n' "${PF_BEGIN}" 'anchor "com.ingall.firewall"' 'load anchor "com.ingall.firewall" from "/etc/pf.anchors/com.ingall.firewall"' "${PF_END}"
    cat "${PF_CONF}" 2>/dev/null || true
  } > "${TMP_PF}"
  mv "${TMP_PF}" "${PF_CONF}"
  chown root:wheel "${PF_CONF}"
  chmod 644 "${PF_CONF}"
fi

# Bootstrap the persisted anchor file if it does not exist yet (the daemon
# overwrites it with the compiled policy on every apply).
if [[ ! -f "${PF_ANCHOR_FILE}" ]]; then
  printf '%s\n' \
    '# Ingall Firewall — managed PF anchor. Generated by ingalld; edits are overwritten.' \
    'table <ingall_isolated_ips> persist' \
    'pass quick on lo0 all' \
    > "${PF_ANCHOR_FILE}"
fi
chown root:wheel "${PF_ANCHOR_FILE}"
chmod 644 "${PF_ANCHOR_FILE}"

# --- Start the daemon and enable PF ------------------------------------------
if launchctl bootstrap system "${PLIST}" >/dev/null 2>&1; then
  echo "[helper-setup] LaunchDaemon bootstrapped (launchctl bootstrap system)"
else
  launchctl unload "${PLIST}" >/dev/null 2>&1 || true
  if launchctl load -w "${PLIST}" >/dev/null 2>&1; then
    echo "[helper-setup] LaunchDaemon loaded (launchctl load fallback)"
  else
    echo "[helper-setup] WARNING: launchctl could not start ${LABEL}"
  fi
fi
launchctl enable "system/${LABEL}" >/dev/null 2>&1 || true
/sbin/pfctl -E >/dev/null 2>&1 || true

for _ in $(seq 1 40); do
  [[ -S "${SOCKET}" ]] && break
  sleep 0.1
done
# Load the main ruleset (now containing the Ingall anchor block).
/sbin/pfctl -f "${PF_CONF}" >/dev/null 2>&1 || true

if [[ -S "${SOCKET}" ]]; then
  echo "[helper-setup] daemon socket ready at ${SOCKET}"
else
  echo "[helper-setup] WARNING: ${SOCKET} not created; see ${LOG_DIR}/ingalld.err.log" >&2
fi
echo "[helper-setup] done"
