#!/usr/bin/env bash
# Remove the Ingall daemon, LaunchDaemon/LaunchAgent and the Ingall PF anchor.
# System rules in /etc/pf.conf and com.apple anchors are never touched.
set -euo pipefail

LABEL="com.ingall.firewall.daemon"
ANCHOR="com.ingall.firewall"
UID_NUM="$(id -u)"
SUDO=""
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  if sudo -n true 2>/dev/null; then SUDO="sudo -n"; elif [[ -t 0 && -t 1 ]] && sudo -v 2>/dev/null; then SUDO="sudo"; fi
fi

launchctl bootout "gui/${UID_NUM}/${LABEL}" >/dev/null 2>&1 || true
if [[ -n "${SUDO}" ]]; then
  ${SUDO} launchctl bootout "system/${LABEL}" >/dev/null 2>&1 || true
  ${SUDO} rm -f "/Library/LaunchDaemons/${LABEL}.plist"
  ${SUDO} rm -rf "/Library/Application Support/Ingall" "/Library/Logs/Ingall"
  ${SUDO} /sbin/pfctl -a "${ANCHOR}" -F all >/dev/null 2>&1 || true
  ${SUDO} /sbin/pfctl -X >/dev/null 2>&1 || true
  if [[ -f /etc/pf.conf.ingall.bak ]]; then
    ${SUDO} cp /etc/pf.conf.ingall.bak /etc/pf.conf
    ${SUDO} rm -f /etc/pf.conf.ingall.bak
  elif ${SUDO} grep -qF "# >>> ingall firewall >>>" /etc/pf.conf 2>/dev/null; then
    ${SUDO} sed -i '' '/# >>> ingall firewall >>>/,/# <<< ingall firewall <<</d' /etc/pf.conf
  fi
  ${SUDO} rm -f /etc/pf.anchors/com.ingall.firewall
  ${SUDO} /sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
fi
rm -f "${HOME}/Library/LaunchAgents/${LABEL}.plist"
rm -rf "${HOME}/Library/Application Support/Ingall" "${HOME}/Library/Logs/Ingall"
rm -f /tmp/ingalld.sock
echo "Ingall daemon, agent and PF anchor removed. /Applications/Ingall Firewall.app was left in place."
