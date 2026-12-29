#!/usr/bin/env bash
# Build the macOS desktop package: Ingall Firewall.app (Tauri release shell with
# the production frontend embedded) and an installable .dmg, plus the ingalld
# daemon binary.
#
# Outputs:
#   apps/desktop/src-tauri/target/release/bundle/macos/Ingall Firewall.app
#   apps/desktop/src-tauri/target/release/bundle/dmg/Ingall Firewall_<version>_<arch>.dmg
#   apps/desktop/src-tauri/target/release/bundle/pkg/Ingall Firewall_<version>_<arch>.pkg
#   target/release/ingalld
set -euo pipefail
# Keep resource forks / xattrs out of the app bundle and installer payload.
export COPYFILE_DISABLE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_NAME="Ingall Firewall"
VERSION="$(node -p "require('${ROOT}/apps/desktop/src-tauri/tauri.conf.json').version")"
ARCH="$(uname -m)"
TAURI_DIR="${ROOT}/apps/desktop/src-tauri"
BUNDLE_ROOT="${TAURI_DIR}/target/release/bundle"
APP_DIR="${BUNDLE_ROOT}/macos/${APP_NAME}.app"
DMG_DIR="${BUNDLE_ROOT}/dmg"
DMG_PATH="${DMG_DIR}/${APP_NAME}_${VERSION}_${ARCH}.dmg"
STAGING_DIR="${BUNDLE_ROOT}/dmg-staging"

echo "==> [1/5] Building frontend (apps/desktop)"
(cd "${ROOT}/apps/desktop" && npm run build)

echo "==> [2/5] Building Tauri release shell (embedded production assets)"
(cd "${TAURI_DIR}" && cargo build --release --locked --features tauri/custom-protocol)

echo "==> [3/5] Building ingalld (release)"
(cd "${ROOT}" && cargo build --release --locked -p ingall-daemon)

# --- Helper installer package (daemon + LaunchDaemon + PF anchor only) ------
# Embedded in the app so its "Enable protection" button can hand off to the
# native macOS Installer UI (no in-app password handling).
HELPER_PKG_DIR="${BUNDLE_ROOT}/pkg-helper"
HELPER_PKG="${HELPER_PKG_DIR}/Ingall Protection.pkg"
HELPER_ROOT="${BUNDLE_ROOT}/helper-pkg-root"
HELPER_SCRIPTS="${BUNDLE_ROOT}/helper-pkg-scripts"
rm -rf "${HELPER_ROOT}" "${HELPER_SCRIPTS}" "${HELPER_PKG}"
mkdir -p "${HELPER_ROOT}/Library/Application Support/Ingall/bin" "${HELPER_SCRIPTS}" "${HELPER_PKG_DIR}"
cp "${ROOT}/target/release/ingalld" "${HELPER_ROOT}/Library/Application Support/Ingall/bin/ingalld"
chmod 755 "${HELPER_ROOT}/Library/Application Support/Ingall/bin/ingalld"
cp "${ROOT}/scripts/helper-setup.sh" "${HELPER_ROOT}/Library/Application Support/Ingall/helper-setup.sh"
chmod 755 "${HELPER_ROOT}/Library/Application Support/Ingall/helper-setup.sh"
cat > "${HELPER_SCRIPTS}/postinstall" <<'POSTINSTALL'
#!/bin/bash
# Runs as root from Installer.app after the payload is laid down.
mkdir -p /Library/Logs/Ingall
"/Library/Application Support/Ingall/helper-setup.sh" "/Library/Application Support/Ingall/bin/ingalld" >> /Library/Logs/Ingall/setup.log 2>&1 || true
exit 0
POSTINSTALL
chmod 755 "${HELPER_SCRIPTS}/postinstall"
pkgbuild --root "${HELPER_ROOT}" --identifier "com.ingall.firewall.protection.pkg" --version "${VERSION}" \
  --scripts "${HELPER_SCRIPTS}" --install-location / "${HELPER_PKG}" >/dev/null
rm -rf "${HELPER_ROOT}" "${HELPER_SCRIPTS}"

echo "==> [4/5] Assembling ${APP_DIR} and ${DMG_PATH}"
rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources/bin"
cp "${TAURI_DIR}/target/release/ingall-desktop-tauri" "${APP_DIR}/Contents/MacOS/ingall-desktop-tauri"
cp "${TAURI_DIR}/icons/icon.icns" "${APP_DIR}/Contents/Resources/icon.icns"
# Privileged helper payload: the daemon + the root setup script are bundled in
# the app so the in-app "Enable protection" prompt can install them without
# requiring a separate manual download or terminal command.
cp "${ROOT}/target/release/ingalld" "${APP_DIR}/Contents/Resources/bin/ingalld"
chmod 755 "${APP_DIR}/Contents/Resources/bin/ingalld"
cp "${ROOT}/scripts/helper-setup.sh" "${APP_DIR}/Contents/Resources/helper-setup.sh"
chmod 755 "${APP_DIR}/Contents/Resources/helper-setup.sh"
cp "${HELPER_PKG}" "${APP_DIR}/Contents/Resources/Ingall Protection.pkg"
sed "s/__VERSION__/${VERSION}/g" "${ROOT}/packaging/macos/Info.plist" > "${APP_DIR}/Contents/Info.plist"
codesign --force --deep --sign - "${APP_DIR}" >/dev/null

rm -rf "${STAGING_DIR}" "${DMG_PATH}"
mkdir -p "${STAGING_DIR}" "${DMG_DIR}"
ditto "${APP_DIR}" "${STAGING_DIR}/${APP_NAME}.app"
ln -s /Applications "${STAGING_DIR}/Applications"
if ! CREATE_OUT="$(hdiutil create -volname "${APP_NAME}" -srcfolder "${STAGING_DIR}" -ov -format UDZO "${DMG_PATH}" 2>&1)"; then
  # Sandboxed / headless shells cannot allocate a disk image device for `hdiutil create`.
  # A hybrid HFS+/ISO image converted to UDZO produces the same mountable .dmg.
  echo "    hdiutil create unavailable (${CREATE_OUT}); using makehybrid + convert"
  TEMP_IMAGE="${DMG_DIR}/.${APP_NAME}.iso"
  rm -f "${TEMP_IMAGE}"
  hdiutil makehybrid -o "${TEMP_IMAGE}" \
    -default-volume-name "${APP_NAME}" \
    -hfs-volume-name "${APP_NAME}" \
    -iso-volume-name "${APP_NAME}" \
    -joliet-volume-name "${APP_NAME}" \
    -hfs -iso -joliet "${STAGING_DIR}" >/dev/null
  hdiutil convert "${TEMP_IMAGE}" -format UDZO -o "${DMG_PATH}" >/dev/null
  rm -f "${TEMP_IMAGE}"
fi
rm -rf "${STAGING_DIR}"
hdiutil verify "${DMG_PATH}" >/dev/null

# --- [5/5] Installer package (.pkg) ------------------------------------------
# This is the production install path: double-click (or `installer -pkg`) asks
# for an administrator password once, installs the app + root daemon, starts
# the LaunchDaemon (runs at every boot) and loads the PF anchor immediately.
echo "==> [5/5] Building installer package (${APP_NAME}_${VERSION}_${ARCH}.pkg)"
PKG_DIR="${BUNDLE_ROOT}/pkg"
PKG_PATH="${PKG_DIR}/${APP_NAME}_${VERSION}_${ARCH}.pkg"
PKG_ROOT="${BUNDLE_ROOT}/pkg-root"
PKG_SCRIPTS="${BUNDLE_ROOT}/pkg-scripts"
rm -rf "${PKG_ROOT}" "${PKG_SCRIPTS}" "${PKG_PATH}"
mkdir -p "${PKG_ROOT}/Applications" "${PKG_ROOT}/Library/Application Support/Ingall/bin" "${PKG_SCRIPTS}" "${PKG_DIR}"
ditto "${APP_DIR}" "${PKG_ROOT}/Applications/${APP_NAME}.app"
cp "${ROOT}/target/release/ingalld" "${PKG_ROOT}/Library/Application Support/Ingall/bin/ingalld"
chmod 755 "${PKG_ROOT}/Library/Application Support/Ingall/bin/ingalld"
cp "${ROOT}/scripts/helper-setup.sh" "${PKG_ROOT}/Library/Application Support/Ingall/helper-setup.sh"
chmod 755 "${PKG_ROOT}/Library/Application Support/Ingall/helper-setup.sh"
cat > "${PKG_SCRIPTS}/postinstall" <<'POSTINSTALL'
#!/bin/bash
# Runs as root from Installer.app after the payload is laid down.
# Exit code is propagated so Installer reports failure instead of "success".
mkdir -p /Library/Logs/Ingall
"/Library/Application Support/Ingall/helper-setup.sh" "/Library/Application Support/Ingall/bin/ingalld" 2>&1 | tee -a /Library/Logs/Ingall/setup.log
exit ${PIPESTATUS[0]}
POSTINSTALL
chmod 755 "${PKG_SCRIPTS}/postinstall"
xattr -cr "${PKG_ROOT}" "${APP_DIR}" 2>/dev/null || true
find "${PKG_ROOT}" -name '._*' -delete 2>/dev/null || true
find "${APP_DIR}" -name '._*' -delete 2>/dev/null || true
pkgbuild --root "${PKG_ROOT}" --identifier "com.ingall.firewall.pkg" --version "${VERSION}" \
  --scripts "${PKG_SCRIPTS}" --install-location / "${PKG_PATH}" >/dev/null
rm -rf "${PKG_ROOT}" "${PKG_SCRIPTS}"

echo
echo "Package built:"
echo "  App:     ${APP_DIR}"
echo "  DMG:     ${DMG_PATH}"
echo "  PKG:     ${PKG_PATH}"
echo "  Helper:  ${HELPER_PKG} (embedded in the app; installed by the in-app button)"
echo "  Daemon:  ${ROOT}/target/release/ingalld"
echo "Install with: open '${PKG_PATH}'   (macOS Installer prompts for an administrator password)"
echo "         or: sudo bash scripts/install-macos.sh"
