#!/usr/bin/env bash
set -euo pipefail

ROOT_VER=$(grep -m1 '^version = ' Cargo.toml | sed 's/version = "\(.*\)"/\1/')
PKG_VER=$(node -p "require('./apps/desktop/package.json').version")
TAURI_CARGO_VER=$(grep -m1 '^version = ' apps/desktop/src-tauri/Cargo.toml | sed 's/version = "\(.*\)"/\1/')
TAURI_CONF_VER=$(node -p "require('./apps/desktop/src-tauri/tauri.conf.json').version")

echo "Workspace Cargo.toml : $ROOT_VER"
echo "Desktop package.json : $PKG_VER"
echo "Tauri Cargo.toml     : $TAURI_CARGO_VER"
echo "Tauri tauri.conf.json: $TAURI_CONF_VER"

if [[ "$ROOT_VER" != "$PKG_VER" || "$ROOT_VER" != "$TAURI_CARGO_VER" || "$ROOT_VER" != "$TAURI_CONF_VER" ]]; then
  echo "ERROR: Unified SemVer mismatch across workspace/packages!" >&2
  exit 1
fi

echo "OK: Unified SemVer ($ROOT_VER) verified across all manifests."
