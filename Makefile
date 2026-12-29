.PHONY: fmt clippy test check ui-check tauri-check swift-check version-check verify dmg pkg install-macos

version-check:
	bash scripts/check-versions.sh

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
	cargo test --workspace

check: fmt clippy test

ui-check:
	cd apps/desktop && npm run typecheck && npm run build

tauri-check:
	cd apps/desktop/src-tauri && cargo check

swift-check:
	cd native/macos-extension && swift build && swift run ingall-filter-selftest

verify: version-check fmt clippy test ui-check tauri-check swift-check

dmg:
	bash scripts/package-macos.sh

pkg: dmg

install-macos: dmg
	bash scripts/install-macos.sh
