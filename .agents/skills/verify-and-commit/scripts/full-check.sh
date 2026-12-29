#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# File Purpose: Pre-commit 10-stage verification gate for the Coyote Vault monorepo and isolated
# Tauri v2 desktop bridge.
#
# Inputs: None (discovers repository root via `git rev-parse --show-toplevel` and inspects
# installed `rustup` cross-compilation targets automatically).
# Outputs: Exits 0 only when formatting, workspace/feature/cross-target Clippy, release unit and
# integration tests, zero-warning public+private Rustdoc builds and doctests, `cargo package`,
# `cargo deny`, `cargo audit`, and Node.js WebView UI smoke tests all pass without warnings.

set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "${ROOT_DIR}"

TAURI_MANIFEST="apps/coyote-desktop/src-tauri/Cargo.toml"
TAURI_DIR="apps/coyote-desktop/src-tauri"
CLI_PACKAGE="coyote-vault-cli"

HOST_TRIPLE="$(rustc -vV | awk '/^host: / { print $2 }')"
INSTALLED_TARGETS="$(rustup target list --installed 2>/dev/null || true)"

echo "==> [1/10] Static self-audit & formatting checks (workspace + isolated Tauri desktop)"
if command -v python3 >/dev/null 2>&1; then
  python3 .agents/skills/pre-commit-self-audit/scripts/self-audit.py
fi
cargo fmt --all -- --check
cargo fmt --manifest-path "${TAURI_MANIFEST}" --all -- --check

echo "==> [2/10] Workspace Clippy (default, all features, minimal CLI)"
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy -p "${CLI_PACKAGE}" --all-targets --no-default-features --locked -- -D warnings

CROSS_STUB_DIR="$(mktemp -d)"
trap 'rm -rf "${CROSS_STUB_DIR}"' EXIT
ln -sf /usr/bin/true "${CROSS_STUB_DIR}/llvm-rc"
cat > "${CROSS_STUB_DIR}/cc-stub" <<'EOF'
#!/bin/sh
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then : > "$arg"; fi
  case "$arg" in
    -Fo*) : > "${arg#-Fo}" ;;
    /Fo*) : > "${arg#/Fo}" ;;
    -out:*|/out:*|-OUT:*|/OUT:*) : > "${arg#*:}" ;;
  esac
  prev="$arg"
done
exit 0
EOF
cat > "${CROSS_STUB_DIR}/ar-stub" <<'EOF'
#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    -out:*|/out:*|-OUT:*|/OUT:*) : > "${arg#*:}" ;;
    *.a|*.lib) : > "$arg" ;;
  esac
done
exit 0
EOF
chmod +x "${CROSS_STUB_DIR}/cc-stub" "${CROSS_STUB_DIR}/ar-stub"

echo "==> [3/10] Cross-target workspace Clippy (Windows, Linux & x86_64 macOS cfg/type gates)"
for cross_target in x86_64-pc-windows-msvc x86_64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin; do
  if [ "${cross_target}" != "${HOST_TRIPLE}" ] && printf '%s\n' "${INSTALLED_TARGETS}" | grep -qx "${cross_target}"; then
    echo "    -> Checking target ${cross_target}"
    CC_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/ar-stub" \
    CC_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/ar-stub" \
    LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
      cargo clippy --workspace --lib --bins --tests --target "${cross_target}" --locked -- -D warnings
    CC_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/ar-stub" \
    CC_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/ar-stub" \
    LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
      cargo clippy -p "${CLI_PACKAGE}" --bins --tests --no-default-features --target "${cross_target}" --locked -- -D warnings
  fi
done

echo "==> [4/10] Isolated Tauri desktop Clippy (host + cross-target Windows & x86_64 macOS cfg/type gates)"
cargo clippy --manifest-path "${TAURI_MANIFEST}" --all-targets --locked -- -D warnings
if [ "x86_64-apple-darwin" != "${HOST_TRIPLE}" ] && printf '%s\n' "${INSTALLED_TARGETS}" | grep -qx "x86_64-apple-darwin"; then
  echo "    -> Checking Tauri desktop target x86_64-apple-darwin"
  cargo clippy --manifest-path "${TAURI_MANIFEST}" --lib --bins --tests --target x86_64-apple-darwin --locked -- -D warnings
fi
if [ "x86_64-pc-windows-msvc" != "${HOST_TRIPLE}" ] && printf '%s\n' "${INSTALLED_TARGETS}" | grep -qx "x86_64-pc-windows-msvc"; then
  echo "    -> Checking Tauri desktop target x86_64-pc-windows-msvc"
  PATH="${CROSS_STUB_DIR}:${PATH}" \
  CC_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/ar-stub" \
  LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
    cargo clippy --manifest-path "${TAURI_MANIFEST}" --lib --bins --tests --target x86_64-pc-windows-msvc --locked -- -D warnings
fi

echo "==> [5/10] Workspace release tests (default, all features, minimal CLI)"
cargo test --workspace --locked --release
cargo test --workspace --all-features --locked --release
cargo test -p "${CLI_PACKAGE}" --no-default-features --locked --release

echo "==> [6/10] Isolated Tauri desktop release tests"
cargo test --manifest-path "${TAURI_MANIFEST}" --locked --release

echo "==> [7/10] Rustdoc zero-warning gates (host + cross-target Windows/Linux/x86_64 macOS public + private items + doctests)"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --document-private-items --locked
for cross_target in x86_64-pc-windows-msvc x86_64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin; do
  if [ "${cross_target}" != "${HOST_TRIPLE}" ] && printf '%s\n' "${INSTALLED_TARGETS}" | grep -qx "${cross_target}"; then
    echo "    -> Documenting workspace target ${cross_target}"
    if [ "${cross_target}" = "x86_64-unknown-linux-gnu" ]; then
      CC_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/ar-stub" \
      CC_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/ar-stub" \
      LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
      RUSTDOCFLAGS="-D warnings" \
        cargo doc --workspace --no-deps --document-private-items --target "${cross_target}" --locked
    else
      CC_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/ar-stub" \
      CC_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/ar-stub" \
      LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
      RUSTDOCFLAGS="-D warnings" \
        cargo doc --workspace --no-deps --all-features --document-private-items --target "${cross_target}" --locked
    fi
  fi
done
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path "${TAURI_MANIFEST}" --no-deps --locked
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path "${TAURI_MANIFEST}" --no-deps --document-private-items --locked
cargo test --doc --workspace --locked

echo "==> [8/10] Crate packaging verification"
cargo package --workspace --list --allow-dirty --locked >/dev/null

echo "==> [9/10] Supply-chain and advisory audits"
cargo deny check
cargo deny --manifest-path "${TAURI_MANIFEST}" check
cargo audit
(
  cd "${TAURI_DIR}"
  cargo audit
)

echo "==> [10/10] Frontend syntax, curated wordlist, and UI smoke tests"
(
  cd apps/coyote-desktop/ui
  for js_file in *.js *.mjs; do
    if [ -f "${js_file}" ]; then
      node --check "${js_file}"
    fi
  done
  node --test ../tests/ui_smoke.test.mjs
  node --input-type=module --eval 'import { PASSPHRASE_WORDS } from "./wordlist.js"; if (PASSPHRASE_WORDS.length < 1024 || new Set(PASSPHRASE_WORDS).size !== PASSPHRASE_WORDS.length) throw new Error("wordlist must contain at least 1,024 unique words");'
)

echo "==> All Coyote verification gates passed."
