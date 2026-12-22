#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "${ROOT_DIR}"

TAURI_MANIFEST="apps/coyote-desktop/src-tauri/Cargo.toml"
TAURI_DIR="apps/coyote-desktop/src-tauri"
CLI_PACKAGE="coyote-vault-cli"

echo "==> [1/9] Formatting checks (workspace + isolated Tauri desktop)"
cargo fmt --all -- --check
cargo fmt --manifest-path "${TAURI_MANIFEST}" --all -- --check

echo "==> [2/9] Workspace Clippy (default, all features, minimal CLI)"
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy -p "${CLI_PACKAGE}" --all-targets --no-default-features --locked -- -D warnings

echo "==> [3/9] Isolated Tauri desktop Clippy"
cargo clippy --manifest-path "${TAURI_MANIFEST}" --all-targets --locked -- -D warnings

echo "==> [4/9] Workspace release tests (default, all features, minimal CLI)"
cargo test --workspace --locked --release
cargo test --workspace --all-features --locked --release
cargo test -p "${CLI_PACKAGE}" --no-default-features --locked --release

echo "==> [5/9] Isolated Tauri desktop release tests"
cargo test --manifest-path "${TAURI_MANIFEST}" --locked --release

echo "==> [6/9] Rustdoc zero-warning gates"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path "${TAURI_MANIFEST}" --no-deps --locked

echo "==> [7/9] Crate packaging verification"
cargo package --workspace --list --allow-dirty --locked >/dev/null

echo "==> [8/9] Supply-chain and advisory audits"
cargo deny check
cargo deny --manifest-path "${TAURI_MANIFEST}" check
cargo audit
(
  cd "${TAURI_DIR}"
  cargo audit
)

echo "==> [9/9] Frontend syntax, curated wordlist, and UI smoke tests"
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
