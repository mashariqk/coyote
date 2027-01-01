#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Compiles the pure-Rust, zero-encryption `coyote-vault-browser-wasm` DOM classifier to a compact
# `wasm32-unknown-unknown` binary inside `apps/coyote-extension/wasm/coyote_browser_wasm.wasm`.

set -euo pipefail
umask 022

CALLER_PWD="$(pwd)"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  if [[ "${CARGO_TARGET_DIR}" != /* ]]; then
    export CARGO_TARGET_DIR="${CALLER_PWD}/${CARGO_TARGET_DIR}"
  fi
  WORKSPACE_TARGET_DIR="${CARGO_TARGET_DIR}"
else
  WORKSPACE_TARGET_DIR="${REPO_ROOT}/target"
fi
OUT_DIR="${REPO_ROOT}/apps/coyote-extension/wasm"
OUT_WASM="${OUT_DIR}/coyote_browser_wasm.wasm"

mkdir -p "${OUT_DIR}"

CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
RUST_SYSROOT="$(rustc --print sysroot)"
REMAP_SEP=$'\x1f'
ENCODED_REMAP="--remap-path-prefix=${RUST_SYSROOT}/lib/rustlib/src/rust=/rustc-src${REMAP_SEP}--remap-path-prefix=${RUST_SYSROOT}=/rust-sysroot${REMAP_SEP}--remap-path-prefix=${REPO_ROOT}=/coyote${REMAP_SEP}--remap-path-prefix=${CARGO_HOME_DIR}=/cargo"
if [[ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
  ENCODED_REMAP="${CARGO_ENCODED_RUSTFLAGS}${REMAP_SEP}${ENCODED_REMAP}"
fi
CARGO_ENCODED_RUSTFLAGS="${ENCODED_REMAP}" \
cargo build \
  --manifest-path "${REPO_ROOT}/Cargo.toml" \
  -p coyote-vault-browser-wasm \
  --target wasm32-unknown-unknown \
  --release \
  --locked

cp "${WORKSPACE_TARGET_DIR}/wasm32-unknown-unknown/release/coyote_vault_browser_wasm.wasm" "${OUT_WASM}"
chmod 0644 "${OUT_WASM}"
echo "Built ${OUT_WASM} ($(wc -c < "${OUT_WASM}" | tr -d ' ') bytes)"
