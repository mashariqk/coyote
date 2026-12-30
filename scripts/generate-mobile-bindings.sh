#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Generates deterministic Mozilla UniFFI Swift (`apps/coyote-ios/Generated/`) and Kotlin
# (`apps/coyote-android/app/src/main/java/`) bindings from `crates/vault-uniffi`.

set -euo pipefail
umask 022

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIFFI_MANIFEST="${REPO_ROOT}/crates/vault-uniffi/Cargo.toml"
UNIFFI_TARGET="${CARGO_TARGET_DIR:-${REPO_ROOT}/crates/vault-uniffi/target}"
IOS_GEN_DIR="${REPO_ROOT}/apps/coyote-ios/Generated"
ANDROID_GEN_DIR="${REPO_ROOT}/apps/coyote-android/app/src/main/java"

case "$(uname -s)" in
  Darwin) LIB_EXT="dylib" ;;
  Linux)  LIB_EXT="so" ;;
  *)      LIB_EXT="dll" ;;
esac

CARGO_TARGET_DIR="${UNIFFI_TARGET}" cargo build --manifest-path "${UNIFFI_MANIFEST}" --locked
LIB_PATH="${UNIFFI_TARGET}/debug/libcoyote_vault_uniffi.${LIB_EXT}"
if [[ ! -f "${LIB_PATH}" ]]; then
  LIB_PATH="${UNIFFI_TARGET}/debug/coyote_vault_uniffi.${LIB_EXT}"
fi
if [[ ! -f "${LIB_PATH}" ]]; then
  echo "error: expected built UniFFI cdylib at ${LIB_PATH}" >&2
  exit 1
fi

mkdir -p "${IOS_GEN_DIR}" "${ANDROID_GEN_DIR}"

CARGO_TARGET_DIR="${UNIFFI_TARGET}" cargo run --manifest-path "${UNIFFI_MANIFEST}" --features bindgen-cli --bin coyote-uniffi-bindgen --locked -- \
  generate --library "${LIB_PATH}" --language swift --out-dir "${IOS_GEN_DIR}"
cp "${IOS_GEN_DIR}/coyote_mobileFFI.modulemap" "${IOS_GEN_DIR}/module.modulemap"

CARGO_TARGET_DIR="${UNIFFI_TARGET}" cargo run --manifest-path "${UNIFFI_MANIFEST}" --features bindgen-cli --bin coyote-uniffi-bindgen --locked -- \
  generate --library "${LIB_PATH}" --language kotlin --no-format --out-dir "${ANDROID_GEN_DIR}"

echo "Generated Swift UniFFI bindings in:  ${IOS_GEN_DIR}"
echo "Generated Kotlin UniFFI bindings in: ${ANDROID_GEN_DIR}"
