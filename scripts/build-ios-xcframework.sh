#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Builds `CoyoteMobileCore.xcframework` for iOS Device (`aarch64-apple-ios`) and iOS Simulator
# (`aarch64-apple-ios-sim` + `x86_64-apple-ios`) and refreshes Swift UniFFI bindings.

set -euo pipefail
umask 022

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIFFI_MANIFEST="${REPO_ROOT}/crates/vault-uniffi/Cargo.toml"
UNIFFI_TARGET="${CARGO_TARGET_DIR:-${REPO_ROOT}/crates/vault-uniffi/target}"
IOS_ROOT="${REPO_ROOT}/apps/coyote-ios"
GEN_DIR="${IOS_ROOT}/Generated"
XCFRAMEWORK_OUT="${IOS_ROOT}/Frameworks/CoyoteMobileCore.xcframework"
SIM_FAT_DIR="${UNIFFI_TARGET}/ios-sim-universal"

for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
  rustup target add "${target}" >/dev/null 2>&1 || true
  CARGO_TARGET_DIR="${UNIFFI_TARGET}" cargo build --manifest-path "${UNIFFI_MANIFEST}" --target "${target}" --release --locked
done

CARGO_TARGET_DIR="${UNIFFI_TARGET}" bash "${REPO_ROOT}/scripts/generate-mobile-bindings.sh"
rm -f "${GEN_DIR}/module.modulemap"

HEADERS_STAGE="${UNIFFI_TARGET}/ios-headers"
rm -rf "${HEADERS_STAGE}" "${SIM_FAT_DIR}" "${XCFRAMEWORK_OUT}"
mkdir -p "${HEADERS_STAGE}" "${SIM_FAT_DIR}" "${IOS_ROOT}/Frameworks"

cp "${GEN_DIR}/coyote_mobileFFI.h" "${HEADERS_STAGE}/coyote_mobileFFI.h"
cp "${GEN_DIR}/coyote_mobileFFI.modulemap" "${HEADERS_STAGE}/module.modulemap"

lipo -create \
  "${UNIFFI_TARGET}/aarch64-apple-ios-sim/release/libcoyote_vault_uniffi.a" \
  "${UNIFFI_TARGET}/x86_64-apple-ios/release/libcoyote_vault_uniffi.a" \
  -output "${SIM_FAT_DIR}/libcoyote_vault_uniffi.a"

xcodebuild -create-xcframework \
  -library "${UNIFFI_TARGET}/aarch64-apple-ios/release/libcoyote_vault_uniffi.a" \
  -headers "${HEADERS_STAGE}" \
  -library "${SIM_FAT_DIR}/libcoyote_vault_uniffi.a" \
  -headers "${HEADERS_STAGE}" \
  -output "${XCFRAMEWORK_OUT}"

echo "Built ${XCFRAMEWORK_OUT}"
