#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Cross-compiles `libcoyote_vault_uniffi.so` for 64-bit Android ABIs (`arm64-v8a` ->
# `aarch64-linux-android`, `x86_64` -> `x86_64-linux-android`) matching `abiFilters` in
# `apps/coyote-android/app/build.gradle.kts`, and refreshes Kotlin UniFFI bindings.

set -euo pipefail
umask 022

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIFFI_MANIFEST="${REPO_ROOT}/crates/vault-uniffi/Cargo.toml"
UNIFFI_TARGET="${CARGO_TARGET_DIR:-${REPO_ROOT}/crates/vault-uniffi/target}"
JNI_LIBS_DIR="${REPO_ROOT}/apps/coyote-android/app/src/main/jniLibs"

for target in aarch64-linux-android x86_64-linux-android; do
  rustup target add "${target}" >/dev/null 2>&1 || true
done

mkdir -p "${JNI_LIBS_DIR}"
rm -rf "${JNI_LIBS_DIR}/armeabi-v7a"

if command -v cargo-ndk >/dev/null 2>&1; then
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS:+${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS} }-C link-arg=-Wl,-z,max-page-size=16384"
  export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS:+${CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS} }-C link-arg=-Wl,-z,max-page-size=16384"
  CARGO_TARGET_DIR="${UNIFFI_TARGET}" cargo ndk \
    --manifest-path "${UNIFFI_MANIFEST}" \
    -t arm64-v8a \
    -t x86_64 \
    -o "${JNI_LIBS_DIR}" \
    build --release --locked
else
  echo "error: cargo-ndk is required to cross-compile Android JNI .so libraries (cargo install cargo-ndk)." >&2
  exit 1
fi

CARGO_TARGET_DIR="${UNIFFI_TARGET}" bash "${REPO_ROOT}/scripts/generate-mobile-bindings.sh"
echo "Built Android JNI libraries in ${JNI_LIBS_DIR}"
