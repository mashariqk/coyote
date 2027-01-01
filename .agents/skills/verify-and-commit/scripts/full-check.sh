#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# File Purpose: Pre-commit 10-stage verification gate for the Coyote Vault monorepo, isolated
# Tauri v2 desktop bridge, isolated UniFFI mobile controller, and pure-Rust browser WASM extension.
#
# Inputs: None (discovers repository root via `git rev-parse --show-toplevel` and inspects
# installed `rustup` cross-compilation and `wasm32-unknown-unknown` targets automatically).
# Outputs: Exits 0 only when formatting, workspace/feature/cross-target/WASM Clippy, release unit
# and integration tests, zero-warning public+private Rustdoc builds and doctests, `cargo package`,
# `cargo deny`, `cargo audit`, and Node.js WebView + browser extension WASM smoke tests all pass.

set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "${ROOT_DIR}"

TAURI_MANIFEST="apps/coyote-desktop/src-tauri/Cargo.toml"
TAURI_DIR="apps/coyote-desktop/src-tauri"
UNIFFI_MANIFEST="crates/vault-uniffi/Cargo.toml"
UNIFFI_DIR="crates/vault-uniffi"
CLI_PACKAGE="coyote-vault-cli"

HOST_TRIPLE="$(rustc -vV | awk '/^host: / { print $2 }')"
INSTALLED_TARGETS="$(rustup target list --installed 2>/dev/null || true)"
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  case "${CARGO_TARGET_DIR}" in
    /*) TARGET_ROOT="${CARGO_TARGET_DIR}" ;;
    *) TARGET_ROOT="${ROOT_DIR}/${CARGO_TARGET_DIR}" ;;
  esac
else
  TARGET_ROOT="${ROOT_DIR}/target"
fi

echo "==> [1/10] Static self-audit & formatting checks (workspace + isolated Tauri desktop + UniFFI mobile)"
if command -v python3 >/dev/null 2>&1; then
  python3 .agents/skills/pre-commit-self-audit/scripts/self-audit.py
fi
cargo fmt --all -- --check
cargo fmt --manifest-path "${TAURI_MANIFEST}" --all -- --check
cargo fmt --manifest-path "${UNIFFI_MANIFEST}" --all -- --check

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
    CC_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/ar-stub" \
    CC_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/ar-stub" \
    LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
      cargo clippy --workspace --bins --release --target "${cross_target}" --locked -- -D warnings
  fi
done

echo "==> [4/10] Isolated Tauri desktop, UniFFI mobile & pure-Rust browser WASM Clippy (host + cross-target cfg/type gates)"
cargo clippy --manifest-path "${TAURI_MANIFEST}" --all-targets --locked -- -D warnings
cargo clippy --manifest-path "${UNIFFI_MANIFEST}" --all-targets --all-features --locked -- -D warnings
if ! printf '%s\n' "${INSTALLED_TARGETS}" | grep -qx "wasm32-unknown-unknown"; then
  echo "Error: required Rust target wasm32-unknown-unknown is not installed (run: rustup target add wasm32-unknown-unknown)" >&2
  exit 1
fi
echo "    -> Checking & building pure-Rust browser WASM target wasm32-unknown-unknown"
CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
RUST_SYSROOT="$(rustc --print sysroot)"
REMAP_SEP=$'\x1f'
ENCODED_REMAP="--remap-path-prefix=${RUST_SYSROOT}/lib/rustlib/src/rust=/rustc-src${REMAP_SEP}--remap-path-prefix=${RUST_SYSROOT}=/rust-sysroot${REMAP_SEP}--remap-path-prefix=${ROOT_DIR}=/coyote${REMAP_SEP}--remap-path-prefix=${CARGO_HOME_DIR}=/cargo"
if [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
  ENCODED_REMAP="${CARGO_ENCODED_RUSTFLAGS}${REMAP_SEP}${ENCODED_REMAP}"
fi
cargo clippy -p coyote-vault-browser-wasm --target wasm32-unknown-unknown --locked -- -D warnings
CARGO_ENCODED_RUSTFLAGS="${ENCODED_REMAP}" \
  cargo build -p coyote-vault-browser-wasm --target wasm32-unknown-unknown --release --locked
BUILT_WASM_PATH="${TARGET_ROOT}/wasm32-unknown-unknown/release/coyote_vault_browser_wasm.wasm"
if [ ! -s "${BUILT_WASM_PATH}" ]; then
  echo "Error: expected compiled browser WASM binary missing or empty at ${BUILT_WASM_PATH}" >&2
  exit 1
fi
for cross_target in x86_64-pc-windows-msvc x86_64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin; do
  if [ "${cross_target}" != "${HOST_TRIPLE}" ] && printf '%s\n' "${INSTALLED_TARGETS}" | grep -qx "${cross_target}"; then
    echo "    -> Checking UniFFI mobile target ${cross_target}"
    CC_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/ar-stub" \
    CC_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/ar-stub" \
    LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
      cargo clippy --manifest-path "${UNIFFI_MANIFEST}" --lib --tests --target "${cross_target}" --locked -- -D warnings
  fi
done
if printf '%s\n' "${INSTALLED_TARGETS}" | grep -qx "aarch64-apple-ios-sim"; then
  IOS_SIM_SDK="$(/usr/bin/xcrun --sdk iphonesimulator --show-sdk-path 2>/dev/null || true)"
  if [ -n "${IOS_SIM_SDK}" ]; then
    echo "    -> Checking UniFFI mobile target aarch64-apple-ios-sim (iphonesimulator SDK)"
    SDKROOT="${IOS_SIM_SDK}" \
      cargo clippy --manifest-path "${UNIFFI_MANIFEST}" --lib --target aarch64-apple-ios-sim --locked -- -D warnings
  else
    case "$(uname -s)" in
      MINGW*|MSYS*|CYGWIN*) ;;
      *)
        echo "    -> Checking UniFFI mobile target aarch64-apple-ios-sim (stubbed C toolchain, no Xcode)"
        SDKROOT="${CROSS_STUB_DIR}" IPHONEOS_DEPLOYMENT_TARGET="17.0" \
        CC_aarch64_apple_ios_sim="${CROSS_STUB_DIR}/cc-stub" \
        AR_aarch64_apple_ios_sim="${CROSS_STUB_DIR}/ar-stub" \
        LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
          cargo clippy --manifest-path "${UNIFFI_MANIFEST}" --lib --target aarch64-apple-ios-sim --locked -- -D warnings
        ;;
    esac
  fi
fi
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
  PATH="${CROSS_STUB_DIR}:${PATH}" \
  CC_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/ar-stub" \
  LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
    cargo clippy --manifest-path "${TAURI_MANIFEST}" --bins --release --target x86_64-pc-windows-msvc --locked -- -D warnings
fi

echo "==> [5/10] Workspace release tests (minimal CLI, default, all features)"
cargo test -p "${CLI_PACKAGE}" --no-default-features --locked --release
cargo test --workspace --locked --release
cargo test --workspace --all-features --locked --release

echo "==> [6/10] Isolated Tauri desktop, UniFFI mobile release tests & binding/iOS checks"
cargo test --manifest-path "${TAURI_MANIFEST}" --locked --release
cargo test --manifest-path "${UNIFFI_MANIFEST}" --locked --release
UNIFFI_TARGET_ROOT="${CARGO_TARGET_DIR:-${ROOT_DIR}/crates/vault-uniffi/target}"
cargo build --manifest-path "${UNIFFI_MANIFEST}" --locked
case "$(uname -s)" in
  Darwin*) UNIFFI_CDYLIB="${UNIFFI_TARGET_ROOT}/debug/libcoyote_vault_uniffi.dylib" ;;
  Linux*)  UNIFFI_CDYLIB="${UNIFFI_TARGET_ROOT}/debug/libcoyote_vault_uniffi.so" ;;
  *)       UNIFFI_CDYLIB="${UNIFFI_TARGET_ROOT}/debug/coyote_vault_uniffi.dll" ;;
esac
if [ ! -f "${UNIFFI_CDYLIB}" ]; then
  echo "Error: expected UniFFI cdylib missing at ${UNIFFI_CDYLIB}" >&2
  exit 1
fi
(
  TMP_UNIFFI="$(mktemp -d)"
  trap 'rm -rf "${TMP_UNIFFI}"' EXIT
  mkdir -p "${TMP_UNIFFI}/ios" "${TMP_UNIFFI}/android" "${TMP_UNIFFI}/expected"
  cargo run --manifest-path "${UNIFFI_MANIFEST}" --features bindgen-cli --bin coyote-uniffi-bindgen --locked -- \
    generate --library "${UNIFFI_CDYLIB}" --language swift --out-dir "${TMP_UNIFFI}/ios"
  cargo run --manifest-path "${UNIFFI_MANIFEST}" --features bindgen-cli --bin coyote-uniffi-bindgen --locked -- \
    generate --library "${UNIFFI_CDYLIB}" --language kotlin --no-format --out-dir "${TMP_UNIFFI}/android"
  for pair in \
    "apps/coyote-ios/Generated/coyote_mobile.swift:${TMP_UNIFFI}/ios/coyote_mobile.swift" \
    "apps/coyote-ios/Generated/coyote_mobileFFI.h:${TMP_UNIFFI}/ios/coyote_mobileFFI.h" \
    "apps/coyote-ios/Generated/coyote_mobileFFI.modulemap:${TMP_UNIFFI}/ios/coyote_mobileFFI.modulemap" \
    "apps/coyote-android/app/src/main/java/uniffi/coyote_mobile/coyote_mobile.kt:${TMP_UNIFFI}/android/uniffi/coyote_mobile/coyote_mobile.kt"; do
    committed="${pair%%:*}"
    generated="${pair#*:}"
    tr -d '\r' < "${committed}" > "${TMP_UNIFFI}/expected/committed"
    tr -d '\r' < "${generated}" > "${TMP_UNIFFI}/expected/generated"
    diff -u "${TMP_UNIFFI}/expected/committed" "${TMP_UNIFFI}/expected/generated"
  done
)
if [ "$(uname -s)" = "Darwin" ]; then
  /usr/bin/plutil -lint \
    apps/coyote-ios/CoyoteVault/CoyoteVault.entitlements \
    apps/coyote-ios/AutoFillExtension/CoyoteAutoFill.entitlements
  IOS_SIM_SDK="$(/usr/bin/xcrun --sdk iphonesimulator --show-sdk-path 2>/dev/null || true)"
  if [ -n "${IOS_SIM_SDK}" ]; then
    echo "    -> Typechecking iOS Swift targets against iphonesimulator SDK"
    (
      TMP_IOS_HDR="$(mktemp -d)"
      TMP_IOS_CACHE="$(mktemp -d)"
      trap 'rm -rf "${TMP_IOS_HDR}" "${TMP_IOS_CACHE}"' EXIT
      cp apps/coyote-ios/Generated/coyote_mobileFFI.h "${TMP_IOS_HDR}/coyote_mobileFFI.h"
      cp apps/coyote-ios/Generated/coyote_mobileFFI.modulemap "${TMP_IOS_HDR}/module.modulemap"
      /usr/bin/xcrun --sdk iphonesimulator swiftc -typecheck \
        -sdk "${IOS_SIM_SDK}" -target arm64-apple-ios17.0-simulator \
        -I "${TMP_IOS_HDR}" -module-cache-path "${TMP_IOS_CACHE}" \
        apps/coyote-ios/Generated/coyote_mobile.swift \
        apps/coyote-ios/CoyoteVault/Security/*.swift \
        apps/coyote-ios/CoyoteVault/Sync/*.swift \
        apps/coyote-ios/CoyoteVault/ViewModel/*.swift \
        apps/coyote-ios/CoyoteVault/Views/*.swift
      /usr/bin/xcrun --sdk iphonesimulator swiftc -typecheck \
        -sdk "${IOS_SIM_SDK}" -target arm64-apple-ios17.0-simulator \
        -I "${TMP_IOS_HDR}" -module-cache-path "${TMP_IOS_CACHE}" \
        apps/coyote-ios/Generated/coyote_mobile.swift \
        apps/coyote-ios/CoyoteVault/Security/*.swift \
        apps/coyote-ios/CoyoteVault/Sync/*.swift \
        apps/coyote-ios/AutoFillExtension/*.swift
    )
  else
    echo "    -> Typechecking iOS Foundation/Keychain/Sync + UniFFI Swift layer against MacOSX.sdk (no Xcode)"
    (
      TMP_IOS_HDR="$(mktemp -d)"
      TMP_IOS_CACHE="$(mktemp -d)"
      trap 'rm -rf "${TMP_IOS_HDR}" "${TMP_IOS_CACHE}"' EXIT
      cp apps/coyote-ios/Generated/coyote_mobileFFI.h "${TMP_IOS_HDR}/coyote_mobileFFI.h"
      cp apps/coyote-ios/Generated/coyote_mobileFFI.modulemap "${TMP_IOS_HDR}/module.modulemap"
      MACOS_SDK="$(/usr/bin/xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
      if [ -n "${MACOS_SDK}" ]; then
        /usr/bin/xcrun --sdk macosx swiftc -typecheck \
          -sdk "${MACOS_SDK}" \
          -I "${TMP_IOS_HDR}" -module-cache-path "${TMP_IOS_CACHE}" \
          apps/coyote-ios/Generated/coyote_mobile.swift \
          apps/coyote-ios/CoyoteVault/Security/KeychainSecureStore.swift \
          apps/coyote-ios/CoyoteVault/Sync/ICloudFolderTransport.swift
      else
        /usr/bin/swiftc -typecheck \
          -I "${TMP_IOS_HDR}" -module-cache-path "${TMP_IOS_CACHE}" \
          apps/coyote-ios/Generated/coyote_mobile.swift \
          apps/coyote-ios/CoyoteVault/Security/KeychainSecureStore.swift \
          apps/coyote-ios/CoyoteVault/Sync/ICloudFolderTransport.swift
      fi
    )
    /usr/bin/swiftc -parse \
      apps/coyote-ios/Generated/coyote_mobile.swift \
      apps/coyote-ios/CoyoteVault/Security/*.swift \
      apps/coyote-ios/CoyoteVault/Sync/*.swift \
      apps/coyote-ios/CoyoteVault/ViewModel/*.swift \
      apps/coyote-ios/CoyoteVault/Views/*.swift
    /usr/bin/swiftc -parse \
      apps/coyote-ios/Generated/coyote_mobile.swift \
      apps/coyote-ios/CoyoteVault/Security/*.swift \
      apps/coyote-ios/CoyoteVault/Sync/*.swift \
      apps/coyote-ios/AutoFillExtension/*.swift
  fi
fi
(
  ANDROID_SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [ -z "${ANDROID_SDK_DIR}" ]; then
    if [ -d "${HOME}/Library/Android/sdk" ]; then
      ANDROID_SDK_DIR="${HOME}/Library/Android/sdk"
    elif [ -d "${HOME}/Android/Sdk" ]; then
      ANDROID_SDK_DIR="${HOME}/Android/Sdk"
    fi
  fi
  GRADLE_BIN=""
  if [ -x "${ROOT_DIR}/apps/coyote-android/gradlew" ]; then
    GRADLE_BIN="${ROOT_DIR}/apps/coyote-android/gradlew"
  elif command -v gradle >/dev/null 2>&1; then
    GRADLE_BIN="$(command -v gradle)"
  elif [ -x "${HOME}/.local/bin/gradle" ]; then
    GRADLE_BIN="${HOME}/.local/bin/gradle"
  fi
  if [ -n "${ANDROID_SDK_DIR}" ] && [ -d "${ANDROID_SDK_DIR}" ] && [ -n "${GRADLE_BIN}" ]; then
    if [ -z "${JAVA_HOME:-}" ]; then
      DETECTED_JAVA_HOME=""
      if [ -x /usr/libexec/java_home ]; then
        DETECTED_JAVA_HOME="$(/usr/libexec/java_home -v 17 2>/dev/null || true)"
      fi
      if [ -z "${DETECTED_JAVA_HOME}" ] || [ ! -x "${DETECTED_JAVA_HOME}/bin/java" ]; then
        for jdk_cand in \
          "${HOME}/Library/Java/JavaVirtualMachines/"*17*/Contents/Home \
          /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home \
          /usr/local/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home \
          /Library/Java/JavaVirtualMachines/*17*/Contents/Home; do
          if [ -x "${jdk_cand}/bin/java" ]; then
            DETECTED_JAVA_HOME="${jdk_cand}"
            break
          fi
        done
      fi
      if [ -n "${DETECTED_JAVA_HOME}" ] && [ -x "${DETECTED_JAVA_HOME}/bin/java" ]; then
        export JAVA_HOME="${DETECTED_JAVA_HOME}"
      fi
    fi
    if [ -n "${JAVA_HOME:-}" ] || java -version >/dev/null 2>&1; then
      echo "    -> Compiling Android Kotlin (API 36) & running JUnit tests via ${GRADLE_BIN}"
      ANDROID_HOME="${ANDROID_SDK_DIR}" ANDROID_SDK_ROOT="${ANDROID_SDK_DIR}" \
        "${GRADLE_BIN}" -p "${ROOT_DIR}/apps/coyote-android" --no-daemon \
        :app:compileDebugKotlin :app:testDebugUnitTest
    else
      echo "    -> Skipping local Android Gradle gate (JDK 17 not found in JAVA_HOME or standard paths)" >&2
    fi
  fi
)

echo "==> [7/10] Rustdoc zero-warning gates (host + cross-target Windows/Linux/x86_64 macOS public + private items + doctests)"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --document-private-items --locked
for cross_target in x86_64-pc-windows-msvc x86_64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin; do
  if [ "${cross_target}" != "${HOST_TRIPLE}" ] && printf '%s\n' "${INSTALLED_TARGETS}" | grep -qx "${cross_target}"; then
    echo "    -> Documenting workspace target ${cross_target}"
    if [ "${cross_target}" = "x86_64-unknown-linux-gnu" ]; then
      PATH="${CROSS_STUB_DIR}:${PATH}" \
      CC_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_pc_windows_msvc="${CROSS_STUB_DIR}/ar-stub" \
      CC_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/cc-stub" AR_x86_64_unknown_linux_gnu="${CROSS_STUB_DIR}/ar-stub" \
      LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_LIB_DIR=/tmp SQLITE3_INCLUDE_DIR=/tmp \
      RUSTDOCFLAGS="-D warnings" \
        cargo doc --workspace --no-deps --document-private-items --target "${cross_target}" --locked
    else
      PATH="${CROSS_STUB_DIR}:${PATH}" \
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
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path "${UNIFFI_MANIFEST}" --no-deps --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path "${UNIFFI_MANIFEST}" --no-deps --all-features --document-private-items --locked
cargo test --doc --workspace --locked

echo "==> [8/10] Crate packaging verification"
cargo package --workspace --list --allow-dirty --locked >/dev/null
cargo package --manifest-path "${UNIFFI_MANIFEST}" --list --allow-dirty --locked >/dev/null

echo "==> [9/10] Supply-chain and advisory audits"
cargo deny check
cargo deny --manifest-path "${TAURI_MANIFEST}" check
cargo deny --manifest-path "${UNIFFI_MANIFEST}" check
cargo audit
(
  cd "${TAURI_DIR}"
  cargo audit
)
(
  cd "${UNIFFI_DIR}"
  cargo audit
)

echo "==> [10/10] Frontend & browser extension syntax, curated wordlist, and UI + WASM smoke tests"
(
  cd apps/coyote-desktop/ui
  for js_file in *.js *.mjs; do
    if [ -f "${js_file}" ]; then
      node --check "${js_file}"
    fi
  done
  if [ -d modules ]; then
    for mod_js in modules/*.js; do
      if [ -f "${mod_js}" ]; then
        node --check "${mod_js}"
      fi
    done
  fi
  for ext_js in \
    ../../coyote-extension/background.js \
    ../../coyote-extension/content.js \
    ../../coyote-extension/webauthn_page.js \
    ../../coyote-extension/popup.js \
    ../../coyote-extension/wasm_loader.js; do
    node --check "${ext_js}"
  done
  PACKAGED_WASM_PATH="$(node -p 'require("node:path").resolve("../../coyote-extension/wasm/coyote_browser_wasm.wasm")')"
  if [ ! -s "${BUILT_WASM_PATH}" ]; then
    echo "Error: expected compiled browser WASM binary missing at ${BUILT_WASM_PATH}" >&2
    exit 1
  fi
  if [ ! -s "${PACKAGED_WASM_PATH}" ]; then
    echo "Error: expected packaged browser WASM binary missing at ${PACKAGED_WASM_PATH}" >&2
    exit 1
  fi
  if ! cmp -s "${BUILT_WASM_PATH}" "${PACKAGED_WASM_PATH}"; then
    echo "Error: packaged browser WASM differs from release build; run bash scripts/build-browser-wasm.sh" >&2
    exit 1
  fi
  node --input-type=module --eval '
    import fs from "node:fs";
    for (const p of process.argv.slice(1)) {
      const { instance } = await WebAssembly.instantiate(fs.readFileSync(p), {});
      for (const sym of ["coyote_wasm_scratch_ptr", "coyote_wasm_scratch_cap", "coyote_wasm_classify_forms"]) {
        if (typeof instance.exports[sym] !== "function") {
          throw new Error(`${p} missing WASM export ${sym}`);
        }
      }
    }
  ' "${BUILT_WASM_PATH}" "${PACKAGED_WASM_PATH}"
  node --test ../tests/ui_smoke.test.mjs
  COYOTE_TEST_WASM_PATH="${BUILT_WASM_PATH}" node --test ../../coyote-extension/tests/extension_smoke.test.mjs
  COYOTE_TEST_WASM_PATH="${PACKAGED_WASM_PATH}" node --test ../../coyote-extension/tests/extension_smoke.test.mjs
  node --input-type=module --eval 'import { PASSPHRASE_WORDS } from "./wordlist.js"; if (PASSPHRASE_WORDS.length < 1024 || new Set(PASSPHRASE_WORDS).size !== PASSPHRASE_WORDS.length) throw new Error("wordlist must contain at least 1,024 unique words");'
)

echo "==> All Coyote verification gates passed."
