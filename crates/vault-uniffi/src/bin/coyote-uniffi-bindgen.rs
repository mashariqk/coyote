// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Standalone `UniFFI` Swift and Kotlin binding generator CLI for `coyote-vault-uniffi`.
//!
//! Invoked by `scripts/generate-mobile-bindings.sh`, `scripts/build-ios-xcframework.sh`, and
//! `scripts/build-android-jni.sh` to produce deterministic Swift and Kotlin FFI wrappers without
//! requiring an external `uniffi-bindgen` installation.

#![forbid(unsafe_code)]

/// Runs Mozilla `UniFFI`'s built-in binding generator CLI.
///
/// # Arguments
/// * None (`std::env::args()` consumed by `uniffi::uniffi_bindgen_main`).
///
/// # Returns
/// * `()` on completion.
fn main() {
    uniffi::uniffi_bindgen_main();
}
