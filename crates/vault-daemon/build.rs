// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Compile-time macOS LocalAuthentication Touch ID helper builder and bundle flattener.
//!
//! Architectural purpose and platform behavior:
//! - On macOS targets (`aarch64` and `x86_64`), compiles `macos/coyote_touchid_helper.m` with
//!   `/usr/bin/clang` against `Foundation` and `LocalAuthentication`, wraps `assets/app-icon.png`
//!   into an `.icns` container, stages and ad-hoc signs a temporary `Coyote Vault.app` bundle,
//!   copies the signed components to flat `touchid_helper.*` artifacts in Cargo's `OUT_DIR`, and
//!   removes the staging `.app` bundle so macOS LaunchServices never indexes build directories.
//! - On Windows and Linux targets, registers asset change tracking with Cargo and returns as a
//!   zero-dependency no-op.
//! - Runs purely in safe Rust across build-time asset preparation.

#![forbid(unsafe_code)]

use std::{fs, path::Path, process::Command};

/// Stages, ad-hoc signs, and flattens the temporary macOS `Coyote Vault.app` Touch ID helper
/// bundle inside `root`, removing the `.app` directory afterwards to prevent LaunchServices
/// indexing of Cargo `target/` directories.
///
/// # Arguments
/// * `root` - Cargo `OUT_DIR` directory holding the compiled `CoyoteVaultTouchId` Mach-O binary
///   and receiving the flat `touchid_helper.*` bundle payload files.
///
/// # Returns
/// `()` after writing `touchid_helper.macho`, `touchid_helper.plist`, `touchid_helper.icns`, and
/// `touchid_helper.coderesources` into `root`; panics at build time if icon encoding, filesystem
/// staging, or ad-hoc code signing fails.
fn stage_bundle(root: &Path) {
    // Clean up any legacy bundle left behind by older incremental builds.
    let legacy_app = root.join("Coyote Vault.app");
    if legacy_app.exists() {
        let _ = fs::remove_dir_all(&legacy_app);
    }
    let staging_root = root.join("touchid-staging");
    if staging_root.exists() {
        let _ = fs::remove_dir_all(&staging_root);
    }
    let app = staging_root.join("Coyote Vault.app");
    let contents = app.join("Contents");
    let resources = contents.join("Resources");
    let executables = contents.join("MacOS");
    fs::create_dir_all(&resources).unwrap();
    fs::create_dir_all(&executables).unwrap();
    fs::write(
        contents.join("Info.plist"),
        include_str!("macos/Info.plist"),
    )
    .unwrap();
    let icon = include_bytes!("assets/app-icon.png");
    let width = icon
        .get(16..20)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_be_bytes)
        .unwrap();
    let kind = match width {
        128 => b"ic07",
        256 => b"ic08",
        512 => b"ic09",
        1024 => b"ic10",
        _ => panic!("unsupported application icon width"),
    };
    let chunk_len = icon.len().checked_add(8).unwrap();
    let total_len = chunk_len.checked_add(8).unwrap();
    let mut icns = Vec::with_capacity(total_len);
    icns.extend_from_slice(b"icns");
    icns.extend_from_slice(&(total_len as u32).to_be_bytes());
    icns.extend_from_slice(kind);
    icns.extend_from_slice(&(chunk_len as u32).to_be_bytes());
    icns.extend_from_slice(icon);
    fs::write(resources.join("AppIcon.icns"), icns).unwrap();
    fs::copy(
        root.join("CoyoteVaultTouchId"),
        executables.join("Coyote Vault"),
    )
    .unwrap();
    let status = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&app)
        .status();
    assert!(status.is_ok_and(|status| status.success()));

    // Copy signed bundle payloads to flat non-.app files in OUT_DIR and remove the staging .app
    // so macOS LaunchServices never indexes Cargo target directories into the Apps launcher.
    fs::copy(
        executables.join("Coyote Vault"),
        root.join("touchid_helper.macho"),
    )
    .unwrap();
    fs::copy(
        contents.join("Info.plist"),
        root.join("touchid_helper.plist"),
    )
    .unwrap();
    fs::copy(
        resources.join("AppIcon.icns"),
        root.join("touchid_helper.icns"),
    )
    .unwrap();
    fs::copy(
        contents.join("_CodeSignature").join("CodeResources"),
        root.join("touchid_helper.coderesources"),
    )
    .unwrap();
    let _ = fs::remove_dir_all(&staging_root);
}

/// Entry point for the `coyote-vault-daemon` Cargo build script that registers rerun triggers and
/// builds the macOS LocalAuthentication Touch ID helper artifacts when targeting `macos`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `()` immediately on non-macOS targets, or after compiling `macos/coyote_touchid_helper.m` and
/// flattening its signed bundle resources into `OUT_DIR` on macOS targets.
fn main() {
    println!("cargo:rerun-if-changed=macos/coyote_touchid_helper.m");
    println!("cargo:rerun-if-changed=macos/Info.plist");
    println!("cargo:rerun-if-changed=assets/app-icon.png");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let target = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64-apple-macos11.0",
        Ok("x86_64") => "x86_64-apple-macos11.0",
        other => panic!("unsupported macOS architecture: {other:?}"),
    };
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap_or_default());
    let executable = output.join("CoyoteVaultTouchId");
    let status = Command::new("/usr/bin/clang")
        .args([
            "-O2",
            "-fobjc-arc",
            "-target",
            target,
            "-framework",
            "Foundation",
            "-framework",
            "LocalAuthentication",
            "macos/coyote_touchid_helper.m",
            "-o",
        ])
        .arg(&executable)
        .status();
    assert!(status.is_ok_and(|status| status.success()));
    stage_bundle(&output);
}
