// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Binary entrypoint for the isolated zero-knowledge Tauri v2 desktop client (`coyote-desktop`).
//!
//! Enforces `#![forbid(unsafe_code)]`, suppresses the auxiliary Win32 console window on release
//! Windows builds, and delegates the entire desktop runtime to [`app_lib::run`]. The desktop
//! process never holds an in-memory `Vault`, raw DEK, or direct SQLite connection; all vault
//! operations cross `spawn_blocking` AEAD IPC to `coyoted` alongside native concealed pasteboard
//! workers, procedural Menu Bar / System Tray activity cues, auxiliary `quick-access` /
//! `mini-item` windows, and path-isolated OS dialogs.

#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// Launches the Coyote Desktop Tauri runtime and exits non-zero if startup fails.
///
/// Invokes [`app_lib::run`] to initialize `DesktopState`, menu bar / system tray listeners, and
/// WebView windows, printing a concise diagnostic to `stderr` if initialization cannot complete.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `()` on clean application termination, or terminates the process with exit code `1` if
///   [`app_lib::run`] returns an error.
fn main() {
    if let Err(error) = app_lib::run() {
        eprintln!("Coyote desktop failed: {error}");
        std::process::exit(1);
    }
}
