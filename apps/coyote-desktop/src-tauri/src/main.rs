// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Binary entrypoint for the isolated zero-knowledge Tauri v2 desktop client (`coyote-desktop`).
//!
//! Suppresses Unix core dumps (`RLIMIT_CORE = 0`) and Windows Error Reporting crash memory dumps
//! (`SetErrorMode` + `WerSetFlags`) while preserving parent `/proc/self` and process-handle
//! visibility required by Linux WebKitGTK `bwrap` and Windows WebView2 child compositors, hides the
//! auxiliary Win32 console window on release Windows builds, and delegates the desktop runtime to
//! [`app_lib::run`]. The desktop process never holds an in-memory `Vault`, raw DEK, or direct
//! SQLite connection; all vault operations cross `spawn_blocking` AEAD IPC to `coyoted`.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
    )
)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// Suppresses Unix process core dumps (`RLIMIT_CORE = 0`) and Windows Error Reporting crash
/// snapshots (`SetErrorMode` + `WerSetFlags`) without restricting WebView child sandbox visibility.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `Ok(())` when crash-dump suppression succeeds, or `Err(std::io::Error)` if `setrlimit` fails.
fn harden_process_at_startup() -> std::io::Result<()> {
    #[cfg(windows)]
    use windows_sys::Win32::System::{
        Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
        },
        ErrorReporting::{
            WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH, WER_FAULT_REPORTING_NO_UI, WerSetFlags,
        },
    };

    unsafe {
        #[cfg(unix)]
        {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        #[cfg(windows)]
        {
            let _ = SetErrorMode(
                SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX,
            );
            let _ =
                WerSetFlags(WER_FAULT_REPORTING_NO_UI | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH);
        }
    }
    Ok(())
}

/// Hardens crash-dump posture, launches the Coyote Desktop Tauri runtime, and exits non-zero if
/// startup fails.
///
/// Invokes [`harden_process_at_startup`] followed by [`app_lib::run`] to initialize `DesktopState`,
/// menu bar / system tray listeners, and WebView windows, printing a concise diagnostic to `stderr`
/// if initialization cannot complete.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `()` on clean application termination, or terminates the process with exit code `1` if
///   startup hardening or [`app_lib::run`] returns an error.
fn main() {
    if let Err(error) = harden_process_at_startup() {
        eprintln!("Coyote desktop startup hardening failed: {error}");
        std::process::exit(1);
    }
    if let Err(error) = app_lib::run() {
        eprintln!("Coyote desktop failed: {error}");
        std::process::exit(1);
    }
}
