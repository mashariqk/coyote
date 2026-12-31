// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Binary entrypoint for `coyote-nm-host`, the zero-knowledge WebExtension Native Messaging proxy
//! spawned on demand by Chrome, Chromium, Brave, Edge, Vivaldi, Arc, Firefox, and LibreWolf.
//!
//! Hardens process crash-dump and release debugger-attachment posture (`RLIMIT_CORE = 0`, release
//! macOS `PT_DENY_ATTACH`, release Linux `PR_SET_DUMPABLE = 0`, and Windows `SetErrorMode` +
//! `WerSetFlags`) before validating the browser-supplied caller extension origin from `argv` and
//! bridging 4-byte native-endian length-prefixed JSON messages over `stdin`/`stdout` to `coyoted`
//! without ever touching vault SQLite files or encryption keys.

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

use std::{io, process::ExitCode};

use coyote_vault_nm_host::{parse_nm_host_args, run_nm_stdio_loop};

/// Detects whether the current Linux binary is executing inside a confined Snap package where
/// clearing `PR_SET_DUMPABLE` would prevent AppArmor/D-Bus peer credential inspection.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `true` when `/proc/self/exe` canonicalizes beneath `/snap/` or `/var/lib/snapd/snap/`; `false`
///   otherwise.
#[cfg(all(target_os = "linux", not(debug_assertions)))]
fn is_confined_linux_snap() -> bool {
    std::fs::canonicalize("/proc/self/exe")
        .is_ok_and(|exe| exe.starts_with("/snap/") || exe.starts_with("/var/lib/snapd/snap/"))
}

/// Hardens `coyote-nm-host` against core dumps, Windows Error Reporting crash snapshots, and
/// release debugger attachment before reading `argv` or streaming autofill frames over `stdio`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `Ok(())` when startup process hardening succeeds, or `Err(io::Error)` if `setrlimit` fails.
fn harden_process_at_startup() -> io::Result<()> {
    #[cfg(all(target_os = "linux", not(debug_assertions)))]
    let skip_dumpable = is_confined_linux_snap();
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
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(all(target_os = "macos", not(debug_assertions)))]
        {
            let _ = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
        }
        #[cfg(all(target_os = "linux", not(debug_assertions)))]
        if !skip_dumpable {
            let _ = libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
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

/// Hardens startup process posture, validates browser Native Messaging `argv`, and runs the
/// capability-firewalled `stdio` loop directly over locked `stdin` and `stdout` without unzeroized
/// intermediate `BufReader`/`BufWriter` buffers.
///
/// # Arguments
/// * None (`std::env::args()` inspected after `argv[0]`).
///
/// # Returns
/// * [`ExitCode::SUCCESS`] on clean `stdin` EOF, or `ExitCode::from(1)` on startup hardening,
///   caller origin, or I/O error.
fn main() -> ExitCode {
    if harden_process_at_startup().is_err() {
        return ExitCode::from(1);
    }
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(config) = parse_nm_host_args(&raw_args) else {
        let _ = io::Write::write_all(
            &mut io::stderr(),
            b"coyote-nm-host must be launched by an authorized Chrome or Firefox WebExtension.\n",
        );
        return ExitCode::from(1);
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    match run_nm_stdio_loop(&config, &mut reader, &mut writer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}
