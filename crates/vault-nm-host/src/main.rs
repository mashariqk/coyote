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
/// * `true` when `/proc/self/exe` canonicalizes beneath `/snap/` or `/var/lib/snapd/snap/` AND
///   `/proc/self/cgroup` places the process inside a `snap.*.scope` or `snap.*.service` cgroup;
///   `false` otherwise.
#[cfg(all(target_os = "linux", not(debug_assertions)))]
fn is_confined_linux_snap() -> bool {
    std::fs::canonicalize("/proc/self/exe")
        .is_ok_and(|exe| exe.starts_with("/snap/") || exe.starts_with("/var/lib/snapd/snap/"))
        && std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|cg| {
            cg.lines().any(|line| {
                line.splitn(3, ':').nth(2).is_some_and(|path| {
                    path.split('/').any(|seg| {
                        seg.starts_with("snap.")
                            && (seg.ends_with(".scope") || seg.ends_with(".service"))
                    })
                })
            })
        })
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
    #[cfg(all(windows, not(debug_assertions)))]
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_SUCCESS, HANDLE, LocalFree},
        Security::Authorization::{
            EXPLICIT_ACCESS_W, SE_KERNEL_OBJECT, SET_ACCESS, SetEntriesInAclW, SetSecurityInfo,
            TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
        },
        Security::{
            ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetTokenInformation,
            NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE,
            TOKEN_QUERY, TOKEN_USER, TokenUser, WinCreatorOwnerRightsSid, WinLocalSystemSid,
        },
        System::Threading::{
            GetCurrentProcess, OpenProcessToken, PROCESS_ALL_ACCESS,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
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
            #[cfg(not(debug_assertions))]
            {
                let process = GetCurrentProcess();
                let mut system_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
                let mut system_sid_len = SECURITY_MAX_SID_SIZE;
                let mut owner_rights_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
                let mut owner_rights_len = SECURITY_MAX_SID_SIZE;

                let sids_ok = CreateWellKnownSid(
                    WinLocalSystemSid,
                    std::ptr::null_mut(),
                    system_sid.as_mut_ptr().cast(),
                    &mut system_sid_len,
                ) != 0
                    && CreateWellKnownSid(
                        WinCreatorOwnerRightsSid,
                        std::ptr::null_mut(),
                        owner_rights_sid.as_mut_ptr().cast(),
                        &mut owner_rights_len,
                    ) != 0;

                if sids_ok {
                    let mut token_handle: HANDLE = std::ptr::null_mut();
                    let mut token_user_aligned = [0u64; 32];
                    let mut user_sid_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
                    if OpenProcessToken(process, TOKEN_QUERY, &mut token_handle) != 0
                        && !token_handle.is_null()
                    {
                        let mut ret_len = 0u32;
                        let buf_bytes = u32::try_from(std::mem::size_of_val(&token_user_aligned))
                            .unwrap_or(256);
                        if GetTokenInformation(
                            token_handle,
                            TokenUser,
                            token_user_aligned.as_mut_ptr().cast(),
                            buf_bytes,
                            &mut ret_len,
                        ) != 0
                        {
                            let token_user = &*(token_user_aligned.as_ptr().cast::<TOKEN_USER>());
                            user_sid_ptr = token_user.User.Sid;
                        }
                        let _ = CloseHandle(token_handle);
                    }

                    let restricted_owner_access =
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
                    let make_entry =
                        |sid: *mut core::ffi::c_void, permissions: u32| EXPLICIT_ACCESS_W {
                            grfAccessPermissions: permissions,
                            grfAccessMode: SET_ACCESS,
                            grfInheritance: NO_INHERITANCE,
                            Trustee: TRUSTEE_W {
                                pMultipleTrustee: std::ptr::null_mut(),
                                MultipleTrusteeOperation: 0,
                                TrusteeForm: TRUSTEE_IS_SID,
                                TrusteeType: TRUSTEE_IS_UNKNOWN,
                                ptstrName: sid.cast(),
                            },
                        };

                    let entries = [
                        make_entry(system_sid.as_mut_ptr().cast(), PROCESS_ALL_ACCESS),
                        make_entry(
                            owner_rights_sid.as_mut_ptr().cast(),
                            restricted_owner_access,
                        ),
                        make_entry(user_sid_ptr, restricted_owner_access),
                    ];
                    let entry_count: u32 = if user_sid_ptr.is_null() { 2 } else { 3 };
                    let mut new_dacl: *mut ACL = std::ptr::null_mut();
                    let acl_rc = SetEntriesInAclW(
                        entry_count,
                        entries.as_ptr(),
                        std::ptr::null(),
                        &mut new_dacl,
                    );
                    if acl_rc == ERROR_SUCCESS && !new_dacl.is_null() {
                        let sec_rc = SetSecurityInfo(
                            process,
                            SE_KERNEL_OBJECT,
                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            new_dacl,
                            std::ptr::null(),
                        );
                        let _ = LocalFree(new_dacl.cast());
                        if sec_rc != ERROR_SUCCESS && sec_rc != ERROR_ACCESS_DENIED {
                            return Err(io::Error::from_raw_os_error(
                                i32::try_from(sec_rc).unwrap_or(5),
                            ));
                        }
                    } else {
                        if !new_dacl.is_null() {
                            let _ = LocalFree(new_dacl.cast());
                        }
                        return Err(io::Error::from_raw_os_error(
                            i32::try_from(acl_rc).unwrap_or(5),
                        ));
                    }
                } else {
                    return Err(io::Error::last_os_error());
                }
            }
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
