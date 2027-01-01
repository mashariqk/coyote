// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Standalone `coyoted` background daemon and isolated archive-worker binary entrypoint.
//!
//! Architectural purpose and platform trust boundaries:
//! - Hardens OS process crash-dump and debugger attachment posture before parsing inputs or loading
//!   any vault key material into RAM: sets `RLIMIT_CORE = 0` on Unix (plus release macOS
//!   `PT_DENY_ATTACH` and non-Snap release Linux `PR_SET_DUMPABLE = 0`), and suppresses Windows
//!   Error Reporting memory snapshots (`SetErrorMode` + `WerSetFlags`) alongside a release
//!   protected kernel-object process DACL (`WinCreatorOwnerRightsSid`).
//! - Dispatches short-lived, zero-`DEK` `--internal-parse-archive` child invocations directly to
//!   `coyote_vault_daemon::archive_worker::run_archive_worker_stdio` so untrusted `.1pux` and
//!   `.kdbx` parsing stays isolated from the unlocked parent daemon.
//! - Binds the authenticated local IPC endpoint inside `runtime_dir` (Unix domain socket `0600`
//!   on macOS/Linux, loopback TCP + `0600`/ACL auth token inside `runtime_dir`), manages local
//!   profiles and `.vault` caches under a disjoint `state_dir`, and enforces idle auto-lock,
//!   max-lifetime lock, and `BlindSyncPool` directory watching until graceful shutdown.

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

use std::{path::PathBuf, time::Duration};

use anyhow::{Context, bail};
use clap::Parser;
use coyote_vault_daemon::{
    DaemonServer, ServerConfig,
    ipc::{default_runtime_dir, default_state_dir},
};

/// Command-line flags configuring the `coyoted` background daemon or internal archive parser mode.
#[derive(Debug, Parser)]
#[command(
    name = "coyoted",
    version,
    author = "Mashariq Khan and Coyote Contributors",
    about = "Coyote zero-knowledge background vault daemon"
)]
struct Arguments {
    /// Optional explicit directory for the local IPC socket/endpoint and ephemeral auth token.
    #[arg(long)]
    runtime_dir: Option<PathBuf>,
    /// Optional explicit private directory for `profiles.json`, `.vault` caches, and credentials.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Idle inactivity timeout in seconds before automatic session lock (max 7 days).
    #[arg(long, default_value_t = coyote_vault_daemon::DEFAULT_IDLE_TIMEOUT_SECS)]
    idle_timeout_secs: u64,
    /// Absolute maximum unlocked session lifetime in seconds before forced lock (max 30 days).
    #[arg(long, default_value_t = coyote_vault_daemon::DEFAULT_MAX_LIFETIME_SECS)]
    max_lifetime_secs: u64,
    /// Disables encrypted soft-lock biometric resume capsules for the daemon process.
    #[arg(long)]
    no_soft_biometric: bool,
    /// Keeps the daemon unlocked when the OS console screen locks (for SSH or headless use; enabled by default).
    #[arg(long)]
    no_lock_on_screen_lock: bool,
    /// Hidden internal flag selecting isolated stdio `.1pux` or `.kdbx` archive-worker mode.
    #[arg(long, hide = true)]
    internal_parse_archive: Option<String>,
    /// Hidden internal macOS packaging flag staging the embedded Touch ID helper `.app` bundle.
    #[cfg(target_os = "macos")]
    #[arg(long, hide = true)]
    internal_stage_touchid_helper: Option<PathBuf>,
}

/// Starts the `coyoted` background daemon or runs the isolated internal archive parser worker.
///
/// Suppresses core dumps first, checks whether `--internal-parse-archive` was requested, validates
/// session timeout ceilings, resolves disjoint `runtime_dir` and `state_dir` roots, and blocks on
/// `DaemonServer` until a shutdown request arrives.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(())` upon clean archive-worker exit or graceful `DaemonServer` shutdown, or an
/// `anyhow::Error` if core-dump suppression, timeout validation, directory resolution, or IPC
/// server startup fails.
fn main() -> anyhow::Result<()> {
    harden_process_at_startup()?;
    let arguments = Arguments::parse();
    if let Some(kind) = arguments.internal_parse_archive.as_deref() {
        coyote_vault_daemon::archive_worker::run_archive_worker_stdio(kind)
            .map_err(|msg| anyhow::anyhow!(msg))?;
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    if let Some(dest_app_dir) = arguments.internal_stage_touchid_helper.as_deref() {
        coyote_vault_daemon::biometrics::stage_embedded_macos_touchid_helper_bundle(dest_app_dir)?;
        return Ok(());
    }
    if arguments.idle_timeout_secs > 86_400 * 7 || arguments.max_lifetime_secs > 86_400 * 30 {
        bail!("session timeouts exceed maximum bounds");
    }
    let runtime_dir = arguments
        .runtime_dir
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    let state_dir = arguments
        .state_dir
        .map(Ok)
        .unwrap_or_else(default_state_dir)?;
    let mut config = ServerConfig::new(runtime_dir, state_dir.clone())?;
    config.idle_timeout = Duration::from_secs(arguments.idle_timeout_secs);
    config.max_lifetime = Duration::from_secs(arguments.max_lifetime_secs);
    config.allow_soft_biometric = !arguments.no_soft_biometric;
    config.lock_on_screen_lock = !arguments.no_lock_on_screen_lock;
    let mut server =
        DaemonServer::start_system(config, state_dir).context("failed to start coyoted")?;
    server.wait_for_shutdown();
    server.stop();
    Ok(())
}

/// Detects whether `coyoted` is executing inside a confined Linux Snap mount (`/snap/` or
/// `/var/lib/snapd/snap/`) where AppArmor D-Bus peer mediation requires default `/proc/self`
/// dumpable visibility.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `true` when `/proc/self/exe` canonicalizes beneath `/snap/` or `/var/lib/snapd/snap/` AND
/// `/proc/self/cgroup` places the process inside a `snap.*.scope` or `snap.*.service` cgroup;
/// `false` otherwise.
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

/// Hardens the `coyoted` process against crash dumps and unprivileged same-UID memory inspection
/// before any command-line parsing or secret material enters RAM.
///
/// Sets soft and hard `RLIMIT_CORE = 0` on Unix (failing closed on error), denies release debugger
/// attachment on macOS (`PT_DENY_ATTACH`) and non-Snap Linux (`PR_SET_DUMPABLE = 0`), disables
/// Windows Error Reporting UI and crash snapshots (`SetErrorMode` + `WerSetFlags`), and applies a
/// release Windows protected process DACL restricting owner/user handles to lifecycle rights
/// without `PROCESS_VM_READ`, `PROCESS_DUP_HANDLE`, or `WRITE_DAC`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(())` when mandatory crash-dump and process hardening succeeds, or an `anyhow::Error` if the
/// OS rejects a required limit or security descriptor update.
fn harden_process_at_startup() -> anyhow::Result<()> {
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
                return Err(std::io::Error::last_os_error())
                    .context("failed to disable core dumps");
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
                            return Err(std::io::Error::from_raw_os_error(sec_rc as i32))
                                .context("failed to apply protected Windows daemon process DACL");
                        }
                    } else {
                        if !new_dacl.is_null() {
                            let _ = LocalFree(new_dacl.cast());
                        }
                        return Err(std::io::Error::from_raw_os_error(
                            i32::try_from(acl_rc).unwrap_or(5),
                        ))
                        .context("failed to construct protected Windows daemon process DACL");
                    }
                } else {
                    return Err(std::io::Error::last_os_error())
                        .context("failed to initialize well-known SIDs for Windows daemon DACL");
                }
            }
        }
    }
    Ok(())
}
