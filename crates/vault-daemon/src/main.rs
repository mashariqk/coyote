// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Standalone `coyoted` background daemon and isolated archive-worker binary entrypoint.
//!
//! Architectural purpose and platform trust boundaries:
//! - Suppresses Unix process core dumps (`RLIMIT_CORE = 0`) on macOS and Linux before parsing
//!   inputs or loading any vault key material into RAM; runs as a safe no-op stub on Windows.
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
    disable_core_dumps()?;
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

/// Disables Unix process core dumps by setting both soft and hard `RLIMIT_CORE` limits to `0` so
/// an unexpected crash cannot write in-memory vault keys or plaintext records to disk.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(())` when `libc::setrlimit` succeeds, or an `anyhow::Error` wrapping the last OS error if
/// the kernel rejects the resource limit change.
#[cfg(unix)]
fn disable_core_dumps() -> anyhow::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let result = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to disable core dumps");
    }
    Ok(())
}

/// No-op core-dump suppression stub on non-Unix platforms (such as Windows) where `RLIMIT_CORE`
/// does not exist.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(())` unconditionally.
#[cfg(not(unix))]
fn disable_core_dumps() -> anyhow::Result<()> {
    Ok(())
}
