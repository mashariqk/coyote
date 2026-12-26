// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Standalone `coyoted` background daemon entrypoint.
//!
//! Disables Unix core dumps (`RLIMIT_CORE = 0`) before touching any secret material, binds the
//! authenticated local IPC endpoint inside `runtime_dir`, and runs session auto-lock and
//! `BlindSyncPool` directory watching until a graceful shutdown request arrives.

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

#[derive(Debug, Parser)]
#[command(
    name = "coyoted",
    version,
    author = "Mashariq Khan and Coyote Contributors",
    about = "Coyote zero-knowledge background vault daemon"
)]
struct Arguments {
    #[arg(long)]
    runtime_dir: Option<PathBuf>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long, default_value_t = coyote_vault_daemon::DEFAULT_IDLE_TIMEOUT_SECS)]
    idle_timeout_secs: u64,
    #[arg(long, default_value_t = coyote_vault_daemon::DEFAULT_MAX_LIFETIME_SECS)]
    max_lifetime_secs: u64,
    #[arg(long)]
    no_soft_biometric: bool,
    #[arg(long, hide = true)]
    internal_parse_archive: Option<String>,
}

fn main() -> anyhow::Result<()> {
    disable_core_dumps()?;
    let arguments = Arguments::parse();
    if let Some(kind) = arguments.internal_parse_archive.as_deref() {
        coyote_vault_daemon::archive_worker::run_archive_worker_stdio(kind)
            .map_err(|msg| anyhow::anyhow!(msg))?;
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
    let mut server =
        DaemonServer::start_system(config, state_dir).context("failed to start coyoted")?;
    server.wait_for_shutdown();
    server.stop();
    Ok(())
}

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

#[cfg(not(unix))]
fn disable_core_dumps() -> anyhow::Result<()> {
    Ok(())
}
