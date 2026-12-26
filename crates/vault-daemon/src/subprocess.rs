// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Bounded external helper execution with deadline enforcement and output zeroization.
//!
//! All OS helper invocations in `coyoted` (idle/screen-lock probes, Keychain / Secret Service /
//! DPAPI helpers, Touch ID / Windows Hello / Polkit verifiers, `ykman`, and out-of-process archive
//! workers) route through [`run_command_with_timeout`] so a hung subprocess is terminated and
//! reaped cleanly instead of stalling daemon threads, and transient `stdin`/`stdout`/`stderr`
//! byte buffers are scrubbed on drop.

use std::{
    io::{self, Read, Write},
    process::{Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use zeroize::Zeroizing;

/// Default deadline for fast, non-interactive OS helper probes (`4` seconds).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
/// Default deadline for non-interactive credential-store helpers (`10` seconds).
pub const NON_INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default deadline for user-interactive prompts and bounded archive workers (`60` seconds).
pub const INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(60);

/// Zeroized output captured from a completed external helper command.
pub struct CommandResult {
    pub status: ExitStatus,
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: Zeroizing<Vec<u8>>,
}

/// Spawns `command`, optionally pipes `stdin_bytes` on a dedicated writer thread, captures
/// `stdout` and `stderr` into [`Zeroizing`] buffers, and enforces `timeout`.
///
/// When `timeout` elapses before the child exits, kills and reaps the child process before
/// returning [`io::ErrorKind::TimedOut`].
pub fn run_command_with_timeout(
    command: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<CommandResult> {
    command
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command.spawn()?;

    let stdin_writer = if let Some(input) = stdin_bytes {
        let Some(mut child_stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "helper command stdin pipe unavailable",
            ));
        };
        let payload = Zeroizing::new(input.to_vec());
        let handle =
            thread::Builder::new()
                .name("coyote-cmd-in".into())
                .spawn(move || -> io::Result<()> {
                    child_stdin.write_all(payload.as_slice())?;
                    child_stdin.flush()
                });
        match handle {
            Ok(handle) => Some(handle),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    } else {
        None
    };

    let Some(mut child_stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "helper command stdout pipe unavailable",
        ));
    };
    let Some(mut child_stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "helper command stderr pipe unavailable",
        ));
    };

    let (out_tx, out_rx) = mpsc::sync_channel::<io::Result<Zeroizing<Vec<u8>>>>(1);
    if let Err(error) = thread::Builder::new()
        .name("coyote-cmd-out".into())
        .spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let res = child_stdout.read_to_end(&mut buf).map(|_| buf);
            let _ = out_tx.send(res);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }

    let (err_tx, err_rx) = mpsc::sync_channel::<io::Result<Zeroizing<Vec<u8>>>>(1);
    if let Err(error) = thread::Builder::new()
        .name("coyote-cmd-err".into())
        .spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let res = child_stderr.read_to_end(&mut buf).map(|_| buf);
            let _ = err_tx.send(res);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "external helper command timed out",
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    };

    if let Some(writer) = stdin_writer
        && let Ok(Err(write_err)) = writer.join()
        && status.success()
    {
        return Err(write_err);
    }

    let drain_budget = Duration::from_secs(1);
    let stdout = match out_rx.recv_timeout(drain_budget) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return Err(error),
        Err(_) => Zeroizing::new(Vec::new()),
    };
    let stderr = match err_rx.recv_timeout(drain_budget) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return Err(error),
        Err(_) => Zeroizing::new(Vec::new()),
    };

    Ok(CommandResult {
        status,
        stdout,
        stderr,
    })
}
