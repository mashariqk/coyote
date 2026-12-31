// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Bounded external helper execution with deadline enforcement and output zeroization.
//!
//! Architectural role & trust boundaries:
//! - Centralizes every external OS subprocess invocation inside `coyoted`, including workstation
//!   idle/screen-lock probes, macOS Keychain / Linux Secret Service / Windows DPAPI helpers,
//!   Touch ID / Windows Hello / Polkit verifiers, `ykman` hardware-key challenges, and isolated
//!   out-of-process `.1pux` / `.kdbx` archive workers.
//! - Prevents hung or runaway child processes from stalling daemon mutexes or exhausting daemon
//!   memory by enforcing explicit wall-clock deadlines and per-stream `stdout`/`stderr` byte caps
//!   on dedicated reader threads.
//! - Wraps piped `stdin`, `stdout`, and `stderr` buffers in [`Zeroizing`] allocations and scrubs
//!   partial output immediately upon overflow or I/O failure before killing and reaping the child.

use std::{
    io::{self, Read, Write},
    process::{Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use zeroize::{Zeroize, Zeroizing};

/// Default deadline for fast, non-interactive OS helper probes (`4` seconds).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
/// Default deadline for non-interactive credential-store helpers (`10` seconds).
pub const NON_INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default deadline when awaiting physical hardware security key touch (`30` seconds).
pub const HARDWARE_TOUCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Default deadline for user-interactive OS biometric / Polkit prompts (`60` seconds).
pub const INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(60);
/// Dedicated deadline for isolated `.1pux` / `.kdbx` archive workers (`180` seconds).
pub const ARCHIVE_WORKER_TIMEOUT: Duration = Duration::from_secs(180);
/// Default `stdout` byte budget for external OS helper commands (`1 MiB`).
pub const DEFAULT_MAX_STDOUT_BYTES: usize = 1024 * 1024;
/// Default `stderr` byte budget for external OS helper commands (`256 KiB`).
pub const DEFAULT_MAX_STDERR_BYTES: usize = 256 * 1024;

/// Zeroized output captured from a completed external helper command.
pub struct CommandResult {
    /// Process termination status returned once the child exits and is reaped.
    pub status: ExitStatus,
    /// Bounded standard output bytes wrapped in [`Zeroizing`] so secrets scrub on drop.
    pub stdout: Zeroizing<Vec<u8>>,
    /// Bounded standard error bytes wrapped in [`Zeroizing`] so diagnostic text scrubs on drop.
    pub stderr: Zeroizing<Vec<u8>>,
}

/// Spawns `command` with default `1 MiB` `stdout` and `256 KiB` `stderr` byte caps, optionally
/// pipes `stdin_bytes` on a dedicated writer thread, captures output into [`Zeroizing`] buffers,
/// and enforces `timeout`.
///
/// # Arguments
/// * `command` - Configured [`Command`] whose stdio handles will be overridden and spawned.
/// * `stdin_bytes` - Optional input payload copied into a [`Zeroizing`] buffer and written to child `stdin`.
/// * `timeout` - Maximum wall-clock execution duration before the child process is killed and reaped.
///
/// # Returns
/// * `Ok(CommandResult)` containing the exit status and zeroizing `stdout`/`stderr` buffers, or
///   an [`io::Error`] (`TimedOut`, `InvalidData` on output cap overflow, `BrokenPipe`, or spawn/read error).
pub fn run_command_with_timeout(
    command: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<CommandResult> {
    run_command_with_timeout_bounded(
        command,
        stdin_bytes,
        timeout,
        DEFAULT_MAX_STDOUT_BYTES,
        DEFAULT_MAX_STDERR_BYTES,
    )
}

/// Spawns `command`, optionally pipes `stdin_bytes`, bounds `stdout` to `max_stdout_bytes` and
/// `stderr` to `max_stderr_bytes` inside [`Zeroizing`] buffers, and enforces `timeout`.
///
/// If either output stream exceeds its byte budget or `timeout` elapses, zeroizes buffered bytes,
/// immediately kills and reaps the child process, and returns [`io::ErrorKind::InvalidData`] or
/// [`io::ErrorKind::TimedOut`].
///
/// # Arguments
/// * `command` - Configured [`Command`] to spawn with piped `stdout`/`stderr` and piped or null `stdin`.
/// * `stdin_bytes` - Optional byte slice piped asynchronously to the child's standard input.
/// * `timeout` - Hard execution deadline after which the child process is forcefully terminated.
/// * `max_stdout_bytes` - Maximum bytes permitted on `stdout` before aborting with `InvalidData`.
/// * `max_stderr_bytes` - Maximum bytes permitted on `stderr` before aborting with `InvalidData`.
///
/// # Returns
/// * `Ok(CommandResult)` when the child exits within `timeout` and within both stream budgets, or
///   an [`io::Error`] if spawning fails, `stdin` fails on a zero-exit helper, output overflows, or `timeout` expires.
pub fn run_command_with_timeout_bounded(
    command: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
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

    let Some(child_stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "helper command stdout pipe unavailable",
        ));
    };
    let Some(child_stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "helper command stderr pipe unavailable",
        ));
    };

    let overflow = Arc::new(AtomicBool::new(false));
    let out_overflow = Arc::clone(&overflow);
    let (out_tx, out_rx) = mpsc::sync_channel::<io::Result<Zeroizing<Vec<u8>>>>(1);
    if let Err(error) = thread::Builder::new()
        .name("coyote-cmd-out".into())
        .spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let cap = (max_stdout_bytes as u64).saturating_add(1);
            let res = match child_stdout.take(cap).read_to_end(&mut buf) {
                Ok(_) if buf.len() > max_stdout_bytes => {
                    buf.zeroize();
                    out_overflow.store(true, Ordering::SeqCst);
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "helper output exceeded maximum byte budget",
                    ))
                }
                Ok(_) => Ok(buf),
                Err(read_err) => {
                    buf.zeroize();
                    Err(read_err)
                }
            };
            let _ = out_tx.send(res);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }

    let err_overflow = Arc::clone(&overflow);
    let (err_tx, err_rx) = mpsc::sync_channel::<io::Result<Zeroizing<Vec<u8>>>>(1);
    if let Err(error) = thread::Builder::new()
        .name("coyote-cmd-err".into())
        .spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let cap = (max_stderr_bytes as u64).saturating_add(1);
            let res = match child_stderr.take(cap).read_to_end(&mut buf) {
                Ok(_) if buf.len() > max_stderr_bytes => {
                    buf.zeroize();
                    err_overflow.store(true, Ordering::SeqCst);
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "helper output exceeded maximum byte budget",
                    ))
                }
                Ok(_) => Ok(buf),
                Err(read_err) => {
                    buf.zeroize();
                    Err(read_err)
                }
            };
            let _ = err_tx.send(res);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }

    let deadline = Instant::now() + timeout;
    let status = loop {
        if overflow.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "helper output exceeded maximum byte budget",
            ));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if overflow.load(Ordering::SeqCst) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "helper output exceeded maximum byte budget",
                    ));
                }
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

    let drain_budget = Duration::from_secs(1);
    let stdout = match out_rx.recv_timeout(drain_budget) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return Err(error),
        Err(_) if overflow.load(Ordering::SeqCst) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "helper output exceeded maximum byte budget",
            ));
        }
        Err(_) => Zeroizing::new(Vec::new()),
    };
    let stderr = match err_rx.recv_timeout(drain_budget) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return Err(error),
        Err(_) if overflow.load(Ordering::SeqCst) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "helper output exceeded maximum byte budget",
            ));
        }
        Err(_) => Zeroizing::new(Vec::new()),
    };

    if overflow.load(Ordering::SeqCst) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper output exceeded maximum byte budget",
        ));
    }

    if let Some(writer) = stdin_writer
        && let Ok(Err(write_err)) = writer.join()
        && status.success()
    {
        return Err(write_err);
    }

    Ok(CommandResult {
        status,
        stdout,
        stderr,
    })
}

/// Spawns `command` with `stdout` and `stderr` redirected to [`Stdio::null`], optionally pipes
/// `stdin_bytes` via a zeroizing writer before closing child `stdin`, and enforces `timeout`
/// without spawning any `stdout`/`stderr` reader threads.
///
/// Use this helper for native clipboard utilities such as `xclip` and `wl-copy` that fork
/// background selection-owner daemons inheriting `stdout`/`stderr` file descriptors.
///
/// # Arguments
/// * `command` - Configured [`Command`] whose stdio handles will be overridden (`stdout`/`stderr` set to null).
/// * `stdin_bytes` - Optional byte slice copied into a [`Zeroizing`] buffer, written to child `stdin`, and followed by immediate `stdin` EOF.
/// * `timeout` - Maximum wall-clock duration to wait for the direct child process to exit before killing and reaping it.
///
/// # Returns
/// * `Ok(ExitStatus)` once the direct child exits within `timeout`, or an [`io::Error`] (`TimedOut`, `BrokenPipe`, or spawn/write error).
pub fn run_command_stdin_null_io_with_timeout(
    command: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<ExitStatus> {
    command
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = command.spawn()?;

    let stdin_writer = match stdin_bytes {
        Some(input) => {
            let Some(mut child_stdin) = child.stdin.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "helper command stdin pipe unavailable",
                ));
            };
            if input.is_empty() {
                drop(child_stdin);
                None
            } else {
                let payload = Zeroizing::new(input.to_vec());
                let handle = thread::Builder::new().name("coyote-cmd-in".into()).spawn(
                    move || -> io::Result<()> {
                        child_stdin.write_all(payload.as_slice())?;
                        child_stdin.flush()
                    },
                );
                match handle {
                    Ok(handle) => Some(handle),
                    Err(error) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(error);
                    }
                }
            }
        }
        None => None,
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(writer) = stdin_writer {
                        let _ = writer.join();
                    }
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
                if let Some(writer) = stdin_writer {
                    let _ = writer.join();
                }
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

    Ok(status)
}

#[cfg(test)]
mod tests {
    use std::{io, process::Command, time::Duration, time::Instant};

    use super::{run_command_stdin_null_io_with_timeout, run_command_with_timeout_bounded};

    #[test]
    fn subprocess_null_io_returns_immediately_when_helper_forks_background_daemon() {
        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", "cat >/dev/null; (/bin/sleep 5 &) ; exit 0"]);
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd.exe");
            c.args([
                "/C",
                "more >NUL & start /B ping -n 6 127.0.0.1 >NUL & exit /B 0",
            ]);
            c
        };
        let started = Instant::now();
        let status = run_command_stdin_null_io_with_timeout(
            &mut cmd,
            Some(b"concealed-clipboard-secret"),
            Duration::from_secs(5),
        )
        .expect("forking clipboard helper should succeed without stalling on inherited pipes");
        assert!(status.success());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "null-stdio helper should not wait for background selection-owner grandchild"
        );
    }

    #[test]
    fn subprocess_bounded_stdout_kills_runaway_helper_without_oom() {
        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", "yes coyote-runaway-output-line-0123456789abcdef"]);
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd.exe");
            c.args([
                "/C",
                "for /L %i in (1,0,2) do @echo coyote-runaway-output-line-0123456789abcdef",
            ]);
            c
        };

        let started = Instant::now();
        let err = run_command_with_timeout_bounded(
            &mut cmd,
            None,
            Duration::from_secs(30),
            64 * 1024,
            64 * 1024,
        )
        .err()
        .expect("expected runaway stdout helper to fail with InvalidData");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "overflowing helper should be killed promptly without waiting for timeout"
        );
    }
}
