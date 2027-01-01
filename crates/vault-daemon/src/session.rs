// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Daemon unlock session state machine, idle/hard-lifetime enforcement, and page-locked soft-lock capsules.
//!
//! Architectural responsibilities & security invariants:
//! - Tracks the active Vault Profile (`profile_id`, `display_name`, `data_dir`, private SQLite
//!   `vault_path`) across `ColdLocked`, `SoftLocked`, and `Unlocked` states while keeping
//!   interactive Touch ID / Windows Hello / Polkit prompts, OS idle/screen-lock subprocess probes
//!   ([`IdleProbeCache`]), and `WatchVaultActivity` long-polls ([`VaultActivityNotifier`]) strictly
//!   outside `Session`'s mutex.
//! - When `allow_soft_biometric` is enabled (and biometric unlock is available & enrolled), idle
//!   timeout seals credentials inside a 512-byte-padded `AES-256-GCM` `SoftCapsule` protected by a
//!   64 KiB page-pinned `LockedKey`, dropping the open `Vault`, its `DEK`, and the unlocked
//!   non-secret `VaultSummaryIndex`.
//! - When `allow_soft_biometric` is `false` (e.g., `"Always require Master Password on lock"` or
//!   biometric unlock is not enrolled), `soft_capsule` is cleared and idle timeout transitions
//!   directly to `ColdLocked`.
//! - Three failed biometric resumes (`MAX_BIOMETRIC_RESUME_FAILURES = 3`), `hard_max_lifetime`
//!   expiry, periodic Master Password cadence expiry, or the `10`-in-`10s` pre-decryption
//!   Anti-Harvesting Velocity Guard immediately drop `SoftCapsule` and force `ColdLocked`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU8, Ordering as AtomicOrdering},
    },
    time::{Duration, Instant, SystemTime},
};

use crate::summary_index::VaultSummaryIndex;
use coyote_vault_core::{
    VaultError,
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey},
    envelope::{ItemType, VaultRecord, pad_payload, unpad_payload},
    files::DecryptedFile,
    keyfile::{MAX_KEYFILE_BYTES, derive_keyfiles_factor},
    lookout::{CompromisedItemRef, HarvestIncident, HarvestTriggerReason, SecretAccessKind},
    memory::LockedKey,
    storage::{FORMAT_VERSION, UnlockFactors, Vault},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    biometrics::{BiometricProvider, unlock_with_biometric_slot_for_session},
    hardware::{HardwareProviderFactory, SystemHardwareProviderFactory},
    keychain::{KeychainProvider, SimulatedKeychainProvider},
    profiles::{VaultProfileEntry, resolve_with_existing_ancestor},
    protocol::{ActivitySnapshotView, DaemonStatus, LockReasonView, SensitiveString, SessionState},
};

/// Default inactivity timeout before auto-locking once machine activity ceases (`20` minutes).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 1200;
/// Default fixed hard session ceiling (`0` = disabled; lock depends on inactivity unless explicitly configured).
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 0;
/// Maximum consecutive failed biometric soft-resume attempts before forcing `ColdLocked`.
pub const MAX_BIOMETRIC_RESUME_FAILURES: u8 = 3;
/// Default fail-closed grace period before a stale or `Unknown` screen-lock probe locks an
/// unlocked session when `lock_on_screen_lock` is enabled (`15` seconds).
pub const DEFAULT_SCREEN_LOCK_PROBE_GRACE: Duration = Duration::from_secs(15);
/// Maximum UTF-8 byte length accepted for a Master Password (`1 MiB`).
const MAX_MASTER_PASSWORD_BYTES: usize = 1024 * 1024;
/// Upper bound on distinct secret-access events retained inside `HarvestMonitor` (`256`).
const MAX_HARVEST_QUEUE_EVENTS: usize = 256;
/// Domain-separated HKDF-SHA384 `info` label deriving single-use `SoftCapsule` AES-256-GCM subkeys.
const SOFTLOCK_SUBKEY: &[u8] = b"coyote:v1:cnsa2:daemon-softlock-subkey";
/// Domain-separated AES-256-GCM AAD prefix binding `SoftCapsule` ciphertexts to format version and slot UUID.
const SOFTLOCK_AAD: &[u8] = b"coyote:v1:cnsa2:daemon-softlock-aad:";

/// Three-valued workstation screen state distinguishing confirmed unlock, confirmed lock, and
/// probe failure/indeterminacy so screen-lock protection never silently fails open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenLockState {
    Unlocked,
    Locked,
    Unknown,
}

/// Timestamped idle/screen-lock sample captured outside `Session`'s mutex by `coyoted-idle-probe`.
#[derive(Clone, Copy, Debug)]
pub struct IdleProbeSnapshot {
    pub sampled_at: Instant,
    pub idle_duration: Option<Duration>,
    pub screen_state: ScreenLockState,
}

#[derive(Clone, Copy, Debug, Default)]
struct IdleProbeCacheInner {
    latest: Option<IdleProbeSnapshot>,
    last_unlocked_screen_at: Option<Instant>,
    last_idle_sample: Option<(Instant, Duration)>,
}

/// Thread-safe snapshot store written by the background OS probe worker and read lock-free-of-I/O
/// inside `Session::enforce_timeouts`.
#[derive(Default)]
pub struct IdleProbeCache {
    inner: Mutex<IdleProbeCacheInner>,
}

impl IdleProbeCache {
    /// Creates an empty [`IdleProbeCache`] with no recorded OS probe samples.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Fresh [`IdleProbeCache`] instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a fresh OS idle and screen-lock sample captured at `sampled_at`, updating the last
    /// confirmed `Unlocked` screen timestamp and last valid idle measurement.
    ///
    /// # Arguments
    /// * `sampled_at` - Monotonic [`Instant`] when the probe completed.
    /// * `idle_duration` - Optional OS-wide user-input idle duration.
    /// * `screen_state` - Observed three-valued [`ScreenLockState`].
    ///
    /// # Returns
    /// * `()` after updating the mutex-guarded snapshot cache.
    pub fn record_sample(
        &self,
        sampled_at: Instant,
        idle_duration: Option<Duration>,
        screen_state: ScreenLockState,
    ) {
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.latest = Some(IdleProbeSnapshot {
            sampled_at,
            idle_duration,
            screen_state,
        });
        if screen_state == ScreenLockState::Unlocked {
            guard.last_unlocked_screen_at = Some(sampled_at);
        }
        if let Some(idle) = idle_duration {
            guard.last_idle_sample = Some((sampled_at, idle));
        }
    }

    /// Clears any cached probe snapshot when a session locks so stale pre-lock screen or idle
    /// states cannot affect a subsequent unlock before the next live probe sample arrives.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after resetting `IdleProbeCacheInner` to default.
    pub fn clear(&self) {
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = IdleProbeCacheInner::default();
    }

    /// Copies the latest [`IdleProbeCacheInner`] snapshot without performing any OS I/O.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Copy of [`IdleProbeCacheInner`] (recovering cleanly if the mutex was poisoned).
    fn read(&self) -> IdleProbeCacheInner {
        match self.inner.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }
}

/// Queries OS-wide user input idle time (keyboard, mouse, trackpad across the entire desktop) and
/// workstation screen-lock state so backgrounded sessions remain unlocked while the user is
/// actively working on their machine and lock automatically on inactivity or screen lock.
pub trait SystemIdleProvider: Send + Sync {
    /// Queries elapsed time since the user last provided keyboard, mouse, or trackpad input across the OS session.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Some(Duration)` when the host idle counter is readable, or `None` if unavailable.
    fn system_idle_duration(&self) -> Option<Duration>;

    /// Reports whether the workstation console screen is currently locked (`false` by default for simple stubs).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` if the screen is confirmed locked; `false` otherwise.
    fn is_screen_locked(&self) -> bool {
        false
    }

    /// Queries the three-valued [`ScreenLockState`] so callers can distinguish confirmed unlock from probe failures.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * [`ScreenLockState`] (`Locked`, `Unlocked`, or `Unknown`).
    fn screen_lock_state(&self) -> ScreenLockState {
        if self.is_screen_locked() {
            ScreenLockState::Locked
        } else {
            ScreenLockState::Unlocked
        }
    }

    /// Releases any warm OS idle-sampling worker or cached sample when the active vault locks.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after tearing down any lock-scoped helper resources.
    fn on_session_locked(&self) {}
}

/// Deterministic idle and screen-lock provider used by unit and integration tests.
#[derive(Default)]
pub struct SimulatedIdleProvider {
    idle: std::sync::Mutex<Option<Duration>>,
    screen_state: AtomicU8,
}

impl SimulatedIdleProvider {
    /// Constructs a [`SimulatedIdleProvider`] initialized to `idle: None` and `ScreenLockState::Unlocked`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Fresh [`SimulatedIdleProvider`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the synthetic OS-wide idle duration returned by [`SystemIdleProvider::system_idle_duration`].
    ///
    /// # Arguments
    /// * `duration` - Synthetic idle [`Duration`] (`None` simulates an unavailable idle probe).
    ///
    /// # Returns
    /// * `()` after updating the simulated idle duration.
    pub fn set_idle_duration(&self, duration: Option<Duration>) {
        if let Ok(mut guard) = self.idle.lock() {
            *guard = duration;
        }
    }

    /// Toggles simulated screen lock between [`ScreenLockState::Locked`] (`true`) and [`ScreenLockState::Unlocked`] (`false`).
    ///
    /// # Arguments
    /// * `locked` - Whether the simulated workstation screen should report locked.
    ///
    /// # Returns
    /// * `()` after updating atomic screen state.
    pub fn set_screen_locked(&self, locked: bool) {
        self.set_screen_lock_state(if locked {
            ScreenLockState::Locked
        } else {
            ScreenLockState::Unlocked
        });
    }

    /// Sets the exact three-valued [`ScreenLockState`] (`Unlocked`, `Locked`, or `Unknown`) for fail-closed probe tests.
    ///
    /// # Arguments
    /// * `state` - Desired [`ScreenLockState`] to report on subsequent queries.
    ///
    /// # Returns
    /// * `()` after storing the encoded state atomically.
    pub fn set_screen_lock_state(&self, state: ScreenLockState) {
        let code = match state {
            ScreenLockState::Unlocked => 0,
            ScreenLockState::Locked => 1,
            ScreenLockState::Unknown => 2,
        };
        self.screen_state.store(code, AtomicOrdering::SeqCst);
    }
}

impl SystemIdleProvider for SimulatedIdleProvider {
    /// Returns the currently configured synthetic idle duration.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Option<Duration>` stored via [`Self::set_idle_duration`].
    fn system_idle_duration(&self) -> Option<Duration> {
        self.idle.lock().ok().and_then(|guard| *guard)
    }

    /// Checks whether the simulated screen state equals [`ScreenLockState::Locked`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` when locked; `false` when unlocked or unknown.
    fn is_screen_locked(&self) -> bool {
        self.screen_lock_state() == ScreenLockState::Locked
    }

    /// Reads the current atomic simulated [`ScreenLockState`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Configured [`ScreenLockState`].
    fn screen_lock_state(&self) -> ScreenLockState {
        match self.screen_state.load(AtomicOrdering::SeqCst) {
            1 => ScreenLockState::Locked,
            2 => ScreenLockState::Unknown,
            _ => ScreenLockState::Unlocked,
        }
    }
}

/// Production OS-wide user-input idle detector (`IOHIDSystem` on macOS, persistent windowless
/// `GetLastInputInfo` + `LogonUI` PowerShell worker on Windows, and `xprintidle` /
/// `org.gnome.Mutter.IdleMonitor` on Linux).
#[derive(Default)]
pub struct OsSystemIdleProvider {
    #[cfg(target_os = "windows")]
    windows_worker: Mutex<WindowsIdleState>,
}

impl OsSystemIdleProvider {
    /// Constructs a fresh [`OsSystemIdleProvider`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * [`OsSystemIdleProvider`] instance (lazily spawning its Windows worker on first unlocked sample).
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(target_os = "windows")]
    /// Queries the persistent windowless PowerShell idle worker (waiting up to `12s` on one-time
    /// cold `Add-Type` `"READY"` startup, enforcing a `1.5s` steady-state reply deadline, avoiding
    /// back-to-back cold respawns within the same probe tick, and coalescing paired calls within `150ms`).
    ///
    /// # Arguments
    /// * `&self` - [`OsSystemIdleProvider`] owning the mutex-protected worker handle.
    ///
    /// # Returns
    /// * `Some((idle_duration, screen_state))` when the persistent worker responds in time, or `None` on failure.
    fn query_windows_worker(&self) -> Option<(Option<Duration>, ScreenLockState)> {
        let mut guard = match self.windows_worker.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some((sampled_at, idle, screen)) = guard.recent_sample
            && sampled_at.elapsed() <= Duration::from_millis(150)
        {
            return Some((idle, screen));
        }
        let mut freshly_spawned = false;
        if guard.worker.is_none() {
            guard.worker = Some(WindowsIdleWorker::spawn()?);
            freshly_spawned = true;
        }
        let mut result = guard.worker.as_mut().and_then(WindowsIdleWorker::query);
        if result.is_none() {
            guard.worker = None;
            if !freshly_spawned {
                guard.worker = WindowsIdleWorker::spawn();
                result = guard.worker.as_mut().and_then(WindowsIdleWorker::query);
                if result.is_none() {
                    guard.worker = None;
                }
            }
        }
        if let Some((idle, screen)) = result {
            guard.recent_sample = Some((Instant::now(), idle, screen));
        }
        result
    }
}

#[cfg(target_os = "windows")]
/// PowerShell loop compiled once per persistent Windows idle worker: compiles `CoyoteIdle::IdleMs()`
/// (`user32.dll!GetLastInputInfo`) at startup, emits `"READY"` once `Add-Type` compilation completes,
/// answers `"P\n"` queries with `"<idle_ms> <0|1|-1>\n"` while disposing `Process` handles, and exits
/// cleanly on `stdin` EOF.
const WINDOWS_IDLE_WORKER_SCRIPT: &str = "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class CoyoteIdle { [StructLayout(LayoutKind.Sequential)] public struct LII { public uint cbSize; public uint dwTime; } [DllImport(\"user32.dll\")] public static extern bool GetLastInputInfo(ref LII plii); public static long IdleMs() { LII lii = new LII(); lii.cbSize = (uint)Marshal.SizeOf(typeof(LII)); if (!GetLastInputInfo(ref lii)) return -1L; return (long)unchecked((uint)Environment.TickCount - lii.dwTime); } }'; [Console]::Out.WriteLine('READY'); [Console]::Out.Flush(); while (($line = [Console]::In.ReadLine()) -ne $null) { if ($line -eq 'P') { $ms = [CoyoteIdle]::IdleMs(); $locked = -1; try { $procs = [System.Diagnostics.Process]::GetProcessesByName('LogonUI'); $locked = if ($procs.Length -gt 0) { 1 } else { 0 }; foreach ($p in $procs) { $p.Dispose() } } catch { $locked = -1 }; try { [Console]::Out.WriteLine(\"$ms $locked\"); [Console]::Out.Flush() } catch { exit 0 } } }";

#[cfg(target_os = "windows")]
#[derive(Default)]
struct WindowsIdleState {
    worker: Option<WindowsIdleWorker>,
    recent_sample: Option<(Instant, Option<Duration>, ScreenLockState)>,
}

#[cfg(target_os = "windows")]
/// Persistent windowless PowerShell child process answering `"P\n"` idle and `LogonUI` queries
/// without per-tick C# compilation or `tasklist.exe` process churn.
struct WindowsIdleWorker {
    stdin: Option<std::process::ChildStdin>,
    rx: std::sync::mpsc::Receiver<String>,
    child: std::process::Child,
}

#[cfg(target_os = "windows")]
impl WindowsIdleWorker {
    /// Spawns a persistent windowless `powershell.exe` worker (`CREATE_NO_WINDOW`) with a bounded
    /// `stdout` line-reader thread and waits up to `12` seconds for its post-`Add-Type` `"READY"`
    /// handshake (killing and reaping the child automatically on timeout).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Some(WindowsIdleWorker)` once `"READY"` is received within `12s`, or `None` on failure.
    fn spawn() -> Option<Self> {
        use std::{
            io::{BufRead, BufReader, Read},
            os::windows::process::CommandExt,
            process::{Command, Stdio},
        };
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let powershell = system_root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        if !powershell.is_file() {
            return None;
        }
        let mut child = Command::new(powershell)
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                WINDOWS_IDLE_WORKER_SCRIPT,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        };
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(2);
        let worker = Self {
            stdin: Some(stdin),
            rx,
            child,
        };
        if std::thread::Builder::new()
            .name("coyote-win-idle-out".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let mut line = String::new();
                    match (&mut reader).take(256).read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if !line.ends_with('\n') || tx.send(line).is_err() {
                                break;
                            }
                        }
                    }
                }
            })
            .is_err()
        {
            return None;
        }
        match worker.rx.recv_timeout(Duration::from_secs(12)) {
            Ok(line) if line.trim_ascii() == "READY" => Some(worker),
            _ => None,
        }
    }

    /// Sends a single `"P\n"` sample request to the persistent PowerShell worker and waits up to
    /// `1.5` seconds for a `"<idle_ms> <0|1|-1>\n"` reply.
    ///
    /// # Arguments
    /// * `&mut self` - Active [`WindowsIdleWorker`] instance.
    ///
    /// # Returns
    /// * `Some((idle_duration, screen_state))` on a valid timely reply, or `None` on timeout/EOF.
    fn query(&mut self) -> Option<(Option<Duration>, ScreenLockState)> {
        use std::io::Write;
        while self.rx.try_recv().is_ok() {}
        let stdin = self.stdin.as_mut()?;
        stdin.write_all(b"P\n").ok()?;
        stdin.flush().ok()?;
        let line = self.rx.recv_timeout(Duration::from_millis(1500)).ok()?;
        parse_windows_idle_worker_line(&line)
    }
}

#[cfg(target_os = "windows")]
impl Drop for WindowsIdleWorker {
    /// Closes `stdin`, terminates the persistent `powershell.exe` child, and reaps its process
    /// handle so zero orphan PowerShell workers survive lock or shutdown.
    ///
    /// # Arguments
    /// * `&mut self` - [`WindowsIdleWorker`] being dropped.
    ///
    /// # Returns
    /// * `()` after killing and waiting on the child process.
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(any(target_os = "windows", test))]
/// Parses a `"<idle_ms> <0|1|-1>"` reply line emitted by [`WINDOWS_IDLE_WORKER_SCRIPT`] into an
/// optional [`Duration`] and three-valued [`ScreenLockState`].
///
/// # Arguments
/// * `line` - Raw stdout line received from the persistent Windows idle worker.
///
/// # Returns
/// * `Some((idle_duration, screen_state))` when the two space-delimited fields parse cleanly, or `None`.
pub(crate) fn parse_windows_idle_worker_line(
    line: &str,
) -> Option<(Option<Duration>, ScreenLockState)> {
    let mut parts = line.trim_ascii().split_ascii_whitespace();
    let raw_ms = parts.next()?.parse::<i64>().ok()?;
    let raw_lock = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let idle = u64::try_from(raw_ms).ok().map(Duration::from_millis);
    let screen = match raw_lock {
        "1" => ScreenLockState::Locked,
        "0" => ScreenLockState::Unlocked,
        _ => ScreenLockState::Unknown,
    };
    Some((idle, screen))
}

#[cfg(any(target_os = "macos", test))]
/// Extracts the `"HIDIdleTime"` integer value (in nanoseconds) from `ioreg -c IOHIDSystem` text output.
///
/// # Arguments
/// * `output` - Standard output captured from `/usr/sbin/ioreg -c IOHIDSystem -d 4`.
///
/// # Returns
/// * `Some(u64)` idle time in nanoseconds if found and valid, or `None`.
pub(crate) fn parse_ioreg_hid_idle_nanos(output: &str) -> Option<u64> {
    for line in output.lines() {
        let Some(pos) = line.find("\"HIDIdleTime\"") else {
            continue;
        };
        let rest = line.get(pos + "\"HIDIdleTime\"".len()..)?;
        let eq = rest.find('=')?;
        let after_eq = rest.get(eq + 1..)?.trim_ascii();
        let digits_end = after_eq
            .find(|ch: char| !ch.is_ascii_digit())
            .unwrap_or(after_eq.len());
        if digits_end == 0 {
            continue;
        }
        if let Ok(nanos) = after_eq.get(..digits_end)?.parse::<u64>() {
            return Some(nanos);
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
/// Parses `(uint64 <milliseconds>,)` from `gdbus call ... org.gnome.Mutter.IdleMonitor.GetIdletime` output.
///
/// # Arguments
/// * `output` - Standard output captured from `gdbus`.
///
/// # Returns
/// * `Some(u64)` idle time in milliseconds when parsed cleanly, or `None`.
pub(crate) fn parse_mutter_idle_millis(output: &str) -> Option<u64> {
    let marker = "uint64 ";
    let pos = output.find(marker)?;
    let after = output.get(pos + marker.len()..)?.trim_ascii();
    let digits_end = after
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(after.len());
    if digits_end == 0 {
        return None;
    }
    after.get(..digits_end)?.parse::<u64>().ok()
}

#[cfg(any(target_os = "macos", test))]
/// Extracts the raw XML value slice immediately following `<key>...</key>` inside a flat macOS plist `<dict>` body.
///
/// # Arguments
/// * `dict_body` - Inner XML substring of a `<dict>...</dict>` element.
/// * `key_name` - Exact plist key name to locate.
///
/// # Returns
/// * `Some(&str)` trimmed XML value fragment preceding the next `<key>` tag, or `None`.
fn extract_plist_tag_value<'a>(dict_body: &'a str, key_name: &str) -> Option<&'a str> {
    let needle = format!("<key>{key_name}</key>");
    let start = dict_body.find(&needle)?;
    let after_key = dict_body.get(start + needle.len()..)?.trim_start();
    let end = after_key.find("<key>").unwrap_or(after_key.len());
    after_key.get(..end).map(str::trim)
}

#[cfg(any(target_os = "macos", test))]
/// Evaluates `IOConsoleUsers` XML from `ioreg -n Root -d 1 -a` for `target_uid` / `target_username`,
/// treating fast-user-switched off-console sessions and `CGSSessionScreenIsLocked` as [`ScreenLockState::Locked`].
///
/// # Arguments
/// * `xml` - XML plist output produced by `/usr/sbin/ioreg -n Root -d 1 -a`.
/// * `target_uid` - Optional numeric macOS UID of the daemon's owning user.
/// * `target_username` - Optional fallback username (`USER` / `LOGNAME`) when UID matching is unavailable.
///
/// # Returns
/// * [`ScreenLockState::Locked`], [`ScreenLockState::Unlocked`], or [`ScreenLockState::Unknown`] if the plist or user session cannot be matched.
pub(crate) fn parse_ioreg_screen_lock_state_for_uid(
    xml: &str,
    target_uid: Option<u32>,
    target_username: Option<&str>,
) -> ScreenLockState {
    let Some(console_pos) = xml.find("<key>IOConsoleUsers</key>") else {
        return ScreenLockState::Unknown;
    };
    let Some(after_console) = xml.get(console_pos..) else {
        return ScreenLockState::Unknown;
    };
    let Some(array_start) = after_console.find("<array>") else {
        return ScreenLockState::Unknown;
    };
    let Some(after_array) = after_console.get(array_start + "<array>".len()..) else {
        return ScreenLockState::Unknown;
    };
    let Some(array_end) = after_array.find("</array>") else {
        return ScreenLockState::Unknown;
    };
    let Some(array_body) = after_array.get(..array_end) else {
        return ScreenLockState::Unknown;
    };

    let mut dicts = Vec::new();
    let mut cursor = array_body;
    while let Some(d_start) = cursor.find("<dict>") {
        let Some(rest) = cursor.get(d_start + "<dict>".len()..) else {
            break;
        };
        let Some(d_end) = rest.find("</dict>") else {
            break;
        };
        if let Some(dict_body) = rest.get(..d_end) {
            dicts.push(dict_body);
        }
        cursor = rest.get(d_end + "</dict>".len()..).unwrap_or_default();
    }
    if dicts.is_empty() {
        return ScreenLockState::Unknown;
    }

    let matched = dicts
        .iter()
        .copied()
        .find(|dict| {
            if let Some(uid) = target_uid
                && let Some(val) = extract_plist_tag_value(dict, "kCGSSessionUserIDKey")
            {
                let expected = format!("<integer>{uid}</integer>");
                return val.starts_with(&expected);
            }
            if let Some(user) = target_username
                && !user.is_empty()
                && let Some(val) = extract_plist_tag_value(dict, "kCGSSessionUserNameKey")
            {
                let expected = format!("<string>{user}</string>");
                return val.starts_with(&expected);
            }
            false
        })
        .or_else(|| {
            if target_uid.is_none() && target_username.is_none() {
                dicts
                    .iter()
                    .copied()
                    .find(|dict| {
                        extract_plist_tag_value(dict, "kCGSSessionOnConsoleKey")
                            .is_some_and(|val| val.starts_with("<true/>"))
                    })
                    .or_else(|| dicts.first().copied())
            } else {
                None
            }
        });

    let Some(session_dict) = matched else {
        return ScreenLockState::Unknown;
    };

    let locked = extract_plist_tag_value(session_dict, "CGSSessionScreenIsLocked")
        .or_else(|| extract_plist_tag_value(session_dict, "kCGSSessionScreenIsLocked"))
        .is_some_and(|val| val.starts_with("<true/>"));
    let off_console = extract_plist_tag_value(session_dict, "kCGSSessionOnConsoleKey")
        .is_some_and(|val| val.starts_with("<false/>"));
    if locked || off_console {
        ScreenLockState::Locked
    } else {
        ScreenLockState::Unlocked
    }
}

#[cfg(test)]
pub(crate) fn parse_ioreg_screen_locked_for_uid(
    xml: &str,
    target_uid: Option<u32>,
    target_username: Option<&str>,
) -> bool {
    parse_ioreg_screen_lock_state_for_uid(xml, target_uid, target_username)
        == ScreenLockState::Locked
}

#[cfg(target_os = "macos")]
/// Resolves and caches the numeric macOS UID of the current `coyoted` process via `/usr/bin/id -u`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `Some(u32)` numeric UID cached in a process-wide `OnceLock`, or `None` if `/usr/bin/id` fails.
fn current_macos_uid() -> Option<u32> {
    static CACHED_UID: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *CACHED_UID.get_or_init(|| {
        let mut cmd = std::process::Command::new("/usr/bin/id");
        cmd.arg("-u");
        let output = crate::subprocess::run_command_with_timeout(
            &mut cmd,
            None,
            crate::subprocess::PROBE_TIMEOUT,
        )
        .ok()?;
        if !output.status.success() {
            return None;
        }
        std::str::from_utf8(&output.stdout)
            .ok()?
            .trim_ascii()
            .parse::<u32>()
            .ok()
    })
}

#[cfg(any(target_os = "windows", test))]
/// Checks Windows `tasklist.exe /FI "IMAGENAME eq LogonUI.exe"` CSV output for an active lock-screen `LogonUI.exe` process.
///
/// # Arguments
/// * `output` - Standard output captured from `tasklist.exe`.
///
/// # Returns
/// * `true` when `logonui.exe` appears in `output`; `false` otherwise.
pub(crate) fn parse_windows_tasklist_screen_locked(output: &str) -> bool {
    output.lines().any(|line| {
        line.trim_ascii()
            .to_ascii_lowercase()
            .contains("logonui.exe")
    })
}

#[cfg(any(target_os = "linux", test))]
/// Checks `loginctl` or `gdbus` ScreenSaver output for an affirmative locked boolean (`yes`, `true`, `(true,`, `boolean true`).
///
/// # Arguments
/// * `output` - Standard output captured from `loginctl` or `gdbus`.
///
/// # Returns
/// * `true` if `output` positively reports a locked session; `false` otherwise.
pub(crate) fn parse_linux_screen_locked_output(output: &str) -> bool {
    let trimmed = output.trim_ascii();
    trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.starts_with("(true,")
        || trimmed.contains("boolean true")
}

#[cfg(any(target_os = "linux", test))]
/// Parses `loginctl` or `gdbus` ScreenSaver output into a three-valued [`ScreenLockState`].
///
/// # Arguments
/// * `output` - Standard output captured from `loginctl` or `gdbus`.
///
/// # Returns
/// * [`ScreenLockState::Locked`], [`ScreenLockState::Unlocked`], or [`ScreenLockState::Unknown`] on unrecognized output.
pub(crate) fn parse_linux_screen_lock_state_output(output: &str) -> ScreenLockState {
    if parse_linux_screen_locked_output(output) {
        return ScreenLockState::Locked;
    }
    let trimmed = output.trim_ascii();
    if trimmed.eq_ignore_ascii_case("no")
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.starts_with("(false,")
        || trimmed.contains("boolean false")
    {
        ScreenLockState::Unlocked
    } else {
        ScreenLockState::Unknown
    }
}

#[cfg(target_os = "linux")]
/// Selects the first non-group/world-writable binary from `candidates` (supporting NixOS `/run/current-system/sw/bin/` symlinks into `/nix/store/`).
///
/// # Arguments
/// * `candidates` - Ordered slice of trusted absolute binary paths to inspect.
///
/// # Returns
/// * `Some(&'static str)` for the first verified system binary, or `None` if none qualify.
fn resolve_trusted_linux_idle_bin(candidates: &[&'static str]) -> Option<&'static str> {
    use std::os::unix::fs::PermissionsExt;
    candidates.iter().copied().find(|path| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| {
            if meta.is_file() && !meta.file_type().is_symlink() {
                return meta.permissions().mode() & 0o022 == 0;
            }
            if meta.file_type().is_symlink() && path.starts_with("/run/current-system/sw/bin/") {
                return std::fs::canonicalize(path).is_ok_and(|resolved| {
                    resolved.starts_with("/nix/store/")
                        && std::fs::symlink_metadata(&resolved).is_ok_and(|target| {
                            target.is_file()
                                && !target.file_type().is_symlink()
                                && target.permissions().mode() & 0o022 == 0
                        })
                });
            }
            false
        })
    })
}

impl SystemIdleProvider for OsSystemIdleProvider {
    #[cfg(target_os = "macos")]
    /// Queries macOS `IOHIDSystem` via `/usr/sbin/ioreg` for desktop-wide user-input idle duration.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Some(Duration)` since last HID input event, or `None` if `ioreg` fails or times out.
    fn system_idle_duration(&self) -> Option<Duration> {
        let mut cmd = std::process::Command::new("/usr/sbin/ioreg");
        cmd.args(["-c", "IOHIDSystem", "-d", "4"]);
        let output = crate::subprocess::run_command_with_timeout(
            &mut cmd,
            None,
            crate::subprocess::PROBE_TIMEOUT,
        )
        .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        parse_ioreg_hid_idle_nanos(text).map(Duration::from_nanos)
    }

    #[cfg(target_os = "macos")]
    /// Reports whether the current macOS user's console screen is confirmed locked.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` when [`Self::screen_lock_state`] equals [`ScreenLockState::Locked`]; `false` otherwise.
    fn is_screen_locked(&self) -> bool {
        self.screen_lock_state() == ScreenLockState::Locked
    }

    #[cfg(target_os = "macos")]
    /// Queries `/usr/sbin/ioreg -n Root -d 1 -a` for the current macOS UID's `IOConsoleUsers` lock and on-console state.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * [`ScreenLockState`] (`Unlocked`, `Locked`, or `Unknown` on `ioreg` failure).
    fn screen_lock_state(&self) -> ScreenLockState {
        let mut cmd = std::process::Command::new("/usr/sbin/ioreg");
        cmd.args(["-n", "Root", "-d", "1", "-a"]);
        let Ok(output) = crate::subprocess::run_command_with_timeout(
            &mut cmd,
            None,
            crate::subprocess::PROBE_TIMEOUT,
        ) else {
            return ScreenLockState::Unknown;
        };
        if !output.status.success() {
            return ScreenLockState::Unknown;
        }
        let Ok(xml) = std::str::from_utf8(&output.stdout) else {
            return ScreenLockState::Unknown;
        };
        let uid = current_macos_uid();
        let username = std::env::var("USER")
            .ok()
            .or_else(|| std::env::var("LOGNAME").ok());
        parse_ioreg_screen_lock_state_for_uid(xml, uid, username.as_deref())
    }

    #[cfg(target_os = "windows")]
    /// Queries Windows `user32.dll!GetLastInputInfo` via the persistent windowless PowerShell idle worker.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Some(Duration)` since the last Windows user input event, or `None` on probe failure.
    fn system_idle_duration(&self) -> Option<Duration> {
        self.query_windows_worker().and_then(|(idle, _)| idle)
    }

    #[cfg(target_os = "windows")]
    /// Reports whether the Windows session screen is confirmed locked.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` when [`Self::screen_lock_state`] equals [`ScreenLockState::Locked`]; `false` otherwise.
    fn is_screen_locked(&self) -> bool {
        self.screen_lock_state() == ScreenLockState::Locked
    }

    #[cfg(target_os = "windows")]
    /// Queries the persistent windowless PowerShell worker for `LogonUI` lock-screen state, falling
    /// back to `System32\tasklist.exe` only if the PowerShell worker is unavailable.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * [`ScreenLockState::Locked`] if `LogonUI.exe` is active, [`ScreenLockState::Unlocked`] if absent, or [`ScreenLockState::Unknown`] on probe failure.
    fn screen_lock_state(&self) -> ScreenLockState {
        if let Some((_, state)) = self.query_windows_worker()
            && state != ScreenLockState::Unknown
        {
            return state;
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let tasklist = system_root.join(r"System32\tasklist.exe");
        if !tasklist.is_file() {
            return ScreenLockState::Unknown;
        }
        let mut cmd = std::process::Command::new(tasklist);
        cmd.creation_flags(CREATE_NO_WINDOW).args([
            "/FI",
            "IMAGENAME eq LogonUI.exe",
            "/FO",
            "CSV",
            "/NH",
        ]);
        let Ok(output) = crate::subprocess::run_command_with_timeout(
            &mut cmd,
            None,
            crate::subprocess::PROBE_TIMEOUT,
        ) else {
            return ScreenLockState::Unknown;
        };
        if !output.status.success() {
            return ScreenLockState::Unknown;
        }
        match std::str::from_utf8(&output.stdout) {
            Ok(text) if parse_windows_tasklist_screen_locked(text) => ScreenLockState::Locked,
            Ok(_) => ScreenLockState::Unlocked,
            Err(_) => ScreenLockState::Unknown,
        }
    }

    #[cfg(target_os = "windows")]
    /// Terminates and reaps the persistent windowless PowerShell idle worker immediately whenever
    /// the vault locks so zero `powershell.exe` memory footprint remains while locked.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after dropping any active `WindowsIdleWorker` and clearing cached samples.
    fn on_session_locked(&self) {
        let mut guard = match self.windows_worker.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.worker = None;
        guard.recent_sample = None;
    }

    #[cfg(target_os = "linux")]
    /// Queries Linux X11 `xprintidle` or Wayland/GNOME `org.gnome.Mutter.IdleMonitor.GetIdletime` via trusted system binaries.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Some(Duration)` desktop idle duration if an X11 or Mutter D-Bus idle monitor responds, or `None`.
    fn system_idle_duration(&self) -> Option<Duration> {
        if std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            && let Some(xprintidle) = resolve_trusted_linux_idle_bin(&[
                "/usr/bin/xprintidle",
                "/bin/xprintidle",
                "/run/current-system/sw/bin/xprintidle",
            ])
        {
            let mut cmd = std::process::Command::new(xprintidle);
            if let Ok(output) = crate::subprocess::run_command_with_timeout(
                &mut cmd,
                None,
                crate::subprocess::PROBE_TIMEOUT,
            ) && output.status.success()
                && let Ok(text) = std::str::from_utf8(&output.stdout)
                && let Ok(ms) = text.trim_ascii().parse::<u64>()
            {
                return Some(Duration::from_millis(ms));
            }
        }

        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
            && let Some(gdbus) = resolve_trusted_linux_idle_bin(&[
                "/usr/bin/gdbus",
                "/bin/gdbus",
                "/run/current-system/sw/bin/gdbus",
            ])
        {
            let mut cmd = std::process::Command::new(gdbus);
            cmd.args([
                "call",
                "--session",
                "--dest",
                "org.gnome.Mutter.IdleMonitor",
                "--object-path",
                "/org/gnome/Mutter/IdleMonitor/Core",
                "--method",
                "org.gnome.Mutter.IdleMonitor.GetIdletime",
            ]);
            if let Ok(output) = crate::subprocess::run_command_with_timeout(
                &mut cmd,
                None,
                crate::subprocess::PROBE_TIMEOUT,
            ) && output.status.success()
                && let Ok(text) = std::str::from_utf8(&output.stdout)
                && let Some(ms) = parse_mutter_idle_millis(text)
            {
                return Some(Duration::from_millis(ms));
            }
        }

        None
    }

    #[cfg(target_os = "linux")]
    /// Reports whether the Linux graphical session screen is confirmed locked.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` when [`Self::screen_lock_state`] equals [`ScreenLockState::Locked`]; `false` otherwise.
    fn is_screen_locked(&self) -> bool {
        self.screen_lock_state() == ScreenLockState::Locked
    }

    #[cfg(target_os = "linux")]
    /// Queries `loginctl show-session ... LockedHint` and `org.freedesktop.ScreenSaver` / `org.gnome.ScreenSaver` via trusted binaries.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * [`ScreenLockState`] (`Locked`, `Unlocked`, or `Unknown` when no session manager responds).
    fn screen_lock_state(&self) -> ScreenLockState {
        if let Some(session_id) = std::env::var("XDG_SESSION_ID")
            .ok()
            .filter(|val| !val.trim().is_empty() && val.bytes().all(|b| b.is_ascii_alphanumeric()))
            && let Some(loginctl) = resolve_trusted_linux_idle_bin(&[
                "/usr/bin/loginctl",
                "/bin/loginctl",
                "/run/current-system/sw/bin/loginctl",
            ])
        {
            let mut cmd = std::process::Command::new(loginctl);
            cmd.args(["show-session", &session_id, "-p", "LockedHint", "--value"]);
            if let Ok(output) = crate::subprocess::run_command_with_timeout(
                &mut cmd,
                None,
                crate::subprocess::PROBE_TIMEOUT,
            ) && output.status.success()
                && let Ok(text) = std::str::from_utf8(&output.stdout)
            {
                let parsed = parse_linux_screen_lock_state_output(text);
                if parsed != ScreenLockState::Unknown {
                    return parsed;
                }
            }
        }

        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
            && let Some(gdbus) = resolve_trusted_linux_idle_bin(&[
                "/usr/bin/gdbus",
                "/bin/gdbus",
                "/run/current-system/sw/bin/gdbus",
            ])
        {
            for (dest, path, method) in [
                (
                    "org.freedesktop.ScreenSaver",
                    "/org/freedesktop/ScreenSaver",
                    "org.freedesktop.ScreenSaver.GetActive",
                ),
                (
                    "org.gnome.ScreenSaver",
                    "/org/gnome/ScreenSaver",
                    "org.gnome.ScreenSaver.GetActive",
                ),
            ] {
                let mut cmd = std::process::Command::new(gdbus);
                cmd.args([
                    "call",
                    "--session",
                    "--dest",
                    dest,
                    "--object-path",
                    path,
                    "--method",
                    method,
                ]);
                if let Ok(output) = crate::subprocess::run_command_with_timeout(
                    &mut cmd,
                    None,
                    crate::subprocess::PROBE_TIMEOUT,
                ) && output.status.success()
                    && let Ok(text) = std::str::from_utf8(&output.stdout)
                {
                    let parsed = parse_linux_screen_lock_state_output(text);
                    if parsed != ScreenLockState::Unknown {
                        return parsed;
                    }
                }
            }
        }
        ScreenLockState::Unknown
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    /// Fallback idle probe on unsupported target operating systems.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Always `None`.
    fn system_idle_duration(&self) -> Option<Duration> {
        None
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    /// Fallback screen-lock probe on unsupported target operating systems.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Always [`ScreenLockState::Unknown`].
    fn screen_lock_state(&self) -> ScreenLockState {
        ScreenLockState::Unknown
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SoftMaterial {
    master_password: SensitiveString,
    keyfile_key: Option<[u8; 32]>,
    fido2_pin: Option<SensitiveString>,
}

struct SoftCapsule {
    seal_key: LockedKey,
    sealed_material: DerivedAeadEnvelope,
    yubikey_serial: Option<u32>,
    requires_yubikey: bool,
    slot_id: Uuid,
    active_keyfile_paths: Vec<PathBuf>,
}

/// Maximum tolerated backward wall-clock skew (`60` seconds) before treating a clock jump as a suspicious sleep/tamper event.
const MAX_CLOCK_BACKWARD_SKEW: Duration = Duration::from_secs(60);

/// Paired monotonic and wall-clock timestamps tracking unlock, activity, and sleep-jump polling boundaries.
#[derive(Clone, Copy)]
struct SessionStamp {
    mono: Instant,
    wall: SystemTime,
}

impl SessionStamp {
    /// Captures a fresh monotonic + wall-clock stamp after slow KDF or disk I/O completes, while
    /// preserving monotonic ordering if a caller passes a synthetic future `floor` in tests.
    ///
    /// # Arguments
    /// * `floor` - Minimum monotonic [`Instant`] floor preserved for synthetic clock tests.
    ///
    /// # Returns
    /// * [`SessionStamp`] pairing `Instant::now().max(floor)` with `SystemTime::now()`.
    fn capture_fresh(floor: Instant) -> Self {
        Self {
            mono: Instant::now().max(floor),
            wall: SystemTime::now(),
        }
    }
}

/// Lock-free-of-`Session` condition-variable notifier waking long-polling `WatchVaultActivity`
/// clients whenever a monitored secret read occurs or the session transitions between unlocked and
/// locked states.
/// Callback invoked outside `Session`'s mutex whenever the session transitions out of `Unlocked`.
type LockCallback = Arc<dyn Fn() + Send + Sync>;

/// Lock-free / dedicated-mutex activity notifier shared with long-polling `WatchVaultActivity` IPC clients.
#[derive(Default)]
pub struct VaultActivityNotifier {
    state: Mutex<ActivityState>,
    cv: Condvar,
    on_lock_hook: Mutex<Option<LockCallback>>,
}

#[derive(Clone, Copy, Debug, Default)]
struct ActivityState {
    unlocked: bool,
    seq: u64,
    vault_generation: u64,
    locked_by_harvest_guard: bool,
    recent_secret_targets_in_window: u8,
    shutdown: bool,
}

impl ActivityState {
    /// Projects internal [`ActivityState`] into an IPC [`ActivitySnapshotView`], zeroing `recent_secret_targets_in_window` when locked.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Non-secret [`ActivitySnapshotView`].
    fn snapshot(self) -> ActivitySnapshotView {
        ActivitySnapshotView {
            unlocked: self.unlocked,
            seq: self.seq,
            vault_generation: self.vault_generation,
            locked_by_harvest_guard: self.locked_by_harvest_guard,
            recent_secret_targets_in_window: if self.unlocked {
                self.recent_secret_targets_in_window
            } else {
                0
            },
        }
    }
}

impl VaultActivityNotifier {
    /// Creates an idle, locked [`VaultActivityNotifier`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Fresh [`VaultActivityNotifier`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Reports whether the active session is currently in `State::Unlocked` and not shutting down.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` when unlocked and live; `false` when `ColdLocked`, `SoftLocked`, or shutting down.
    pub fn is_unlocked(&self) -> bool {
        self.state
            .lock()
            .map(|guard| guard.unlocked && !guard.shutdown)
            .unwrap_or(false)
    }

    /// Parks the calling worker thread on [`VaultActivityNotifier`]'s condition variable while the
    /// vault is locked, waking immediately when [`Self::on_unlock`] or [`Self::on_shutdown`] fires
    /// or when `max_wait` elapses.
    ///
    /// # Arguments
    /// * `max_wait` - Maximum duration to block before returning while still locked.
    ///
    /// # Returns
    /// * `true` if daemon shutdown has been signaled; `false` if unlocked or `max_wait` elapsed.
    pub fn wait_until_unlocked_or_shutdown(&self, max_wait: Duration) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return true;
        };
        if guard.shutdown {
            return true;
        }
        if guard.unlocked || max_wait.is_zero() {
            return false;
        }
        let deadline = Instant::now() + max_wait;
        while !guard.unlocked && !guard.shutdown {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let Ok((next_guard, wait_res)) = self.cv.wait_timeout(guard, remaining) else {
                return true;
            };
            guard = next_guard;
            if wait_res.timed_out() {
                break;
            }
        }
        guard.shutdown
    }

    /// Reads the current [`ActivitySnapshotView`] without blocking or waiting on `Session`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Current [`ActivitySnapshotView`] (or default if poisoned).
    pub fn snapshot(&self) -> ActivitySnapshotView {
        self.state
            .lock()
            .map(|guard| guard.snapshot())
            .unwrap_or_default()
    }

    /// Transitions the notifier to `unlocked = true, seq = 0, locked_by_harvest_guard = false` and wakes all watchers.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after waking waiting `WatchVaultActivity` callers.
    pub fn on_unlock(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.unlocked = true;
            guard.seq = 0;
            guard.locked_by_harvest_guard = false;
            guard.recent_secret_targets_in_window = 0;
            self.cv.notify_all();
        }
    }

    /// Increments `seq`, records `recent_targets` in the active burst window, and wakes all watchers while unlocked.
    ///
    /// # Arguments
    /// * `recent_targets` - Current count (`0..=9`) of distinct secret-bearing targets in the sliding window.
    ///
    /// # Returns
    /// * `()` after advancing `seq` and notifying listeners.
    pub fn on_secret_access(&self, recent_targets: u8) {
        if let Ok(mut guard) = self.state.lock()
            && guard.unlocked
        {
            guard.seq = guard.seq.saturating_add(1);
            guard.recent_secret_targets_in_window = recent_targets;
            self.cv.notify_all();
        }
    }

    /// Records the latest monotonic `vault_generation` and wakes any `WatchVaultActivity` callers
    /// subscribed via `since_vault_generation` without incrementing the secret-read `seq` counter.
    ///
    /// # Arguments
    /// * `vault_generation` - Updated monotonic daemon `vault_generation` counter.
    ///
    /// # Returns
    /// * `()` after updating `vault_generation` and broadcasting to condition-variable waiters.
    pub fn notify_mutation(&self, vault_generation: u64) {
        if let Ok(mut guard) = self.state.lock() {
            if vault_generation > guard.vault_generation {
                guard.vault_generation = vault_generation;
            }
            self.cv.notify_all();
        }
    }

    /// Refreshes `recent_secret_targets_in_window` after sliding-window pruning without incrementing `seq`.
    ///
    /// # Arguments
    /// * `recent_targets` - Pruned count of distinct secret targets still active in the window.
    ///
    /// # Returns
    /// * `()` after updating the cached counter in place.
    pub fn sync_recent_targets(&self, recent_targets: u8) {
        if let Ok(mut guard) = self.state.lock()
            && guard.unlocked
        {
            guard.recent_secret_targets_in_window = recent_targets;
        }
    }

    /// Registers a callback invoked automatically whenever [`Self::on_lock`] or [`Self::on_shutdown`] fires.
    ///
    /// # Arguments
    /// * `hook` - Thread-safe closure (such as `BreachAuditCoordinator::request_cancel`) invoked on lock.
    ///
    /// # Returns
    /// * `()` after storing `hook`.
    pub fn set_on_lock_hook(&self, hook: LockCallback) {
        if let Ok(mut slot) = self.on_lock_hook.lock() {
            *slot = Some(hook);
        }
    }

    /// Marks the vault locked (`seq = 0`), records whether the Anti-Harvesting Velocity Guard caused the lock, and wakes watchers on state change.
    ///
    /// # Arguments
    /// * `by_harvest_guard` - `true` when cold-locked by the `10`-in-`10s` velocity guard.
    ///
    /// # Returns
    /// * `()` after updating lock state, waking any parked watchers, and firing `on_lock_hook`.
    pub fn on_lock(&self, by_harvest_guard: bool) {
        let mut should_fire_hook = false;
        if let Ok(mut guard) = self.state.lock() {
            let changed = guard.unlocked
                || guard.seq != 0
                || guard.locked_by_harvest_guard != by_harvest_guard
                || guard.recent_secret_targets_in_window != 0;
            guard.unlocked = false;
            guard.seq = 0;
            guard.locked_by_harvest_guard = by_harvest_guard;
            guard.recent_secret_targets_in_window = 0;
            if changed {
                should_fire_hook = true;
                self.cv.notify_all();
            }
        }
        if should_fire_hook
            && let Some(hook) = self.on_lock_hook.lock().ok().and_then(|g| g.clone())
        {
            hook();
        }
    }

    /// Sets `shutdown = true`, resets unlocked counters, and wakes all blocked `WatchVaultActivity` threads immediately.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after broadcasting shutdown to all waiting threads and firing `on_lock_hook`.
    pub fn on_shutdown(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.shutdown = true;
            guard.unlocked = false;
            guard.seq = 0;
            guard.recent_secret_targets_in_window = 0;
            self.cv.notify_all();
        }
        if let Some(hook) = self.on_lock_hook.lock().ok().and_then(|g| g.clone()) {
            hook();
        }
    }

    /// Parks the calling thread (without holding `Session`'s mutex) until `unlocked != known_unlocked`,
    /// `seq != since_seq`, `vault_generation != since_vault_generation` (when subscribed),
    /// `locked_by_harvest_guard` triggers, shutdown begins, or `timeout` elapses.
    ///
    /// # Arguments
    /// * `since_seq` - Last secret-read sequence number observed by the polling client.
    /// * `since_vault_generation` - Optional last `vault_generation` observed by a mutation-watching client.
    /// * `known_unlocked` - Last `unlocked` boolean observed by the polling client.
    /// * `timeout` - Maximum duration to block before returning the current snapshot.
    ///
    /// # Returns
    /// * Latest [`ActivitySnapshotView`] upon wake-up or timeout expiry.
    pub fn wait_for_change(
        &self,
        since_seq: u64,
        since_vault_generation: Option<u64>,
        known_unlocked: bool,
        timeout: Duration,
    ) -> ActivitySnapshotView {
        let Ok(mut guard) = self.state.lock() else {
            return ActivitySnapshotView::default();
        };
        let has_change = |st: &ActivityState| -> bool {
            st.shutdown
                || st.unlocked != known_unlocked
                || st.seq != since_seq
                || since_vault_generation.is_some_and(|known_gen| st.vault_generation != known_gen)
                || (!known_unlocked && st.locked_by_harvest_guard && since_seq != 0)
        };
        if has_change(&guard) || timeout.is_zero() {
            return guard.snapshot();
        }
        let deadline = Instant::now() + timeout;
        while !has_change(&guard) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let Ok((next_guard, wait_res)) = self.cv.wait_timeout(guard, remaining) else {
                return ActivitySnapshotView::default();
            };
            guard = next_guard;
            if wait_res.timed_out() {
                break;
            }
        }
        guard.snapshot()
    }
}

/// Sliding-window velocity threshold guarding unlocked sessions against automated bulk secret
/// harvesting (`10` distinct secret targets within `10s` by default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AntiHarvestPolicy {
    /// Rolling burst window for secret-bearing reads (`GetItem { reveal: true }`,
    /// `CopyItemSecret`, `RevealItemSecret`, `GenerateTotp`, `GetPasswordHistory`,
    /// `GetFileBytes`, `SaveFileToPath`).
    pub secret_burst_window: Duration,
    /// Distinct logical secret targets accessed inside `secret_burst_window` that trigger an
    /// immediate pre-decryption cold lock (`0` disables; default `10`).
    pub secret_burst_distinct_items: usize,
}

impl Default for AntiHarvestPolicy {
    /// Returns the production default Anti-Harvesting Velocity Guard policy (`10` distinct secret targets within `10` seconds).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Default [`AntiHarvestPolicy`].
    fn default() -> Self {
        Self {
            secret_burst_window: Duration::from_secs(10),
            secret_burst_distinct_items: 10,
        }
    }
}

/// Error returned when a monitored item/file read either fails in `Vault`, trips the anti-harvest
/// guard, or encounters a `require_step_up` item without an active `60s` authorization lease.
pub enum MonitoredAccessError {
    Vault(VaultError),
    HarvestLocked,
    StepUpRequired(&'static str),
}

impl From<VaultError> for MonitoredAccessError {
    /// Wraps a [`VaultError`] inside [`MonitoredAccessError::Vault`].
    ///
    /// # Arguments
    /// * `error` - Underlying [`VaultError`] from `Vault::get_item` or `Vault::get_file`.
    ///
    /// # Returns
    /// * [`MonitoredAccessError::Vault`] variant.
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SecretTargetKind {
    Item,
    File,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct HarvestKey {
    kind: SecretTargetKind,
    id: Uuid,
}

struct HarvestAccessEvent {
    at: Instant,
    at_unix: i64,
    record_id: Uuid,
    title: String,
    item_type: Option<ItemType>,
    is_file: bool,
    access_kind: SecretAccessKind,
}

impl Drop for HarvestAccessEvent {
    /// Zeroizes the recorded item or file title when the sliding-window event expires or the session locks.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after zeroizing `self.title`.
    fn drop(&mut self) {
        self.title.zeroize();
    }
}

#[derive(Default)]
struct HarvestMonitor {
    secret_events: BTreeMap<HarvestKey, HarvestAccessEvent>,
}

impl HarvestMonitor {
    /// Evicts secret-access events older than `window` relative to monotonic instant `now`.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `window` - Sliding burst-detection window duration.
    ///
    /// # Returns
    /// * `()` after dropping and zeroizing expired entries.
    fn prune_expired(&mut self, now: Instant, window: Duration) {
        self.secret_events
            .retain(|_, ev| now.saturating_duration_since(ev.at) <= window);
    }

    /// Prunes expired entries and returns the count (`u8`) of distinct secret targets active in `window`.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `window` - Sliding burst-detection window duration.
    ///
    /// # Returns
    /// * Saturating `u8` count of distinct secret targets accessed within `window`.
    fn active_count(&mut self, now: Instant, window: Duration) -> u8 {
        self.prune_expired(now, window);
        u8::try_from(self.secret_events.len()).unwrap_or(u8::MAX)
    }

    /// Evaluates whether accessing `target` would reach `policy.secret_burst_distinct_items`
    /// inside `policy.secret_burst_window`. Runs **before** decrypting target #10 so target #10's
    /// ciphertext is never opened when the threshold trips.
    ///
    /// # Arguments
    /// * `policy` - Active [`AntiHarvestPolicy`] defining burst window and distinct-target ceiling.
    /// * `now` - Current monotonic [`Instant`].
    /// * `now_unix` - Current Unix timestamp recorded on any generated [`HarvestIncident`].
    /// * `target` - Logical [`HarvestKey`] (`Item` or standalone `File` UUID).
    /// * `blocked_record_id` - Exact item or attachment UUID whose decryption is being gated.
    /// * `blocked_title` - Optional pre-known filename when blocking a file read (`None` for un-decrypted items).
    ///
    /// # Returns
    /// * `Ok(())` when the read is permitted, or `Err(HarvestIncident)` summarizing prior exposed targets when the threshold trips.
    fn check_before_decrypt(
        &mut self,
        policy: AntiHarvestPolicy,
        now: Instant,
        now_unix: i64,
        target: HarvestKey,
        blocked_record_id: Uuid,
        blocked_title: Option<String>,
    ) -> Result<(), HarvestIncident> {
        self.prune_expired(now, policy.secret_burst_window);
        if policy.secret_burst_distinct_items > 0 && !self.secret_events.contains_key(&target) {
            let prospective_distinct = self.secret_events.len().saturating_add(1);
            if prospective_distinct >= policy.secret_burst_distinct_items {
                let exposed = self.collect_exposed();
                return Err(build_harvest_incident(
                    now_unix,
                    HarvestTriggerReason::SecretBurst,
                    policy.secret_burst_window,
                    exposed,
                    blocked_record_id,
                    blocked_title,
                ));
            }
        }
        Ok(())
    }

    /// Records a completed secret-bearing decryption against `target` inside the sliding window,
    /// evicting the oldest event if [`MAX_HARVEST_QUEUE_EVENTS`] is reached.
    ///
    /// # Arguments
    /// * `policy` - Active [`AntiHarvestPolicy`] supplying `secret_burst_window`.
    /// * `now` - Monotonic [`Instant`] of the access.
    /// * `now_unix` - Wall-clock Unix timestamp of the access.
    /// * `target` - Logical [`HarvestKey`] coalescing repeated reads and parent-linked attachments.
    /// * `record_id` - Concrete item or file [`Uuid`] accessed.
    /// * `title` - Item title or filename recorded for potential incident forensics.
    /// * `item_type` - Optional [`ItemType`] (`None` for files).
    /// * `is_file` - `true` when `record_id` refers to an encrypted file/attachment.
    /// * `access_kind` - [`SecretAccessKind`] describing the IPC operation (`ItemReveal`, `SecretCopy`, `Totp`, etc.).
    ///
    /// # Returns
    /// * `()` after updating `self.secret_events`.
    #[allow(clippy::too_many_arguments)]
    fn record_decrypted(
        &mut self,
        policy: AntiHarvestPolicy,
        now: Instant,
        now_unix: i64,
        target: HarvestKey,
        record_id: Uuid,
        title: String,
        item_type: Option<ItemType>,
        is_file: bool,
        access_kind: SecretAccessKind,
    ) {
        self.prune_expired(now, policy.secret_burst_window);
        if !self.secret_events.contains_key(&target)
            && self.secret_events.len() >= MAX_HARVEST_QUEUE_EVENTS
            && let Some(oldest_key) = self
                .secret_events
                .iter()
                .min_by_key(|(_, ev)| ev.at)
                .map(|(k, _)| *k)
        {
            self.secret_events.remove(&oldest_key);
        }
        self.secret_events.insert(
            target,
            HarvestAccessEvent {
                at: now,
                at_unix: now_unix,
                record_id,
                title,
                item_type,
                is_file,
                access_kind,
            },
        );
    }

    /// Collects all distinct items/files currently in `secret_events` ordered chronologically for [`HarvestIncident`] forensics.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Chronologically ordered `Vec<CompromisedItemRef>` listing every exposed target prior to cold-lock.
    fn collect_exposed(&self) -> Vec<CompromisedItemRef> {
        let mut events: Vec<&HarvestAccessEvent> = self.secret_events.values().collect();
        events.sort_by_key(|ev| (ev.at, ev.record_id));
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for ev in events {
            if seen.insert(ev.record_id) {
                out.push(CompromisedItemRef {
                    id: ev.record_id,
                    title: ev.title.clone(),
                    item_type: ev.item_type,
                    is_file: ev.is_file,
                    access_kind: ev.access_kind,
                    accessed_at_unix: ev.at_unix,
                    rotated_since_incident: false,
                });
            }
        }
        out
    }
}

/// Constructs a CSPRNG-UUID [`HarvestIncident`] capturing the prior exposed targets and the blocked target that tripped the guard.
///
/// # Arguments
/// * `detected_at_unix` - Unix timestamp when the velocity threshold tripped.
/// * `reason` - [`HarvestTriggerReason`] (`SecretBurst`).
/// * `window` - Active burst window duration converted into `window_seconds`.
/// * `exposed_items` - Items/files decrypted during the window prior to blocking target #10.
/// * `blocked_id` - UUID of the target blocked pre-decryption.
/// * `blocked_title` - Optional filename when `blocked_id` is a file (`None` for items).
///
/// # Returns
/// * Unacknowledged [`HarvestIncident`] ready to persist into `SlotsManifest`.
fn build_harvest_incident(
    detected_at_unix: i64,
    reason: HarvestTriggerReason,
    window: Duration,
    exposed_items: Vec<CompromisedItemRef>,
    blocked_id: Uuid,
    blocked_title: Option<String>,
) -> HarvestIncident {
    let mut random_bytes = [0u8; 16];
    let incident_id = if getrandom::fill(&mut random_bytes).is_ok() {
        uuid::Builder::from_random_bytes(random_bytes).into_uuid()
    } else {
        Uuid::new_v4()
    };
    let window_seconds = u32::try_from(window.as_secs().max(1)).unwrap_or(u32::MAX);
    HarvestIncident {
        incident_id,
        detected_at_unix,
        reason,
        window_seconds,
        exposed_items,
        blocked_target_id: blocked_id,
        blocked_target_title: blocked_title,
        acknowledged_at_unix: None,
    }
}

enum State {
    ColdLocked,
    SoftLocked {
        profile: VaultProfileEntry,
        origin_unlock_epoch: u64,
        slot_id: Uuid,
        requires_yubikey: bool,
        yubikey_serial: Option<u32>,
        seal_key: LockedKey,
        sealed_material: DerivedAeadEnvelope,
        active_keyfile_paths: Vec<PathBuf>,
        unlocked_at: SessionStamp,
        hard_max_lifetime: Duration,
        master_password_due_at_unix: i64,
        failed_biometric_attempts: u8,
    },
    Unlocked {
        vault: Box<Vault>,
        profile: VaultProfileEntry,
        unlock_epoch: u64,
        active_keyfile_paths: Vec<PathBuf>,
        unlocked_at: SessionStamp,
        screen_grace_floor: Instant,
        last_activity: SessionStamp,
        last_poll: SessionStamp,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        master_password_due_at_unix: i64,
        soft_capsule: Option<Box<SoftCapsule>>,
        harvest_monitor: HarvestMonitor,
        lookout_step_up_verified: bool,
        item_step_up_leases: BTreeMap<Uuid, Instant>,
        summary_index: Option<Box<crate::summary_index::VaultSummaryIndex>>,
        breach_projection: Option<Box<CachedBreachProjection>>,
        last_observed_sqlite_data_version: i64,
    },
}

/// Unlocked-only, zeroize-on-drop projection cache avoiding `100,000`-row `vault_items`
/// re-decryption across repeated `GetBreachAuditStatus` polls when item and breach state match.
pub(crate) struct CachedBreachProjection {
    pub items_mutation_epoch: u64,
    pub breach_cache_mutation_epoch: u64,
    pub sqlite_data_version: i64,
    pub last_breach_audit_at_unix: Option<i64>,
    pub compromised_passwords: usize,
    pub breached_sites: usize,
    pub breached_accounts: usize,
    pub findings: Vec<crate::protocol::ItemBreachFindingView>,
}

impl Drop for CachedBreachProjection {
    /// Zeroizes cached breach counts, timestamps, and catalog names when the session locks or refreshes.
    ///
    /// # Arguments
    /// * `self` - Mutable [`CachedBreachProjection`] being dropped.
    ///
    /// # Returns
    /// * `()` after scrubbing all cached finding fields.
    fn drop(&mut self) {
        self.items_mutation_epoch = 0;
        self.breach_cache_mutation_epoch = 0;
        self.sqlite_data_version = 0;
        self.last_breach_audit_at_unix = None;
        self.compromised_passwords.zeroize();
        self.breached_sites.zeroize();
        self.breached_accounts.zeroize();
        for finding in &mut self.findings {
            finding.pwned_password_count.zeroize();
            finding.checked_at_unix.zeroize();
            for name in &mut finding.site_breach_names {
                name.zeroize();
            }
            finding.site_breach_names.clear();
            for name in &mut finding.account_breach_names {
                name.zeroize();
            }
            finding.account_breach_names.clear();
        }
        self.findings.clear();
    }
}

/// Callback invoked immediately before `Session` overwrites or clears a resident `Unlocked` or
/// `SoftLocked` state so concurrent Emergency Distress wipes never lose displaced keyfile paths or profile IDs.
pub(crate) type DisplacedResidentHook = Arc<dyn Fn(Uuid, &[PathBuf]) + Send + Sync>;

/// Thread-guarded daemon session state machine.
pub struct Session {
    state: State,
    unlock_epoch_counter: u64,
    displaced_resident_hook: Option<DisplacedResidentHook>,
    biometric: Arc<dyn BiometricProvider>,
    state_dir: PathBuf,
    idle_timeout: Duration,
    hard_max_lifetime: Duration,
    lock_on_screen_lock: bool,
    allow_soft_biometric: bool,
    anti_harvest_policy: AntiHarvestPolicy,
    last_lock_reason: Option<(Option<Uuid>, LockReasonView)>,
    biometric_locked_profiles: BTreeSet<Uuid>,
    pending_forced_password_profiles: BTreeSet<Uuid>,
    biometric_cold_failures: BTreeMap<Uuid, u8>,
    hardware_factory: Arc<dyn HardwareProviderFactory>,
    keychain: Arc<dyn KeychainProvider>,
    idle_provider: Arc<dyn SystemIdleProvider>,
    idle_probe_cache: Option<Arc<IdleProbeCache>>,
    screen_lock_probe_grace: Duration,
    activity_notifier: Arc<VaultActivityNotifier>,
}

impl Session {
    /// Creates a `ColdLocked` [`Session`] using [`SystemHardwareProviderFactory`] and [`SimulatedKeychainProvider`].
    ///
    /// # Arguments
    /// * `state_dir` - Private daemon state directory containing biometric split-secret files and fallback keys.
    /// * `biometric` - OS biometric presence and split-secret provider.
    /// * `idle_timeout` - Initial inactivity auto-lock timeout (`Duration::ZERO` disables idle lock).
    /// * `hard_max_lifetime` - Optional fixed wall-clock session ceiling (`Duration::ZERO` disables fixed cutoff).
    /// * `allow_soft_biometric` - Whether idle/soft lock may seal a `SoftCapsule` when biometric unlock is enrolled.
    ///
    /// # Returns
    /// * Initialized `ColdLocked` [`Session`].
    pub fn new(
        state_dir: PathBuf,
        biometric: Arc<dyn BiometricProvider>,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        allow_soft_biometric: bool,
    ) -> Self {
        Self::with_hardware_factory(
            state_dir,
            biometric,
            idle_timeout,
            hard_max_lifetime,
            allow_soft_biometric,
            Arc::new(SystemHardwareProviderFactory),
        )
    }

    /// Creates a `ColdLocked` [`Session`] with a custom [`HardwareProviderFactory`] and [`SimulatedKeychainProvider`].
    ///
    /// # Arguments
    /// * `state_dir` - Private daemon state directory.
    /// * `biometric` - OS biometric provider.
    /// * `idle_timeout` - Inactivity auto-lock duration.
    /// * `hard_max_lifetime` - Optional fixed wall-clock session ceiling.
    /// * `allow_soft_biometric` - Whether page-locked `SoftCapsule` sealing is permitted.
    /// * `hardware_factory` - Factory creating YubiKey OTP/FIDO2 hardware challenge providers.
    ///
    /// # Returns
    /// * Initialized `ColdLocked` [`Session`].
    pub fn with_hardware_factory(
        state_dir: PathBuf,
        biometric: Arc<dyn BiometricProvider>,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        allow_soft_biometric: bool,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
    ) -> Self {
        Self::with_all_providers(
            state_dir,
            biometric,
            idle_timeout,
            hard_max_lifetime,
            allow_soft_biometric,
            hardware_factory,
            Arc::new(SimulatedKeychainProvider::new()),
        )
    }

    /// Creates a `ColdLocked` [`Session`] wired with explicit biometric, hardware-key, and OS keychain providers.
    ///
    /// # Arguments
    /// * `state_dir` - Private daemon state directory.
    /// * `biometric` - OS biometric provider.
    /// * `idle_timeout` - Inactivity auto-lock duration.
    /// * `hard_max_lifetime` - Optional fixed wall-clock session ceiling.
    /// * `allow_soft_biometric` - Whether page-locked `SoftCapsule` sealing is permitted.
    /// * `hardware_factory` - YubiKey hardware provider factory.
    /// * `keychain` - OS Keychain / DPAPI / Secret Service provider.
    ///
    /// # Returns
    /// * Initialized `ColdLocked` [`Session`].
    #[allow(clippy::too_many_arguments)]
    pub fn with_all_providers(
        state_dir: PathBuf,
        biometric: Arc<dyn BiometricProvider>,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        allow_soft_biometric: bool,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
        keychain: Arc<dyn KeychainProvider>,
    ) -> Self {
        Self {
            state: State::ColdLocked,
            unlock_epoch_counter: 0,
            displaced_resident_hook: None,
            biometric,
            state_dir,
            idle_timeout,
            hard_max_lifetime,
            lock_on_screen_lock: true,
            allow_soft_biometric,
            anti_harvest_policy: AntiHarvestPolicy::default(),
            last_lock_reason: None,
            biometric_locked_profiles: BTreeSet::new(),
            pending_forced_password_profiles: BTreeSet::new(),
            biometric_cold_failures: BTreeMap::new(),
            hardware_factory,
            keychain,
            idle_provider: Arc::new(SimulatedIdleProvider::new()),
            idle_probe_cache: None,
            screen_lock_probe_grace: DEFAULT_SCREEN_LOCK_PROBE_GRACE,
            activity_notifier: Arc::new(VaultActivityNotifier::new()),
        }
    }

    /// Installs a shared [`IdleProbeCache`] updated by a background worker thread outside
    /// `Session`'s mutex so `enforce_timeouts` never blocks on OS helpers.
    ///
    /// # Arguments
    /// * `cache` - Shared [`IdleProbeCache`] populated by `coyoted-idle-probe`.
    /// * `grace` - Fail-closed grace duration before an unhealthy or stale screen-lock probe locks the vault.
    ///
    /// # Returns
    /// * `()` after storing `cache` and `grace`.
    pub fn set_idle_probe_cache(&mut self, cache: Arc<IdleProbeCache>, grace: Duration) {
        self.idle_probe_cache = Some(cache);
        self.screen_lock_probe_grace = grace;
    }

    /// Configures the fail-closed grace duration for `Unknown` or stale screen-lock probes.
    ///
    /// # Arguments
    /// * `grace` - Maximum tolerated elapsed duration without a confirmed `Unlocked` screen sample.
    ///
    /// # Returns
    /// * `()` after updating `self.screen_lock_probe_grace`.
    pub fn set_screen_lock_probe_grace(&mut self, grace: Duration) {
        self.screen_lock_probe_grace = grace;
    }

    /// Installs a shared [`VaultActivityNotifier`] held outside `Session`'s mutex for
    /// long-polling `WatchVaultActivity` listeners.
    ///
    /// # Arguments
    /// * `notifier` - Shared [`VaultActivityNotifier`] handle.
    ///
    /// # Returns
    /// * `()` after replacing `self.activity_notifier`.
    pub fn set_activity_notifier(&mut self, notifier: Arc<VaultActivityNotifier>) {
        self.activity_notifier = notifier;
    }

    /// Returns a clone of the session's shared [`VaultActivityNotifier`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Arc<VaultActivityNotifier>` shared with IPC activity watchers.
    pub fn activity_notifier(&self) -> Arc<VaultActivityNotifier> {
        Arc::clone(&self.activity_notifier)
    }

    /// Installs an observer invoked whenever a resident `Unlocked` or `SoftLocked` profile is
    /// replaced or cleared inside `Session`.
    ///
    /// # Arguments
    /// * `hook` - Shared `DisplacedResidentHook` receiving `(profile_id, active_keyfile_paths)`.
    ///
    /// # Returns
    /// * `()` after storing `hook`.
    pub(crate) fn set_displaced_resident_hook(&mut self, hook: DisplacedResidentHook) {
        self.displaced_resident_hook = Some(hook);
    }

    /// Replaces `self.state` with `next`, notifying any installed `displaced_resident_hook` first
    /// whenever a resident `Unlocked` or `SoftLocked` state is being displaced, and returning the
    /// previous `State`.
    ///
    /// # Arguments
    /// * `next` - Replacement `State` variant to install on `self`.
    ///
    /// # Returns
    /// * Previous `State` variant that occupied `self.state`.
    fn replace_state(&mut self, next: State) -> State {
        if let Some(hook) = &self.displaced_resident_hook {
            match &self.state {
                State::SoftLocked {
                    profile,
                    active_keyfile_paths,
                    ..
                }
                | State::Unlocked {
                    profile,
                    active_keyfile_paths,
                    ..
                } => hook(profile.profile_id, active_keyfile_paths),
                State::ColdLocked => {}
            }
        }
        std::mem::replace(&mut self.state, next)
    }

    /// Synchronizes `self.activity_notifier` to locked state whenever `self.state` is no longer `Unlocked`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after notifying watchers if locked.
    fn sync_notifier_locked_if_needed(&mut self) {
        if !matches!(self.state, State::Unlocked { .. }) {
            self.unlock_epoch_counter = self.unlock_epoch_counter.saturating_add(1);
            if let Some(cache) = &self.idle_probe_cache {
                cache.clear();
            }
            let by_harvest = matches!(
                self.last_lock_reason,
                Some((_, LockReasonView::HarvestGuard { .. }))
            );
            self.activity_notifier.on_lock(by_harvest);
        }
    }

    /// Installs the OS-wide user-input idle detector (or a custom test provider).
    ///
    /// # Arguments
    /// * `idle_provider` - [`SystemIdleProvider`] queried when `idle_probe_cache` is not installed.
    ///
    /// # Returns
    /// * `()` after updating `self.idle_provider`.
    pub fn set_idle_provider(&mut self, idle_provider: Arc<dyn SystemIdleProvider>) {
        self.idle_provider = idle_provider;
    }

    /// Updates the inactivity auto-lock timeout (`Duration::ZERO` disables idle auto-lock) and
    /// optional fixed wall-clock session ceiling (`Duration::ZERO` disables fixed cutoff so the
    /// vault stays unlocked for as long as the user remains active on the machine).
    ///
    /// # Arguments
    /// * `idle_timeout` - New inactivity auto-lock duration.
    /// * `hard_max_lifetime` - New hard wall-clock session lifetime ceiling.
    /// * `now` - Current monotonic [`Instant`] used to evaluate the new deadlines immediately.
    ///
    /// # Returns
    /// * `()` after updating active timeouts and running [`Self::enforce_timeouts`].
    pub fn set_session_timeouts(
        &mut self,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        now: Instant,
    ) {
        self.idle_timeout = idle_timeout;
        self.hard_max_lifetime = hard_max_lifetime;
        match &mut self.state {
            State::Unlocked {
                idle_timeout: active_idle,
                hard_max_lifetime: active_max,
                ..
            } => {
                *active_idle = idle_timeout;
                *active_max = hard_max_lifetime;
            }
            State::SoftLocked {
                hard_max_lifetime: active_max,
                ..
            } => {
                *active_max = hard_max_lifetime;
            }
            State::ColdLocked => {}
        }
        self.enforce_timeouts(now);
    }

    /// Configures the anti-harvesting velocity policy enforced on unlocked sessions.
    ///
    /// # Arguments
    /// * `policy` - [`AntiHarvestPolicy`] defining the burst window and distinct-secret ceiling.
    ///
    /// # Returns
    /// * `()` after updating `self.anti_harvest_policy`.
    pub fn set_anti_harvest_policy(&mut self, policy: AntiHarvestPolicy) {
        self.anti_harvest_policy = policy;
    }

    /// Configures whether OS screen lock or system sleep automatically locks an unlocked vault.
    ///
    /// # Arguments
    /// * `enabled` - `true` to lock immediately on screen lock, sleep jump, or stale screen probe.
    /// * `now` - Current monotonic [`Instant`] used to enforce the updated setting immediately.
    ///
    /// # Returns
    /// * `()` after updating `self.lock_on_screen_lock` and running [`Self::enforce_timeouts`].
    pub fn set_lock_on_screen_lock(&mut self, enabled: bool, now: Instant) {
        self.lock_on_screen_lock = enabled;
        self.enforce_timeouts(now);
    }

    /// Reports whether automatic vault locking on OS screen lock or system sleep is enabled.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` when screen-lock auto-locking is active; `false` otherwise.
    pub fn lock_on_screen_lock(&self) -> bool {
        self.lock_on_screen_lock
    }

    /// Updates the in-memory periodic Master Password due timestamp for the bound unlocked session
    /// and clears forced-password / biometric lockout flags strictly when `human_password_verified`
    /// is `true`.
    ///
    /// # Arguments
    /// * `expected_profile_id` - Active Vault Profile [`Uuid`] bound to the verified request.
    /// * `expected_unlock_epoch` - Unlock epoch verified during Step-Up or session authorization.
    /// * `due_at_unix` - Next Unix timestamp (seconds) when Master Password re-verification becomes mandatory.
    /// * `human_password_verified` - Whether a non-biometric human Master Password was cryptographically verified on this request.
    ///
    /// # Returns
    /// * `()` after refreshing the matching `Unlocked` profile state.
    pub fn update_active_master_password_due_bound(
        &mut self,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
        due_at_unix: i64,
        human_password_verified: bool,
    ) {
        let mut matched = false;
        if let State::Unlocked {
            profile,
            unlock_epoch,
            master_password_due_at_unix,
            ..
        } = &mut self.state
            && profile.profile_id == expected_profile_id
            && *unlock_epoch == expected_unlock_epoch
        {
            *master_password_due_at_unix = due_at_unix;
            profile.master_password_due_at_unix = Some(due_at_unix);
            if human_password_verified {
                profile.force_master_password_unlock = false;
            }
            matched = true;
        }
        if matched && human_password_verified {
            self.clear_master_password_lockout(expected_profile_id);
        }
    }

    /// Reports whether `profile_id` is currently flagged in memory to require a non-biometric human
    /// Master Password on its next cold unlock.
    ///
    /// # Arguments
    /// * `profile_id` - Vault Profile [`Uuid`] to inspect.
    ///
    /// # Returns
    /// * `true` if `profile_id` is present in `biometric_locked_profiles` or
    ///   `pending_forced_password_profiles`; `false` otherwise.
    pub fn is_profile_forced_master_password(&self, profile_id: Uuid) -> bool {
        self.biometric_locked_profiles.contains(&profile_id)
            || self.pending_forced_password_profiles.contains(&profile_id)
    }

    /// Clears in-memory biometric lockout, pending forced-password persistence flags, and cold
    /// biometric failure counters for `profile_id` once a human Master Password verification or
    /// `CYQ1` bootstrap succeeds.
    ///
    /// # Arguments
    /// * `profile_id` - Vault Profile [`Uuid`] whose human Master Password was just verified.
    ///
    /// # Returns
    /// * `()` after removing `profile_id` from in-memory lockout and failure maps.
    pub fn clear_master_password_lockout(&mut self, profile_id: Uuid) {
        self.biometric_locked_profiles.remove(&profile_id);
        self.pending_forced_password_profiles.remove(&profile_id);
        self.biometric_cold_failures.remove(&profile_id);
    }

    /// Drains profile IDs that transitioned to mandatory-Master-Password mode during timeout checks
    /// so `coyoted` can persist `force_master_password_unlock = true` to `profiles.json`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Vec<Uuid>` of profile IDs awaiting `profiles.json` forced-Master-Password persistence.
    pub fn take_pending_forced_password_profiles(&mut self) -> Vec<Uuid> {
        std::mem::take(&mut self.pending_forced_password_profiles)
            .into_iter()
            .collect()
    }

    /// Returns `true` when `profile` currently requires human Master Password unlock (blocking
    /// both soft-lock resume and biometric cold unlock).
    ///
    /// # Arguments
    /// * `profile` - [`VaultProfileEntry`] whose pre-auth and in-memory lock flags are checked.
    /// * `now_unix` - Optional current Unix timestamp compared against `master_password_due_at_unix`.
    ///
    /// # Returns
    /// * `true` if biometric cold-unlock and soft-resume are currently prohibited for `profile`; `false` otherwise.
    pub fn is_profile_master_password_required(
        &self,
        profile: &VaultProfileEntry,
        now_unix: Option<i64>,
    ) -> bool {
        profile.force_master_password_unlock
            || profile
                .master_password_due_at_unix
                .is_some_and(|due| now_unix.is_some_and(|ts| ts >= due))
            || self.biometric_locked_profiles.contains(&profile.profile_id)
            || self.last_lock_reason.is_some_and(|(locked_pid, reason)| {
                locked_pid.is_none_or(|pid| pid == profile.profile_id)
                    && matches!(
                        reason,
                        LockReasonView::HarvestGuard { .. }
                            | LockReasonView::MasterPasswordRequired
                            | LockReasonView::MasterPasswordPeriodic
                    )
            })
    }

    /// Evaluates both monotonic and wall-clock idle/hard timeouts (catching system sleep jumps),
    /// OS screen-lock state, and periodic mandatory Master Password cadence deadlines.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `()` after transitioning to `SoftLocked` or `ColdLocked` if any deadline or screen-lock guard fired.
    pub fn enforce_timeouts(&mut self, now: Instant) {
        self.enforce_timeouts_with_wall(now, SystemTime::now());
    }

    /// Evaluates periodic Master Password cadence, fixed session lifetime, system sleep wall-clock jumps,
    /// workstation screen-lock state, and OS-idle inactivity timeouts using explicit `(now, now_wall)` clocks.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `now_wall` - Current wall-clock [`SystemTime`].
    ///
    /// # Returns
    /// * `()` after updating activity stamps or locking the session as required.
    pub fn enforce_timeouts_with_wall(&mut self, now: Instant, now_wall: SystemTime) {
        let now_unix = wall_to_unix_seconds(now_wall);
        let cadence_expired_profile = match &self.state {
            State::ColdLocked => None,
            State::SoftLocked {
                profile,
                master_password_due_at_unix,
                ..
            }
            | State::Unlocked {
                profile,
                master_password_due_at_unix,
                ..
            } => now_unix
                .filter(|ts| *ts >= *master_password_due_at_unix)
                .map(|_| profile.profile_id),
        };
        if let Some(expired_profile_id) = cadence_expired_profile {
            self.biometric_locked_profiles.insert(expired_profile_id);
            self.pending_forced_password_profiles
                .insert(expired_profile_id);
            self.last_lock_reason = Some((
                Some(expired_profile_id),
                LockReasonView::MasterPasswordPeriodic,
            ));
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return;
        }

        let expired = match &self.state {
            State::ColdLocked => false,
            State::SoftLocked {
                unlocked_at,
                hard_max_lifetime,
                ..
            }
            | State::Unlocked {
                unlocked_at,
                hard_max_lifetime,
                ..
            } => {
                !hard_max_lifetime.is_zero()
                    && stamp_expired(now, now_wall, *unlocked_at, *hard_max_lifetime)
            }
        };
        if expired {
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return;
        }

        let should_lock_from_screen_or_idle = if let State::Unlocked {
            unlocked_at,
            screen_grace_floor,
            last_activity,
            last_poll,
            idle_timeout,
            ..
        } = &mut self.state
        {
            let sleep_jump = if self.lock_on_screen_lock {
                let mono_delta = now
                    .checked_duration_since(last_poll.mono)
                    .unwrap_or_default();
                match now_wall.duration_since(last_poll.wall) {
                    Ok(wall_delta) => {
                        wall_delta.saturating_sub(mono_delta) > Duration::from_secs(15)
                    }
                    Err(skew) => skew.duration() > MAX_CLOCK_BACKWARD_SKEW,
                }
            } else {
                false
            };
            *last_poll = SessionStamp {
                mono: now.max(last_poll.mono),
                wall: now_wall,
            };

            if let Some(cache) = &self.idle_probe_cache {
                let snapshot = cache.read();
                let grace_anchor = unlocked_at.mono.max(*screen_grace_floor);
                let explicit_locked = snapshot.latest.is_some_and(|sample| {
                    sample.sampled_at >= grace_anchor
                        && sample.screen_state == ScreenLockState::Locked
                });
                let reference = snapshot
                    .last_unlocked_screen_at
                    .map_or(grace_anchor, |t_ok| t_ok.max(grace_anchor));
                let probe_unhealthy_past_grace = !self.screen_lock_probe_grace.is_zero()
                    && now.saturating_duration_since(reference) >= self.screen_lock_probe_grace;

                if self.lock_on_screen_lock
                    && (sleep_jump || explicit_locked || probe_unhealthy_past_grace)
                {
                    true
                } else if idle_timeout.is_zero()
                    || !stamp_expired(now, now_wall, *last_activity, *idle_timeout)
                {
                    false
                } else if let Some((sampled_at, raw_idle)) = snapshot
                    .last_idle_sample
                    .filter(|(sampled_at, _)| *sampled_at >= grace_anchor)
                {
                    let sample_age = now.saturating_duration_since(sampled_at);
                    let max_fresh = if self.screen_lock_probe_grace.is_zero() {
                        DEFAULT_SCREEN_LOCK_PROBE_GRACE
                    } else {
                        self.screen_lock_probe_grace
                    };
                    let effective_idle = raw_idle.saturating_add(sample_age);
                    if sample_age <= max_fresh && effective_idle < *idle_timeout {
                        let refreshed = SessionStamp {
                            mono: now
                                .checked_sub(effective_idle)
                                .unwrap_or(unlocked_at.mono)
                                .max(last_activity.mono),
                            wall: now_wall
                                .checked_sub(effective_idle)
                                .unwrap_or(unlocked_at.wall)
                                .max(last_activity.wall),
                        };
                        if !stamp_expired(now, now_wall, refreshed, *idle_timeout) {
                            *last_activity = refreshed;
                            false
                        } else {
                            true
                        }
                    } else {
                        true
                    }
                } else {
                    true
                }
            } else if self.lock_on_screen_lock
                && (sleep_jump
                    || self.idle_provider.screen_lock_state() != ScreenLockState::Unlocked)
            {
                true
            } else if idle_timeout.is_zero()
                || !stamp_expired(now, now_wall, *last_activity, *idle_timeout)
            {
                false
            } else if let Some(os_idle) = self.idle_provider.system_idle_duration()
                && os_idle < *idle_timeout
            {
                let refreshed = SessionStamp {
                    mono: now
                        .checked_sub(os_idle)
                        .unwrap_or(unlocked_at.mono)
                        .max(last_activity.mono),
                    wall: now_wall
                        .checked_sub(os_idle)
                        .unwrap_or(unlocked_at.wall)
                        .max(last_activity.wall),
                };
                if !stamp_expired(now, now_wall, refreshed, *idle_timeout) {
                    *last_activity = refreshed;
                    false
                } else {
                    true
                }
            } else {
                true
            }
        } else {
            return;
        };

        if !should_lock_from_screen_or_idle {
            return;
        }

        let can_soft_lock = self.allow_soft_biometric
            && self.biometric.is_available()
            && matches!(
                &self.state,
                State::Unlocked {
                    soft_capsule: Some(_),
                    ..
                }
            );
        if can_soft_lock {
            self.transition_to_soft_lock();
        } else {
            let _ = self.replace_state(State::ColdLocked);
        }
        self.sync_notifier_locked_if_needed();
    }

    /// Builds a baseline [`DaemonStatus`] snapshot without scanning `vault_items` rows.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`] used for timeout enforcement and sliding-window pruning.
    ///
    /// # Returns
    /// * Baseline [`DaemonStatus`] populated with session posture, backend availability, and velocity-window counts.
    pub(crate) fn status_without_item_scan(&mut self, now: Instant) -> DaemonStatus {
        self.enforce_timeouts(now);
        let mut status = DaemonStatus {
            state: self.state(),
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_revision: crate::protocol::DAEMON_PROTOCOL_REVISION,
            biometric_backend: self.biometric.backend_name().to_owned(),
            biometric_available: self.biometric.is_available(),
            keychain_backend: self.keychain.backend_name().to_owned(),
            keychain_available: self.keychain.is_available(),
            relay_helper_available: false,
            active_profile_id: None,
            active_profile_name: None,
            data_dir: None,
            unlocked_slot_id: None,
            item_count: None,
            public_key_fingerprint: None,
            vault_generation: 0,
            last_synced_unix: None,
            last_sync_error: None,
            update_required_bytes: None,
            sync_capsule_rekey_pending: false,
            last_lock_reason: self.last_lock_reason.map(|(_, reason)| reason),
            last_lookout_at_unix: None,
            last_lookout_health_score: None,
            last_lookout_issue_count: None,
            lookout_scan_overdue: false,
            unacknowledged_harvest_incidents: Vec::new(),
            distress_pin_configured: false,
            idle_timeout_secs: self.idle_timeout.as_secs(),
            max_lifetime_secs: self.hard_max_lifetime.as_secs(),
            lock_on_screen_lock: self.lock_on_screen_lock,
            master_password_cadence_secs: None,
            master_password_due_at_unix: None,
            master_password_warning_due: false,
            recent_secret_targets_in_window: 0,
            pending_recovery_kit_rotation: false,
        };
        let window = self.anti_harvest_policy.secret_burst_window;
        match &mut self.state {
            State::ColdLocked => {}
            State::SoftLocked {
                slot_id, profile, ..
            } => {
                status.active_profile_id = Some(profile.profile_id);
                status.active_profile_name = Some(profile.display_name.clone());
                status.data_dir = Some(profile.data_dir.clone());
                status.unlocked_slot_id = Some(*slot_id);
            }
            State::Unlocked {
                vault,
                profile,
                harvest_monitor,
                ..
            } => {
                status.active_profile_id = Some(profile.profile_id);
                status.active_profile_name = Some(profile.display_name.clone());
                status.data_dir = Some(profile.data_dir.clone());
                status.unlocked_slot_id = Some(vault.unlocked_via_slot_id());
                status.public_key_fingerprint = Some(vault.public_key().short_fingerprint());
                let recent = harvest_monitor.active_count(now, window);
                status.recent_secret_targets_in_window = recent;
                self.activity_notifier.sync_recent_targets(recent);
            }
        }
        status
    }

    /// Drains any non-fatal post-commit SQLite checkpoint maintenance warning from the open vault.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Some(String)` warning message if an unlocked `Vault` recorded one, or `None`.
    pub(crate) fn take_vault_maintenance_warning(&mut self) -> Option<String> {
        match &mut self.state {
            State::Unlocked { vault, .. } => vault.take_maintenance_warning(),
            State::ColdLocked | State::SoftLocked { .. } => None,
        }
    }

    /// Enforces session timeouts and returns `(VaultProfileEntry, unlock_epoch)` without touching
    /// activity timestamps (used by `auto_sync_loop` to bind every pass to one unlock epoch).
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Some((VaultProfileEntry, u64))` when `Unlocked`, or `None` when `SoftLocked` or `ColdLocked`.
    pub fn unlocked_profile_with_epoch_background(
        &mut self,
        now: Instant,
    ) -> Option<(VaultProfileEntry, u64)> {
        self.enforce_timeouts(now);
        match &self.state {
            State::Unlocked {
                profile,
                unlock_epoch,
                ..
            } => Some((profile.clone(), *unlock_epoch)),
            State::ColdLocked | State::SoftLocked { .. } => None,
        }
    }

    /// Enforces session timeouts, refreshes foreground activity, and returns `(VaultProfileEntry, unlock_epoch)`
    /// for foreground sync/compaction IPC handlers.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok((VaultProfileEntry, u64))` when `Unlocked`, or `Err(VaultError::AuthenticationFailed)` when locked.
    pub fn unlocked_profile_with_epoch(
        &mut self,
        now: Instant,
    ) -> Result<(VaultProfileEntry, u64), VaultError> {
        self.enforce_timeouts(now);
        let (profile, epoch) = match &self.state {
            State::Unlocked {
                profile,
                unlock_epoch,
                ..
            } => (profile.clone(), *unlock_epoch),
            State::ColdLocked | State::SoftLocked { .. } => {
                return Err(VaultError::AuthenticationFailed);
            }
        };
        self.touch(now);
        Ok((profile, epoch))
    }

    /// Checks whether the session is still `State::Unlocked` for the exact `(expected_profile_id, expected_unlock_epoch)`
    /// pair without extending idle auto-lock timers.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`] used to enforce timeouts first.
    /// * `expected_profile_id` - Profile UUID that initiated the operation.
    /// * `expected_unlock_epoch` - Monotonic `unlock_epoch` captured when the operation began.
    ///
    /// # Returns
    /// * `true` if `State::Unlocked` still holds the exact same profile and unlock epoch; `false` otherwise.
    pub fn matches_unlocked_epoch(
        &mut self,
        now: Instant,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
    ) -> bool {
        self.enforce_timeouts(now);
        matches!(
            &self.state,
            State::Unlocked {
                profile,
                unlock_epoch,
                ..
            } if profile.profile_id == expected_profile_id && *unlock_epoch == expected_unlock_epoch
        )
    }

    /// Builds a baseline [`DaemonStatus`] snapshot (including `item_count` when unlocked) after enforcing timeouts.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok(DaemonStatus)` with active item count populated when unlocked, or `Err(VaultError)` if querying `item_count` fails.
    pub fn status(&mut self, now: Instant) -> Result<DaemonStatus, VaultError> {
        let mut status = self.status_without_item_scan(now);
        if let State::Unlocked { vault, .. } = &self.state {
            status.item_count = Some(vault.item_count()?);
        }
        Ok(status)
    }

    /// Returns the current wire [`SessionState`] (`ColdLocked`, `SoftLocked`, or `Unlocked`) without mutating timeouts.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Current [`SessionState`].
    pub fn state(&self) -> SessionState {
        match self.state {
            State::ColdLocked => SessionState::ColdLocked,
            State::SoftLocked { .. } => SessionState::SoftLocked,
            State::Unlocked { .. } => SessionState::Unlocked,
        }
    }

    /// Unlocks a profile's private SQLite cache using `Master Password + 512-bit .key` (+ YubiKey),
    /// preferring explicit `.key` paths, then OS Keychain-enrolled slot keys, then `default_keyfile_path`.
    ///
    /// # Arguments
    /// * `profile` - Target [`VaultProfileEntry`] to unlock.
    /// * `master_password` - Human Master Password wrapped in [`SecretString`].
    /// * `keyfile_paths` - Explicit `.key` Device Key paths supplied by the caller.
    /// * `default_keyfile_path` - Optional fallback `<profile_id>.key` path in `state_dir/keys/`.
    /// * `use_yubikey` - Whether to enable YubiKey challenge-response or FIDO2 hardware authentication.
    /// * `yubikey_serial` - Optional target YubiKey serial number.
    /// * `fido2_pin` - Optional FIDO2 PIN for `hmac-secret` slots.
    /// * `target_slot_id` - Optional specific unlock slot UUID to target.
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok((unlocked_slot_id, item_count, used_keychain))`, or `Err(VaultError)` collapsed to `AuthenticationFailed` on credential mismatch.
    #[allow(clippy::too_many_arguments)]
    pub fn unlock_with_factors(
        &mut self,
        profile: VaultProfileEntry,
        master_password: SecretString,
        keyfile_paths: Vec<PathBuf>,
        default_keyfile_path: Option<PathBuf>,
        use_yubikey: bool,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
        target_slot_id: Option<Uuid>,
        now: Instant,
    ) -> Result<(Uuid, usize, bool), VaultError> {
        self.enforce_timeouts(now);
        validate_master_password(master_password.expose_secret())?;
        let vault_path = resolve_with_existing_ancestor(&profile.cache_vault_path)?;
        if keyfile_paths.iter().any(|path| {
            std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
        }) {
            return Err(VaultError::AuthenticationFailed);
        }
        let explicit_paths = keyfile_paths
            .iter()
            .map(|path| resolve_with_existing_ancestor(path))
            .collect::<Result<Vec<_>, _>>()?;
        let mut explicit_error = None;
        let explicit = if explicit_paths.is_empty() {
            None
        } else {
            let refs = explicit_paths
                .iter()
                .map(PathBuf::as_path)
                .collect::<Vec<_>>();
            match derive_keyfiles_factor(&refs) {
                Ok(factor) => Some(factor),
                Err(_)
                    if self.keychain.is_available()
                        && explicit_paths.iter().any(|path| !path.is_file()) =>
                {
                    explicit_error = Some(VaultError::AuthenticationFailed);
                    None
                }
                Err(_) => return Err(VaultError::AuthenticationFailed),
            }
        };
        let fallback_path = if explicit.is_none() {
            default_keyfile_path
                .filter(|path| {
                    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
                        metadata.is_file()
                            && !metadata.file_type().is_symlink()
                            && metadata.len() > 0
                            && metadata.len() <= MAX_KEYFILE_BYTES
                    })
                })
                .and_then(|path| resolve_with_existing_ancestor(&path).ok())
        } else {
            None
        };
        let fallback = fallback_path
            .as_ref()
            .and_then(|path| derive_keyfiles_factor(&[path]).ok());
        let pin = fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let provider = self.hardware_factory.create(yubikey_serial, pin);
        if explicit.is_none() && self.keychain.is_available() {
            let candidates = Vault::inspect_preauth_slots(&vault_path)?;
            for slot in candidates.into_iter().filter(|slot| {
                slot.requires_keyfile
                    && target_slot_id.is_none_or(|target| target == slot.slot_id)
                    && self.keychain.has_slot_key(&slot.slot_id)
            }) {
                let Ok((factor, _material)) =
                    crate::keychain::load_slot_locked_key(self.keychain.as_ref(), &slot.slot_id)
                else {
                    continue;
                };
                let Ok(mut vault) = Vault::open_with_factors(
                    &vault_path,
                    UnlockFactors {
                        master_password: &master_password,
                        keyfile_factor: &factor,
                        hardware_provider: if use_yubikey || yubikey_serial.is_some() {
                            Some(provider.as_ref())
                        } else {
                            None
                        },
                        target_slot_id: Some(slot.slot_id),
                    },
                ) else {
                    continue;
                };
                let mut refreshed_profile = profile;
                if let Some(now_unix) = wall_to_unix_seconds(SystemTime::now())
                    && let Ok(due_at) = vault.record_master_password_verified(now_unix)
                {
                    refreshed_profile.master_password_due_at_unix = Some(due_at);
                }
                refreshed_profile.force_master_password_unlock = false;
                let profile_id = refreshed_profile.profile_id;
                let (slot_id, item_count) = self.adopt_vault(
                    vault,
                    refreshed_profile,
                    master_password,
                    Some(factor),
                    Vec::new(),
                    fido2_pin,
                    yubikey_serial,
                    now,
                )?;
                self.biometric_locked_profiles.remove(&profile_id);
                self.pending_forced_password_profiles.remove(&profile_id);
                self.biometric_cold_failures.remove(&profile_id);
                return Ok((slot_id, item_count, true));
            }
        }
        if let Some(error) = explicit_error {
            return Err(error);
        }
        let keyfile = explicit
            .or(fallback)
            .ok_or(VaultError::AuthenticationFailed)?;
        let mut vault = Vault::open_with_factors(
            &vault_path,
            UnlockFactors {
                master_password: &master_password,
                keyfile_factor: &keyfile,
                hardware_provider: if use_yubikey || yubikey_serial.is_some() {
                    Some(provider.as_ref())
                } else {
                    None
                },
                target_slot_id,
            },
        )?;
        let mut refreshed_profile = profile;
        if let Some(now_unix) = wall_to_unix_seconds(SystemTime::now())
            && let Ok(due_at) = vault.record_master_password_verified(now_unix)
        {
            refreshed_profile.master_password_due_at_unix = Some(due_at);
        }
        refreshed_profile.force_master_password_unlock = false;
        let active_keyfile_paths = if !explicit_paths.is_empty() {
            explicit_paths
        } else {
            fallback_path.into_iter().collect()
        };
        let profile_id = refreshed_profile.profile_id;
        let (slot_id, item_count) = self.adopt_vault(
            vault,
            refreshed_profile,
            master_password,
            Some(keyfile),
            active_keyfile_paths,
            fido2_pin,
            yubikey_serial,
            now,
        )?;
        self.biometric_locked_profiles.remove(&profile_id);
        self.pending_forced_password_profiles.remove(&profile_id);
        self.biometric_cold_failures.remove(&profile_id);
        Ok((slot_id, item_count, false))
    }

    /// Pre-checks a cold biometric unlock under `Session` lock and returns the resolved `.vault`
    /// path so interactive Touch ID / Windows Hello prompts run outside `Session`'s mutex.
    ///
    /// # Arguments
    /// * `profile` - Target [`VaultProfileEntry`] requesting cold biometric unlock.
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok(PathBuf)` canonicalized `.vault` cache path when biometric cold unlock is permitted, or `Err(VaultError::AuthenticationFailed)` if Master Password re-entry is required.
    pub(crate) fn prepare_cold_biometric_unlock(
        &mut self,
        profile: &VaultProfileEntry,
        now: Instant,
    ) -> Result<PathBuf, VaultError> {
        self.enforce_timeouts(now);
        if matches!(
            &self.state,
            State::Unlocked {
                profile: resident,
                ..
            } if resident.profile_id == profile.profile_id
        ) {
            return Err(VaultError::AuthenticationFailed);
        }
        let now_unix = wall_to_unix_seconds(SystemTime::now());
        if self.is_profile_master_password_required(profile, now_unix) {
            return Err(VaultError::AuthenticationFailed);
        }
        resolve_with_existing_ancestor(&profile.cache_vault_path)
    }

    /// Commits (or records failure of) an out-of-lock cold biometric unlock attempt, locking out
    /// biometric unlock after [`MAX_BIOMETRIC_RESUME_FAILURES`] (`3`) consecutive failures or overdue Master Password cadence.
    ///
    /// # Arguments
    /// * `profile` - Target [`VaultProfileEntry`] being unlocked.
    /// * `opened` - Result of [`unlock_with_biometric_slot_for_session`] executed outside the session lock.
    /// * `fido2_pin` - Optional FIDO2 PIN preserved in `SoftCapsule` if soft-lock is enabled.
    /// * `yubikey_serial` - Optional YubiKey serial preserved in `SoftCapsule`.
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok((slot_id, item_count))` on successful session adoption, or `Err(VaultError)` on biometric/factor failure or overdue cadence.
    pub(crate) fn finish_cold_biometric_unlock(
        &mut self,
        profile: VaultProfileEntry,
        opened: Result<(Vault, SecretString, LockedKey, PathBuf), VaultError>,
        fido2_pin: Option<SensitiveString>,
        yubikey_serial: Option<u32>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        if matches!(
            &self.state,
            State::Unlocked {
                profile: resident,
                ..
            } if resident.profile_id == profile.profile_id
        ) {
            return Err(VaultError::AuthenticationFailed);
        }
        let now_unix = wall_to_unix_seconds(SystemTime::now());
        if self.is_profile_master_password_required(&profile, now_unix) {
            return Err(VaultError::AuthenticationFailed);
        }
        let (vault, password, keyfile, _keyfile_path) = match opened {
            Ok(unlocked) => {
                self.biometric_cold_failures.remove(&profile.profile_id);
                unlocked
            }
            Err(error) => {
                let count = self
                    .biometric_cold_failures
                    .entry(profile.profile_id)
                    .or_insert(0);
                *count = count.saturating_add(1);
                if *count >= MAX_BIOMETRIC_RESUME_FAILURES {
                    self.biometric_locked_profiles.insert(profile.profile_id);
                    self.pending_forced_password_profiles
                        .insert(profile.profile_id);
                }
                return Err(error);
            }
        };
        let sec_state = vault.security_state()?;
        if now_unix.is_some_and(|ts| sec_state.is_master_password_overdue(ts)) {
            drop(vault);
            self.biometric_locked_profiles.insert(profile.profile_id);
            self.pending_forced_password_profiles
                .insert(profile.profile_id);
            self.last_lock_reason = Some((
                Some(profile.profile_id),
                LockReasonView::MasterPasswordPeriodic,
            ));
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return Err(VaultError::AuthenticationFailed);
        }
        self.adopt_vault(
            vault,
            profile,
            password,
            Some(keyfile),
            Vec::new(),
            fido2_pin,
            yubikey_serial,
            now,
        )
    }

    /// Cold-unlocks a profile's SQLite cache using an enrolled split-secret biometric slot.
    ///
    /// # Arguments
    /// * `profile` - Target [`VaultProfileEntry`] to unlock.
    /// * `slot_id` - Optional specific biometric slot UUID (`None` tries enrolled biometric slots).
    /// * `yubikey_serial` - Optional YubiKey serial number when the biometric slot also requires hardware touch.
    /// * `fido2_pin` - Optional FIDO2 PIN for `hmac-secret` YubiKey challenges.
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok((slot_id, item_count))` once unlocked and adopted, or `Err(VaultError)`.
    pub fn unlock_with_biometric(
        &mut self,
        profile: VaultProfileEntry,
        slot_id: Option<Uuid>,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        let vault_path = self.prepare_cold_biometric_unlock(&profile, now)?;
        let pin = fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let provider = self.hardware_factory.create(yubikey_serial, pin);
        let opened = unlock_with_biometric_slot_for_session(
            &vault_path,
            &self.state_dir,
            self.biometric.as_ref(),
            slot_id,
            Some(provider.as_ref()),
        );
        self.finish_cold_biometric_unlock(profile, opened, fido2_pin, yubikey_serial, now)
    }

    /// Installs an open [`Vault`] as the active `State::Unlocked` session, optionally sealing a
    /// page-locked `SoftCapsule` when biometric unlock is both available and enrolled on the vault.
    ///
    /// # Arguments
    /// * `vault` - Freshly opened [`Vault`] instance.
    /// * `profile` - Active [`VaultProfileEntry`] owning `vault`.
    /// * `password` - Verified unlock secret or split-secret password sealed into `SoftCapsule` if eligible.
    /// * `keyfile_factor` - Optional 32-byte derived keyfile factor sealed into `SoftCapsule` if eligible.
    /// * `active_keyfile_paths` - Resolved on-disk `.key` paths protected during this session.
    /// * `fido2_pin` - Optional FIDO2 PIN sealed into `SoftCapsule` if eligible.
    /// * `yubikey_serial` - Optional YubiKey serial number associated with the unlocked slot.
    /// * `now` - Current monotonic [`Instant`] floor for session stamps.
    ///
    /// # Returns
    /// * `Ok((unlocked_slot_id, item_count))` after transitioning to `State::Unlocked` and notifying activity watchers, or `Err(VaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn adopt_vault(
        &mut self,
        vault: Vault,
        mut profile: VaultProfileEntry,
        password: SecretString,
        keyfile_factor: Option<LockedKey>,
        active_keyfile_paths: Vec<PathBuf>,
        fido2_pin: Option<SensitiveString>,
        yubikey_serial: Option<u32>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        validate_master_password(password.expose_secret())?;
        profile.cache_vault_path = resolve_with_existing_ancestor(&profile.cache_vault_path)?;
        let active_keyfile_paths = active_keyfile_paths
            .iter()
            .map(|path| resolve_with_existing_ancestor(path))
            .collect::<Result<Vec<_>, _>>()?;
        let slot_id = vault.unlocked_via_slot_id();
        let slots = vault.list_slots()?;
        let requires_yubikey = slots
            .iter()
            .any(|slot| slot.slot_id == slot_id && slot.yubikey_config.is_some());
        let item_count = vault.item_count()?;
        let material = SoftMaterial {
            master_password: SensitiveString::new(password.expose_secret()),
            keyfile_key: keyfile_factor.as_ref().map(|factor| *factor.expose()),
            fido2_pin,
        };
        let enrolled_bio_ids = crate::biometrics::enrolled_biometric_slot_ids(&self.state_dir);
        let has_enrolled_biometric = slots
            .iter()
            .any(|slot| enrolled_bio_ids.contains(&slot.slot_id));
        let soft_capsule =
            if self.allow_soft_biometric && self.biometric.is_available() && has_enrolled_biometric
            {
                Some(Box::new(seal_soft_material(
                    &material,
                    slot_id,
                    yubikey_serial,
                    requires_yubikey,
                    active_keyfile_paths.clone(),
                )?))
            } else {
                None
            };
        let master_password_due_at_unix = vault.security_state()?.master_password_due_at_unix();
        profile.master_password_due_at_unix = Some(master_password_due_at_unix);
        let initial_dv = vault.current_sqlite_data_version().unwrap_or(0);
        vault.set_defer_wal_checkpoint(true);
        let stamp = SessionStamp::capture_fresh(now);
        self.unlock_epoch_counter = self.unlock_epoch_counter.saturating_add(1);
        let next_epoch = self.unlock_epoch_counter;
        if !profile.force_master_password_unlock {
            self.clear_master_password_lockout(profile.profile_id);
        }
        self.last_lock_reason = None;
        let _ = self.replace_state(State::Unlocked {
            vault: Box::new(vault),
            profile,
            unlock_epoch: next_epoch,
            active_keyfile_paths,
            unlocked_at: stamp,
            screen_grace_floor: stamp.mono,
            last_activity: stamp,
            last_poll: stamp,
            idle_timeout: self.idle_timeout,
            hard_max_lifetime: self.hard_max_lifetime,
            master_password_due_at_unix,
            soft_capsule,
            harvest_monitor: HarvestMonitor::default(),
            lookout_step_up_verified: false,
            item_step_up_leases: BTreeMap::new(),
            summary_index: None,
            breach_projection: None,
            last_observed_sqlite_data_version: initial_dv,
        });
        self.activity_notifier.on_unlock();
        Ok((slot_id, item_count))
    }

    /// Validates `SoftLocked` resume preconditions without holding `Session`'s mutex across
    /// interactive biometric prompts. Returns `Ok(Some(slot_id))` when soft-lock resume applies,
    /// or `Ok(None)` when the session is `ColdLocked` (or soft-locked for another profile, after
    /// transitioning cleanly to `ColdLocked`).
    ///
    /// # Arguments
    /// * `requested_profile_id` - Profile UUID the caller wants to unlock or resume.
    /// * `requested_slot` - Optional explicit slot UUID requested by the caller.
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok(Some(slot_id))` when `SoftLocked` for `requested_profile_id` with intact backing credentials, `Ok(None)` when cold unlock should proceed instead, or `Err(VaultError::AuthenticationFailed)` if blocked or revoked.
    pub(crate) fn prepare_soft_lock_resume(
        &mut self,
        requested_profile_id: &Uuid,
        requested_slot: Option<Uuid>,
        now: Instant,
    ) -> Result<Option<Uuid>, VaultError> {
        self.enforce_timeouts(now);
        let State::SoftLocked {
            profile,
            slot_id,
            active_keyfile_paths,
            master_password_due_at_unix,
            ..
        } = &self.state
        else {
            return Ok(None);
        };
        if &profile.profile_id != requested_profile_id {
            self.lock(true, now);
            return Ok(None);
        }
        let target_slot_id = *slot_id;
        let cache_vault_path = profile.cache_vault_path.clone();
        let active_paths = active_keyfile_paths.clone();
        let due_unix = *master_password_due_at_unix;
        let profile_clone = profile.clone();
        let now_unix = wall_to_unix_seconds(SystemTime::now());
        if self
            .biometric_locked_profiles
            .contains(requested_profile_id)
            || self.last_lock_reason.is_some_and(|(locked_pid, reason)| {
                locked_pid.is_none_or(|pid| &pid == requested_profile_id)
                    && matches!(
                        reason,
                        LockReasonView::HarvestGuard { .. }
                            | LockReasonView::MasterPasswordRequired
                            | LockReasonView::MasterPasswordPeriodic
                    )
            })
        {
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return Err(VaultError::AuthenticationFailed);
        }
        if requested_slot.is_some_and(|requested| requested != target_slot_id) {
            return Err(VaultError::AuthenticationFailed);
        }
        if self.is_profile_master_password_required(&profile_clone, now_unix)
            || now_unix.is_some_and(|ts| ts >= due_unix)
        {
            self.biometric_locked_profiles
                .insert(profile_clone.profile_id);
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return Err(VaultError::AuthenticationFailed);
        }
        let enrolled_bio_ids = crate::biometrics::enrolled_biometric_slot_ids(&self.state_dir);
        let Ok(preauth_slots) = Vault::inspect_preauth_slots(&cache_vault_path) else {
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return Err(VaultError::AuthenticationFailed);
        };
        let has_enrolled_biometric = preauth_slots
            .iter()
            .any(|slot| enrolled_bio_ids.contains(&slot.slot_id));
        let disk_keyfiles_intact = active_paths.iter().all(|path| {
            std::fs::symlink_metadata(path).is_ok_and(|meta| {
                meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.len() > 0
                    && meta.len() <= MAX_KEYFILE_BYTES
            })
        });
        let default_profile_key =
            crate::profiles::default_profile_key_path(&self.state_dir, &profile_clone.profile_id);
        let has_default_profile_key =
            std::fs::symlink_metadata(&default_profile_key).is_ok_and(|meta| {
                meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.len() > 0
                    && meta.len() <= MAX_KEYFILE_BYTES
            });
        let backing_key_intact = if !active_paths.is_empty() {
            disk_keyfiles_intact
        } else {
            (self.keychain.is_available() && self.keychain.has_slot_key(&target_slot_id))
                || enrolled_bio_ids.contains(&target_slot_id)
                || has_default_profile_key
        };
        if !has_enrolled_biometric || !disk_keyfiles_intact || !backing_key_intact {
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(Some(target_slot_id))
    }

    /// Completes a `SoftLocked` resume after `biometric.verify_presence` ran outside `Session`'s mutex.
    ///
    /// # Arguments
    /// * `requested_profile_id` - Profile UUID expected to match the `SoftLocked` capsule.
    /// * `expected_slot` - Slot UUID returned by [`Self::prepare_soft_lock_resume`].
    /// * `presence_outcome` - Result of `biometric.verify_presence(...)` run outside the session mutex.
    /// * `yubikey_serial_override` - Optional YubiKey serial override when hardware touch is required.
    /// * `fido2_pin_override` - Optional FIDO2 PIN override when `hmac-secret` hardware touch is required.
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok((slot_id, item_count))` on successful unseal and `Vault` reopen, or `Err(VaultError)` (forcing `ColdLocked` after 3 biometric failures or any unseal/open failure).
    pub(crate) fn finish_soft_lock_resume(
        &mut self,
        requested_profile_id: &Uuid,
        expected_slot: Uuid,
        presence_outcome: Result<(), VaultError>,
        yubikey_serial_override: Option<u32>,
        fido2_pin_override: Option<SensitiveString>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        let now_unix = wall_to_unix_seconds(SystemTime::now());
        if self
            .biometric_locked_profiles
            .contains(requested_profile_id)
            || self.last_lock_reason.is_some_and(|(locked_pid, reason)| {
                locked_pid.is_none_or(|pid| &pid == requested_profile_id)
                    && matches!(
                        reason,
                        LockReasonView::HarvestGuard { .. }
                            | LockReasonView::MasterPasswordRequired
                            | LockReasonView::MasterPasswordPeriodic
                    )
            })
        {
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return Err(VaultError::AuthenticationFailed);
        }
        if !matches!(
            &self.state,
            State::SoftLocked { profile, slot_id, .. }
                if &profile.profile_id == requested_profile_id && *slot_id == expected_slot
        ) {
            return Err(VaultError::AuthenticationFailed);
        }
        let State::SoftLocked {
            mut profile,
            origin_unlock_epoch,
            slot_id,
            requires_yubikey,
            yubikey_serial,
            seal_key,
            sealed_material,
            active_keyfile_paths,
            unlocked_at,
            hard_max_lifetime,
            master_password_due_at_unix,
            mut failed_biometric_attempts,
        } = self.replace_state(State::ColdLocked)
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        if self.is_profile_master_password_required(&profile, now_unix)
            || now_unix.is_some_and(|ts| ts >= master_password_due_at_unix)
        {
            self.biometric_locked_profiles.insert(profile.profile_id);
            self.sync_notifier_locked_if_needed();
            return Err(VaultError::AuthenticationFailed);
        }
        let profile_id = profile.profile_id;
        if let Err(error) = presence_outcome {
            failed_biometric_attempts = failed_biometric_attempts.saturating_add(1);
            if failed_biometric_attempts < MAX_BIOMETRIC_RESUME_FAILURES {
                let _ = self.replace_state(State::SoftLocked {
                    profile,
                    origin_unlock_epoch,
                    slot_id,
                    requires_yubikey,
                    yubikey_serial,
                    seal_key,
                    sealed_material,
                    active_keyfile_paths,
                    unlocked_at,
                    hard_max_lifetime,
                    master_password_due_at_unix,
                    failed_biometric_attempts,
                });
            } else {
                self.biometric_locked_profiles.insert(profile_id);
                self.pending_forced_password_profiles.insert(profile_id);
            }
            self.sync_notifier_locked_if_needed();
            return Err(error);
        }
        let outcome = (|| {
            let padded = aead_open_with_subkey(
                seal_key.expose(),
                SOFTLOCK_SUBKEY,
                &sealed_material,
                &softlock_aad(slot_id),
            )?;
            let plaintext = unpad_payload(&padded)?;
            let mut material: SoftMaterial =
                serde_json::from_slice(plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
            let password = SecretString::from(material.master_password.as_str().to_owned());
            let keyfile = material
                .keyfile_key
                .map(|key| {
                    let mut copied = Zeroizing::new(key);
                    LockedKey::from_mut_array(&mut copied)
                })
                .transpose()?;
            let effective_serial = yubikey_serial_override.or(yubikey_serial);
            if let Some(pin) = fido2_pin_override {
                material.fido2_pin = Some(pin);
            }
            let pin = material
                .fido2_pin
                .as_ref()
                .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
            let provider = self.hardware_factory.create(effective_serial, pin);
            let vault = Vault::open_with_factors(
                &profile.cache_vault_path,
                UnlockFactors {
                    master_password: &password,
                    keyfile_factor: &keyfile.ok_or(VaultError::AuthenticationFailed)?,
                    hardware_provider: if requires_yubikey {
                        Some(provider.as_ref())
                    } else {
                        None
                    },
                    target_slot_id: Some(slot_id),
                },
            )?;
            let sec_state = vault.security_state()?;
            if now_unix.is_some_and(|ts| sec_state.is_master_password_overdue(ts)) {
                self.pending_forced_password_profiles.insert(profile_id);
                self.last_lock_reason =
                    Some((Some(profile_id), LockReasonView::MasterPasswordPeriodic));
                return Err(VaultError::AuthenticationFailed);
            }
            let due_at = sec_state.master_password_due_at_unix();
            profile.master_password_due_at_unix = Some(due_at);
            let enrolled_after = crate::biometrics::enrolled_biometric_slot_ids(&self.state_dir);
            let still_has_biometric = vault
                .list_slots()?
                .iter()
                .any(|slot| enrolled_after.contains(&slot.slot_id));
            let new_capsule = if self.allow_soft_biometric
                && self.biometric.is_available()
                && still_has_biometric
            {
                Some(Box::new(seal_soft_material(
                    &material,
                    slot_id,
                    effective_serial,
                    requires_yubikey,
                    active_keyfile_paths.clone(),
                )?))
            } else {
                None
            };
            let item_count = vault.item_count()?;
            let initial_dv = vault.current_sqlite_data_version().unwrap_or(0);
            vault.set_defer_wal_checkpoint(true);
            let fresh_stamp = SessionStamp::capture_fresh(now);
            self.unlock_epoch_counter = self.unlock_epoch_counter.saturating_add(1);
            let next_epoch = self.unlock_epoch_counter;
            self.last_lock_reason = None;
            let _ = self.replace_state(State::Unlocked {
                vault: Box::new(vault),
                profile,
                unlock_epoch: next_epoch,
                active_keyfile_paths,
                unlocked_at,
                screen_grace_floor: fresh_stamp.mono,
                last_activity: fresh_stamp,
                last_poll: fresh_stamp,
                idle_timeout: self.idle_timeout,
                hard_max_lifetime,
                master_password_due_at_unix: due_at,
                soft_capsule: new_capsule,
                harvest_monitor: HarvestMonitor::default(),
                lookout_step_up_verified: false,
                item_step_up_leases: BTreeMap::new(),
                summary_index: None,
                breach_projection: None,
                last_observed_sqlite_data_version: initial_dv,
            });
            Ok((slot_id, item_count))
        })();
        if outcome.is_ok() {
            self.activity_notifier.on_unlock();
        } else {
            self.biometric_locked_profiles.insert(profile_id);
            self.pending_forced_password_profiles.insert(profile_id);
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
        }
        outcome
    }

    /// Resumes a `SoftLocked` session after verifying biometric presence.
    ///
    /// # Arguments
    /// * `requested_profile_id` - Profile UUID to resume.
    /// * `requested_slot` - Optional explicit slot UUID constraint.
    /// * `yubikey_serial_override` - Optional YubiKey serial number override.
    /// * `fido2_pin_override` - Optional FIDO2 PIN override.
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok((slot_id, item_count))` once resumed to `State::Unlocked`, or `Err(VaultError)`.
    pub fn biometric_resume(
        &mut self,
        requested_profile_id: &Uuid,
        requested_slot: Option<Uuid>,
        yubikey_serial_override: Option<u32>,
        fido2_pin_override: Option<SensitiveString>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        let Some(expected_slot) =
            self.prepare_soft_lock_resume(requested_profile_id, requested_slot, now)?
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        let presence_outcome = self.biometric.verify_presence("unlock your vault");
        self.finish_soft_lock_resume(
            requested_profile_id,
            expected_slot,
            presence_outcome,
            yubikey_serial_override,
            fido2_pin_override,
            now,
        )
    }

    /// Updates idle/close soft-lock eligibility (`biometric_enrolled && !lock_requires_password`).
    ///
    /// # Arguments
    /// * `allow_soft_lock` - `true` to permit soft-locking when biometrics are enrolled; `false` to clear any `SoftCapsule` and drop `SoftLocked` sessions to `ColdLocked`.
    ///
    /// # Returns
    /// * `()` after updating policy and scrubbing any disallowed soft capsule.
    pub fn set_soft_lock_policy(&mut self, allow_soft_lock: bool) {
        self.allow_soft_biometric = allow_soft_lock;
        if !allow_soft_lock {
            if matches!(self.state, State::SoftLocked { .. }) {
                let _ = self.replace_state(State::ColdLocked);
                self.sync_notifier_locked_if_needed();
            } else {
                self.clear_soft_capsule();
            }
        }
    }

    /// Drops and zeroizes any sealed `SoftCapsule` held on the currently `Unlocked` session.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after clearing `soft_capsule`.
    pub fn clear_soft_capsule(&mut self) {
        if let State::Unlocked { soft_capsule, .. } = &mut self.state {
            *soft_capsule = None;
        }
    }

    /// Seals a fresh `SoftCapsule` on an already `Unlocked` session immediately after enrolling a
    /// biometric slot when `allow_soft_biometric` and `biometric.is_available()` hold.
    ///
    /// # Arguments
    /// * `slot_id` - Active unlock slot UUID bound into the capsule AAD.
    /// * `password` - Verified Master Password sealed into the capsule.
    /// * `keyfile_factor` - Optional 32-byte derived `.key` factor sealed into the capsule.
    /// * `fido2_pin` - Optional FIDO2 PIN sealed into the capsule.
    /// * `yubikey_serial` - Optional YubiKey serial number required on resume.
    /// * `requires_yubikey` - Whether resuming `slot_id` requires a YubiKey hardware challenge.
    ///
    /// # Returns
    /// * `Ok(())` after populating `soft_capsule` (if eligible), or `Err(VaultError)` if sealing fails.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn refresh_soft_capsule_after_enrollment(
        &mut self,
        slot_id: Uuid,
        password: &str,
        keyfile_factor: Option<&LockedKey>,
        fido2_pin: Option<SensitiveString>,
        yubikey_serial: Option<u32>,
        requires_yubikey: bool,
    ) -> Result<(), VaultError> {
        if !self.allow_soft_biometric || !self.biometric.is_available() {
            return Ok(());
        }
        let enrolled_bio_ids = crate::biometrics::enrolled_biometric_slot_ids(&self.state_dir);
        let State::Unlocked {
            vault,
            active_keyfile_paths,
            soft_capsule,
            ..
        } = &mut self.state
        else {
            return Ok(());
        };
        let has_enrolled = vault
            .list_slots()?
            .iter()
            .any(|slot| enrolled_bio_ids.contains(&slot.slot_id));
        if has_enrolled && soft_capsule.is_none() {
            let material = SoftMaterial {
                master_password: SensitiveString::new(password),
                keyfile_key: keyfile_factor.map(|factor| *factor.expose()),
                fido2_pin,
            };
            *soft_capsule = Some(Box::new(seal_soft_material(
                &material,
                slot_id,
                yubikey_serial,
                requires_yubikey,
                active_keyfile_paths.clone(),
            )?));
        }
        Ok(())
    }

    /// Clears `soft_capsule` on an `Unlocked` session if revoking a slot left zero enrolled biometric slots on the vault.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Ok(())` after checking remaining slots and clearing `soft_capsule` when needed, or `Err(VaultError)` if reading slots fails.
    pub(crate) fn clear_soft_capsule_if_no_enrolled_biometric(&mut self) -> Result<(), VaultError> {
        let enrolled_bio_ids = crate::biometrics::enrolled_biometric_slot_ids(&self.state_dir);
        if let State::Unlocked {
            vault,
            soft_capsule,
            ..
        } = &mut self.state
        {
            let has_enrolled = vault
                .list_slots()?
                .iter()
                .any(|slot| enrolled_bio_ids.contains(&slot.slot_id));
            if !has_enrolled {
                *soft_capsule = None;
            }
        }
        Ok(())
    }

    /// Epoch-bound variant of [`Self::refresh_soft_capsule_after_enrollment`] verifying that the
    /// session is still `State::Unlocked` for `(expected_profile_id, expected_unlock_epoch)` after
    /// interactive biometric presence verification completes outside `Session`'s mutex.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `expected_profile_id` - Profile UUID verified before dropping the session mutex.
    /// * `expected_unlock_epoch` - Unlock epoch verified before dropping the session mutex.
    /// * `slot_id` - Active unlock slot UUID bound into the capsule AAD.
    /// * `password` - Verified Master Password sealed into the capsule.
    /// * `keyfile_factor` - Optional 32-byte derived `.key` factor sealed into the capsule.
    /// * `fido2_pin` - Optional FIDO2 PIN sealed into the capsule.
    /// * `yubikey_serial` - Optional YubiKey serial number required on resume.
    /// * `requires_yubikey` - Whether resuming `slot_id` requires a YubiKey hardware challenge.
    ///
    /// # Returns
    /// * `Ok(())` after populating `soft_capsule` (if eligible), or `Err(VaultError::AuthenticationFailed)` if the session locked or switched epochs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn refresh_soft_capsule_after_enrollment_bound(
        &mut self,
        now: Instant,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
        slot_id: Uuid,
        password: &str,
        keyfile_factor: Option<&LockedKey>,
        fido2_pin: Option<SensitiveString>,
        yubikey_serial: Option<u32>,
        requires_yubikey: bool,
    ) -> Result<(), VaultError> {
        if !self.matches_unlocked_epoch(now, expected_profile_id, expected_unlock_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        self.refresh_soft_capsule_after_enrollment(
            slot_id,
            password,
            keyfile_factor,
            fido2_pin,
            yubikey_serial,
            requires_yubikey,
        )
    }

    /// Epoch-bound variant of [`Self::clear_soft_capsule_if_no_enrolled_biometric`] verifying
    /// `(expected_profile_id, expected_unlock_epoch)` before inspecting remaining unlock slots.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `expected_profile_id` - Profile UUID verified during human Step-Up authentication.
    /// * `expected_unlock_epoch` - Unlock epoch verified during human Step-Up authentication.
    ///
    /// # Returns
    /// * `Ok(())` after clearing `soft_capsule` if no biometric slots remain, or `Err(VaultError)` on epoch mismatch or SQLite error.
    pub(crate) fn clear_soft_capsule_if_no_enrolled_biometric_bound(
        &mut self,
        now: Instant,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
    ) -> Result<(), VaultError> {
        if !self.matches_unlocked_epoch(now, expected_profile_id, expected_unlock_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        self.clear_soft_capsule_if_no_enrolled_biometric()
    }

    /// Refreshes `blind_channel_id` on the active `Unlocked` profile only when still matching
    /// `(expected_profile_id, expected_unlock_epoch)`.
    ///
    /// # Arguments
    /// * `expected_profile_id` - Profile UUID bound to the active `RotateRecoveryKit` transaction.
    /// * `expected_unlock_epoch` - Unlock epoch bound to the active `RotateRecoveryKit` transaction.
    /// * `blind_channel_id` - New 64-character lowercase hex blind channel directory name.
    ///
    /// # Returns
    /// * `()` after updating `profile.blind_channel_id` on a matching unlocked session.
    pub fn update_active_profile_channel_bound(
        &mut self,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
        blind_channel_id: String,
    ) {
        if let State::Unlocked {
            profile,
            unlock_epoch,
            ..
        } = &mut self.state
            && profile.profile_id == expected_profile_id
            && *unlock_epoch == expected_unlock_epoch
        {
            profile.blind_channel_id = blind_channel_id;
        }
    }

    /// Returns the active `VaultProfileEntry` only while `Unlocked` without touching user activity.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`] used to enforce timeouts first.
    ///
    /// # Returns
    /// * `Some(VaultProfileEntry)` when `Unlocked`, or `None` when `SoftLocked` or `ColdLocked`.
    pub fn active_profile_background(&mut self, now: Instant) -> Option<VaultProfileEntry> {
        self.enforce_timeouts(now);
        match &self.state {
            State::Unlocked { profile, .. } => Some(profile.clone()),
            State::SoftLocked { .. } | State::ColdLocked => None,
        }
    }

    /// Epoch-bound variant of [`Self::mark_lookout_step_up_verified`] that verifies the session is
    /// still `State::Unlocked` for `(expected_profile_id, expected_unlock_epoch)` before recording
    /// Lookout Step-Up authorization.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `expected_profile_id` - Profile UUID verified during Step-Up authentication.
    /// * `expected_unlock_epoch` - Unlock epoch verified during Step-Up authentication.
    ///
    /// # Returns
    /// * `Ok(())` when the session still matches and `lookout_step_up_verified` is recorded, or
    ///   `Err(VaultError::AuthenticationFailed)` if locked or switched mid-flight.
    pub fn mark_lookout_step_up_verified_bound(
        &mut self,
        now: Instant,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
    ) -> Result<(), VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked {
            profile,
            unlock_epoch,
            lookout_step_up_verified,
            ..
        } = &mut self.state
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        if profile.profile_id != expected_profile_id || *unlock_epoch != expected_unlock_epoch {
            return Err(VaultError::AuthenticationFailed);
        }
        *lookout_step_up_verified = true;
        Ok(())
    }

    /// Records that the user completed Step-Up authorization for Lookout during this unlock session.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`] used to enforce timeouts before updating state.
    ///
    /// # Returns
    /// * `()` after marking `lookout_step_up_verified = true` if still `Unlocked`.
    pub fn mark_lookout_step_up_verified(&mut self, now: Instant) {
        self.enforce_timeouts(now);
        if let State::Unlocked {
            lookout_step_up_verified,
            ..
        } = &mut self.state
        {
            *lookout_step_up_verified = true;
        }
    }

    /// Checks whether Lookout Step-Up authorization was already completed during this unlock session.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`] used to enforce timeouts first.
    ///
    /// # Returns
    /// * `true` when `Unlocked` with `lookout_step_up_verified == true`; `false` otherwise.
    pub fn is_lookout_step_up_verified(&mut self, now: Instant) -> bool {
        self.enforce_timeouts(now);
        matches!(
            self.state,
            State::Unlocked {
                lookout_step_up_verified: true,
                ..
            }
        )
    }

    /// Monotonic TTL (`60` seconds) granted after verifying Step-Up auth for a protected item.
    pub const ITEM_STEP_UP_LEASE_TTL: Duration = Duration::from_secs(60);

    /// Reports `(profile_id, unlock_epoch, require_step_up, lease_active)` for `item_id` using the
    /// warm `summary_index` in `O(1)` when available (falling back to `vault.get_item_summary`).
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `item_id` - Target item UUID.
    ///
    /// # Returns
    /// Tuple `(profile_id, unlock_epoch, require_step_up, lease_active)` or [`VaultError`] if
    /// locked or the item is missing.
    pub fn item_step_up_status(
        &mut self,
        now: Instant,
        item_id: &Uuid,
    ) -> Result<(Uuid, u64, bool, bool), VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked {
            vault,
            profile,
            unlock_epoch,
            item_step_up_leases,
            summary_index,
            ..
        } = &mut self.state
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        item_step_up_leases.retain(|_, expiry| now < *expiry);
        let lease_active = item_step_up_leases.contains_key(item_id);
        let require_step_up = if let Some(idx) = summary_index.as_deref()
            && idx.is_fresh(
                vault.items_mutation_epoch(),
                vault.current_sqlite_data_version()?,
            )
            && let Some(summary) = idx.get_summaries(&[*item_id]).into_iter().next()
        {
            summary.require_step_up
        } else {
            vault.get_item_summary(item_id)?.require_step_up
        };
        Ok((
            profile.profile_id,
            *unlock_epoch,
            require_step_up,
            lease_active,
        ))
    }

    /// Records a `60s` monotonic Step-Up authorization lease for `item_id` if and only if the
    /// session remains `State::Unlocked` on `(expected_profile_id, expected_unlock_epoch)`.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `expected_profile_id` - Active profile UUID captured before verification.
    /// * `expected_unlock_epoch` - Unlock epoch captured before verification.
    /// * `item_id` - Item UUID whose Step-Up lease is granted.
    ///
    /// # Returns
    /// `true` when the lease was stored, or `false` if the session locked or switched epochs.
    pub fn grant_item_step_up_lease(
        &mut self,
        now: Instant,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
        item_id: Uuid,
    ) -> bool {
        self.enforce_timeouts(now);
        let State::Unlocked {
            profile,
            unlock_epoch,
            item_step_up_leases,
            ..
        } = &mut self.state
        else {
            return false;
        };
        if profile.profile_id != expected_profile_id || *unlock_epoch != expected_unlock_epoch {
            return false;
        }
        item_step_up_leases.retain(|_, expiry| now < *expiry);
        item_step_up_leases.insert(item_id, now + Self::ITEM_STEP_UP_LEASE_TTL);
        true
    }

    /// Lists all active `ssh-agent`-enabled SSH key identities from `summary_index` (`0` SQLite decrypts),
    /// returning an empty vector whenever the session is `ColdLocked` or `SoftLocked`.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// Non-secret [`coyote_vault_core::ssh::SshAgentIdentity`] entries.
    pub fn list_ssh_agent_identities(
        &mut self,
        now: Instant,
    ) -> Vec<coyote_vault_core::ssh::SshAgentIdentity> {
        self.enforce_timeouts(now);
        let State::Unlocked {
            vault,
            summary_index,
            ..
        } = &mut self.state
        else {
            return Vec::new();
        };
        let needs_rebuild = match summary_index.as_deref() {
            Some(idx) => !idx.is_fresh(
                vault.items_mutation_epoch(),
                vault.current_sqlite_data_version().unwrap_or(-1),
            ),
            None => true,
        };
        if needs_rebuild {
            let epoch = vault.items_mutation_epoch();
            let Ok(rebuilt) = VaultSummaryIndex::hydrate(vault, epoch) else {
                return Vec::new();
            };
            *summary_index = Some(Box::new(rebuilt));
        }
        summary_index
            .as_deref()
            .map(VaultSummaryIndex::list_ssh_agent_identities)
            .unwrap_or_default()
    }

    /// Locates an active `ssh-agent`-enabled SSH key matching `target_blob` in constant time
    /// inside `summary_index` (`0` SQLite decrypts on a warm index).
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `target_blob` - Raw OpenSSH binary public-key blob from `SSH_AGENTC_SIGN_REQUEST`.
    ///
    /// # Returns
    /// `Some((profile_id, unlock_epoch, item_id, require_step_up))` or `None`.
    pub fn find_ssh_agent_key_by_blob(
        &mut self,
        now: Instant,
        target_blob: &[u8],
    ) -> Option<(Uuid, u64, Uuid, bool)> {
        self.enforce_timeouts(now);
        let State::Unlocked {
            vault,
            profile,
            unlock_epoch,
            summary_index,
            ..
        } = &mut self.state
        else {
            return None;
        };
        let needs_rebuild = match summary_index.as_deref() {
            Some(idx) => !idx.is_fresh(
                vault.items_mutation_epoch(),
                vault.current_sqlite_data_version().unwrap_or(-1),
            ),
            None => true,
        };
        if needs_rebuild {
            let epoch = vault.items_mutation_epoch();
            let Ok(rebuilt) = VaultSummaryIndex::hydrate(vault, epoch) else {
                return None;
            };
            *summary_index = Some(Box::new(rebuilt));
        }
        let (item_id, require_step_up) = summary_index
            .as_deref()
            .and_then(|idx| idx.find_ssh_agent_key_by_blob(target_blob))?;
        Some((profile.profile_id, *unlock_epoch, item_id, require_step_up))
    }

    /// Returns the active [`VaultProfileEntry`] if and only if the session is `State::Unlocked`
    /// on `(expected_profile_id, expected_unlock_epoch)`.
    ///
    /// # Arguments
    /// * `expected_profile_id` - Expected active profile UUID.
    /// * `expected_unlock_epoch` - Expected active unlock epoch.
    ///
    /// # Returns
    /// `Some(VaultProfileEntry)` on exact match, or `None`.
    pub fn active_profile_if_unlocked_epoch(
        &self,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
    ) -> Option<VaultProfileEntry> {
        match &self.state {
            State::Unlocked {
                profile,
                unlock_epoch,
                ..
            } if profile.profile_id == expected_profile_id
                && *unlock_epoch == expected_unlock_epoch =>
            {
                Some(profile.clone())
            }
            _ => None,
        }
    }

    /// Reports whether `profile_id` currently requires Master Password re-entry before biometric
    /// unlock or biometric Step-Up operations are permitted.
    ///
    /// # Arguments
    /// * `profile_id` - Profile UUID to inspect.
    ///
    /// # Returns
    /// `true` when biometric auth is locked out for `profile_id`; `false` otherwise.
    pub fn is_biometric_locked_for_profile(&self, profile_id: Uuid) -> bool {
        self.biometric_locked_profiles.contains(&profile_id)
    }

    /// Returns the active or soft-locked `VaultProfileEntry`.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`] used to enforce timeouts first.
    ///
    /// # Returns
    /// * `Ok(VaultProfileEntry)` when `Unlocked` or `SoftLocked`, or `Err(VaultError::AuthenticationFailed)` when `ColdLocked`.
    pub fn active_profile(&mut self, now: Instant) -> Result<VaultProfileEntry, VaultError> {
        self.enforce_timeouts(now);
        match &self.state {
            State::Unlocked { profile, .. } | State::SoftLocked { profile, .. } => {
                Ok(profile.clone())
            }
            State::ColdLocked => Err(VaultError::AuthenticationFailed),
        }
    }

    /// Locks the session, transitioning to `SoftLocked` when `!hard` and a valid `SoftCapsule` is
    /// permitted and available, or dropping everything into `ColdLocked` otherwise.
    ///
    /// # Arguments
    /// * `hard` - `true` to force `ColdLocked` and destroy any `SoftCapsule`; `false` to allow soft-lock when eligible.
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * Resulting [`SessionState`] (`SoftLocked` or `ColdLocked`).
    pub fn lock(&mut self, hard: bool, now: Instant) -> SessionState {
        self.enforce_timeouts(now);
        if !hard && self.allow_soft_biometric && self.biometric.is_available() {
            if matches!(
                &self.state,
                State::Unlocked {
                    soft_capsule: Some(_),
                    ..
                }
            ) {
                self.transition_to_soft_lock();
            } else if !matches!(&self.state, State::SoftLocked { .. }) {
                let _ = self.replace_state(State::ColdLocked);
            }
        } else {
            let _ = self.replace_state(State::ColdLocked);
        }
        self.sync_notifier_locked_if_needed();
        self.state()
    }

    /// Immediately drops the unlocked `Vault` and any `SoftCapsule` and marks the profile so
    /// biometric cold-unlock is disabled until human `Master Password + 512-bit .key` succeeds.
    ///
    /// # Arguments
    /// * `fallback_profile_id` - Optional profile UUID to mark when already `ColdLocked`.
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `(SessionState::ColdLocked, affected_profile_id)`.
    pub fn lock_requiring_master_password(
        &mut self,
        fallback_profile_id: Option<Uuid>,
        now: Instant,
    ) -> (SessionState, Option<Uuid>) {
        let resident_id = self.peek_resident_profile_and_keyfiles().0;
        self.enforce_timeouts(now);
        let active_id = resident_id.or(fallback_profile_id);
        if let Some(pid) = active_id {
            self.biometric_locked_profiles.insert(pid);
            self.pending_forced_password_profiles.insert(pid);
        }
        self.last_lock_reason = Some((active_id, LockReasonView::MasterPasswordRequired));
        let _ = self.replace_state(State::ColdLocked);
        self.sync_notifier_locked_if_needed();
        (self.state(), active_id)
    }

    /// Evaluates anti-harvesting velocity bounds **before** decrypting target #10; if tripped,
    /// persists encrypted incident forensics for the prior items into `SlotsManifest`, wakes
    /// `VaultActivityNotifier` (`unlocked: false, seq: 0, locked_by_harvest_guard: true`), and
    /// immediately transitions to `ColdLocked` (dropping both `Vault` and `SoftCapsule`).
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `now_unix` - Current wall-clock Unix timestamp in seconds.
    /// * `item_id` - Target item [`Uuid`] about to be decrypted for a secret-bearing read.
    /// * `access_kind` - [`SecretAccessKind`] classifying the secret access (`ItemReveal`, `SecretCopy`, `Totp`, `PasswordHistory`).
    /// * `operation` - Closure receiving the open `&Vault` and decrypted [`VaultRecord`].
    ///
    /// # Returns
    /// * `Ok(T)` produced by `operation`, `Err(MonitoredAccessError::HarvestLocked)` if the velocity guard cold-locked the session pre-decryption, or `Err(MonitoredAccessError::Vault(_))`.
    pub fn with_vault_monitored_item<T>(
        &mut self,
        now: Instant,
        now_unix: i64,
        item_id: Uuid,
        access_kind: SecretAccessKind,
        operation: impl FnOnce(&Vault, VaultRecord) -> Result<T, VaultError>,
    ) -> Result<T, MonitoredAccessError> {
        self.enforce_timeouts(now);
        let policy = self.anti_harvest_policy;
        let target = HarvestKey {
            kind: SecretTargetKind::Item,
            id: item_id,
        };
        let State::Unlocked {
            vault,
            profile,
            harvest_monitor,
            ..
        } = &mut self.state
        else {
            return Err(MonitoredAccessError::Vault(
                VaultError::AuthenticationFailed,
            ));
        };
        let active_profile_id = profile.profile_id;
        if let Err(incident) =
            harvest_monitor.check_before_decrypt(policy, now, now_unix, target, item_id, None)
        {
            let _ = vault.record_harvest_incident(incident);
            self.biometric_locked_profiles.insert(active_profile_id);
            self.pending_forced_password_profiles
                .insert(active_profile_id);
            self.last_lock_reason = Some((
                Some(active_profile_id),
                LockReasonView::HarvestGuard {
                    detected_at_unix: now_unix,
                },
            ));
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return Err(MonitoredAccessError::HarvestLocked);
        }
        let record = vault.get_item(&item_id)?;
        harvest_monitor.record_decrypted(
            policy,
            now,
            now_unix,
            target,
            item_id,
            record.title.clone(),
            Some(record.item_type),
            false,
            access_kind,
        );
        let recent = harvest_monitor.active_count(now, policy.secret_burst_window);
        self.activity_notifier.on_secret_access(recent);
        let result = operation(vault, record)?;
        self.touch(now);
        Ok(result)
    }

    /// Decrypts `item_id` inside an unlocked session bound to
    /// `(expected_profile_id, expected_unlock_epoch)`, checking the anti-harvesting velocity guard
    /// before decryption and recording secret access strictly after `pre_monitor_check` confirms
    /// the decrypted [`VaultRecord`] is eligible for release.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `now_unix` - Current wall-clock Unix timestamp in seconds.
    /// * `item_id` - Target item [`Uuid`] about to be decrypted.
    /// * `expected_profile_id` - Profile [`Uuid`] bound to the authenticated caller pairing.
    /// * `expected_unlock_epoch` - Unlock epoch captured during pre-decryption authorization.
    /// * `access_kind` - [`SecretAccessKind`] classifying the secret access.
    /// * `pre_monitor_check` - Eligibility gate evaluated on `&VaultRecord` before charging `HarvestMonitor` or firing secret-access notifications.
    /// * `operation` - Closure receiving the open `&Vault` and verified [`VaultRecord`].
    ///
    /// # Returns
    /// * `Ok(T)` produced by `operation`, `Err(MonitoredAccessError::HarvestLocked)` if the velocity guard cold-locked the session pre-decryption, or `Err(MonitoredAccessError::Vault(_))`.
    #[allow(clippy::too_many_arguments)]
    pub fn with_vault_monitored_item_if<T>(
        &mut self,
        now: Instant,
        now_unix: i64,
        item_id: Uuid,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
        access_kind: SecretAccessKind,
        pre_monitor_check: impl FnOnce(&VaultRecord) -> Result<(), VaultError>,
        operation: impl FnOnce(&Vault, VaultRecord) -> Result<T, VaultError>,
    ) -> Result<T, MonitoredAccessError> {
        if !self.matches_unlocked_epoch(now, expected_profile_id, expected_unlock_epoch) {
            return Err(MonitoredAccessError::Vault(
                VaultError::AuthenticationFailed,
            ));
        }
        let policy = self.anti_harvest_policy;
        let target = HarvestKey {
            kind: SecretTargetKind::Item,
            id: item_id,
        };
        let State::Unlocked {
            vault,
            profile,
            harvest_monitor,
            item_step_up_leases,
            ..
        } = &mut self.state
        else {
            return Err(MonitoredAccessError::Vault(
                VaultError::AuthenticationFailed,
            ));
        };
        let active_profile_id = profile.profile_id;
        if active_profile_id != expected_profile_id {
            return Err(MonitoredAccessError::Vault(
                VaultError::AuthenticationFailed,
            ));
        }
        item_step_up_leases.retain(|_, expiry| now < *expiry);
        if vault.get_item_summary(&item_id)?.require_step_up
            && !item_step_up_leases.contains_key(&item_id)
        {
            return Err(MonitoredAccessError::StepUpRequired(
                "This item requires Step-Up authentication before access or modification.",
            ));
        }
        if let Err(incident) =
            harvest_monitor.check_before_decrypt(policy, now, now_unix, target, item_id, None)
        {
            let _ = vault.record_harvest_incident(incident);
            self.biometric_locked_profiles.insert(active_profile_id);
            self.pending_forced_password_profiles
                .insert(active_profile_id);
            self.last_lock_reason = Some((
                Some(active_profile_id),
                LockReasonView::HarvestGuard {
                    detected_at_unix: now_unix,
                },
            ));
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return Err(MonitoredAccessError::HarvestLocked);
        }
        let record = vault.get_item(&item_id)?;
        pre_monitor_check(&record)?;
        harvest_monitor.record_decrypted(
            policy,
            now,
            now_unix,
            target,
            item_id,
            record.title.clone(),
            Some(record.item_type),
            false,
            access_kind,
        );
        let recent = harvest_monitor.active_count(now, policy.secret_burst_window);
        self.activity_notifier.on_secret_access(recent);
        let result = operation(vault, record)?;
        self.touch(now);
        Ok(result)
    }

    /// Evaluates anti-harvesting velocity bounds **before** decrypting file chunk blocks; attached
    /// files share their parent item's logical subject ID so downloading attachments of a single
    /// item never triggers a false positive.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `now_unix` - Current wall-clock Unix timestamp in seconds.
    /// * `file_id` - Target encrypted file or attachment [`Uuid`].
    /// * `access_kind` - [`SecretAccessKind`] classifying the file download/read.
    /// * `operation` - Closure consuming the reassembled [`DecryptedFile`].
    ///
    /// # Returns
    /// * `Ok(T)` produced by `operation`, `Err(MonitoredAccessError::HarvestLocked)` if cold-locked pre-decryption, or `Err(MonitoredAccessError::Vault(_))`.
    pub fn with_vault_monitored_file<T>(
        &mut self,
        now: Instant,
        now_unix: i64,
        file_id: Uuid,
        access_kind: SecretAccessKind,
        operation: impl FnOnce(DecryptedFile) -> Result<T, VaultError>,
    ) -> Result<T, MonitoredAccessError> {
        self.enforce_timeouts(now);
        let policy = self.anti_harvest_policy;
        let State::Unlocked {
            vault,
            profile,
            harvest_monitor,
            item_step_up_leases,
            ..
        } = &mut self.state
        else {
            return Err(MonitoredAccessError::Vault(
                VaultError::AuthenticationFailed,
            ));
        };
        let active_profile_id = profile.profile_id;
        let summary = vault
            .get_file_summary(&file_id)
            .map_err(|error| match error {
                VaultError::FileNotFound(id) => VaultError::ItemNotFound(id),
                other => other,
            })?;
        if let Some(parent_id) = summary.parent_id {
            item_step_up_leases.retain(|_, expiry| now < *expiry);
            if vault.get_item_summary(&parent_id)?.require_step_up
                && !item_step_up_leases.contains_key(&parent_id)
            {
                return Err(MonitoredAccessError::StepUpRequired(
                    "This item requires Step-Up authentication before access or modification.",
                ));
            }
        }
        let target = match summary.parent_id {
            Some(parent_id) => HarvestKey {
                kind: SecretTargetKind::Item,
                id: parent_id,
            },
            None => HarvestKey {
                kind: SecretTargetKind::File,
                id: file_id,
            },
        };
        if let Err(incident) = harvest_monitor.check_before_decrypt(
            policy,
            now,
            now_unix,
            target,
            file_id,
            Some(summary.filename.clone()),
        ) {
            let _ = vault.record_harvest_incident(incident);
            self.biometric_locked_profiles.insert(active_profile_id);
            self.pending_forced_password_profiles
                .insert(active_profile_id);
            self.last_lock_reason = Some((
                Some(active_profile_id),
                LockReasonView::HarvestGuard {
                    detected_at_unix: now_unix,
                },
            ));
            let _ = self.replace_state(State::ColdLocked);
            self.sync_notifier_locked_if_needed();
            return Err(MonitoredAccessError::HarvestLocked);
        }
        let file = vault.get_file(&file_id)?;
        harvest_monitor.record_decrypted(
            policy,
            now,
            now_unix,
            target,
            file_id,
            summary.filename.clone(),
            None,
            true,
            access_kind,
        );
        let recent = harvest_monitor.active_count(now, policy.secret_burst_window);
        self.activity_notifier.on_secret_access(recent);
        let result = operation(file)?;
        self.touch(now);
        Ok(result)
    }

    /// Epoch-bound variant of [`Self::with_vault_monitored_file`] ensuring `State::Unlocked` still
    /// matches `(expected_profile_id, expected_unlock_epoch)` after output-path validation ran
    /// outside `Session`'s mutex.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `now_unix` - Current wall-clock Unix timestamp in seconds.
    /// * `expected_profile_id` - Profile UUID captured during pre-read path validation.
    /// * `expected_unlock_epoch` - Unlock epoch captured during pre-read path validation.
    /// * `file_id` - Target encrypted file or attachment [`Uuid`].
    /// * `access_kind` - [`SecretAccessKind`] classifying the file download/read.
    /// * `operation` - Closure consuming the reassembled [`DecryptedFile`].
    ///
    /// # Returns
    /// * `Ok(T)` produced by `operation`, `Err(MonitoredAccessError::HarvestLocked)` if cold-locked
    ///   pre-decryption, or `Err(MonitoredAccessError::Vault(_))` on lock/epoch mismatch or vault error.
    #[allow(clippy::too_many_arguments)]
    pub fn with_vault_monitored_file_bound<T>(
        &mut self,
        now: Instant,
        now_unix: i64,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
        file_id: Uuid,
        access_kind: SecretAccessKind,
        operation: impl FnOnce(DecryptedFile) -> Result<T, VaultError>,
    ) -> Result<T, MonitoredAccessError> {
        if !self.matches_unlocked_epoch(now, expected_profile_id, expected_unlock_epoch) {
            return Err(MonitoredAccessError::Vault(
                VaultError::AuthenticationFailed,
            ));
        }
        self.with_vault_monitored_file(now, now_unix, file_id, access_kind, operation)
    }

    /// Enforces timeouts, runs `operation` against `&Vault` while `Unlocked`, and refreshes foreground user activity on success.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `operation` - Read-only closure executed against the open [`Vault`].
    ///
    /// # Returns
    /// * `Ok(T)` returned by `operation`, or `Err(VaultError::AuthenticationFailed)` when locked (or any error from `operation`).
    pub fn with_vault<T>(
        &mut self,
        now: Instant,
        operation: impl FnOnce(&Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked { vault, .. } = &self.state else {
            return Err(VaultError::AuthenticationFailed);
        };
        let result = operation(vault)?;
        self.touch(now);
        Ok(result)
    }

    /// Enforces timeouts, runs `operation` against `&mut Vault` while `Unlocked`, and refreshes foreground user activity on success.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `operation` - Mutable closure executed against the open [`Vault`].
    ///
    /// # Returns
    /// * `Ok(T)` returned by `operation`, or `Err(VaultError::AuthenticationFailed)` when locked (or any error from `operation`).
    pub fn with_vault_mut<T>(
        &mut self,
        now: Instant,
        operation: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked { vault, .. } = &mut self.state else {
            return Err(VaultError::AuthenticationFailed);
        };
        let result = operation(vault)?;
        self.touch(now);
        Ok(result)
    }

    /// Enforces timeouts and runs `operation` against `&Vault` without advancing `last_activity` (for background sync/maintenance).
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `operation` - Read-only background closure executed against the open [`Vault`].
    ///
    /// # Returns
    /// * `Ok(T)` returned by `operation`, or `Err(VaultError::AuthenticationFailed)` when not `Unlocked`.
    pub fn with_vault_background<T>(
        &mut self,
        now: Instant,
        operation: impl FnOnce(&Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked { vault, .. } = &self.state else {
            return Err(VaultError::AuthenticationFailed);
        };
        operation(vault)
    }

    /// Enforces timeouts and runs `operation` against `&mut Vault` without advancing `last_activity` (so background merges never extend idle auto-lock).
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `operation` - Mutable background closure executed against the open [`Vault`].
    ///
    /// # Returns
    /// * `Ok(T)` returned by `operation`, or `Err(VaultError::AuthenticationFailed)` when not `Unlocked`.
    pub fn with_vault_mut_background<T>(
        &mut self,
        now: Instant,
        operation: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked { vault, .. } = &mut self.state else {
            return Err(VaultError::AuthenticationFailed);
        };
        operation(vault)
    }

    /// Enforces timeouts, verifies that `State::Unlocked` still matches `(expected_profile_id, expected_unlock_epoch)`,
    /// and runs `operation` against `&Vault` (refreshing foreground activity only when `!background`).
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `expected_profile_id` - Profile UUID required to match the open session.
    /// * `expected_unlock_epoch` - Monotonic unlock epoch required to match the open session.
    /// * `background` - `true` to preserve idle timers; `false` to refresh foreground activity.
    /// * `operation` - Read-only closure executed against `&Vault`.
    ///
    /// # Returns
    /// * `Ok(T)` from `operation`, or `Err(VaultError::AuthenticationFailed)` if locked, switched, or epoch-mismatched.
    pub fn with_vault_bound<T>(
        &mut self,
        now: Instant,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
        background: bool,
        operation: impl FnOnce(&Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked {
            vault,
            profile,
            unlock_epoch,
            ..
        } = &self.state
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        if profile.profile_id != expected_profile_id || *unlock_epoch != expected_unlock_epoch {
            return Err(VaultError::AuthenticationFailed);
        }
        let result = operation(vault)?;
        if !background {
            self.touch(now);
        }
        Ok(result)
    }

    /// Enforces timeouts, verifies that `State::Unlocked` still matches `(expected_profile_id, expected_unlock_epoch)`,
    /// and runs `operation` against `&mut Vault` (refreshing foreground activity only when `!background`).
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `expected_profile_id` - Profile UUID required to match the open session.
    /// * `expected_unlock_epoch` - Monotonic unlock epoch required to match the open session.
    /// * `background` - `true` to preserve idle timers; `false` to refresh foreground activity.
    /// * `operation` - Mutable closure executed against `&mut Vault`.
    ///
    /// # Returns
    /// * `Ok(T)` from `operation`, or `Err(VaultError::AuthenticationFailed)` if locked, switched, or epoch-mismatched.
    pub fn with_vault_mut_bound<T>(
        &mut self,
        now: Instant,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
        background: bool,
        operation: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked {
            vault,
            profile,
            unlock_epoch,
            ..
        } = &mut self.state
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        if profile.profile_id != expected_profile_id || *unlock_epoch != expected_unlock_epoch {
            return Err(VaultError::AuthenticationFailed);
        }
        let result = operation(vault)?;
        if !background {
            self.touch(now);
        }
        Ok(result)
    }

    /// Accesses the unlocked non-secret [`crate::summary_index::VaultSummaryIndex`], hydrating or
    /// refreshing it automatically whenever `(items_mutation_epoch, sqlite_data_version)` changes.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `operation` - Closure receiving `(&Vault, &mut VaultSummaryIndex)`.
    ///
    /// # Returns
    /// * `Ok(T)` returned by `operation`, or `Err(VaultError)` when locked or hydration fails.
    pub(crate) fn with_summary_index<T>(
        &mut self,
        now: Instant,
        operation: impl FnOnce(
            &Vault,
            &mut crate::summary_index::VaultSummaryIndex,
        ) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked {
            vault,
            summary_index,
            ..
        } = &mut self.state
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        let epoch = vault.items_mutation_epoch();
        let dv = vault.current_sqlite_data_version()?;
        let fresh = summary_index
            .as_ref()
            .is_some_and(|index| index.is_fresh(epoch, dv));
        if !fresh {
            *summary_index = Some(Box::new(crate::summary_index::VaultSummaryIndex::hydrate(
                vault, epoch,
            )?));
        }
        let Some(index) = summary_index.as_deref_mut() else {
            return Err(VaultError::AuthenticationFailed);
        };
        let result = operation(vault, index)?;
        self.touch(now);
        Ok(result)
    }

    /// Epoch-bound variant of [`Self::peek_fresh_export_summaries`] verifying that the session is
    /// still `State::Unlocked` for `(expected_profile_id, expected_unlock_epoch)` after Step-Up
    /// authentication completes.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    /// * `expected_profile_id` - Profile UUID verified during Step-Up authentication.
    /// * `expected_unlock_epoch` - Unlock epoch verified during Step-Up authentication.
    /// * `include_trashed` - Whether trashed items should be included in the returned summaries.
    ///
    /// # Returns
    /// * `Ok(Some(Vec<ItemSummary>))` when a fresh `VaultSummaryIndex` is live on the matching
    ///   session, `Ok(None)` when not yet hydrated, or `Err(VaultError::AuthenticationFailed)` if
    ///   the session locked or switched epochs.
    pub(crate) fn peek_fresh_export_summaries_bound(
        &mut self,
        now: Instant,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
        include_trashed: bool,
    ) -> Result<Option<Vec<coyote_vault_core::storage::ItemSummary>>, VaultError> {
        if !self.matches_unlocked_epoch(now, expected_profile_id, expected_unlock_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(self.peek_fresh_export_summaries(include_trashed))
    }

    /// Clones export-header [`coyote_vault_core::storage::ItemSummary`] entries directly from a
    /// fresh unlocked [`crate::summary_index::VaultSummaryIndex`] when already hydrated in RAM so
    /// `ExportVaultToPath` avoids a redundant `100,000`-row `vault_items` summary scan.
    ///
    /// # Arguments
    /// * `include_trashed` - Whether trashed items should be included in the returned summaries.
    ///
    /// # Returns
    /// * `Some(Vec<ItemSummary>)` when an up-to-date `VaultSummaryIndex` is live; `None` otherwise.
    pub(crate) fn peek_fresh_export_summaries(
        &self,
        include_trashed: bool,
    ) -> Option<Vec<coyote_vault_core::storage::ItemSummary>> {
        let State::Unlocked {
            vault,
            summary_index: Some(index),
            ..
        } = &self.state
        else {
            return None;
        };
        let dv = vault.current_sqlite_data_version().ok()?;
        if !index.is_fresh(vault.items_mutation_epoch(), dv) {
            return None;
        }
        Some(index.export_core_summaries(include_trashed))
    }

    /// Projects [`crate::protocol::BreachAuditStatusView`] for the active unlocked profile without
    /// resetting inactivity auto-lock: returns immediately in `O(1)` (`0` `vault_items` decryptions)
    /// when `breach_cache` is empty or `CachedBreachProjection` matches `(items_mutation_epoch,
    /// breach_cache_mutation_epoch, sqlite_data_version, last_breach_audit_at_unix)`.
    ///
    /// # Arguments
    /// * `now` - Monotonic timestamp for timeout enforcement without touching user activity.
    /// * `coordinator` - Shared [`crate::integrations::BreachAuditCoordinator`] queried for live job progress.
    ///
    /// # Returns
    /// * `Ok(BreachAuditStatusView)` combining cached/projected findings with live progress, or
    ///   `Err(VaultError)` when the session is locked or SQLite verification fails.
    pub(crate) fn project_breach_audit_status_background(
        &mut self,
        now: Instant,
        coordinator: &crate::integrations::BreachAuditCoordinator,
    ) -> Result<crate::protocol::BreachAuditStatusView, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked {
            vault,
            profile,
            breach_projection,
            ..
        } = &mut self.state
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        let profile_id = profile.profile_id;
        let items_epoch = vault.items_mutation_epoch();
        let dv = vault.current_sqlite_data_version()?;
        let (is_empty, last_checked, breach_epoch) = vault.breach_cache_meta()?;
        let progress = coordinator.snapshot_progress(profile_id);
        if is_empty {
            *breach_projection = None;
            let (running, mut phase, completed_steps, total_steps, error_message) = progress;
            if !running
                && phase == crate::protocol::BreachAuditPhase::Idle
                && last_checked.is_some()
            {
                phase = crate::protocol::BreachAuditPhase::Completed;
            }
            return Ok(crate::protocol::BreachAuditStatusView {
                running,
                phase,
                completed_steps,
                total_steps,
                checked_at_unix: last_checked,
                compromised_passwords: 0,
                breached_sites: 0,
                breached_accounts: 0,
                error_message,
                findings: Vec::new(),
            });
        }
        if let Some(cached) = breach_projection.as_ref()
            && cached.items_mutation_epoch == items_epoch
            && cached.breach_cache_mutation_epoch == breach_epoch
            && cached.sqlite_data_version == dv
            && cached.last_breach_audit_at_unix == last_checked
        {
            let (running, mut phase, completed_steps, total_steps, error_message) = progress;
            if !running
                && phase == crate::protocol::BreachAuditPhase::Idle
                && last_checked.is_some()
            {
                phase = crate::protocol::BreachAuditPhase::Completed;
            }
            return Ok(crate::protocol::BreachAuditStatusView {
                running,
                phase,
                completed_steps,
                total_steps,
                checked_at_unix: last_checked,
                compromised_passwords: cached.compromised_passwords,
                breached_sites: cached.breached_sites,
                breached_accounts: cached.breached_accounts,
                error_message,
                findings: cached.findings.clone(),
            });
        }
        // Extract positive findings and release `manifest_cache`'s `RefCell` borrow BEFORE calling
        // any `Vault` methods (`collect_breach_candidates_for_ids` -> `ensure_pool_verified`).
        let (checked_at_unix, positive_entries) =
            vault.project_with_security_state(|security_state| {
                let positives: Vec<coyote_vault_core::lookout::PersistedBreachEntry> =
                    security_state
                        .breach_cache
                        .iter()
                        .filter(|entry| entry.has_positive_finding())
                        .cloned()
                        .collect();
                Ok((security_state.last_breach_audit_at_unix, positives))
            })?;

        if positive_entries.is_empty() {
            let (running, mut phase, completed_steps, total_steps, error_message) = progress;
            if !running
                && phase == crate::protocol::BreachAuditPhase::Idle
                && checked_at_unix.is_some()
            {
                phase = crate::protocol::BreachAuditPhase::Completed;
            }
            let view = crate::protocol::BreachAuditStatusView {
                running,
                phase,
                completed_steps,
                total_steps,
                checked_at_unix,
                compromised_passwords: 0,
                breached_sites: 0,
                breached_accounts: 0,
                error_message,
                findings: Vec::new(),
            };
            *breach_projection = Some(Box::new(CachedBreachProjection {
                items_mutation_epoch: items_epoch,
                breach_cache_mutation_epoch: breach_epoch,
                sqlite_data_version: dv,
                last_breach_audit_at_unix: view.checked_at_unix,
                compromised_passwords: 0,
                breached_sites: 0,
                breached_accounts: 0,
                findings: Vec::new(),
            }));
            return Ok(view);
        }

        let positive_ids: Vec<Uuid> = positive_entries.iter().map(|entry| entry.item_id).collect();
        let candidates = vault.collect_breach_candidates_for_ids(&positive_ids)?;

        let post_items_epoch = vault.items_mutation_epoch();
        let post_dv = vault.current_sqlite_data_version()?;
        let (_, post_last_checked, post_breach_epoch) = vault.breach_cache_meta()?;
        if post_items_epoch == items_epoch
            && post_dv == dv
            && post_breach_epoch == breach_epoch
            && post_last_checked == checked_at_unix
        {
            let view = crate::integrations::project_breach_findings(
                &candidates,
                &positive_entries,
                checked_at_unix,
                progress,
            );
            *breach_projection = Some(Box::new(CachedBreachProjection {
                items_mutation_epoch: items_epoch,
                breach_cache_mutation_epoch: breach_epoch,
                sqlite_data_version: dv,
                last_breach_audit_at_unix: view.checked_at_unix,
                compromised_passwords: view.compromised_passwords,
                breached_sites: view.breached_sites,
                breached_accounts: view.breached_accounts,
                findings: view.findings.clone(),
            }));
            Ok(view)
        } else {
            vault.project_with_security_state(|security_state| {
                Ok(crate::integrations::project_breach_findings(
                    &candidates,
                    &security_state.breach_cache,
                    security_state.last_breach_audit_at_unix,
                    progress,
                ))
            })
        }
    }

    /// Checks whether an external SQLite writer (such as a standalone `coyote` CLI process) committed
    /// changes to `cache_vault_path` since the last poll and whether outbound blind-pool sync is
    /// pending, without touching inactivity auto-lock.
    ///
    /// # Arguments
    /// * `now` - Monotonic timestamp for timeout enforcement.
    /// * `expected_profile_id` - Profile UUID bound to the active background sync pass.
    /// * `expected_unlock_epoch` - Monotonic `unlock_epoch` bound to the active background sync pass.
    ///
    /// # Returns
    /// * `Ok((external_data_version_changed, has_pending_outbound_sync))`, or
    ///   `Err(VaultError::AuthenticationFailed)` if locked or bound to a different epoch.
    pub(crate) fn poll_external_sqlite_mutation_background(
        &mut self,
        now: Instant,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
    ) -> Result<(bool, bool), VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked {
            vault,
            profile,
            unlock_epoch,
            last_observed_sqlite_data_version,
            ..
        } = &mut self.state
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        if profile.profile_id != expected_profile_id || *unlock_epoch != expected_unlock_epoch {
            return Err(VaultError::AuthenticationFailed);
        }
        let current_dv = vault.current_sqlite_data_version()?;
        let external_changed = current_dv != *last_observed_sqlite_data_version;
        if external_changed {
            *last_observed_sqlite_data_version = current_dv;
        }
        let pending_outbound = vault.has_pending_outbound_sync()?;
        Ok((external_changed, pending_outbound))
    }

    /// Incrementally updates `item_ids` in the unlocked summary index in `O(|item_ids|)` after a
    /// single-record mutation without rescanning `vault_items`.
    ///
    /// # Arguments
    /// * `item_ids` - Slice of mutated item UUIDs (or empty when a standalone unattached file mutated).
    ///
    /// # Returns
    /// * `()` after incrementally upserting/removing `item_ids` (or invalidating `summary_index` if multi-step).
    pub(crate) fn sync_summary_index_items(&mut self, item_ids: &[Uuid]) {
        let State::Unlocked {
            vault,
            summary_index,
            ..
        } = &mut self.state
        else {
            return;
        };
        let Some(index) = summary_index.as_deref_mut() else {
            return;
        };
        let epoch = vault.items_mutation_epoch();
        let Ok(dv) = vault.current_sqlite_data_version() else {
            *summary_index = None;
            return;
        };
        if !index.can_advance_single_step(epoch, dv) {
            *summary_index = None;
            return;
        }
        if item_ids.is_empty() {
            // Mutation touched no Real item summaries (e.g. standalone unattached file); advance epoch.
            index.advance_epoch(epoch, dv);
            return;
        }
        for id in item_ids {
            match vault.get_item_summary(id) {
                Ok(summary) => index.upsert_item(summary, epoch, dv),
                Err(VaultError::ItemNotFound(_)) => index.remove_item(id, epoch, dv),
                Err(_) => {
                    *summary_index = None;
                    return;
                }
            }
        }
    }

    /// Incrementally upserts a pre-projected [`coyote_vault_core::storage::ItemSummary`] into the
    /// unlocked summary index without re-reading or re-decrypting the item row from SQLite.
    ///
    /// # Arguments
    /// * `summary` - Fresh [`coyote_vault_core::storage::ItemSummary`] produced by the committed mutation.
    ///
    /// # Returns
    /// * `()` after updating the summary index in `O(log N)` (or invalidating it if multi-step).
    pub(crate) fn sync_summary_index_upserted_summary(
        &mut self,
        summary: coyote_vault_core::storage::ItemSummary,
    ) {
        let State::Unlocked {
            vault,
            summary_index,
            ..
        } = &mut self.state
        else {
            return;
        };
        let Some(index) = summary_index.as_deref_mut() else {
            return;
        };
        let epoch = vault.items_mutation_epoch();
        let Ok(dv) = vault.current_sqlite_data_version() else {
            *summary_index = None;
            return;
        };
        if !index.can_advance_single_step(epoch, dv) {
            *summary_index = None;
            return;
        }
        index.upsert_item(summary, epoch, dv);
    }

    /// Incrementally removes a batch of purged record UUIDs (such as `EmptyTrash` targets) from the
    /// unlocked summary index in `O(|item_ids| log N)` without rescanning active items.
    ///
    /// # Arguments
    /// * `item_ids` - Slice of purged record UUIDs returned by `Vault::empty_trash_ids`.
    ///
    /// # Returns
    /// * `()` after pruning removed items and advancing the index freshness epoch.
    pub(crate) fn sync_summary_index_removed_items(&mut self, item_ids: &[Uuid]) {
        let State::Unlocked {
            vault,
            summary_index,
            ..
        } = &mut self.state
        else {
            return;
        };
        let Some(index) = summary_index.as_deref_mut() else {
            return;
        };
        let epoch = vault.items_mutation_epoch();
        let Ok(dv) = vault.current_sqlite_data_version() else {
            *summary_index = None;
            return;
        };
        if !index.can_advance_single_step(epoch, dv) {
            *summary_index = None;
            return;
        }
        if item_ids.is_empty() {
            index.advance_epoch(epoch, dv);
            return;
        }
        if item_ids.len() > 64 {
            index.invalidate_cached_sort();
        }
        for id in item_ids {
            index.remove_item(id, epoch, dv);
        }
    }

    /// Incrementally removes `item_id` from the unlocked summary index in `O(1)`.
    ///
    /// # Arguments
    /// * `item_id` - UUID of the permanently deleted item.
    ///
    /// # Returns
    /// * `()` after removing `item_id` (or invalidating `summary_index` if epoch jumped).
    pub(crate) fn sync_summary_index_removed_item(&mut self, item_id: Uuid) {
        let State::Unlocked {
            vault,
            summary_index,
            ..
        } = &mut self.state
        else {
            return;
        };
        let Some(index) = summary_index.as_deref_mut() else {
            return;
        };
        let epoch = vault.items_mutation_epoch();
        let Ok(dv) = vault.current_sqlite_data_version() else {
            *summary_index = None;
            return;
        };
        if !index.can_advance_single_step(epoch, dv) {
            *summary_index = None;
            return;
        }
        index.remove_item(&item_id, epoch, dv);
    }

    /// Incrementally synchronizes personal and shared folder names in the unlocked summary index.
    ///
    /// # Arguments
    /// * `deleted_personal_folder_id` - Optional deleted Personal Folder UUID to unfile immediately.
    ///
    /// # Returns
    /// * `()` after refreshing folder maps on any hydrated summary index.
    pub(crate) fn sync_summary_index_folders(&mut self, deleted_personal_folder_id: Option<Uuid>) {
        self.sync_summary_index_folders_and_items(deleted_personal_folder_id, &[]);
    }

    /// Incrementally synchronizes personal/shared folder names and refreshes `updated_item_ids`
    /// (for example items unfiled during `DeletePersonalFolder`) in `O(|updated_item_ids|)`.
    ///
    /// # Arguments
    /// * `deleted_personal_folder_id` - Optional deleted Personal Folder UUID.
    /// * `updated_item_ids` - Slice of item UUIDs modified alongside the folder mutation.
    ///
    /// # Returns
    /// * `()` after updating affected item summaries and folder maps (or clearing `summary_index` if stale).
    pub(crate) fn sync_summary_index_folders_and_items(
        &mut self,
        deleted_personal_folder_id: Option<Uuid>,
        updated_item_ids: &[Uuid],
    ) {
        let State::Unlocked {
            vault,
            summary_index,
            ..
        } = &mut self.state
        else {
            return;
        };
        let Some(index) = summary_index.as_deref_mut() else {
            return;
        };
        let epoch = vault.items_mutation_epoch();
        let Ok(dv) = vault.current_sqlite_data_version() else {
            *summary_index = None;
            return;
        };
        if !index.can_advance_single_step(epoch, dv) {
            *summary_index = None;
            return;
        }
        let (Ok(personal), Ok(shared)) =
            (vault.list_personal_folders(), vault.list_shared_folders())
        else {
            *summary_index = None;
            return;
        };
        index.sync_folders(&personal, &shared, deleted_personal_folder_id, epoch, dv);
        if updated_item_ids.len() > 64 {
            index.invalidate_cached_sort();
        }
        if updated_item_ids.is_empty() {
            return;
        }
        let mut sorted_ids = updated_item_ids.to_vec();
        if sorted_ids.len() > 16 {
            sorted_ids.sort_unstable();
        }
        match vault.get_item_summaries_for_ids(&sorted_ids) {
            Ok(batch) => {
                for (id, summary_opt) in batch {
                    match summary_opt {
                        Some(summary) => index.upsert_item(summary, epoch, dv),
                        None => index.remove_item(&id, epoch, dv),
                    }
                }
            }
            Err(_) => {
                *summary_index = None;
            }
        }
    }

    /// Incrementally synchronizes personal/shared folder names and upserts pre-projected
    /// [`coyote_vault_core::storage::ItemSummary`] entries produced during a bulk `.1pux` or `.kdbx`
    /// import with zero post-commit SQLite row decryptions.
    ///
    /// # Arguments
    /// * `deleted_personal_folder_id` - Optional deleted Personal Folder UUID.
    /// * `summaries` - Pre-projected [`coyote_vault_core::storage::ItemSummary`] vector from the committed import.
    ///
    /// # Returns
    /// * `()` after updating folder maps and upserting all imported item summaries (or clearing `summary_index` if stale).
    pub(crate) fn sync_summary_index_folders_and_summaries(
        &mut self,
        deleted_personal_folder_id: Option<Uuid>,
        summaries: Vec<coyote_vault_core::storage::ItemSummary>,
    ) {
        let State::Unlocked {
            vault,
            summary_index,
            ..
        } = &mut self.state
        else {
            return;
        };
        let Some(index) = summary_index.as_deref_mut() else {
            return;
        };
        let epoch = vault.items_mutation_epoch();
        let Ok(dv) = vault.current_sqlite_data_version() else {
            *summary_index = None;
            return;
        };
        if !index.can_advance_single_step(epoch, dv) {
            *summary_index = None;
            return;
        };
        let (Ok(personal), Ok(shared)) =
            (vault.list_personal_folders(), vault.list_shared_folders())
        else {
            *summary_index = None;
            return;
        };
        index.sync_folders(&personal, &shared, deleted_personal_folder_id, epoch, dv);
        if summaries.len() > 64 {
            index.invalidate_cached_sort();
        }
        for summary in summaries {
            index.upsert_item(summary, epoch, dv);
        }
    }

    /// Reads the currently resident `(profile_id, active_keyfile_paths)` across `Unlocked` and
    /// `SoftLocked` states **without** running `enforce_timeouts(now)` first so Distress wiping and
    /// hard-lock sync drains never drop active keyfile paths or profile IDs if a timeout just elapsed.
    ///
    /// # Arguments
    /// * `&self` - Immutable [`Session`] reference.
    ///
    /// # Returns
    /// `(Some(profile_id), active_keyfile_paths)` when `Unlocked` or `SoftLocked`; `(None, Vec::new())` when `ColdLocked`.
    pub(crate) fn peek_resident_profile_and_keyfiles(&self) -> (Option<Uuid>, Vec<PathBuf>) {
        match &self.state {
            State::SoftLocked {
                profile,
                active_keyfile_paths,
                ..
            }
            | State::Unlocked {
                profile,
                active_keyfile_paths,
                ..
            } => (Some(profile.profile_id), active_keyfile_paths.clone()),
            State::ColdLocked => (None, Vec::new()),
        }
    }

    /// Returns `(profile_id, resident_unlock_epoch)` for the currently resident `Unlocked` or
    /// `SoftLocked` session without touching timeout or activity timestamps.
    ///
    /// # Arguments
    /// * `&self` - Immutable [`Session`] reference.
    ///
    /// # Returns
    /// * `Some((profile_id, unlock_epoch))` when `Unlocked` or `SoftLocked`; `None` when `ColdLocked`.
    pub(crate) fn current_resident_epoch(&self) -> Option<(Uuid, u64)> {
        match &self.state {
            State::Unlocked {
                profile,
                unlock_epoch,
                ..
            } => Some((profile.profile_id, *unlock_epoch)),
            State::SoftLocked {
                profile,
                origin_unlock_epoch,
                ..
            } => Some((profile.profile_id, *origin_unlock_epoch)),
            State::ColdLocked => None,
        }
    }

    /// Returns the `cache_vault_path` of the currently `Unlocked` session strictly when it matches
    /// `(expected_profile_id, expected_unlock_epoch)`.
    ///
    /// # Arguments
    /// * `&self` - Immutable [`Session`] reference.
    /// * `expected_profile_id` - Expected profile UUID.
    /// * `expected_unlock_epoch` - Expected monotonic `unlock_epoch`.
    ///
    /// # Returns
    /// `Some(PathBuf)` when `State::Unlocked` matches `(expected_profile_id, expected_unlock_epoch)`; `None` otherwise.
    pub(crate) fn current_vault_path_bound(
        &self,
        expected_profile_id: Uuid,
        expected_unlock_epoch: u64,
    ) -> Option<PathBuf> {
        match &self.state {
            State::Unlocked {
                profile,
                unlock_epoch,
                ..
            } if profile.profile_id == expected_profile_id
                && *unlock_epoch == expected_unlock_epoch =>
            {
                Some(profile.cache_vault_path.clone())
            }
            _ => None,
        }
    }

    /// Returns the active or soft-locked SQLite `.vault` cache path and active on-disk `.key` paths
    /// so import/export file handlers can reject overwriting live session files.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok((cache_vault_path, active_keyfile_paths))` when `Unlocked` or `SoftLocked`, or `Err(VaultError::AuthenticationFailed)` when `ColdLocked`.
    pub fn protected_paths(&mut self, now: Instant) -> Result<(PathBuf, Vec<PathBuf>), VaultError> {
        self.enforce_timeouts(now);
        match &self.state {
            State::SoftLocked {
                profile,
                active_keyfile_paths,
                ..
            }
            | State::Unlocked {
                profile,
                active_keyfile_paths,
                ..
            } => Ok((
                profile.cache_vault_path.clone(),
                active_keyfile_paths.clone(),
            )),
            State::ColdLocked => Err(VaultError::AuthenticationFailed),
        }
    }

    /// Atomically snapshots `(VaultProfileEntry, unlock_epoch, cache_vault_path, active_keyfile_paths)`
    /// for an actively `Unlocked` session so multi-step path validators and security mutations bind
    /// their pre-checks and commit phases to a single unlock epoch.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`] used to enforce session timeouts first.
    ///
    /// # Returns
    /// * `Ok((profile, unlock_epoch, cache_vault_path, active_keyfiles))` while `Unlocked`, or
    ///   `Err(VaultError::AuthenticationFailed)` when `ColdLocked` or `SoftLocked`.
    pub fn unlocked_protected_paths_with_epoch(
        &mut self,
        now: Instant,
    ) -> Result<(VaultProfileEntry, u64, PathBuf, Vec<PathBuf>), VaultError> {
        self.enforce_timeouts(now);
        match &self.state {
            State::Unlocked {
                profile,
                unlock_epoch,
                active_keyfile_paths,
                ..
            } => Ok((
                profile.clone(),
                *unlock_epoch,
                profile.cache_vault_path.clone(),
                active_keyfile_paths.clone(),
            )),
            State::SoftLocked { .. } | State::ColdLocked => Err(VaultError::AuthenticationFailed),
        }
    }

    /// Returns the private SQLite `.vault` cache path of the `Unlocked` or `SoftLocked` session.
    ///
    /// # Arguments
    /// * `now` - Current monotonic [`Instant`].
    ///
    /// # Returns
    /// * `Ok(PathBuf)` pointing to `<state_dir>/vaults/<profile_id>.vault`, or `Err(VaultError::AuthenticationFailed)` when `ColdLocked`.
    pub fn current_vault_path(&mut self, now: Instant) -> Result<PathBuf, VaultError> {
        self.protected_paths(now).map(|(vault_path, _)| vault_path)
    }

    /// Refreshes `last_activity` on an `Unlocked` session using `now` as the monotonic floor.
    ///
    /// # Arguments
    /// * `now` - Monotonic [`Instant`] floor for the fresh activity stamp.
    ///
    /// # Returns
    /// * `()` after updating `last_activity`.
    fn touch(&mut self, now: Instant) {
        if let State::Unlocked { last_activity, .. } = &mut self.state {
            *last_activity = SessionStamp::capture_fresh(now);
        }
    }

    /// Drops the open `Vault`, its `DEK`, `HarvestMonitor`, and `VaultSummaryIndex`, promoting
    /// any sealed `SoftCapsule` into `State::SoftLocked` (or falling back to `State::ColdLocked`).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after dropping unlocked vault state and installing `SoftLocked` (or `ColdLocked`).
    fn transition_to_soft_lock(&mut self) {
        let State::Unlocked {
            vault,
            profile,
            unlock_epoch,
            active_keyfile_paths: _,
            unlocked_at,
            hard_max_lifetime,
            master_password_due_at_unix,
            soft_capsule,
            ..
        } = self.replace_state(State::ColdLocked)
        else {
            return;
        };
        drop(vault);
        if let Some(capsule) = soft_capsule {
            let _ = self.replace_state(capsule.into_soft_locked(
                profile,
                unlock_epoch,
                unlocked_at,
                hard_max_lifetime,
                master_password_due_at_unix,
            ));
        }
    }
}

impl SoftCapsule {
    /// Converts a sealed [`SoftCapsule`] into a `State::SoftLocked` variant with zero failed resume attempts.
    ///
    /// # Arguments
    /// * `profile` - Active [`VaultProfileEntry`] preserved across soft lock.
    /// * `origin_unlock_epoch` - Monotonic `unlock_epoch` of the `Unlocked` session being soft-locked.
    /// * `unlocked_at` - Original [`SessionStamp`] when the session first unlocked (enforcing `hard_max_lifetime`).
    /// * `hard_max_lifetime` - Fixed session lifetime ceiling (`Duration::ZERO` if disabled).
    /// * `master_password_due_at_unix` - Periodic Master Password re-entry deadline in Unix seconds.
    ///
    /// # Returns
    /// * `State::SoftLocked` holding the page-locked `seal_key` and `sealed_material`.
    fn into_soft_locked(
        self,
        profile: VaultProfileEntry,
        origin_unlock_epoch: u64,
        unlocked_at: SessionStamp,
        hard_max_lifetime: Duration,
        master_password_due_at_unix: i64,
    ) -> State {
        State::SoftLocked {
            profile,
            origin_unlock_epoch,
            slot_id: self.slot_id,
            requires_yubikey: self.requires_yubikey,
            yubikey_serial: self.yubikey_serial,
            seal_key: self.seal_key,
            sealed_material: self.sealed_material,
            active_keyfile_paths: self.active_keyfile_paths,
            unlocked_at,
            hard_max_lifetime,
            master_password_due_at_unix,
            failed_biometric_attempts: 0,
        }
    }
}

/// Serializes `material`, pads it to a 512-byte block multiple, and seals it with a fresh 64 KiB
/// page-pinned [`LockedKey`] under HKDF-SHA384 + AES-256-GCM bound to `slot_id`.
///
/// # Arguments
/// * `material` - [`SoftMaterial`] credentials to encrypt in memory.
/// * `slot_id` - Active unlock slot UUID bound into the AEAD AAD.
/// * `yubikey_serial` - Optional YubiKey serial number preserved for resume.
/// * `requires_yubikey` - Whether `slot_id` requires a YubiKey challenge on resume.
/// * `active_keyfile_paths` - On-disk `.key` paths whose continued integrity is checked before resume.
///
/// # Returns
/// * `Ok(SoftCapsule)` holding the page-locked seal key and padded ciphertext, or `Err(VaultError)`.
fn seal_soft_material(
    material: &SoftMaterial,
    slot_id: Uuid,
    yubikey_serial: Option<u32>,
    requires_yubikey: bool,
    active_keyfile_paths: Vec<PathBuf>,
) -> Result<SoftCapsule, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(material).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized)?;
    let seal_key = LockedKey::generate()?;
    let sealed_material = aead_seal_with_subkey(
        seal_key.expose(),
        SOFTLOCK_SUBKEY,
        &padded,
        &softlock_aad(slot_id),
    )?;
    Ok(SoftCapsule {
        seal_key,
        sealed_material,
        yubikey_serial,
        requires_yubikey,
        slot_id,
        active_keyfile_paths,
    })
}

/// Enforces non-empty Master Passwords bounded to [`MAX_MASTER_PASSWORD_BYTES`] (`1 MiB`) pre-KDF.
///
/// # Arguments
/// * `password` - Candidate Master Password UTF-8 slice.
///
/// # Returns
/// * `Ok(())` when `1..=MAX_MASTER_PASSWORD_BYTES` bytes long, or `Err(VaultError::Crypto)`.
fn validate_master_password(password: &str) -> Result<(), VaultError> {
    if password.is_empty() || password.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    Ok(())
}

/// Builds the domain-separated AES-256-GCM AAD (`coyote:v1:cnsa2:daemon-softlock-aad: || FORMAT_VERSION_LE || slot_id`) for `SoftCapsule`.
///
/// # Arguments
/// * `slot_id` - Unlock slot [`Uuid`] bound to the soft-lock capsule.
///
/// # Returns
/// * `Vec<u8>` AAD byte vector.
fn softlock_aad(slot_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SOFTLOCK_AAD.len() + 4 + 16);
    aad.extend_from_slice(SOFTLOCK_AAD);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad
}

/// Converts a [`SystemTime`] into signed Unix epoch seconds, returning `None` if before `UNIX_EPOCH` or overflowing `i64`.
///
/// # Arguments
/// * `wall` - Wall-clock [`SystemTime`] to convert.
///
/// # Returns
/// * `Some(i64)` Unix seconds, or `None`.
fn wall_to_unix_seconds(wall: SystemTime) -> Option<i64> {
    wall.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_secs()).ok())
}

/// Checks whether `limit` has elapsed since `earlier` across either monotonic time, forward wall-clock
/// time (catching system sleep), or backward wall-clock skew exceeding [`MAX_CLOCK_BACKWARD_SKEW`].
///
/// # Arguments
/// * `now_mono` - Current monotonic [`Instant`].
/// * `now_wall` - Current wall-clock [`SystemTime`].
/// * `earlier` - Reference [`SessionStamp`] (`unlocked_at` or `last_activity`).
/// * `limit` - Maximum permitted elapsed [`Duration`].
///
/// # Returns
/// * `true` if `limit` expired or excessive backward clock skew occurred; `false` otherwise.
fn stamp_expired(
    now_mono: Instant,
    now_wall: SystemTime,
    earlier: SessionStamp,
    limit: Duration,
) -> bool {
    if now_mono
        .checked_duration_since(earlier.mono)
        .unwrap_or_default()
        >= limit
    {
        return true;
    }
    match now_wall.duration_since(earlier.wall) {
        Ok(wall_elapsed) => wall_elapsed >= limit,
        Err(skew) => skew.duration() > MAX_CLOCK_BACKWARD_SKEW,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use coyote_vault_core::{
        crypto::aead_open_with_subkey, envelope::ItemType, lookout::SecretAccessKind,
    };
    use uuid::Uuid;

    use super::{
        AntiHarvestPolicy, HarvestKey, HarvestMonitor, MAX_HARVEST_QUEUE_EVENTS, SOFTLOCK_SUBKEY,
        SecretTargetKind, SensitiveString, SoftMaterial, VaultActivityNotifier,
        parse_ioreg_hid_idle_nanos, parse_ioreg_screen_locked_for_uid,
        parse_linux_screen_locked_output, parse_mutter_idle_millis,
        parse_windows_tasklist_screen_locked, seal_soft_material, softlock_aad,
    };

    #[test]
    fn soft_material_plaintext_is_padded_to_512_byte_blocks() {
        let slot_id = Uuid::new_v4();
        let material = SoftMaterial {
            master_password: SensitiveString::new("test master password"),
            keyfile_key: Some([0x42; 32]),
            fido2_pin: Some(SensitiveString::new("test pin")),
        };
        let capsule = seal_soft_material(&material, slot_id, None, false, Vec::new()).unwrap();
        assert_eq!(capsule.sealed_material.ciphertext.len() % 512, 16);
        let padded = aead_open_with_subkey(
            capsule.seal_key.expose(),
            SOFTLOCK_SUBKEY,
            &capsule.sealed_material,
            &softlock_aad(slot_id),
        )
        .unwrap();
        assert_eq!(padded.len(), 512);
        assert_eq!(padded.len(), capsule.sealed_material.ciphertext.len() - 16);
    }

    #[test]
    fn idle_parsers_extract_macos_ioreg_and_linux_mutter_durations() {
        let sample_ioreg =
            "  |   \"HIDIdleTime\" = 41404750\n  |   \"IOClass\" = \"IOHIDSystem\"\n";
        assert_eq!(parse_ioreg_hid_idle_nanos(sample_ioreg), Some(41_404_750));
        assert_eq!(parse_ioreg_hid_idle_nanos("no idle time here"), None);
        assert_eq!(parse_ioreg_hid_idle_nanos("\"HIDIdleTime\" = "), None);

        assert_eq!(
            parse_mutter_idle_millis("(uint64 185432,)\n"),
            Some(185_432)
        );
        assert_eq!(parse_mutter_idle_millis("(uint64 0,)"), Some(0));
        assert_eq!(parse_mutter_idle_millis("()"), None);
    }

    #[test]
    fn screen_lock_parsers_handle_multi_user_macos_fast_user_switching_windows_and_linux() {
        let multi_user_macos_xml = r#"
<plist version="1.0">
<dict>
    <key>IOConsoleUsers</key>
    <array>
        <dict>
            <key>kCGSSessionOnConsoleKey</key>
            <true/>
            <key>kCGSSessionUserIDKey</key>
            <integer>501</integer>
            <key>kCGSSessionUserNameKey</key>
            <string>alice</string>
        </dict>
        <dict>
            <key>CGSSessionScreenIsLocked</key>
            <true/>
            <key>kCGSSessionOnConsoleKey</key>
            <false/>
            <key>kCGSSessionUserIDKey</key>
            <integer>502</integer>
            <key>kCGSSessionUserNameKey</key>
            <string>bob</string>
        </dict>
    </array>
</dict>
</plist>
"#;
        // User 501 (alice) is unlocked on console even though background user 502 (bob) is locked.
        assert!(!parse_ioreg_screen_locked_for_uid(
            multi_user_macos_xml,
            Some(501),
            Some("alice")
        ));
        // User 502 (bob) is locked and off-console.
        assert!(parse_ioreg_screen_locked_for_uid(
            multi_user_macos_xml,
            Some(502),
            Some("bob")
        ));

        let locked_501_xml = r#"
<key>IOConsoleUsers</key>
<array>
    <dict>
        <key>CGSSessionScreenIsLocked</key>
        <true/>
        <key>kCGSSessionOnConsoleKey</key>
        <true/>
        <key>kCGSSessionUserIDKey</key>
        <integer>501</integer>
    </dict>
</array>
"#;
        assert!(parse_ioreg_screen_locked_for_uid(
            locked_501_xml,
            Some(501),
            None
        ));

        assert!(parse_windows_tasklist_screen_locked(
            "\"LogonUI.exe\",\"1120\",\"Console\",\"1\",\"42,100 K\"\r\n"
        ));
        assert!(!parse_windows_tasklist_screen_locked(
            "INFO: No tasks are running which match the specified criteria.\r\n"
        ));
        assert_eq!(
            super::parse_windows_idle_worker_line("14250 0\r\n"),
            Some((
                Some(Duration::from_millis(14_250)),
                super::ScreenLockState::Unlocked
            ))
        );
        assert_eq!(
            super::parse_windows_idle_worker_line("300 1\n"),
            Some((
                Some(Duration::from_millis(300)),
                super::ScreenLockState::Locked
            ))
        );
        assert_eq!(
            super::parse_windows_idle_worker_line("-1 -1\n"),
            Some((None, super::ScreenLockState::Unknown))
        );
        assert_eq!(super::parse_windows_idle_worker_line("corrupt"), None);

        assert!(parse_linux_screen_locked_output("yes\n"));
        assert!(parse_linux_screen_locked_output("(true,)\n"));
        assert!(!parse_linux_screen_locked_output("no\n"));
        assert!(!parse_linux_screen_locked_output("(false,)\n"));
    }

    #[test]
    fn harvest_monitor_coalesces_repeated_item_reads_and_enforces_10_in_10s_sliding_window() {
        let mut monitor = HarvestMonitor::default();
        let notifier = VaultActivityNotifier::new();
        notifier.on_unlock();
        let start = Instant::now();
        let item_id = Uuid::new_v4();
        let target0 = HarvestKey {
            kind: SecretTargetKind::Item,
            id: item_id,
        };
        let policy = AntiHarvestPolicy::default();

        // 15 repeated secret copies on 1 single item: seq increments to 15, never locks.
        for step in 0..15u64 {
            monitor
                .check_before_decrypt(
                    policy,
                    start + Duration::from_millis(step),
                    1_700_000_000 + step as i64,
                    target0,
                    item_id,
                    None,
                )
                .unwrap();
            monitor.record_decrypted(
                policy,
                start + Duration::from_millis(step),
                1_700_000_000 + step as i64,
                target0,
                item_id,
                "Repeated Login".into(),
                Some(ItemType::Login),
                false,
                SecretAccessKind::SecretCopy,
            );
            notifier.on_secret_access(1);
        }
        assert_eq!(monitor.secret_events.len(), 1);
        assert_eq!(notifier.snapshot().seq, 15);
        assert_eq!(notifier.snapshot().recent_secret_targets_in_window, 1);
        assert!(notifier.snapshot().unlocked);

        // 9 distinct secret targets within 10s succeed (`seq` advances by 8 more to 23);
        // target #10 at `< 10s` trips pre-decryption cold-lock!
        for idx in 1..9usize {
            let id = Uuid::new_v4();
            let key = HarvestKey {
                kind: SecretTargetKind::Item,
                id,
            };
            let at = start + Duration::from_millis(100 + idx as u64);
            monitor
                .check_before_decrypt(policy, at, 1_700_000_100 + idx as i64, key, id, None)
                .unwrap();
            monitor.record_decrypted(
                policy,
                at,
                1_700_000_100 + idx as i64,
                key,
                id,
                format!("Distinct Item {idx}"),
                Some(ItemType::Login),
                false,
                SecretAccessKind::SecretCopy,
            );
            notifier.on_secret_access((idx + 1) as u8);
        }
        assert_eq!(monitor.secret_events.len(), 9);
        assert_eq!(notifier.snapshot().recent_secret_targets_in_window, 9);

        let tenth_id = Uuid::new_v4();
        let tenth_key = HarvestKey {
            kind: SecretTargetKind::Item,
            id: tenth_id,
        };
        let incident = monitor
            .check_before_decrypt(
                policy,
                start + Duration::from_secs(9),
                1_700_000_200,
                tenth_key,
                tenth_id,
                None,
            )
            .expect_err("10th distinct secret target within 10s must trip pre-decryption");
        assert_eq!(incident.exposed_items.len(), 9);
        assert_eq!(incident.blocked_target_id, tenth_id);
        assert!(incident.blocked_target_title.is_none());
        notifier.on_lock(true);
        let tripped_snap = notifier.snapshot();
        assert!(!tripped_snap.unlocked);
        assert_eq!(tripped_snap.seq, 0);
        assert!(tripped_snap.locked_by_harvest_guard);

        // Sliding-window expiry: 9 distinct items at t=0 + 10th distinct item at t=10.1s succeeds!
        let mut fresh_monitor = HarvestMonitor::default();
        let fresh_notifier = VaultActivityNotifier::new();
        fresh_notifier.on_unlock();
        for idx in 0..9usize {
            let id = Uuid::new_v4();
            let key = HarvestKey {
                kind: SecretTargetKind::Item,
                id,
            };
            fresh_monitor
                .check_before_decrypt(policy, start, 1_700_010_000 + idx as i64, key, id, None)
                .unwrap();
            fresh_monitor.record_decrypted(
                policy,
                start,
                1_700_010_000 + idx as i64,
                key,
                id,
                format!("Window Item {idx}"),
                Some(ItemType::Login),
                false,
                SecretAccessKind::SecretCopy,
            );
            fresh_notifier.on_secret_access((idx + 1) as u8);
        }
        assert_eq!(fresh_notifier.snapshot().seq, 9);
        let after_window = start + Duration::from_millis(10_100);
        fresh_monitor
            .check_before_decrypt(
                policy,
                after_window,
                1_700_010_011,
                tenth_key,
                tenth_id,
                None,
            )
            .expect("10th item after 10.1s window expiry must succeed");
        fresh_monitor.record_decrypted(
            policy,
            after_window,
            1_700_010_011,
            tenth_key,
            tenth_id,
            "Tenth Item".into(),
            Some(ItemType::Login),
            false,
            SecretAccessKind::SecretCopy,
        );
        fresh_notifier.on_secret_access(1);
        assert_eq!(fresh_notifier.snapshot().seq, 10);

        // Even with velocity thresholds disabled (0), queue length stays capped at MAX_HARVEST_QUEUE_EVENTS.
        let unbounded_policy = AntiHarvestPolicy {
            secret_burst_window: Duration::from_secs(60),
            secret_burst_distinct_items: 0,
        };
        for step in 0..(MAX_HARVEST_QUEUE_EVENTS + 100) {
            let distinct = Uuid::new_v4();
            let key = HarvestKey {
                kind: SecretTargetKind::Item,
                id: distinct,
            };
            fresh_monitor
                .check_before_decrypt(
                    unbounded_policy,
                    after_window + Duration::from_millis(step as u64),
                    1_700_020_000 + step as i64,
                    key,
                    distinct,
                    None,
                )
                .unwrap();
            fresh_monitor.record_decrypted(
                unbounded_policy,
                after_window + Duration::from_millis(step as u64),
                1_700_020_000 + step as i64,
                key,
                distinct,
                format!("Item {step}"),
                Some(ItemType::Login),
                false,
                SecretAccessKind::SecretFieldReveal,
            );
        }
        assert_eq!(fresh_monitor.secret_events.len(), MAX_HARVEST_QUEUE_EVENTS);
        assert_eq!(
            super::parse_linux_screen_lock_state_output("yes\n"),
            super::ScreenLockState::Locked
        );
        assert_eq!(
            super::parse_linux_screen_lock_state_output("   boolean false\n"),
            super::ScreenLockState::Unlocked
        );
        assert_eq!(
            super::parse_linux_screen_lock_state_output(""),
            super::ScreenLockState::Unknown
        );
    }
}
