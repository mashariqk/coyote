// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Daemon unlock session state machine, idle/hard-lifetime enforcement, and page-locked soft-lock capsules.
//!
//! Tracks the active Vault Profile (`profile_id`, `display_name`, `data_dir`, private SQLite
//! `vault_path`) across `ColdLocked`, `SoftLocked`, and `Unlocked` states:
//! - When `allow_soft_biometric` is enabled (and biometric unlock is available & enrolled), idle
//!   timeout seals credentials inside a 512-byte-padded `AES-256-GCM` `SoftCapsule` protected by a
//!   64 KiB page-pinned `LockedKey`, dropping the open `Vault` and its `DEK`.
//! - When `allow_soft_biometric` is `false` (e.g., `"Always require Master Password on lock"` or
//!   biometric unlock is not enrolled), `soft_capsule` is cleared and idle timeout transitions
//!   directly to `ColdLocked`.
//! - Three failed biometric resumes (`MAX_BIOMETRIC_RESUME_FAILURES = 3`) or `hard_max_lifetime`
//!   expiry immediately drop `SoftCapsule` and force `ColdLocked`.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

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
    profiles::VaultProfileEntry,
    profiles::resolve_with_existing_ancestor,
    protocol::{DaemonStatus, LockReasonView, SensitiveString, SessionState},
};

/// Default inactivity timeout before auto-locking once machine activity ceases (`20` minutes).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 1200;
/// Default fixed hard session ceiling (`0` = disabled; lock depends on inactivity unless explicitly configured).
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 0;
/// Maximum consecutive failed biometric soft-resume attempts before forcing `ColdLocked`.
pub const MAX_BIOMETRIC_RESUME_FAILURES: u8 = 3;
const MAX_MASTER_PASSWORD_BYTES: usize = 1024 * 1024;
const MAX_HARVEST_QUEUE_EVENTS: usize = 256;
const SOFTLOCK_SUBKEY: &[u8] = b"coyote:v1:cnsa2:daemon-softlock-subkey";
const SOFTLOCK_AAD: &[u8] = b"coyote:v1:cnsa2:daemon-softlock-aad:";

/// Queries OS-wide user input idle time (keyboard, mouse, trackpad across the entire desktop) so
/// backgrounded sessions remain unlocked while the user is actively working on their machine and
/// lock once machine activity ceases for `idle_timeout`.
pub trait SystemIdleProvider: Send + Sync {
    fn system_idle_duration(&self) -> Option<Duration>;
}

/// Deterministic idle provider used by unit and integration tests (`None` falls back to IPC activity).
#[derive(Default)]
pub struct SimulatedIdleProvider {
    idle: std::sync::Mutex<Option<Duration>>,
}

impl SimulatedIdleProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_idle_duration(&self, duration: Option<Duration>) {
        if let Ok(mut guard) = self.idle.lock() {
            *guard = duration;
        }
    }
}

impl SystemIdleProvider for SimulatedIdleProvider {
    fn system_idle_duration(&self) -> Option<Duration> {
        self.idle.lock().ok().and_then(|guard| *guard)
    }
}

/// Production OS-wide user-input idle detector (`IOHIDSystem` on macOS, `GetLastInputInfo` on
/// Windows, and `xprintidle` / `org.gnome.Mutter.IdleMonitor` on Linux).
#[derive(Default)]
pub struct OsSystemIdleProvider;

impl OsSystemIdleProvider {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(any(target_os = "macos", test))]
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

impl SystemIdleProvider for OsSystemIdleProvider {
    #[cfg(target_os = "macos")]
    fn system_idle_duration(&self) -> Option<Duration> {
        let output = std::process::Command::new("/usr/sbin/ioreg")
            .args(["-c", "IOHIDSystem", "-d", "4"])
            .stdin(std::process::Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        parse_ioreg_hid_idle_nanos(text).map(Duration::from_nanos)
    }

    #[cfg(target_os = "windows")]
    fn system_idle_duration(&self) -> Option<Duration> {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let powershell = system_root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        if !powershell.is_file() {
            return None;
        }
        let script = "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class CoyoteIdle { [StructLayout(LayoutKind.Sequential)] public struct LII { public uint cbSize; public uint dwTime; } [DllImport(\"user32.dll\")] public static extern bool GetLastInputInfo(ref LII plii); public static uint IdleMs() { LII lii = new LII(); lii.cbSize = (uint)Marshal.SizeOf(typeof(LII)); if (!GetLastInputInfo(ref lii)) return uint.MaxValue; return unchecked((uint)Environment.TickCount - lii.dwTime); } }'; $ms = [CoyoteIdle]::IdleMs(); if ($ms -eq [uint32]::MaxValue) { exit 1 }; [Console]::Out.Write($ms)";
        let output = std::process::Command::new(powershell)
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?.trim_ascii();
        text.parse::<u64>().ok().map(Duration::from_millis)
    }

    #[cfg(target_os = "linux")]
    fn system_idle_duration(&self) -> Option<Duration> {
        use std::os::unix::fs::PermissionsExt;
        let trusted_bin = |candidates: &[&'static str]| -> Option<&'static str> {
            candidates.iter().copied().find(|path| {
                std::fs::symlink_metadata(path).is_ok_and(|meta| {
                    if meta.is_file() && !meta.file_type().is_symlink() {
                        return meta.permissions().mode() & 0o022 == 0;
                    }
                    if meta.file_type().is_symlink()
                        && path.starts_with("/run/current-system/sw/bin/")
                    {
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
        };

        if std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            && let Some(xprintidle) = trusted_bin(&[
                "/usr/bin/xprintidle",
                "/bin/xprintidle",
                "/run/current-system/sw/bin/xprintidle",
            ])
            && let Ok(output) = std::process::Command::new(xprintidle)
                .stdin(std::process::Stdio::null())
                .output()
            && output.status.success()
            && let Ok(text) = std::str::from_utf8(&output.stdout)
            && let Ok(ms) = text.trim_ascii().parse::<u64>()
        {
            return Some(Duration::from_millis(ms));
        }

        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
            && let Some(gdbus) = trusted_bin(&[
                "/usr/bin/gdbus",
                "/bin/gdbus",
                "/run/current-system/sw/bin/gdbus",
            ])
            && let Ok(output) = std::process::Command::new(gdbus)
                .args([
                    "call",
                    "--session",
                    "--dest",
                    "org.gnome.Mutter.IdleMonitor",
                    "--object-path",
                    "/org/gnome/Mutter/IdleMonitor/Core",
                    "--method",
                    "org.gnome.Mutter.IdleMonitor.GetIdletime",
                ])
                .stdin(std::process::Stdio::null())
                .output()
            && output.status.success()
            && let Ok(text) = std::str::from_utf8(&output.stdout)
            && let Some(ms) = parse_mutter_idle_millis(text)
        {
            return Some(Duration::from_millis(ms));
        }

        None
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    fn system_idle_duration(&self) -> Option<Duration> {
        None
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

const MAX_CLOCK_BACKWARD_SKEW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct SessionStamp {
    mono: Instant,
    wall: SystemTime,
}

impl SessionStamp {
    /// Captures a fresh monotonic + wall-clock stamp after slow KDF or disk I/O completes, while
    /// preserving monotonic ordering if a caller passes a synthetic future `floor` in tests.
    fn capture_fresh(floor: Instant) -> Self {
        Self {
            mono: Instant::now().max(floor),
            wall: SystemTime::now(),
        }
    }
}

/// Sliding-window velocity thresholds guarding unlocked sessions against automated vault harvesting
/// (such as a compromised browser extension or hijacked client enumerating secrets sequentially).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AntiHarvestPolicy {
    /// Short burst window for secret reads (`reveal: true`, `CopyItemSecret`, `RevealItemSecret`,
    /// `GenerateTotp`, `GetPasswordHistory`, `GetFileBytes`, `SaveFileToPath`).
    pub secret_burst_window: Duration,
    /// Distinct logical items accessed inside `secret_burst_window` that trigger cold lock (`0` disables).
    pub secret_burst_distinct_items: usize,
    /// Sustained window catching throttled low-and-slow secret harvesting.
    pub secret_sustained_window: Duration,
    /// Distinct logical items accessed inside `secret_sustained_window` that trigger cold lock (`0` disables).
    pub secret_sustained_distinct_items: usize,
    /// Short burst window for unrevealed inspector reads (`GetItem { reveal: false }`).
    pub metadata_burst_window: Duration,
    /// Distinct logical items scraped inside `metadata_burst_window` that trigger cold lock (`0` disables).
    pub metadata_burst_distinct_items: usize,
}

impl Default for AntiHarvestPolicy {
    fn default() -> Self {
        Self {
            secret_burst_window: Duration::from_secs(10),
            secret_burst_distinct_items: 6,
            secret_sustained_window: Duration::from_secs(60),
            secret_sustained_distinct_items: 12,
            metadata_burst_window: Duration::from_secs(5),
            metadata_burst_distinct_items: 20,
        }
    }
}

/// Error returned when a monitored item/file read either fails in `Vault` or trips the anti-harvest guard.
pub enum MonitoredAccessError {
    Vault(VaultError),
    HarvestLocked,
}

impl From<VaultError> for MonitoredAccessError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

struct HarvestAccessEvent {
    at: Instant,
    at_unix: i64,
    subject_id: Uuid,
    record_id: Uuid,
    title: String,
    item_type: Option<ItemType>,
    is_file: bool,
    access_kind: SecretAccessKind,
}

impl Drop for HarvestAccessEvent {
    fn drop(&mut self) {
        self.title.zeroize();
    }
}

#[derive(Default)]
struct HarvestMonitor {
    secret_events: VecDeque<HarvestAccessEvent>,
    metadata_events: VecDeque<HarvestAccessEvent>,
}

impl HarvestMonitor {
    fn push_coalesced(queue: &mut VecDeque<HarvestAccessEvent>, event: HarvestAccessEvent) {
        if let Some(pos) = queue.iter().position(|existing| {
            existing.record_id == event.record_id && existing.access_kind == event.access_kind
        }) {
            let _ = queue.remove(pos);
        }
        while queue.len() >= MAX_HARVEST_QUEUE_EVENTS {
            let _ = queue.pop_front();
        }
        queue.push_back(event);
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_and_record(
        &mut self,
        policy: AntiHarvestPolicy,
        now: Instant,
        now_unix: i64,
        subject_id: Uuid,
        record_id: Uuid,
        title: String,
        item_type: Option<ItemType>,
        is_file: bool,
        access_kind: SecretAccessKind,
    ) -> Result<(), HarvestIncident> {
        let max_secret_window = policy
            .secret_burst_window
            .max(policy.secret_sustained_window);
        while self
            .secret_events
            .front()
            .is_some_and(|ev| now.saturating_duration_since(ev.at) > max_secret_window)
        {
            self.secret_events.pop_front();
        }
        while self
            .metadata_events
            .front()
            .is_some_and(|ev| now.saturating_duration_since(ev.at) > policy.metadata_burst_window)
        {
            self.metadata_events.pop_front();
        }

        if access_kind == SecretAccessKind::MetadataScrape {
            if policy.metadata_burst_distinct_items > 0 {
                let mut subjects = BTreeSet::new();
                for ev in &self.metadata_events {
                    subjects.insert(ev.subject_id);
                }
                subjects.insert(subject_id);
                if subjects.len() >= policy.metadata_burst_distinct_items {
                    let exposed = self
                        .collect_exposed(self.metadata_events.iter().chain(&self.secret_events));
                    return Err(build_harvest_incident(
                        now_unix,
                        HarvestTriggerReason::MetadataBurst,
                        policy.metadata_burst_window,
                        exposed,
                        record_id,
                        title,
                    ));
                }
            }
            Self::push_coalesced(
                &mut self.metadata_events,
                HarvestAccessEvent {
                    at: now,
                    at_unix: now_unix,
                    subject_id,
                    record_id,
                    title,
                    item_type,
                    is_file,
                    access_kind,
                },
            );
            return Ok(());
        }

        if policy.secret_burst_distinct_items > 0 {
            let mut burst_subjects = BTreeSet::new();
            for ev in &self.secret_events {
                if now.saturating_duration_since(ev.at) <= policy.secret_burst_window {
                    burst_subjects.insert(ev.subject_id);
                }
            }
            burst_subjects.insert(subject_id);
            if burst_subjects.len() >= policy.secret_burst_distinct_items {
                let exposed = self.collect_exposed(self.secret_events.iter().filter(|ev| {
                    now.saturating_duration_since(ev.at) <= policy.secret_burst_window
                }));
                return Err(build_harvest_incident(
                    now_unix,
                    HarvestTriggerReason::SecretBurst,
                    policy.secret_burst_window,
                    exposed,
                    record_id,
                    title,
                ));
            }
        }

        if policy.secret_sustained_distinct_items > 0 {
            let mut sustained_subjects = BTreeSet::new();
            for ev in &self.secret_events {
                if now.saturating_duration_since(ev.at) <= policy.secret_sustained_window {
                    sustained_subjects.insert(ev.subject_id);
                }
            }
            sustained_subjects.insert(subject_id);
            if sustained_subjects.len() >= policy.secret_sustained_distinct_items {
                let exposed = self.collect_exposed(self.secret_events.iter().filter(|ev| {
                    now.saturating_duration_since(ev.at) <= policy.secret_sustained_window
                }));
                return Err(build_harvest_incident(
                    now_unix,
                    HarvestTriggerReason::SecretSustained,
                    policy.secret_sustained_window,
                    exposed,
                    record_id,
                    title,
                ));
            }
        }

        Self::push_coalesced(
            &mut self.secret_events,
            HarvestAccessEvent {
                at: now,
                at_unix: now_unix,
                subject_id,
                record_id,
                title,
                item_type,
                is_file,
                access_kind,
            },
        );
        Ok(())
    }

    fn collect_exposed<'a>(
        &self,
        events: impl Iterator<Item = &'a HarvestAccessEvent>,
    ) -> Vec<CompromisedItemRef> {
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

fn build_harvest_incident(
    detected_at_unix: i64,
    reason: HarvestTriggerReason,
    window: Duration,
    exposed_items: Vec<CompromisedItemRef>,
    blocked_id: Uuid,
    blocked_title: String,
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
        blocked_target_title: Some(blocked_title),
        acknowledged_at_unix: None,
    }
}

enum State {
    ColdLocked,
    SoftLocked {
        profile: VaultProfileEntry,
        slot_id: Uuid,
        requires_yubikey: bool,
        yubikey_serial: Option<u32>,
        seal_key: LockedKey,
        sealed_material: DerivedAeadEnvelope,
        active_keyfile_paths: Vec<PathBuf>,
        unlocked_at: SessionStamp,
        hard_max_lifetime: Duration,
        failed_biometric_attempts: u8,
    },
    Unlocked {
        vault: Box<Vault>,
        profile: VaultProfileEntry,
        active_keyfile_paths: Vec<PathBuf>,
        unlocked_at: SessionStamp,
        last_activity: SessionStamp,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        soft_capsule: Option<SoftCapsule>,
        harvest_monitor: HarvestMonitor,
    },
}

/// Thread-guarded daemon session state machine.
pub struct Session {
    state: State,
    biometric: Arc<dyn BiometricProvider>,
    state_dir: PathBuf,
    idle_timeout: Duration,
    hard_max_lifetime: Duration,
    allow_soft_biometric: bool,
    anti_harvest_policy: AntiHarvestPolicy,
    last_lock_reason: Option<LockReasonView>,
    biometric_locked_profiles: BTreeSet<Uuid>,
    biometric_cold_failures: BTreeMap<Uuid, u8>,
    hardware_factory: Arc<dyn HardwareProviderFactory>,
    keychain: Arc<dyn KeychainProvider>,
    idle_provider: Arc<dyn SystemIdleProvider>,
}

impl Session {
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
            biometric,
            state_dir,
            idle_timeout,
            hard_max_lifetime,
            allow_soft_biometric,
            anti_harvest_policy: AntiHarvestPolicy::default(),
            last_lock_reason: None,
            biometric_locked_profiles: BTreeSet::new(),
            biometric_cold_failures: BTreeMap::new(),
            hardware_factory,
            keychain,
            idle_provider: Arc::new(SimulatedIdleProvider::new()),
        }
    }

    /// Installs the OS-wide user-input idle detector (or a custom test provider).
    pub fn set_idle_provider(&mut self, idle_provider: Arc<dyn SystemIdleProvider>) {
        self.idle_provider = idle_provider;
    }

    /// Updates the inactivity auto-lock timeout (`Duration::ZERO` disables idle auto-lock) and
    /// optional fixed wall-clock session ceiling (`Duration::ZERO` disables fixed cutoff so the
    /// vault stays unlocked for as long as the user remains active on the machine).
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
    pub fn set_anti_harvest_policy(&mut self, policy: AntiHarvestPolicy) {
        self.anti_harvest_policy = policy;
    }

    /// Evaluates both monotonic and wall-clock idle/hard timeouts (catching system sleep jumps).
    pub fn enforce_timeouts(&mut self, now: Instant) {
        self.enforce_timeouts_with_wall(now, SystemTime::now());
    }

    pub fn enforce_timeouts_with_wall(&mut self, now: Instant, now_wall: SystemTime) {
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
            self.state = State::ColdLocked;
            return;
        }
        if let State::Unlocked {
            unlocked_at,
            last_activity,
            idle_timeout,
            ..
        } = &mut self.state
        {
            if idle_timeout.is_zero()
                || !stamp_expired(now, now_wall, *last_activity, *idle_timeout)
            {
                return;
            }
            if let Some(os_idle) = self.idle_provider.system_idle_duration()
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
                    return;
                }
            }
        } else {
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
            self.state = State::ColdLocked;
        }
    }

    /// Builds a baseline [`DaemonStatus`] snapshot after enforcing timeouts.
    pub fn status(&mut self, now: Instant) -> Result<DaemonStatus, VaultError> {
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
            last_lock_reason: self.last_lock_reason,
            last_lookout_at_unix: None,
            last_lookout_health_score: None,
            last_lookout_issue_count: None,
            lookout_scan_overdue: false,
            unacknowledged_harvest_incidents: Vec::new(),
            distress_pin_configured: false,
            distress_shreds_vault_headers: false,
            idle_timeout_secs: self.idle_timeout.as_secs(),
            max_lifetime_secs: self.hard_max_lifetime.as_secs(),
        };
        match &self.state {
            State::ColdLocked => {}
            State::SoftLocked {
                slot_id, profile, ..
            } => {
                status.active_profile_id = Some(profile.profile_id);
                status.active_profile_name = Some(profile.display_name.clone());
                status.data_dir = Some(profile.data_dir.clone());
                status.unlocked_slot_id = Some(*slot_id);
            }
            State::Unlocked { vault, profile, .. } => {
                status.active_profile_id = Some(profile.profile_id);
                status.active_profile_name = Some(profile.display_name.clone());
                status.data_dir = Some(profile.data_dir.clone());
                status.unlocked_slot_id = Some(vault.unlocked_via_slot_id());
                status.item_count = Some(vault.list_summaries()?.len());
                status.public_key_fingerprint = Some(vault.public_key().short_fingerprint());
            }
        }
        Ok(status)
    }

    pub fn state(&self) -> SessionState {
        match self.state {
            State::ColdLocked => SessionState::ColdLocked,
            State::SoftLocked { .. } => SessionState::SoftLocked,
            State::Unlocked { .. } => SessionState::Unlocked,
        }
    }

    /// Unlocks a profile's private SQLite cache using `Master Password + 512-bit .key` (+ YubiKey).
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
                let Ok(vault) = Vault::open_with_factors(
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
                let profile_id = profile.profile_id;
                let (slot_id, item_count) = self.adopt_vault(
                    vault,
                    profile,
                    master_password,
                    Some(factor),
                    Vec::new(),
                    fido2_pin,
                    yubikey_serial,
                    now,
                )?;
                self.biometric_locked_profiles.remove(&profile_id);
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
        let vault = Vault::open_with_factors(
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
        let active_keyfile_paths = if !explicit_paths.is_empty() {
            explicit_paths
        } else {
            fallback_path.into_iter().collect()
        };
        let profile_id = profile.profile_id;
        let (slot_id, item_count) = self.adopt_vault(
            vault,
            profile,
            master_password,
            Some(keyfile),
            active_keyfile_paths,
            fido2_pin,
            yubikey_serial,
            now,
        )?;
        self.biometric_locked_profiles.remove(&profile_id);
        self.biometric_cold_failures.remove(&profile_id);
        Ok((slot_id, item_count, false))
    }

    /// Cold-unlocks a profile's SQLite cache using an enrolled split-secret biometric slot.
    pub fn unlock_with_biometric(
        &mut self,
        profile: VaultProfileEntry,
        slot_id: Option<Uuid>,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        if self.biometric_locked_profiles.contains(&profile.profile_id)
            || matches!(
                self.last_lock_reason,
                Some(LockReasonView::HarvestGuard { .. })
            )
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let vault_path = resolve_with_existing_ancestor(&profile.cache_vault_path)?;
        let pin = fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let provider = self.hardware_factory.create(yubikey_serial, pin);
        let (vault, password, keyfile, _keyfile_path) = match unlock_with_biometric_slot_for_session(
            &vault_path,
            &self.state_dir,
            self.biometric.as_ref(),
            slot_id,
            Some(provider.as_ref()),
        ) {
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
                }
                return Err(error);
            }
        };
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
        let item_count = vault.list_summaries()?.len();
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
                Some(seal_soft_material(
                    &material,
                    slot_id,
                    yubikey_serial,
                    requires_yubikey,
                    active_keyfile_paths.clone(),
                )?)
            } else {
                None
            };
        let stamp = SessionStamp::capture_fresh(now);
        self.last_lock_reason = None;
        self.state = State::Unlocked {
            vault: Box::new(vault),
            profile,
            active_keyfile_paths,
            unlocked_at: stamp,
            last_activity: stamp,
            idle_timeout: self.idle_timeout,
            hard_max_lifetime: self.hard_max_lifetime,
            soft_capsule,
            harvest_monitor: HarvestMonitor::default(),
        };
        Ok((slot_id, item_count))
    }

    /// Resumes a `SoftLocked` session after verifying biometric presence.
    pub fn biometric_resume(
        &mut self,
        requested_profile_id: &Uuid,
        requested_slot: Option<Uuid>,
        yubikey_serial_override: Option<u32>,
        fido2_pin_override: Option<SensitiveString>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        if self
            .biometric_locked_profiles
            .contains(requested_profile_id)
            || matches!(
                self.last_lock_reason,
                Some(LockReasonView::HarvestGuard { .. })
            )
        {
            self.state = State::ColdLocked;
            return Err(VaultError::AuthenticationFailed);
        }
        if !matches!(
            &self.state,
            State::SoftLocked { profile, slot_id, .. }
                if &profile.profile_id == requested_profile_id
                    && requested_slot.is_none_or(|requested| requested == *slot_id)
        ) {
            return Err(VaultError::AuthenticationFailed);
        }
        let State::SoftLocked {
            profile,
            slot_id,
            requires_yubikey,
            yubikey_serial,
            seal_key,
            sealed_material,
            active_keyfile_paths,
            unlocked_at,
            hard_max_lifetime,
            mut failed_biometric_attempts,
        } = std::mem::replace(&mut self.state, State::ColdLocked)
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        let enrolled_bio_ids = crate::biometrics::enrolled_biometric_slot_ids(&self.state_dir);
        let preauth_slots = Vault::inspect_preauth_slots(&profile.cache_vault_path)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let has_enrolled_biometric = preauth_slots
            .iter()
            .any(|slot| enrolled_bio_ids.contains(&slot.slot_id));
        let disk_keyfiles_intact = active_keyfile_paths.iter().all(|path| {
            std::fs::symlink_metadata(path).is_ok_and(|meta| {
                meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.len() > 0
                    && meta.len() <= MAX_KEYFILE_BYTES
            })
        });
        let default_profile_key =
            crate::profiles::default_profile_key_path(&self.state_dir, &profile.profile_id);
        let has_default_profile_key =
            std::fs::symlink_metadata(&default_profile_key).is_ok_and(|meta| {
                meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.len() > 0
                    && meta.len() <= MAX_KEYFILE_BYTES
            });
        let backing_key_intact = if !active_keyfile_paths.is_empty() {
            disk_keyfiles_intact
        } else {
            (self.keychain.is_available() && self.keychain.has_slot_key(&slot_id))
                || enrolled_bio_ids.contains(&slot_id)
                || has_default_profile_key
        };
        if !has_enrolled_biometric || !disk_keyfiles_intact || !backing_key_intact {
            return Err(VaultError::AuthenticationFailed);
        }
        let profile_id = profile.profile_id;
        if let Err(error) = self.biometric.verify_presence("unlock your vault") {
            failed_biometric_attempts = failed_biometric_attempts.saturating_add(1);
            if failed_biometric_attempts < MAX_BIOMETRIC_RESUME_FAILURES {
                self.state = State::SoftLocked {
                    profile,
                    slot_id,
                    requires_yubikey,
                    yubikey_serial,
                    seal_key,
                    sealed_material,
                    active_keyfile_paths,
                    unlocked_at,
                    hard_max_lifetime,
                    failed_biometric_attempts,
                };
            } else {
                self.biometric_locked_profiles.insert(profile_id);
            }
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
            let enrolled_after = crate::biometrics::enrolled_biometric_slot_ids(&self.state_dir);
            let still_has_biometric = vault
                .list_slots()?
                .iter()
                .any(|slot| enrolled_after.contains(&slot.slot_id));
            let new_capsule = if self.allow_soft_biometric
                && self.biometric.is_available()
                && still_has_biometric
            {
                Some(seal_soft_material(
                    &material,
                    slot_id,
                    effective_serial,
                    requires_yubikey,
                    active_keyfile_paths.clone(),
                )?)
            } else {
                None
            };
            let item_count = vault.list_summaries()?.len();
            self.last_lock_reason = None;
            self.state = State::Unlocked {
                vault: Box::new(vault),
                profile,
                active_keyfile_paths,
                unlocked_at,
                last_activity: SessionStamp::capture_fresh(now),
                idle_timeout: self.idle_timeout,
                hard_max_lifetime,
                soft_capsule: new_capsule,
                harvest_monitor: HarvestMonitor::default(),
            };
            Ok((slot_id, item_count))
        })();
        if outcome.is_err() {
            self.biometric_locked_profiles.insert(profile_id);
            self.state = State::ColdLocked;
        }
        outcome
    }

    /// Updates idle/close soft-lock eligibility (`biometric_enrolled && !lock_requires_password`).
    pub fn set_soft_lock_policy(&mut self, allow_soft_lock: bool) {
        self.allow_soft_biometric = allow_soft_lock;
        if !allow_soft_lock {
            if matches!(self.state, State::SoftLocked { .. }) {
                self.state = State::ColdLocked;
            } else {
                self.clear_soft_capsule();
            }
        }
    }

    pub fn clear_soft_capsule(&mut self) {
        if let State::Unlocked { soft_capsule, .. } = &mut self.state {
            *soft_capsule = None;
        }
    }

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
            *soft_capsule = Some(seal_soft_material(
                &material,
                slot_id,
                yubikey_serial,
                requires_yubikey,
                active_keyfile_paths.clone(),
            )?);
        }
        Ok(())
    }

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

    /// Refreshes the in-memory `VaultProfileEntry` (e.g., after `RotateRecoveryKit` updates `blind_channel_id`).
    pub fn update_active_profile_channel(&mut self, blind_channel_id: String) {
        match &mut self.state {
            State::Unlocked { profile, .. } | State::SoftLocked { profile, .. } => {
                profile.blind_channel_id = blind_channel_id;
            }
            State::ColdLocked => {}
        }
    }

    /// Returns the active or soft-locked `VaultProfileEntry`.
    pub fn active_profile(&mut self, now: Instant) -> Result<VaultProfileEntry, VaultError> {
        self.enforce_timeouts(now);
        match &self.state {
            State::Unlocked { profile, .. } | State::SoftLocked { profile, .. } => {
                Ok(profile.clone())
            }
            State::ColdLocked => Err(VaultError::AuthenticationFailed),
        }
    }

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
                self.state = State::ColdLocked;
            }
        } else {
            self.state = State::ColdLocked;
        }
        self.state()
    }

    /// Evaluates anti-harvesting velocity bounds before returning an item record or secret; if
    /// tripped, persists encrypted incident forensics into `SlotsManifest` and immediately
    /// transitions to `ColdLocked` (dropping both `Vault` and `SoftCapsule`) without returning data.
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
        let State::Unlocked {
            vault,
            harvest_monitor,
            ..
        } = &mut self.state
        else {
            return Err(MonitoredAccessError::Vault(
                VaultError::AuthenticationFailed,
            ));
        };
        let record = vault.get_item(&item_id)?;
        if let Err(incident) = harvest_monitor.evaluate_and_record(
            policy,
            now,
            now_unix,
            item_id,
            item_id,
            record.title.clone(),
            Some(record.item_type),
            false,
            access_kind,
        ) {
            drop(record);
            let _ = vault.record_harvest_incident(incident);
            self.last_lock_reason = Some(LockReasonView::HarvestGuard {
                detected_at_unix: now_unix,
            });
            self.state = State::ColdLocked;
            return Err(MonitoredAccessError::HarvestLocked);
        }
        let result = operation(vault, record)?;
        self.touch(now);
        Ok(result)
    }

    /// Evaluates anti-harvesting velocity bounds before returning decrypted file bytes; attached
    /// files share their parent item's logical subject ID so downloading attachments of a single
    /// item never triggers a false positive.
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
            harvest_monitor,
            ..
        } = &mut self.state
        else {
            return Err(MonitoredAccessError::Vault(
                VaultError::AuthenticationFailed,
            ));
        };
        let file = vault.get_file(&file_id)?;
        let subject_id = file.summary.parent_id.unwrap_or(file_id);
        let filename = file.summary.filename.clone();
        if let Err(incident) = harvest_monitor.evaluate_and_record(
            policy,
            now,
            now_unix,
            subject_id,
            file_id,
            filename,
            None,
            true,
            access_kind,
        ) {
            drop(file);
            let _ = vault.record_harvest_incident(incident);
            self.last_lock_reason = Some(LockReasonView::HarvestGuard {
                detected_at_unix: now_unix,
            });
            self.state = State::ColdLocked;
            return Err(MonitoredAccessError::HarvestLocked);
        }
        let result = operation(file)?;
        self.touch(now);
        Ok(result)
    }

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

    pub fn current_vault_path(&mut self, now: Instant) -> Result<PathBuf, VaultError> {
        self.protected_paths(now).map(|(vault_path, _)| vault_path)
    }

    fn touch(&mut self, now: Instant) {
        if let State::Unlocked { last_activity, .. } = &mut self.state {
            *last_activity = SessionStamp::capture_fresh(now);
        }
    }

    fn transition_to_soft_lock(&mut self) {
        let State::Unlocked {
            vault,
            profile,
            active_keyfile_paths: _,
            unlocked_at,
            hard_max_lifetime,
            soft_capsule,
            ..
        } = std::mem::replace(&mut self.state, State::ColdLocked)
        else {
            return;
        };
        drop(vault);
        if let Some(capsule) = soft_capsule {
            self.state = capsule.into_soft_locked(profile, unlocked_at, hard_max_lifetime);
        }
    }
}

impl SoftCapsule {
    fn into_soft_locked(
        self,
        profile: VaultProfileEntry,
        unlocked_at: SessionStamp,
        hard_max_lifetime: Duration,
    ) -> State {
        State::SoftLocked {
            profile,
            slot_id: self.slot_id,
            requires_yubikey: self.requires_yubikey,
            yubikey_serial: self.yubikey_serial,
            seal_key: self.seal_key,
            sealed_material: self.sealed_material,
            active_keyfile_paths: self.active_keyfile_paths,
            unlocked_at,
            hard_max_lifetime,
            failed_biometric_attempts: 0,
        }
    }
}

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

fn validate_master_password(password: &str) -> Result<(), VaultError> {
    if password.is_empty() || password.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    Ok(())
}

fn softlock_aad(slot_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SOFTLOCK_AAD.len() + 4 + 16);
    aad.extend_from_slice(SOFTLOCK_AAD);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad
}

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
        AntiHarvestPolicy, HarvestMonitor, MAX_HARVEST_QUEUE_EVENTS, SOFTLOCK_SUBKEY,
        SensitiveString, SoftMaterial, parse_ioreg_hid_idle_nanos, parse_mutter_idle_millis,
        seal_soft_material, softlock_aad,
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
    fn harvest_monitor_coalesces_repeated_item_reads_and_bounds_queue_capacity() {
        let mut monitor = HarvestMonitor::default();
        let start = Instant::now();
        let item_id = Uuid::new_v4();
        let policy = AntiHarvestPolicy::default();
        for step in 0..512u64 {
            monitor
                .evaluate_and_record(
                    policy,
                    start + Duration::from_millis(step),
                    1_700_000_000 + step as i64,
                    item_id,
                    item_id,
                    "Repeated Login".into(),
                    Some(ItemType::Login),
                    false,
                    SecretAccessKind::SecretFieldReveal,
                )
                .unwrap();
            monitor
                .evaluate_and_record(
                    policy,
                    start + Duration::from_millis(step),
                    1_700_000_000 + step as i64,
                    item_id,
                    item_id,
                    "Repeated Login".into(),
                    Some(ItemType::Login),
                    false,
                    SecretAccessKind::MetadataScrape,
                )
                .unwrap();
        }
        assert_eq!(monitor.secret_events.len(), 1);
        assert_eq!(monitor.metadata_events.len(), 1);

        // Even with velocity thresholds disabled (0), queue length stays capped at MAX_HARVEST_QUEUE_EVENTS.
        let unbounded_policy = AntiHarvestPolicy {
            secret_burst_window: Duration::from_secs(60),
            secret_burst_distinct_items: 0,
            secret_sustained_window: Duration::from_secs(60),
            secret_sustained_distinct_items: 0,
            metadata_burst_window: Duration::from_secs(60),
            metadata_burst_distinct_items: 0,
        };
        for step in 0..(MAX_HARVEST_QUEUE_EVENTS + 100) {
            let distinct = Uuid::new_v4();
            monitor
                .evaluate_and_record(
                    unbounded_policy,
                    start + Duration::from_millis(600 + step as u64),
                    1_700_001_000 + step as i64,
                    distinct,
                    distinct,
                    format!("Item {step}"),
                    Some(ItemType::Login),
                    false,
                    SecretAccessKind::SecretFieldReveal,
                )
                .unwrap();
        }
        assert_eq!(monitor.secret_events.len(), MAX_HARVEST_QUEUE_EVENTS);
    }
}
