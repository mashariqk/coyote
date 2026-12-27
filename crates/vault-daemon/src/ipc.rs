// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Authenticated local AEAD IPC server/client, Vault Profile orchestration, and background
//! `BlindSyncPool` watcher/compactor for `coyoted`.
//!
//! Architecture & security boundaries:
//! 1. **Per-Connection Single-Use AEAD Framing:** `coyoted` writes a `0600` bootstrap capability
//!    file (`coyoted.auth`) inside `0700` `runtime_dir` holding a page-pinned 256-bit `ipc_key`.
//!    Each accepted Unix domain socket (or loopback TCP stream with `TCP_NODELAY` on Windows)
//!    receives a fresh 128-bit `connection_id`, and every request/response frame derives a
//!    single-use `AES-256-GCM` subkey via `HKDF-SHA384` binding `connection_id` and monotonic
//!    `sequence` into Associated Data.
//! 2. **Mandatory Vault Data Folder & Private SQLite Cache:** `CreateVault` and
//!    `ConnectVaultDataFolder` manage local SQLite `.vault` caches inside `state_dir/vaults/`
//!    (`VaultProfileRegistry` in `state_dir/profiles.json`) while maintaining a uniform `512 KiB`
//!    (`Quantum: 8`, `>= 3` decoy chaff) blind object pool in `<data_dir>/<blind_channel_id>/`.
//! 3. **Non-Removable 512-Bit `.key` & Path Isolation:** Every human and YubiKey slot permanently
//!    requires the 64-byte Device Key, and `.key` paths resolving inside any `data_dir` are
//!    rejected on creation, connection, unlock, slot addition, and backup export.
//! 4. **Pre-Auth Emergency Distress PIN:** `UnlockWithFactors` evaluates any enrolled Distress PIN
//!    verifier **before** slot authentication, wiping local Device Keys, biometric secrets, and
//!    optional SQLite unlock headers while leaving `<data_dir>` untouched.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(windows)]
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use crate::sync_transport::{
    BlindSyncPool, ObservedPeerState, ObservedPeers, PoolMaintenance, is_invalid_peer_bundle_error,
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{
    VaultError,
    crypto::{DerivedAeadEnvelope, KdfParams, aead_open_with_subkey, aead_seal_with_subkey},
    envelope::{
        ApiCredentialDetails, CardDetails, CustomField, CustomFieldKind, IdentityDetails,
        ItemDetails, ItemType, RecordKind, SshKeyDetails, VaultRecord, card_last4,
    },
    files::{
        FileMetadataPatch, MAX_FILE_BYTES, NewFileInput, validate_filename, validate_mime_type,
    },
    hardware::{HardwareKeyProvider, YubiKeyConfig, YubiKeyOtpSlot},
    keyfile::{
        MAX_KEYFILE_BYTES, derive_keyfile_slices_factor, derive_keyfiles_factor,
        generate_keyfile_bytes,
    },
    memory::LockedKey,
    pqc::RecipientKeyBundle,
    recovery_qr::{inspect_recovery_qr, open_recovery_qr, seal_recovery_seed},
    sharing::FolderInviteEnvelope,
    storage::{
        FORMAT_VERSION, KeySlotSummary, NewSlotEnrollment, OwnedSlotEnrollment, UnlockFactors,
        Vault, validate_folder_name, validate_slot_label,
    },
    sync::{
        BootstrapKdfProfile, CloudSyncFrame, CloudSyncMergeReport, HlcTimestamp,
        MAX_APPLIED_OP_IDS, SYNC_CHURN_CHAFF_COUNT, SyncMergeReport, derive_sync_root_key,
        new_chaff_object_with_bytes, open_cas_blob,
    },
};
use coyote_vault_integrations::ProviderRegistry;
use secrecy::SecretString;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    biometrics::{
        BiometricProvider, SystemBiometricProvider, biometric_file, create_private_directory,
        enroll_biometric_presence_prompt, enroll_biometric_slot_preverified,
        enrolled_biometric_slot_ids, revoke_biometric_slot, unlock_with_biometric_slot_for_session,
        validate_biometric_device_label, zero_wipe_and_remove_file,
    },
    distress::{self, DistressRuntime},
    hardware::{HardwareProviderFactory, SystemHardwareProviderFactory},
    integrations::{
        BreachAuditCoordinator, PreparedBreachJob, build_updated_settings_and_prefs,
        collect_forbidden_raw_dump_roots, execute_create_custom_alias, execute_create_random_alias,
        execute_fetch_alias_options, load_host_preferences, map_integration_error,
        prepare_breach_items, project_breach_findings, run_breach_job_checks,
        save_host_preferences,
    },
    keychain::{
        KeychainProvider, SimulatedKeychainProvider, SystemKeychainProvider, keychain_directory,
        load_slot_locked_key,
    },
    profiles::{
        VaultProfileEntry, VaultProfileRegistry, default_profile_cache_path,
        default_profile_key_path, derive_default_display_name, keys_directory, path_overlaps_root,
        paths_equal, profiles_file_path, reject_key_path_inside_data_dirs,
        resolve_connect_data_dir, resolve_with_existing_ancestor, validate_data_dir_isolation,
        validate_profile_display_name, vaults_directory,
    },
    protocol::{
        ApiCredentialDetailsView, AuthBootstrapFile, CardDetailsView, CustomFieldView,
        DaemonErrorKind, DaemonRequest, DaemonResponse, ExportFormat, FactorCredentials,
        FileSummaryView, IdentityDetailsView, ItemDetailsInput, ItemDetailsView, ItemSummaryView,
        ItemView, KeySlotView, MAX_ACTIVITY_WATCH_TIMEOUT_MS, PasswordHistoryEntryView,
        RecoveryQrExportView, RecoveryQrInspectionView, SecretAccessKind, SensitiveString,
        SessionState, SharedFolderView, SshKeyDetailsView, StepUpAuth, SyncReportView,
        VaultInspectionView, VaultProfileView,
    },
    session::{
        AntiHarvestPolicy, DEFAULT_SCREEN_LOCK_PROBE_GRACE, IdleProbeCache, MonitoredAccessError,
        Session, VaultActivityNotifier,
    },
};

pub const MAX_IPC_FRAME_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_REQUEST_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONCURRENT_IPC_CLIENTS: usize = 16;
const MAX_INPUT_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MASTER_PASSWORD_BYTES: usize = 1024 * 1024;
const REQUEST_SUBKEY: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-req-subkey";
const RESPONSE_SUBKEY: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-resp-subkey";
const REQUEST_AAD: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-aad:req:";
const RESPONSE_AAD: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-aad:resp:";
const FIDO2_RP_ID: &str = "coyote.local";
type HardwareEnrollment = Option<(YubiKeyConfig, Arc<dyn HardwareKeyProvider>)>;

pub struct ServerConfig {
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    pub allow_soft_biometric: bool,
    pub anti_harvest_policy: AntiHarvestPolicy,
    pub kdf_params: KdfParams,
    pub relay_helper_path: Option<PathBuf>,
    pub archive_worker_path: Option<PathBuf>,
    pub sync_blob_gc_grace: Duration,
    pub auto_sync_interval: Duration,
    pub idle_probe_interval: Duration,
    pub autolock_check_interval: Duration,
    pub screen_lock_probe_grace: Duration,
    pub provider_registry: ProviderRegistry,
}

impl ServerConfig {
    pub fn new(runtime_dir: PathBuf, state_dir: PathBuf) -> Result<Self, VaultError> {
        Ok(Self {
            runtime_dir,
            state_dir,
            idle_timeout: Duration::from_secs(crate::DEFAULT_IDLE_TIMEOUT_SECS),
            max_lifetime: Duration::from_secs(crate::DEFAULT_MAX_LIFETIME_SECS),
            allow_soft_biometric: true,
            anti_harvest_policy: AntiHarvestPolicy::default(),
            kdf_params: KdfParams::new_default()?,
            relay_helper_path: None,
            archive_worker_path: None,
            sync_blob_gc_grace: Duration::from_secs(86_400),
            auto_sync_interval: Duration::from_secs(3),
            idle_probe_interval: Duration::from_secs(1),
            autolock_check_interval: Duration::from_secs(1),
            screen_lock_probe_grace: DEFAULT_SCREEN_LOCK_PROBE_GRACE,
            provider_registry: ProviderRegistry::open_source_defaults(),
        })
    }

    pub fn set_kdf_costs(
        &mut self,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<(), VaultError> {
        self.kdf_params = KdfParams::with_costs(m_cost_kib, t_cost, p_cost)?;
        Ok(())
    }
}

struct ServerInner {
    /// Serializes foreground and background sync/compaction operations (`sync_lock` -> `session`).
    sync_lock: Mutex<()>,
    session: Mutex<Session>,
    /// Condition-variable notifier held outside `session` so long-polling `WatchVaultActivity`
    /// callers never block session access or extend inactivity auto-lock.
    activity_notifier: Arc<VaultActivityNotifier>,
    shutdown: AtomicBool,
    shutdown_signal: (Mutex<bool>, Condvar),
    active_clients: AtomicUsize,
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    biometric: Arc<dyn BiometricProvider>,
    hardware_factory: Arc<dyn HardwareProviderFactory>,
    keychain: Arc<dyn KeychainProvider>,
    relay_helper_path: Option<PathBuf>,
    archive_worker_path: Option<PathBuf>,
    kdf_params: KdfParams,
    argon2_evaluations: AtomicUsize,
    idle_probe_exited: (Mutex<bool>, Condvar),
    sync_blob_gc_grace: Duration,
    watcher_paused: AtomicBool,
    auto_compact_threshold: AtomicU32,
    outbound_dirty: AtomicBool,
    dirty_shared_folders: Mutex<BTreeSet<Uuid>>,
    dirty_shared_records: Mutex<BTreeMap<Uuid, BTreeSet<Uuid>>>,
    full_shared_checkpoint_folders: Mutex<BTreeSet<Uuid>>,
    first_dirty_mutation_ms: AtomicU64,
    last_local_mutation_ms: AtomicU64,
    vault_generation: AtomicU64,
    last_synced_unix: AtomicI64,
    last_sync_error: Mutex<Option<String>>,
    /// Non-fatal integrity/availability warning raised during the current sync pass (for example
    /// skipped unverifiable objects). Promoted into `last_sync_error` when the pass completes so
    /// problems are visible instead of silently swallowed.
    sync_warning: Mutex<Option<&'static str>>,
    /// Sliding-window timestamps bounding unlocked `VerifyDistressPin` checks (`5` per `60s`).
    distress_verify_attempts: Mutex<std::collections::VecDeque<Instant>>,
    distress_epoch: AtomicU64,
    distress_status_cache: Mutex<Option<(Uuid, u64, bool)>>,
    provider_registry: ProviderRegistry,
    breach_coordinator: Arc<BreachAuditCoordinator>,
}

impl ServerInner {
    fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Ok(mut stopped) = self.shutdown_signal.0.lock() {
            *stopped = true;
            self.shutdown_signal.1.notify_all();
        }
        self.activity_notifier.on_shutdown();
        self.breach_coordinator.request_cancel();
    }

    fn wait_shutdown_timeout(&self, timeout: Duration) -> bool {
        if self.shutdown.load(Ordering::SeqCst) {
            return true;
        }
        let Ok(guard) = self.shutdown_signal.0.lock() else {
            return true;
        };
        if *guard || self.shutdown.load(Ordering::SeqCst) {
            return true;
        }
        let Ok((after, _)) = self.shutdown_signal.1.wait_timeout(guard, timeout) else {
            return true;
        };
        *after || self.shutdown.load(Ordering::SeqCst)
    }
}

pub struct DaemonServer {
    inner: Arc<ServerInner>,
    runtime_dir: PathBuf,
    ipc_key: Arc<LockedKey>,
    cleaned_up: AtomicBool,
    accept_thread: Option<JoinHandle<()>>,
    timer_thread: Option<JoinHandle<()>>,
    idle_probe_thread: Option<JoinHandle<()>>,
    auto_sync_thread: Option<JoinHandle<()>>,
}

impl DaemonServer {
    pub fn start(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
    ) -> Result<Self, VaultError> {
        Self::start_with_all_providers(
            config,
            biometric,
            Arc::new(SimulatedKeychainProvider::new()),
            Arc::new(SystemHardwareProviderFactory),
        )
    }

    pub fn start_with_providers(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
    ) -> Result<Self, VaultError> {
        Self::start_with_all_providers(
            config,
            biometric,
            Arc::new(SimulatedKeychainProvider::new()),
            hardware_factory,
        )
    }

    pub fn start_with_all_providers(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
        keychain: Arc<dyn KeychainProvider>,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
    ) -> Result<Self, VaultError> {
        Self::start_with_idle_provider(
            config,
            biometric,
            keychain,
            hardware_factory,
            Arc::new(crate::session::SimulatedIdleProvider::new()),
        )
    }

    pub fn start_with_idle_provider(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
        keychain: Arc<dyn KeychainProvider>,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
        idle_provider: Arc<dyn crate::session::SystemIdleProvider>,
    ) -> Result<Self, VaultError> {
        create_private_directory(&config.runtime_dir)?;
        create_private_directory(&config.state_dir)?;
        prepare_stale_endpoint(&config.runtime_dir)?;
        let listener = Listener::bind(&config.runtime_dir)?;
        let endpoint = listener.endpoint();
        let ipc_key = Arc::new(LockedKey::generate()?);
        let auth = AuthBootstrapFile {
            version: FORMAT_VERSION,
            pid: std::process::id(),
            endpoint,
            ipc_key_base64: STANDARD_NO_PAD.encode(ipc_key.expose()),
        };
        write_new_private_file(
            &auth_file_path(&config.runtime_dir),
            Zeroizing::new(serde_json::to_vec(&auth).map_err(|_| VaultError::Serialization)?)
                .as_slice(),
        )?;
        let auto_compact_threshold = random_auto_compact_threshold()?;
        let activity_notifier = Arc::new(VaultActivityNotifier::new());
        let idle_probe_cache = Arc::new(IdleProbeCache::new());
        let mut session = Session::with_all_providers(
            config.state_dir.clone(),
            Arc::clone(&biometric),
            config.idle_timeout,
            config.max_lifetime,
            config.allow_soft_biometric,
            Arc::clone(&hardware_factory),
            Arc::clone(&keychain),
        );
        session.set_anti_harvest_policy(config.anti_harvest_policy);
        session.set_idle_provider(Arc::clone(&idle_provider));
        session.set_idle_probe_cache(
            Arc::clone(&idle_probe_cache),
            config.screen_lock_probe_grace,
        );
        session.set_activity_notifier(Arc::clone(&activity_notifier));
        let inner = Arc::new(ServerInner {
            sync_lock: Mutex::new(()),
            session: Mutex::new(session),
            activity_notifier,
            shutdown: AtomicBool::new(false),
            shutdown_signal: (Mutex::new(false), Condvar::new()),
            active_clients: AtomicUsize::new(0),
            state_dir: config.state_dir,
            runtime_dir: config.runtime_dir.clone(),
            biometric,
            hardware_factory,
            keychain,
            relay_helper_path: config.relay_helper_path,
            archive_worker_path: config.archive_worker_path,
            kdf_params: config.kdf_params,
            argon2_evaluations: AtomicUsize::new(0),
            idle_probe_exited: (Mutex::new(false), Condvar::new()),
            sync_blob_gc_grace: config.sync_blob_gc_grace,
            watcher_paused: AtomicBool::new(false),
            auto_compact_threshold: AtomicU32::new(auto_compact_threshold),
            outbound_dirty: AtomicBool::new(false),
            dirty_shared_folders: Mutex::new(BTreeSet::new()),
            dirty_shared_records: Mutex::new(BTreeMap::new()),
            full_shared_checkpoint_folders: Mutex::new(BTreeSet::new()),
            first_dirty_mutation_ms: AtomicU64::new(0),
            last_local_mutation_ms: AtomicU64::new(0),
            vault_generation: AtomicU64::new(0),
            last_synced_unix: AtomicI64::new(0),
            last_sync_error: Mutex::new(None),
            sync_warning: Mutex::new(None),
            distress_verify_attempts: Mutex::new(std::collections::VecDeque::new()),
            distress_epoch: AtomicU64::new(1),
            distress_status_cache: Mutex::new(None),
            provider_registry: config.provider_registry,
            breach_coordinator: Arc::new(BreachAuditCoordinator::new()),
        });
        let probe_inner = Arc::clone(&inner);
        let probe_cache = Arc::clone(&idle_probe_cache);
        let probe_interval = config.idle_probe_interval.max(Duration::from_millis(10));
        let idle_probe_thread = thread::Builder::new()
            .name("coyoted-idle-probe".into())
            .spawn(move || {
                while !probe_inner.shutdown.load(Ordering::SeqCst) {
                    let idle = idle_provider.system_idle_duration();
                    let screen = idle_provider.screen_lock_state();
                    if !probe_inner.shutdown.load(Ordering::SeqCst) {
                        probe_cache.record_sample(Instant::now(), idle, screen);
                    }
                    if probe_inner.wait_shutdown_timeout(probe_interval) {
                        break;
                    }
                }
                if let Ok(mut done) = probe_inner.idle_probe_exited.0.lock() {
                    *done = true;
                    probe_inner.idle_probe_exited.1.notify_all();
                }
            })
            .map_err(VaultError::Io)?;
        let accept_inner = Arc::clone(&inner);
        let accept_key = Arc::clone(&ipc_key);
        let accept_thread = thread::Builder::new()
            .name("coyoted-ipc".into())
            .spawn(move || accept_loop(listener, accept_inner, accept_key))
            .map_err(VaultError::Io)?;
        let timer_inner = Arc::clone(&inner);
        let timer_key = Arc::clone(&ipc_key);
        let autolock_interval = config
            .autolock_check_interval
            .max(Duration::from_millis(20));
        let timer_thread = thread::Builder::new()
            .name("coyoted-autolock".into())
            .spawn(move || {
                while !timer_inner.wait_shutdown_timeout(autolock_interval) {
                    if is_unseated_by_newer_daemon(&timer_inner.runtime_dir, &timer_key) {
                        if let Ok(mut session) = timer_inner.session.lock() {
                            session.lock(true, Instant::now());
                        }
                        timer_inner.signal_shutdown();
                        return;
                    }
                    let pending_forced = if let Ok(mut session) = timer_inner.session.lock() {
                        session.enforce_timeouts(Instant::now());
                        session.take_pending_forced_password_profiles()
                    } else {
                        Vec::new()
                    };
                    if !pending_forced.is_empty() {
                        persist_forced_password_profiles(&timer_inner.state_dir, &pending_forced);
                    }
                }
            })
            .map_err(VaultError::Io)?;
        let auto_sync_inner = Arc::clone(&inner);
        let auto_sync_interval = config.auto_sync_interval.max(Duration::from_millis(50));
        let auto_sync_thread = thread::Builder::new()
            .name("coyoted-autosync".into())
            .spawn(move || auto_sync_loop(auto_sync_inner, auto_sync_interval))
            .map_err(VaultError::Io)?;
        Ok(Self {
            inner,
            runtime_dir: config.runtime_dir,
            ipc_key,
            cleaned_up: AtomicBool::new(false),
            accept_thread: Some(accept_thread),
            timer_thread: Some(timer_thread),
            idle_probe_thread: Some(idle_probe_thread),
            auto_sync_thread: Some(auto_sync_thread),
        })
    }

    pub fn start_system(config: ServerConfig, state_dir: PathBuf) -> Result<Self, VaultError> {
        Self::start_with_idle_provider(
            config,
            Arc::new(SystemBiometricProvider::new(state_dir.clone())),
            Arc::new(SystemKeychainProvider::new(state_dir)),
            Arc::new(SystemHardwareProviderFactory),
            Arc::new(crate::session::OsSystemIdleProvider::new()),
        )
    }

    pub fn is_shutdown(&self) -> bool {
        self.inner.shutdown.load(Ordering::SeqCst)
    }

    /// Cumulative Argon2id KDF evaluations executed across all requests served by this daemon.
    pub fn argon2_evaluations(&self) -> usize {
        self.inner.argon2_evaluations.load(Ordering::SeqCst)
    }

    /// Blocks on a condition variable (`0%` idle CPU) until `coyoted` receives a shutdown signal.
    pub fn wait_for_shutdown(&self) {
        if self.is_shutdown() {
            return;
        }
        let Ok(mut guard) = self.inner.shutdown_signal.0.lock() else {
            return;
        };
        while !*guard && !self.inner.shutdown.load(Ordering::SeqCst) {
            let Ok(next) = self.inner.shutdown_signal.1.wait(guard) else {
                return;
            };
            guard = next;
        }
    }

    pub fn request_shutdown(&self) {
        self.inner.signal_shutdown();
    }

    pub fn stop(&mut self) {
        match self.inner.session.lock() {
            Ok(mut session) => {
                session.lock(true, Instant::now());
                self.inner.signal_shutdown();
            }
            Err(poisoned) => {
                let mut session = poisoned.into_inner();
                session.lock(true, Instant::now());
                self.inner.signal_shutdown();
            }
        }
        self.inner.breach_coordinator.stop_and_join();
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.timer_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.auto_sync_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.idle_probe_thread.take() {
            let exited = self
                .inner
                .idle_probe_exited
                .0
                .lock()
                .ok()
                .and_then(|guard| {
                    if *guard {
                        Some(true)
                    } else {
                        self.inner
                            .idle_probe_exited
                            .1
                            .wait_timeout(guard, Duration::from_millis(120))
                            .ok()
                            .map(|(after, _)| *after)
                    }
                })
                .unwrap_or(false);
            if exited {
                let _ = thread.join();
            }
        }
        if !self.cleaned_up.swap(true, Ordering::SeqCst) {
            cleanup_endpoint_if_owned(&self.runtime_dir, &self.ipc_key);
        }
    }
}

impl Drop for DaemonServer {
    fn drop(&mut self) {
        self.stop();
    }
}

trait IoStream: Read + Write + Send {
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError>;
}

#[cfg(unix)]
impl IoStream for UnixStream {
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))?;
        Ok(())
    }
}

#[cfg(windows)]
impl IoStream for TcpStream {
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))?;
        Ok(())
    }
}

enum Listener {
    #[cfg(unix)]
    Unix(UnixListener),
    #[cfg(windows)]
    Tcp(TcpListener),
}

impl Listener {
    fn bind(runtime_dir: &Path) -> Result<Self, VaultError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_meta = fs::symlink_metadata(runtime_dir)?;
            if dir_meta.file_type().is_symlink()
                || !dir_meta.is_dir()
                || dir_meta.permissions().mode() & 0o077 != 0
            {
                return Err(VaultError::Crypto(
                    "runtime directory must be a private 0700 directory",
                ));
            }
            let listener = UnixListener::bind(socket_path(runtime_dir))?;
            fs::set_permissions(socket_path(runtime_dir), fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;
            Ok(Self::Unix(listener))
        }
        #[cfg(windows)]
        {
            let _ = runtime_dir;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            Ok(Self::Tcp(listener))
        }
    }

    fn endpoint(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(listener) => listener
                .local_addr()
                .ok()
                .and_then(|address| address.as_pathname().map(|path| path.display().to_string()))
                .unwrap_or_default(),
            #[cfg(windows)]
            Self::Tcp(listener) => listener
                .local_addr()
                .map(|address| address.to_string())
                .unwrap_or_default(),
        }
    }

    fn accept(&self) -> Result<Box<dyn IoStream>, VaultError> {
        match self {
            #[cfg(unix)]
            Self::Unix(listener) => {
                let (stream, _) = listener.accept()?;
                stream.set_nonblocking(false)?;
                stream.set_timeouts(Duration::from_secs(5))?;
                Ok(Box::new(stream))
            }
            #[cfg(windows)]
            Self::Tcp(listener) => {
                let (stream, peer) = listener.accept()?;
                if !peer.ip().is_loopback() {
                    return Err(VaultError::AuthenticationFailed);
                }
                stream.set_nonblocking(false)?;
                stream.set_nodelay(true)?;
                stream.set_timeouts(Duration::from_secs(5))?;
                Ok(Box::new(stream))
            }
        }
    }
}

fn accept_loop(listener: Listener, inner: Arc<ServerInner>, ipc_key: Arc<LockedKey>) {
    while !inner.shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok(stream) => {
                let reserved = inner.active_clients.fetch_add(1, Ordering::SeqCst);
                if reserved >= MAX_CONCURRENT_IPC_CLIENTS {
                    inner.active_clients.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let connection_inner = Arc::clone(&inner);
                let connection_key = Arc::clone(&ipc_key);
                if thread::Builder::new()
                    .name("coyoted-client".into())
                    .spawn(move || serve_connection(stream, connection_inner, connection_key))
                    .is_err()
                {
                    inner.active_clients.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

struct ClientSlotGuard<'a>(&'a AtomicUsize);

impl Drop for ClientSlotGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve_connection(
    mut stream: Box<dyn IoStream>,
    inner: Arc<ServerInner>,
    ipc_key: Arc<LockedKey>,
) {
    let _client_slot = ClientSlotGuard(&inner.active_clients);
    let Ok(connection_id) = random_uuid() else {
        return;
    };
    if stream.write_all(connection_id.as_bytes()).is_err() {
        return;
    }
    let mut expected_sequence = 0u64;
    loop {
        let envelope = if expected_sequence == 0 {
            read_frame_bounded(
                &mut stream,
                MAX_REQUEST_FRAME_BYTES,
                Some(Duration::from_secs(5)),
            )
        } else {
            read_frame_after_idle(
                &mut stream,
                MAX_REQUEST_FRAME_BYTES,
                Duration::from_secs(60),
                Duration::from_secs(5),
            )
        };
        let envelope = match envelope {
            Ok(Some(frame)) => frame,
            Ok(None) | Err(_) => return,
        };
        let Ok(request) = receive_request(&ipc_key, &connection_id, expected_sequence, &envelope)
        else {
            return;
        };
        if stream.set_timeouts(Duration::from_secs(60)).is_err() {
            return;
        }
        let shutdown = matches!(request, DaemonRequest::Shutdown);
        let response = match process_request(&inner, request) {
            Ok(response) => response,
            Err(RequestError::HarvestLocked) => {
                inner.vault_generation.fetch_add(1, Ordering::SeqCst);
                DaemonResponse::Error {
                    kind: DaemonErrorKind::HarvestLocked,
                    message:
                        "rapid automated secret access blocked; vault cold-locked for protection"
                            .to_owned(),
                }
            }
            Err(RequestError::StepUpRequired(message)) => DaemonResponse::Error {
                kind: DaemonErrorKind::StepUpRequired,
                message: message.to_owned(),
            },
            Err(RequestError::Vault(error)) => error_response(error),
        };
        if shutdown {
            inner.signal_shutdown();
        }
        if send_response(
            &mut stream,
            &ipc_key,
            &connection_id,
            expected_sequence,
            &response,
        )
        .is_err()
        {
            return;
        }
        let Some(next) = expected_sequence.checked_add(1) else {
            return;
        };
        expected_sequence = next;
        if inner.shutdown.load(Ordering::SeqCst) {
            return;
        }
    }
}

fn receive_request(
    key: &LockedKey,
    connection_id: &Uuid,
    sequence: u64,
    envelope: &DerivedAeadEnvelope,
) -> Result<DaemonRequest, VaultError> {
    let plaintext = aead_open_with_subkey(
        key.expose(),
        REQUEST_SUBKEY,
        envelope,
        &frame_aad(REQUEST_AAD, connection_id, sequence),
    )?;
    serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)
}

fn send_response(
    stream: &mut Box<dyn IoStream>,
    key: &LockedKey,
    connection_id: &Uuid,
    sequence: u64,
    response: &DaemonResponse,
) -> Result<(), VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(response).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        key.expose(),
        RESPONSE_SUBKEY,
        &serialized,
        &frame_aad(RESPONSE_AAD, connection_id, sequence),
    )?;
    write_frame(stream, &envelope)
}

#[derive(Debug, thiserror::Error)]
pub enum DaemonClientError {
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("{message}")]
    Remote {
        kind: DaemonErrorKind,
        message: String,
    },
}

impl DaemonClientError {
    pub fn kind(&self) -> Option<DaemonErrorKind> {
        match self {
            Self::Vault(_) => None,
            Self::Remote { kind, .. } => Some(*kind),
        }
    }
}

pub struct DaemonClient {
    runtime_dir: PathBuf,
    endpoint: String,
    ipc_key: Arc<LockedKey>,
}

impl DaemonClient {
    pub fn connect(runtime_dir: &Path) -> Result<Self, VaultError> {
        let auth = read_auth(runtime_dir)?;
        let decoded = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(auth.ipc_key_base64.as_bytes())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        );
        let mut key = Zeroizing::new(
            <[u8; 32]>::try_from(decoded.as_slice())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        );
        Ok(Self {
            runtime_dir: runtime_dir.to_path_buf(),
            endpoint: auth.endpoint.clone(),
            ipc_key: Arc::new(LockedKey::from_mut_array(&mut key)?),
        })
    }

    pub fn connect_with_key(runtime_dir: &Path, key: &LockedKey) -> Result<Self, VaultError> {
        let auth = read_auth(runtime_dir)?;
        let mut copied = Zeroizing::new(*key.expose());
        Ok(Self {
            runtime_dir: runtime_dir.to_path_buf(),
            endpoint: auth.endpoint.clone(),
            ipc_key: Arc::new(LockedKey::from_mut_array(&mut copied)?),
        })
    }

    pub fn has_current_capability(&self) -> bool {
        let Ok(auth) = read_auth(&self.runtime_dir) else {
            return false;
        };
        if auth.endpoint != self.endpoint {
            return false;
        }
        let expected = Zeroizing::new(STANDARD_NO_PAD.encode(self.ipc_key.expose()));
        bool::from(auth.ipc_key_base64.as_bytes().ct_eq(expected.as_bytes()))
    }

    pub fn request(&self, request: &DaemonRequest) -> Result<DaemonResponse, VaultError> {
        self.request_detailed(request)
            .map_err(client_error_to_vault)
    }

    pub fn request_detailed(
        &self,
        request: &DaemonRequest,
    ) -> Result<DaemonResponse, DaemonClientError> {
        let mut channel = self.open_channel()?;
        channel.send_request(0, request)?;
        channel.read_response_detailed(0)
    }

    pub fn open_channel(&self) -> Result<IpcChannel, VaultError> {
        self.open_channel_with_timeout(Duration::from_secs(5), Duration::from_secs(300))
    }

    pub fn open_channel_with_timeout(
        &self,
        handshake_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<IpcChannel, VaultError> {
        let mut stream = connect_endpoint(&self.runtime_dir, &self.endpoint, handshake_timeout)?;
        let mut id = [0u8; 16];
        if !read_exact_with_deadline(
            &mut stream,
            &mut id,
            Some(Instant::now() + handshake_timeout),
            false,
        )? {
            return Err(VaultError::AuthenticationFailed);
        }
        stream.set_timeouts(io_timeout)?;
        let connection_id = Uuid::from_bytes(id);
        Ok(IpcChannel {
            stream,
            connection_id,
            ipc_key: Arc::clone(&self.ipc_key),
        })
    }

    pub fn probe_liveness(
        runtime_dir: &Path,
        timeout: Duration,
    ) -> Result<(Self, String, u32), VaultError> {
        let client = Self::connect(runtime_dir)?;
        let mut channel = client.open_channel_with_timeout(timeout, timeout)?;
        channel.send_request(0, &DaemonRequest::Ping)?;
        let envelope = read_frame_bounded(&mut channel.stream, MAX_IPC_FRAME_BYTES, Some(timeout))?
            .ok_or(VaultError::AuthenticationFailed)?;
        let plaintext = aead_open_with_subkey(
            channel.ipc_key.expose(),
            RESPONSE_SUBKEY,
            &envelope,
            &frame_aad(RESPONSE_AAD, &channel.connection_id, 0),
        )?;
        let response: DaemonResponse =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if let DaemonResponse::Pong {
            ref daemon_version,
            protocol_revision,
        } = response
        {
            Ok((client, daemon_version.clone(), protocol_revision))
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    pub fn probe_status(
        runtime_dir: &Path,
        timeout: Duration,
    ) -> Result<(Self, crate::protocol::DaemonStatus), VaultError> {
        let client = Self::connect(runtime_dir)?;
        let mut channel = client.open_channel_with_timeout(timeout, timeout)?;
        channel.send_request(0, &DaemonRequest::Status)?;
        let envelope = read_frame_bounded(&mut channel.stream, MAX_IPC_FRAME_BYTES, Some(timeout))?
            .ok_or(VaultError::AuthenticationFailed)?;
        let plaintext = aead_open_with_subkey(
            channel.ipc_key.expose(),
            RESPONSE_SUBKEY,
            &envelope,
            &frame_aad(RESPONSE_AAD, &channel.connection_id, 0),
        )?;
        let response: DaemonResponse =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if let DaemonResponse::Status { ref status } = response {
            Ok((client, status.clone()))
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }
}

pub struct IpcChannel {
    stream: Box<dyn IoStream>,
    connection_id: Uuid,
    ipc_key: Arc<LockedKey>,
}

impl IpcChannel {
    pub fn request_envelope(
        &self,
        sequence: u64,
        request: &DaemonRequest,
    ) -> Result<DerivedAeadEnvelope, VaultError> {
        let serialized =
            Zeroizing::new(serde_json::to_vec(request).map_err(|_| VaultError::Serialization)?);
        aead_seal_with_subkey(
            self.ipc_key.expose(),
            REQUEST_SUBKEY,
            &serialized,
            &frame_aad(REQUEST_AAD, &self.connection_id, sequence),
        )
    }

    pub fn send_request(
        &mut self,
        sequence: u64,
        request: &DaemonRequest,
    ) -> Result<(), VaultError> {
        let envelope = self.request_envelope(sequence, request)?;
        self.send_envelope(&envelope)
    }

    pub fn read_response(&mut self, sequence: u64) -> Result<DaemonResponse, VaultError> {
        self.read_response_detailed(sequence)
            .map_err(client_error_to_vault)
    }

    pub fn read_response_detailed(
        &mut self,
        sequence: u64,
    ) -> Result<DaemonResponse, DaemonClientError> {
        let envelope = self.read_envelope()?;
        let plaintext = aead_open_with_subkey(
            self.ipc_key.expose(),
            RESPONSE_SUBKEY,
            &envelope,
            &frame_aad(RESPONSE_AAD, &self.connection_id, sequence),
        )?;
        let response: DaemonResponse =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if let DaemonResponse::Error { kind, ref message } = response {
            return Err(DaemonClientError::Remote {
                kind,
                message: message.clone(),
            });
        }
        Ok(response)
    }

    pub fn send_envelope(&mut self, envelope: &DerivedAeadEnvelope) -> Result<(), VaultError> {
        write_frame(&mut self.stream, envelope)
    }

    pub fn read_envelope(&mut self) -> Result<DerivedAeadEnvelope, VaultError> {
        read_frame(&mut self.stream)?.ok_or(VaultError::AuthenticationFailed)
    }
}

fn frame_aad(prefix: &[u8], connection_id: &Uuid, sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + 4 + 16 + 8);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(connection_id.as_bytes());
    aad.extend_from_slice(&sequence.to_le_bytes());
    aad
}

fn write_frame(
    stream: &mut Box<dyn IoStream>,
    envelope: &DerivedAeadEnvelope,
) -> Result<(), VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(envelope).map_err(|_| VaultError::Serialization)?);
    if serialized.len() > MAX_IPC_FRAME_BYTES {
        return Err(VaultError::Serialization);
    }
    let length = u32::try_from(serialized.len()).map_err(|_| VaultError::Serialization)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(serialized.len() + 4));
    frame.extend_from_slice(&length.to_le_bytes());
    frame.extend_from_slice(&serialized);
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}

fn read_frame(stream: &mut Box<dyn IoStream>) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    read_frame_bounded(stream, MAX_IPC_FRAME_BYTES, None)
}

fn read_exact_with_deadline(
    stream: &mut Box<dyn IoStream>,
    buffer: &mut [u8],
    deadline: Option<Instant>,
    initial_prefix: bool,
) -> Result<bool, VaultError> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        if let Some(limit) = deadline {
            let now = Instant::now();
            if now >= limit {
                return Err(VaultError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "IPC frame read exceeded deadline",
                )));
            }
            let remaining = limit.saturating_duration_since(now);
            let _ = stream.set_timeouts(remaining.max(Duration::from_millis(20)));
        }
        let Some(target) = buffer.get_mut(offset..) else {
            return Err(VaultError::AuthenticationFailed);
        };
        match stream.read(target) {
            Ok(0) => {
                if initial_prefix && offset == 0 {
                    return Ok(false);
                }
                return Err(VaultError::AuthenticationFailed);
            }
            Ok(read_count) => {
                offset = offset.saturating_add(read_count);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if initial_prefix
                    && offset == 0
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(VaultError::Io(error)),
        }
    }
    Ok(true)
}

fn read_frame_bounded(
    stream: &mut Box<dyn IoStream>,
    max_bytes: usize,
    total_timeout: Option<Duration>,
) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    let deadline = total_timeout.map(|timeout| Instant::now() + timeout);
    let mut length = [0u8; 4];
    if !read_exact_with_deadline(stream, &mut length, deadline, true)? {
        return Ok(None);
    }
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > max_bytes {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut serialized = Zeroizing::new(vec![0u8; length]);
    if !read_exact_with_deadline(stream, &mut serialized, deadline, false)? {
        return Err(VaultError::AuthenticationFailed);
    }
    serde_json::from_slice(&serialized)
        .map(Some)
        .map_err(|_| VaultError::AuthenticationFailed)
}

fn read_frame_after_idle(
    stream: &mut Box<dyn IoStream>,
    max_bytes: usize,
    idle_timeout: Duration,
    frame_timeout: Duration,
) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    stream.set_timeouts(idle_timeout)?;
    let mut length = [0u8; 4];
    let Some(first) = length.get_mut(..1) else {
        return Err(VaultError::AuthenticationFailed);
    };
    if !read_exact_with_deadline(stream, first, Some(Instant::now() + idle_timeout), true)? {
        return Ok(None);
    }
    let deadline = Some(Instant::now() + frame_timeout);
    let Some(remaining) = length.get_mut(1..) else {
        return Err(VaultError::AuthenticationFailed);
    };
    if !read_exact_with_deadline(stream, remaining, deadline, false)? {
        return Err(VaultError::AuthenticationFailed);
    }
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > max_bytes {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut serialized = Zeroizing::new(vec![0u8; length]);
    if !read_exact_with_deadline(stream, &mut serialized, deadline, false)? {
        return Err(VaultError::AuthenticationFailed);
    }
    serde_json::from_slice(&serialized)
        .map(Some)
        .map_err(|_| VaultError::AuthenticationFailed)
}

pub fn auth_file_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("coyoted.auth")
}

pub fn socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("coyoted.sock")
}

#[cfg(unix)]
pub fn endpoint_string(runtime_dir: &Path) -> String {
    socket_path(runtime_dir).display().to_string()
}

#[cfg(windows)]
pub fn endpoint_string(runtime_dir: &Path) -> String {
    runtime_dir.display().to_string()
}

fn read_auth(runtime_dir: &Path) -> Result<AuthBootstrapFile, VaultError> {
    let path = auth_file_path(runtime_dir);
    let metadata = fs::symlink_metadata(&path).map_err(|_| VaultError::AuthenticationFailed)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > 4096
    {
        return Err(VaultError::AuthenticationFailed);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    let bytes = Zeroizing::new(fs::read(path)?);
    let auth: AuthBootstrapFile =
        serde_json::from_slice(&bytes).map_err(|_| VaultError::AuthenticationFailed)?;
    auth.validate(runtime_dir)?;
    Ok(auth)
}

fn connect_endpoint(
    runtime_dir: &Path,
    endpoint: &str,
    handshake_timeout: Duration,
) -> Result<Box<dyn IoStream>, VaultError> {
    #[cfg(unix)]
    {
        if endpoint != endpoint_string(runtime_dir) {
            return Err(VaultError::AuthenticationFailed);
        }
        let stream = UnixStream::connect(socket_path(runtime_dir))?;
        stream.set_read_timeout(Some(handshake_timeout))?;
        stream.set_write_timeout(Some(handshake_timeout))?;
        Ok(Box::new(stream))
    }
    #[cfg(windows)]
    {
        let _ = runtime_dir;
        let address: std::net::SocketAddr = endpoint
            .parse()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !address.ip().is_loopback() {
            return Err(VaultError::AuthenticationFailed);
        }
        let stream = TcpStream::connect_timeout(&address, handshake_timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(handshake_timeout))?;
        stream.set_write_timeout(Some(handshake_timeout))?;
        Ok(Box::new(stream))
    }
}

fn prepare_stale_endpoint(runtime_dir: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    if socket_path(runtime_dir).symlink_metadata().is_ok() {
        if UnixStream::connect(socket_path(runtime_dir)).is_ok() {
            return Err(VaultError::Crypto("coyoted is already running"));
        }
        fs::remove_file(socket_path(runtime_dir))?;
    }
    #[cfg(windows)]
    if auth_file_path(runtime_dir).symlink_metadata().is_ok()
        && DaemonClient::probe_status(runtime_dir, Duration::from_secs(8)).is_ok()
    {
        return Err(VaultError::Crypto("coyoted is already running"));
    }
    if auth_file_path(runtime_dir).symlink_metadata().is_ok() {
        zero_wipe_and_remove_file(&auth_file_path(runtime_dir))?;
    }
    Ok(())
}

fn is_unseated_by_newer_daemon(runtime_dir: &Path, ipc_key: &LockedKey) -> bool {
    let Ok(auth) = read_auth(runtime_dir) else {
        return false;
    };
    let expected = Zeroizing::new(STANDARD_NO_PAD.encode(ipc_key.expose()));
    !bool::from(auth.ipc_key_base64.as_bytes().ct_eq(expected.as_bytes()))
}

fn cleanup_endpoint_if_owned(runtime_dir: &Path, ipc_key: &LockedKey) {
    let Ok(auth) = read_auth(runtime_dir) else {
        return;
    };
    let expected = Zeroizing::new(STANDARD_NO_PAD.encode(ipc_key.expose()));
    if !bool::from(auth.ipc_key_base64.as_bytes().ct_eq(expected.as_bytes())) {
        return;
    }
    let _ = zero_wipe_and_remove_file(&auth_file_path(runtime_dir));
    #[cfg(unix)]
    let _ = fs::remove_file(socket_path(runtime_dir));
}

pub fn default_state_dir() -> Result<PathBuf, VaultError> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or(VaultError::Crypto(
            "local application data directory is unavailable",
        ))?;
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or(VaultError::Crypto("home directory is unavailable"))?;
    #[cfg(target_os = "windows")]
    return Ok(base.join("Coyote"));
    #[cfg(not(target_os = "windows"))]
    Ok(base.join(".coyote"))
}

pub fn default_runtime_dir() -> Result<PathBuf, VaultError> {
    #[cfg(target_os = "windows")]
    {
        Ok(default_state_dir()?.join("runtime"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(base) = std::env::var_os("XDG_RUNTIME_DIR")
            && !base.is_empty()
        {
            return Ok(PathBuf::from(base).join("coyote"));
        }
        Ok(default_state_dir()?.join("runtime"))
    }
}

enum RequestError {
    Vault(VaultError),
    HarvestLocked,
    StepUpRequired(&'static str),
}

impl From<VaultError> for RequestError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl From<MonitoredAccessError> for RequestError {
    fn from(error: MonitoredAccessError) -> Self {
        match error {
            MonitoredAccessError::Vault(error) => Self::Vault(error),
            MonitoredAccessError::HarvestLocked => Self::HarvestLocked,
        }
    }
}

fn process_request(
    inner: &Arc<ServerInner>,
    request: DaemonRequest,
) -> Result<DaemonResponse, RequestError> {
    if matches!(&request, DaemonRequest::Ping) {
        return Ok(DaemonResponse::Pong {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_revision: crate::protocol::DAEMON_PROTOCOL_REVISION,
        });
    }
    let kdf_before = coyote_vault_core::failpoints::thread_argon2_evaluations();
    let result = process_request_inner(inner, request);
    let kdf_after = coyote_vault_core::failpoints::thread_argon2_evaluations();
    let delta = kdf_after.saturating_sub(kdf_before);
    if delta > 0 {
        inner.argon2_evaluations.fetch_add(delta, Ordering::SeqCst);
    }
    result
}

fn process_request_inner(
    inner: &Arc<ServerInner>,
    request: DaemonRequest,
) -> Result<DaemonResponse, RequestError> {
    let now = Instant::now();
    let local_mutation = request_mutates_vault(&request);
    let local_posture_mutation = matches!(
        &request,
        DaemonRequest::AuditLookout { .. }
            | DaemonRequest::SnoozeLookoutNudge
            | DaemonRequest::AcknowledgeHarvestIncident { .. }
            | DaemonRequest::ExportVaultToPath { .. }
            | DaemonRequest::ReverifyMasterPassword { .. }
            | DaemonRequest::SetMasterPasswordCadence { .. }
            | DaemonRequest::FinalizeRecoveryKitRotation
    );
    let shared_mutation = if local_mutation {
        shared_folder_mutation(inner, &request, now)?
    } else {
        SharedFolderMutation::None
    };
    let unlocks = matches!(
        &request,
        DaemonRequest::CreateVault { .. }
            | DaemonRequest::ConnectVaultDataFolder { .. }
            | DaemonRequest::UnlockWithFactors { .. }
            | DaemonRequest::UnlockWithBiometric { .. }
    );
    if unlocks {
        inner.distress_epoch.fetch_add(1, Ordering::SeqCst);
    }
    let response: Result<DaemonResponse, RequestError> = match request {
        DaemonRequest::Ping => Ok(DaemonResponse::Pong {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_revision: crate::protocol::DAEMON_PROTOCOL_REVISION,
        }),
        DaemonRequest::Status => {
            let mut status = lock_session(inner)?.status_without_item_scan(now);
            status.relay_helper_available = crate::sync_transport::locate_verified_relay_helper(
                inner.relay_helper_path.as_deref(),
            )
            .is_some();
            status.vault_generation = inner.vault_generation.load(Ordering::SeqCst);
            let last_synced = inner.last_synced_unix.load(Ordering::SeqCst);
            status.last_synced_unix = (last_synced != 0).then_some(last_synced);
            if status.state == SessionState::Unlocked {
                status.last_sync_error = inner
                    .last_sync_error
                    .lock()
                    .ok()
                    .and_then(|value| value.clone());
                let now_unix = current_unix_seconds()?;
                let (posture, actual_channel) = lock_session(inner)?
                    .with_vault_background(now, |vault| {
                        Ok((vault.status_posture()?, vault.sync_channel_id_hex()?))
                    })?;
                if let Some(pid) = status.active_profile_id {
                    self_heal_profile_channel(inner, pid, &actual_channel);
                }
                status.sync_capsule_rekey_pending = posture.sync_capsule_rekey_pending;
                status.pending_recovery_kit_rotation = posture.pending_recovery_rotation;
                status.update_required_bytes = posture.required_upgrade_bytes;
                let security_state = posture.security_state;
                status.item_count = Some(posture.total_real_items);
                status.last_lookout_at_unix = security_state.last_lookout_at_unix;
                status.last_lookout_health_score = security_state.last_lookout_health_score;
                status.last_lookout_issue_count = security_state.last_lookout_issue_count;
                status.lookout_scan_overdue =
                    security_state.is_lookout_overdue(now_unix, posture.active_real_items);
                status.master_password_cadence_secs =
                    Some(security_state.master_password_cadence_secs);
                status.master_password_due_at_unix =
                    Some(security_state.master_password_due_at_unix());
                status.master_password_warning_due =
                    security_state.is_master_password_warning_due(now_unix);
                status.unacknowledged_harvest_incidents = security_state
                    .harvest_incidents
                    .iter()
                    .filter(|incident| incident.acknowledged_at_unix.is_none())
                    .cloned()
                    .collect();
                let current_epoch = inner.distress_epoch.load(Ordering::SeqCst);
                let cached_distress = status.active_profile_id.and_then(|pid| {
                    inner
                        .distress_status_cache
                        .lock()
                        .ok()
                        .and_then(|guard| {
                            (*guard).filter(|(id, ep, _)| *id == pid && *ep == current_epoch)
                        })
                        .map(|(_, _, configured)| configured)
                });
                status.distress_pin_configured = match cached_distress {
                    Some(configured) => configured,
                    None => {
                        let vault_path = lock_session(inner)?.current_vault_path(now)?;
                        let configured = distress::configuration_status(
                            &inner.state_dir,
                            inner.keychain.as_ref(),
                            &vault_path,
                        )?;
                        if let Some(pid) = status.active_profile_id
                            && let Ok(mut guard) = inner.distress_status_cache.lock()
                        {
                            *guard = Some((pid, current_epoch, configured));
                        }
                        configured
                    }
                };
            }
            Ok(DaemonResponse::Status { status })
        }
        DaemonRequest::ListProfiles => Ok(list_profiles(inner, now)?),
        DaemonRequest::InspectProfile { profile_id } => Ok(inspect_profile(inner, profile_id)?),
        DaemonRequest::InspectRecoveryQr { ref qr_code } => {
            let version = inspect_recovery_qr(qr_code.as_str())?;
            Ok(DaemonResponse::RecoveryQrInspection {
                inspection: RecoveryQrInspectionView { version },
            })
        }
        DaemonRequest::GenerateRecoveryQr { ref current } => {
            Ok(generate_recovery_qr(inner, current, now)?)
        }
        DaemonRequest::CreateVault {
            ref display_name,
            ref data_dir,
            ref master_password,
            ref label,
            ref keyfile_path,
            remember_in_keychain,
            enroll_biometric,
        } => Ok(create_vault(
            inner,
            CreateVaultOptions {
                display_name,
                data_dir,
                master_password,
                label,
                keyfile_path: keyfile_path.as_ref(),
                remember_in_keychain,
                enroll_biometric_requested: enroll_biometric,
            },
            now,
        )?),
        DaemonRequest::ConnectVaultDataFolder {
            ref display_name,
            ref data_dir,
            ref recovery_qr_code,
            ref master_password,
            remember_in_keychain,
            ref keyfile_path,
            enroll_biometric,
        } => Ok(connect_vault_data_folder(
            inner,
            ConnectVaultOptions {
                display_name: display_name.as_deref(),
                data_dir,
                recovery_qr_code,
                master_password,
                remember_in_keychain,
                keyfile_path: keyfile_path.as_ref(),
                enroll_biometric_requested: enroll_biometric,
            },
            now,
        )?),
        DaemonRequest::UnlockWithFactors {
            profile_id,
            ref credentials,
            target_slot_id,
        } => Ok(unlock_with_factors(
            inner,
            profile_id,
            credentials,
            target_slot_id,
            now,
        )?),
        DaemonRequest::UnlockWithBiometric {
            profile_id,
            slot_id,
            yubikey_serial,
            ref fido2_pin,
        } => Ok(unlock_with_biometric(
            inner,
            profile_id,
            slot_id,
            yubikey_serial,
            fido2_pin,
            now,
        )?),
        DaemonRequest::Lock { hard } => {
            inner.breach_coordinator.request_cancel();
            Ok(DaemonResponse::Locked {
                state: lock_session(inner)?.lock(hard, now),
            })
        }
        DaemonRequest::LockRequireMasterPassword => {
            inner.breach_coordinator.request_cancel();
            let fallback_pid = VaultProfileRegistry::load(&inner.state_dir)
                .ok()
                .and_then(|reg| reg.most_recent().map(|entry| entry.profile_id));
            let (state, locked_pid) =
                lock_session(inner)?.lock_requiring_master_password(fallback_pid, now);
            if let Some(pid) = locked_pid {
                persist_forced_password_profiles(&inner.state_dir, &[pid]);
            }
            Ok(DaemonResponse::Locked { state })
        }
        DaemonRequest::ReverifyMasterPassword { ref current } => {
            Ok(reverify_master_password(inner, current, now)?)
        }
        DaemonRequest::SetMasterPasswordCadence {
            cadence_secs,
            ref current,
        } => Ok(set_master_password_cadence(
            inner,
            cadence_secs,
            current.as_ref(),
            now,
        )?),
        DaemonRequest::SetSoftLockPolicy { allow_soft_lock } => {
            lock_session(inner)?.set_soft_lock_policy(allow_soft_lock);
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::SetSessionTimeouts {
            idle_timeout_secs,
            max_lifetime_secs,
            lock_on_screen_lock,
        } => {
            if (idle_timeout_secs != 0 && !(15..=86_400 * 7).contains(&idle_timeout_secs))
                || (max_lifetime_secs != 0 && !(60..=86_400 * 30).contains(&max_lifetime_secs))
            {
                return Err(VaultError::Crypto("invalid session timeout bounds").into());
            }
            let mut session = lock_session(inner)?;
            session.set_lock_on_screen_lock(lock_on_screen_lock, now);
            session.set_session_timeouts(
                Duration::from_secs(idle_timeout_secs),
                Duration::from_secs(max_lifetime_secs),
                now,
            );
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending.is_empty() {
                persist_forced_password_profiles(&inner.state_dir, &pending);
            }
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::SetDistressPin {
            ref current,
            ref distress_pin,
        } => Ok(set_distress_pin(inner, current, distress_pin, now)?),
        DaemonRequest::VerifyDistressPin { ref candidate_pin } => {
            Ok(verify_distress_pin(inner, candidate_pin, now)?)
        }
        DaemonRequest::ClearDistressPin { ref current } => {
            Ok(clear_distress_pin(inner, current, now)?)
        }
        DaemonRequest::ExportDeviceKeyBackup {
            ref current,
            ref out_path,
        } => Ok(export_device_key_backup(inner, current, out_path, now)?),
        DaemonRequest::Shutdown => {
            inner.shutdown.store(true, Ordering::SeqCst);
            inner.breach_coordinator.request_cancel();
            let mut session = inner
                .session
                .lock()
                .map_err(|_| VaultError::AuthenticationFailed)?;
            session.lock(true, now);
            drop(session);
            inner.signal_shutdown();
            Ok(DaemonResponse::Shutdown)
        }
        DaemonRequest::ListItems { folder_id } => {
            let items = lock_session(inner)?
                .with_summary_index(now, |_vault, index| Ok(index.list_all(folder_id)))?;
            Ok(DaemonResponse::Items { items })
        }
        DaemonRequest::QueryItems { ref query } => {
            if query.search_query.len() > crate::summary_index::MAX_SEARCH_QUERY_BYTES
                || query.sort_by.len() > crate::summary_index::MAX_SORT_BY_BYTES
            {
                return Err(
                    VaultError::Crypto("item search query exceeds maximum allowed length").into(),
                );
            }
            let page = lock_session(inner)?
                .with_summary_index(now, |_vault, index| Ok(index.query(query)))?;
            Ok(DaemonResponse::QueriedItems {
                page: Box::new(page),
            })
        }
        DaemonRequest::GetItemSummaries { ref ids } => {
            if ids.len() > crate::summary_index::MAX_GET_ITEM_SUMMARIES_IDS {
                return Err(VaultError::Crypto("too many item summary IDs requested").into());
            }
            let items = lock_session(inner)?
                .with_summary_index(now, |_vault, index| Ok(index.get_summaries(ids)))?;
            Ok(DaemonResponse::Items { items })
        }
        DaemonRequest::GetLinkedItems { id } => {
            let links = lock_session(inner)?
                .with_summary_index(now, |_vault, index| index.get_linked_items(&id))?;
            Ok(DaemonResponse::LinkedItems { links })
        }
        DaemonRequest::GetItemSummary { id } => {
            let item = lock_session(inner)?.with_vault(now, |vault| {
                Ok(item_summary_to_view(vault.get_item_summary(&id)?))
            })?;
            Ok(DaemonResponse::ItemSummary {
                item: Box::new(item),
            })
        }
        DaemonRequest::GetItem { id, reveal } => {
            let project_record = |record: VaultRecord| -> Result<ItemView, VaultError> {
                let has_password = if record.item_type == ItemType::SecureNote {
                    record.notes.as_deref().is_some_and(|note| !note.is_empty())
                } else {
                    !record.password.is_empty()
                };
                let notes = if !reveal && record.item_type == ItemType::SecureNote {
                    None
                } else {
                    record.notes.clone()
                };
                Ok(ItemView {
                    id,
                    revision: record.revision,
                    title: record.title.clone(),
                    username: record.username.clone(),
                    item_type: record.item_type,
                    subtitle: record.subtitle(),
                    has_password,
                    password: reveal.then(|| SensitiveString::new(record.password.as_str())),
                    has_totp: record.totp.is_some(),
                    totp: record
                        .totp
                        .as_ref()
                        .filter(|_| reveal)
                        .map(|value| SensitiveString::new(value.as_str())),
                    details: details_view(record.details.as_ref(), reveal),
                    custom_fields: record
                        .custom_fields
                        .iter()
                        .map(|field| CustomFieldView {
                            label: field.label.clone(),
                            kind: field.kind,
                            has_secret: field.kind == CustomFieldKind::Hidden
                                && !field.value.is_empty(),
                            value: (reveal || field.kind != CustomFieldKind::Hidden)
                                .then(|| SensitiveString::new(field.value.as_str())),
                        })
                        .collect(),
                    password_history_count: record.password_history.len(),
                    url: record.url.clone(),
                    notes,
                    updated_at_unix: record.updated_at_unix,
                    folder_id: record.folder_id,
                    favorite: record.favorite,
                    personal_folder_id: record.personal_folder_id,
                    tags: record.tags.clone(),
                    trashed_at_unix: record.trashed_at_unix,
                })
            };
            let item = if reveal {
                let now_unix = current_unix_seconds()?;
                lock_session(inner)?.with_vault_monitored_item(
                    now,
                    now_unix,
                    id,
                    SecretAccessKind::ItemReveal,
                    |_vault, record| project_record(record),
                )?
            } else {
                lock_session(inner)?
                    .with_vault(now, |vault| project_record(vault.get_item(&id)?))?
            };
            Ok(DaemonResponse::Item {
                item: Box::new(item),
            })
        }
        DaemonRequest::AddItem {
            ref title,
            ref username,
            ref password,
            item_type,
            ref totp,
            ref details,
            ref custom_fields,
            ref url,
            ref notes,
            folder_id,
            favorite,
            personal_folder_id,
            ref tags,
        } => {
            let mut record = new_record(
                title.clone(),
                username.clone(),
                SensitiveString::new(password.as_str()),
                url.clone(),
                notes.clone(),
                folder_id,
            )?;
            record.item_type = item_type;
            record.totp = totp
                .as_ref()
                .map(|value| value.as_str().to_owned())
                .filter(|value| !value.is_empty());
            record.details = details_from_input(details.as_ref(), None);
            record.custom_fields = custom_fields_from_input(custom_fields, &[]);
            record.favorite = favorite;
            record.personal_folder_id = personal_folder_id;
            record.tags = tags.clone();
            let id = lock_session(inner)?.with_vault_mut(now, |vault| vault.add_item(&record))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_items(&[id]);
            }
            Ok(DaemonResponse::ItemAdded { id })
        }
        DaemonRequest::UpdateItem {
            id,
            ref title,
            ref username,
            ref password,
            item_type,
            ref totp,
            ref details,
            ref custom_fields,
            ref url,
            ref notes,
            keep_existing_notes,
            folder_id,
            favorite,
            personal_folder_id,
            ref tags,
            ref step_up_auth,
        } => {
            let existing_folder =
                lock_session(inner)?.with_vault(now, |vault| Ok(vault.get_item(&id)?.folder_id))?;
            if existing_folder.is_none() && folder_id.is_some() {
                require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
            }
            let revision = lock_session(inner)?.with_vault_mut(now, |vault| {
                let existing = vault.get_item(&id)?;
                if existing.trashed_at_unix.is_some() {
                    return Err(VaultError::Crypto("restore item from Trash before editing"));
                }
                let password = password
                    .as_ref()
                    .map(|value| value.as_str())
                    .unwrap_or(existing.password.as_str());
                let effective_notes = if keep_existing_notes {
                    existing.notes.clone()
                } else {
                    notes.clone()
                };
                let mut record = new_record(
                    title.clone(),
                    username.clone(),
                    SensitiveString::new(password),
                    url.clone(),
                    effective_notes,
                    folder_id,
                )?;
                record.item_type = item_type;
                record.totp = match totp.as_ref() {
                    Some(value) if value.as_str().is_empty() => None,
                    Some(value) => Some(value.as_str().to_owned()),
                    None => existing.totp.clone(),
                };
                record.details = if matches!(item_type, ItemType::Login | ItemType::SecureNote) {
                    None
                } else if details.is_none() && existing.item_type != item_type {
                    return Err(VaultError::Crypto(
                        "changing item type to a rich credential requires matching type details",
                    ));
                } else {
                    let matching_existing = (existing.item_type == item_type)
                        .then_some(existing.details.as_ref())
                        .flatten();
                    details_from_input(details.as_ref(), matching_existing)
                };
                record.custom_fields = match custom_fields.as_ref() {
                    Some(fields) => custom_fields_from_input(fields, &existing.custom_fields),
                    None => existing.custom_fields.clone(),
                };
                record.favorite = favorite;
                record.personal_folder_id = personal_folder_id;
                record.tags = tags.clone();
                record.trashed_at_unix = existing.trashed_at_unix;
                vault.update_item(&id, &record)
            })?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_items(&[id]);
            }
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::DeleteItem { id } => {
            lock_session(inner)?.with_vault_mut(now, |vault| vault.delete_item(&id))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_removed_item(id);
            }
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::GenerateTotp { id } => {
            let now_unix = current_unix_seconds()?;
            let snapshot = lock_session(inner)?.with_vault_monitored_item(
                now,
                now_unix,
                id,
                SecretAccessKind::TotpCode,
                |_vault, record| {
                    let config =
                        coyote_vault_core::totp::TotpConfig::parse(record.totp.as_deref().ok_or(
                            VaultError::Crypto("item has no TOTP authenticator configured"),
                        )?)?;
                    config.generate_now()
                },
            )?;
            Ok(DaemonResponse::TotpCode {
                code: SensitiveString::new(snapshot.code.as_str()),
                period: snapshot.period,
                seconds_remaining: snapshot.seconds_remaining,
                digits: snapshot.digits,
                algorithm: snapshot.algorithm.as_str().to_owned(),
                issuer: snapshot.issuer.clone(),
            })
        }
        DaemonRequest::GetPasswordHistory { id } => {
            let now_unix = current_unix_seconds()?;
            let entries = lock_session(inner)?.with_vault_monitored_item(
                now,
                now_unix,
                id,
                SecretAccessKind::PasswordHistory,
                |_vault, record| {
                    Ok(record
                        .password_history
                        .iter()
                        .map(|entry| PasswordHistoryEntryView {
                            password: SensitiveString::new(entry.password.as_str()),
                            replaced_at_unix: entry.replaced_at_unix,
                        })
                        .collect())
                },
            )?;
            Ok(DaemonResponse::PasswordHistory { entries })
        }
        DaemonRequest::ClearPasswordHistory { id } => {
            let revision = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.clear_password_history(&id))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_items(&[id]);
            }
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::ListFiles {
            folder_id,
            attached_to,
        } => {
            let files = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_files()?
                    .into_iter()
                    .filter(|file| {
                        folder_id.is_none_or(|folder| file.folder_id == Some(folder))
                            && attached_to.is_none_or(|parent| file.parent_id == Some(parent))
                    })
                    .map(file_view)
                    .collect())
            })?;
            Ok(DaemonResponse::Files { files })
        }
        DaemonRequest::AddFileFromPath {
            ref input_path,
            ref filename,
            ref mime_type,
            ref notes,
            folder_id,
            parent_id,
        } => {
            validate_filename(filename)?;
            validate_mime_type(mime_type)?;
            let input_path = validate_input(inner, input_path, now)?;
            let bytes = read_file_bounded(&input_path, MAX_FILE_BYTES as u64)?;
            let id = lock_session(inner)?.with_vault_mut(now, |vault| {
                let effective_folder_id = if folder_id.is_none()
                    && let Some(parent) = parent_id
                {
                    vault.get_item(&parent)?.folder_id
                } else {
                    folder_id
                };
                vault.add_file(NewFileInput {
                    filename: filename.clone(),
                    mime_type: mime_type.clone(),
                    notes: notes.clone(),
                    updated_at_unix: current_unix_seconds()?,
                    folder_id: effective_folder_id,
                    parent_id,
                    bytes: &bytes,
                })
            })?;
            if let Ok(mut session) = lock_session(inner) {
                let parents: Vec<Uuid> = parent_id.into_iter().collect();
                session.sync_summary_index_items(&parents);
            }
            Ok(DaemonResponse::FileAdded { id })
        }
        DaemonRequest::SaveFileToPath {
            file_id,
            ref dest_path,
        } => {
            let dest_path = validate_new_output(inner, dest_path, now)?;
            let now_unix = current_unix_seconds()?;
            let bytes = lock_session(inner)?.with_vault_monitored_file(
                now,
                now_unix,
                file_id,
                SecretAccessKind::FileRead,
                |file| Ok(file.bytes.clone()),
            )?;
            write_new_private_file(&dest_path, &bytes)?;
            Ok(DaemonResponse::PathWritten { path: dest_path })
        }
        DaemonRequest::GetFileBytes { file_id } => {
            let now_unix = current_unix_seconds()?;
            let (summary, bytes) = lock_session(inner)?.with_vault_monitored_file(
                now,
                now_unix,
                file_id,
                SecretAccessKind::FileRead,
                |file| Ok((file_view(file.summary.clone()), file.bytes.clone())),
            )?;
            Ok(DaemonResponse::FileBytes {
                summary,
                data_base64: SensitiveString::new(STANDARD_NO_PAD.encode(bytes.as_slice())),
            })
        }
        DaemonRequest::UpdateFileMetadata {
            file_id,
            ref filename,
            ref mime_type,
            ref notes,
            folder_id,
            parent_id,
            ref step_up_auth,
        } => {
            validate_filename(filename)?;
            validate_mime_type(mime_type)?;
            let (existing_folder, previous_parent, effective_folder_id) = lock_session(inner)?
                .with_vault(now, |vault| {
                    let existing_file = vault.get_file_summary(&file_id)?;
                    let effective = if folder_id.is_none()
                        && let Some(parent) = parent_id
                    {
                        vault.get_item(&parent)?.folder_id
                    } else {
                        folder_id
                    };
                    Ok((existing_file.folder_id, existing_file.parent_id, effective))
                })?;
            if existing_folder.is_none() && effective_folder_id.is_some() {
                require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
            }
            let revision = lock_session(inner)?.with_vault_mut(now, |vault| {
                vault.update_file_metadata(
                    &file_id,
                    FileMetadataPatch {
                        filename: filename.clone(),
                        mime_type: mime_type.clone(),
                        notes: notes.clone(),
                        updated_at_unix: current_unix_seconds()?,
                        folder_id: effective_folder_id,
                        parent_id,
                    },
                )
            })?;
            if let Ok(mut session) = lock_session(inner) {
                let mut affected = Vec::new();
                if let Some(prev) = previous_parent {
                    affected.push(prev);
                }
                if let Some(curr) = parent_id
                    && !affected.contains(&curr)
                {
                    affected.push(curr);
                }
                session.sync_summary_index_items(&affected);
            }
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::ReplaceFileFromPath {
            file_id,
            ref input_path,
            ref filename,
            ref mime_type,
        } => {
            if let Some(filename) = filename.as_deref() {
                validate_filename(filename)?;
            }
            if let Some(mime_type) = mime_type.as_deref() {
                validate_mime_type(mime_type)?;
            }
            let input_path = validate_input(inner, input_path, now)?;
            let bytes = read_file_bounded(&input_path, MAX_FILE_BYTES as u64)?;
            let (revision, parent_id) = lock_session(inner)?.with_vault_mut(now, |vault| {
                let parent = vault.get_file_summary(&file_id)?.parent_id;
                let rev = vault.replace_file(
                    &file_id,
                    &bytes,
                    filename.clone(),
                    mime_type.clone(),
                    current_unix_seconds()?,
                )?;
                Ok((rev, parent))
            })?;
            if let Ok(mut session) = lock_session(inner) {
                let parents: Vec<Uuid> = parent_id.into_iter().collect();
                session.sync_summary_index_items(&parents);
            }
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::DeleteFile { file_id } => {
            let parent_id = lock_session(inner)?.with_vault_mut(now, |vault| {
                let parent = vault
                    .get_file_summary(&file_id)
                    .ok()
                    .and_then(|f| f.parent_id);
                vault.delete_file(&file_id)?;
                Ok(parent)
            })?;
            if let Ok(mut session) = lock_session(inner) {
                let parents: Vec<Uuid> = parent_id.into_iter().collect();
                session.sync_summary_index_items(&parents);
            }
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ListSlots => {
            let slots = lock_session(inner)?.with_vault(now, |vault| {
                let active = vault.unlocked_via_slot_id();
                Ok(vault
                    .list_slots()?
                    .into_iter()
                    .map(|slot| KeySlotView {
                        slot_id: slot.slot_id,
                        label: slot.label.clone(),
                        requires_keyfile: slot.requires_keyfile,
                        keychain_backed: inner.keychain.has_slot_key(&slot.slot_id),
                        has_yubikey: slot.yubikey_config.is_some(),
                        created_at_unix: slot.created_at_unix,
                        active: slot.slot_id == active,
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::Slots { slots })
        }
        DaemonRequest::AddUnlockSlot {
            ref label,
            ref current,
            ref new_keyfile_path,
            generate_keyfile,
            reuse_current_keyfiles,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            ref new_fido2_pin,
        } => Ok(add_unlock_slot(
            inner,
            label,
            current,
            new_keyfile_path,
            generate_keyfile,
            reuse_current_keyfiles,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            new_fido2_pin,
            now,
        )?),
        DaemonRequest::RotateMasterPassword {
            ref current,
            ref new_password,
        } => Ok(rotate_master_password(inner, current, new_password, now)?),
        DaemonRequest::RevokeSlot {
            slot_id,
            allow_active,
            ref current,
        } => {
            revoke_slot(inner, slot_id, allow_active, current, now, false)?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::RevokeBiometricSlot {
            slot_id,
            allow_active,
            ref current,
        } => {
            revoke_slot(inner, slot_id, allow_active, current, now, true)?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::EnrollBiometricSlot {
            ref device_label,
            ref current,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            ref new_fido2_pin,
        } => Ok(enroll_biometric(
            inner,
            device_label,
            current,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            new_fido2_pin,
            now,
        )?),
        DaemonRequest::ExportPubkey => {
            let public_key = lock_session(inner)?.with_vault(now, |vault| {
                Ok(RecipientKeyBundle::from_public_key(vault.public_key()))
            })?;
            Ok(DaemonResponse::PublicKey { public_key })
        }
        DaemonRequest::ListSharedFolders => {
            let folders = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_shared_folders()?
                    .into_iter()
                    .map(|folder| SharedFolderView {
                        folder_id: folder.folder_id,
                        name: folder.name.clone(),
                        key_epoch: folder.key_epoch,
                        member_count: folder.member_count,
                        is_owner: folder.is_owner,
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::Folders { folders })
        }
        DaemonRequest::CreateSharedFolder { ref name } => {
            validate_folder_name(name)?;
            let folder_id = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.create_shared_folder(name))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_folders(None);
            }
            Ok(DaemonResponse::FolderCreated { folder_id })
        }
        DaemonRequest::InviteFolderMemberToPath {
            folder_id,
            ref member_label,
            ref recipient,
            ref out_path,
            ref step_up_auth,
        } => {
            require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
            validate_slot_label(member_label)?;
            recipient.to_public_key()?;
            let out_path = validate_new_output(inner, out_path, now)?;
            let invite = lock_session(inner)?.with_vault_mut(now, |vault| {
                vault.invite_folder_member(&folder_id, member_label, recipient)
            })?;
            write_json_new(&out_path, &invite)?;
            Ok(DaemonResponse::PathWritten { path: out_path })
        }
        DaemonRequest::AcceptFolderInviteFromPath { ref input_path } => {
            let input_path = validate_input(inner, input_path, now)?;
            let invite: FolderInviteEnvelope = read_json_bounded(&input_path)?;
            let folder_id = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.accept_folder_invite(&invite))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_folders(None);
            }
            Ok(DaemonResponse::FolderAccepted { folder_id })
        }
        DaemonRequest::RevokeFolderMemberToPath {
            folder_id,
            ref member_fingerprint,
            ref out_path,
            ref step_up_auth,
        } => {
            require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
            let out_path = validate_new_output(inner, out_path, now)?;
            let bundle = lock_session(inner)?.with_vault_mut(now, |vault| {
                vault.revoke_folder_member(&folder_id, member_fingerprint)
            })?;
            write_json_new(&out_path, &bundle)?;
            Ok(DaemonResponse::PathWritten { path: out_path })
        }
        DaemonRequest::SyncDataDirectory {
            folder_id,
            ref shared_dir,
        } => {
            let _sync_guard = lock_sync(inner)?;
            let profile = lock_session(inner)?.active_profile(now)?;
            if let Some(folder_id) = folder_id {
                let target_dir = shared_dir.as_ref().unwrap_or(&profile.data_dir);
                let data_dir = validate_data_dir_isolation(
                    target_dir,
                    &inner.state_dir,
                    &inner.runtime_dir,
                    false,
                )?;
                let report = sync_shared_pool(
                    inner,
                    &data_dir,
                    folder_id,
                    false,
                    None,
                    SharedPushMode::FullCheckpoint,
                )?;
                if let Ok(mut dirty) = inner.dirty_shared_folders.lock() {
                    dirty.remove(&folder_id);
                }
                if let Ok(mut records) = inner.dirty_shared_records.lock() {
                    records.remove(&folder_id);
                }
                if let Ok(mut full) = inner.full_shared_checkpoint_folders.lock() {
                    full.remove(&folder_id);
                }
                Ok(DaemonResponse::SyncReport { report })
            } else {
                if shared_dir.is_some() {
                    return Err(RequestError::Vault(VaultError::Crypto(
                        "personal sync always uses the active Vault Data Folder",
                    )));
                }
                let data_dir = validate_data_dir_isolation(
                    &profile.data_dir,
                    &inner.state_dir,
                    &inner.runtime_dir,
                    false,
                )?;
                let report = sync_pool(inner, &data_dir, false, None)?;
                Ok(DaemonResponse::SyncReport { report })
            }
        }
        DaemonRequest::SetRelayToken { ref token } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            crate::sync_transport::store_relay_token(inner.keychain.as_ref(), token.as_str())?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ClearRelayToken => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            crate::sync_transport::clear_relay_token(inner.keychain.as_ref())?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ListPersonalFolders => {
            let folders = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_personal_folders()?
                    .into_iter()
                    .map(|folder| crate::protocol::PersonalFolderView {
                        folder_id: folder.folder_id,
                        revision: folder.revision,
                        name: folder.name.clone(),
                        updated_at_unix: folder.updated_at_unix,
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::PersonalFolders { folders })
        }
        DaemonRequest::CreatePersonalFolder { ref name } => {
            let folder_id = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.create_personal_folder(name))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_folders(None);
            }
            Ok(DaemonResponse::PersonalFolderCreated { folder_id })
        }
        DaemonRequest::RenamePersonalFolder {
            folder_id,
            ref name,
        } => {
            let revision = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.rename_personal_folder(&folder_id, name))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_folders(None);
            }
            Ok(DaemonResponse::PersonalFolderUpdated { revision })
        }
        DaemonRequest::DeletePersonalFolder { folder_id } => {
            let unfiled_ids = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.delete_personal_folder(&folder_id))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_folders_and_items(Some(folder_id), &unfiled_ids);
            }
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::GenerateSshKey {
            algorithm,
            ref comment,
        } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            let generated =
                coyote_vault_core::ssh::generate_openssh_keypair(algorithm, comment.as_deref())?;
            Ok(DaemonResponse::SshKeyGenerated {
                key_type: generated.key_type,
                public_key: generated.public_key,
                private_key: SensitiveString::new(generated.private_key.as_str()),
                fingerprint: generated.fingerprint,
            })
        }
        DaemonRequest::InspectSshKey {
            ref public_key,
            ref private_key,
        } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            let metadata = coyote_vault_core::ssh::inspect_openssh_key(
                public_key.as_deref(),
                private_key.as_ref().map(|value| value.as_str()),
            )?;
            Ok(DaemonResponse::SshKeyInspected {
                key_type: metadata.key_type,
                public_key: metadata.public_key,
                fingerprint: metadata.fingerprint,
            })
        }
        DaemonRequest::AuditLookout { ref auth } => {
            verify_step_up_auth(inner, auth, "run a full Lookout security scan", now)?;
            let now_unix = current_unix_seconds()?;
            let report = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.run_full_lookout_scan(now_unix))?;
            lock_session(inner)?.mark_lookout_step_up_verified(now);
            Ok(DaemonResponse::Lookout { report })
        }
        DaemonRequest::SnoozeLookoutNudge => {
            let now_unix = current_unix_seconds()?;
            lock_session(inner)?.with_vault_mut(now, |vault| {
                vault.snooze_lookout_nudge(now_unix).map(|_| ())
            })?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::AcknowledgeHarvestIncident {
            incident_id,
            ref auth,
        } => {
            require_human_step_up_for_harvest_dismissal(inner, auth, now)?;
            let now_unix = current_unix_seconds()?;
            lock_session(inner)?.with_vault_mut(now, |vault| {
                vault.acknowledge_harvest_incident(&incident_id, now_unix)
            })?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ExportVaultToPath {
            ref auth,
            format,
            ref out_path,
            ref kdbx_password,
            include_trashed,
        } => {
            let out_path = validate_export_output(inner, out_path, format, now)?;
            verify_step_up_auth(inner, auth, "export your Coyote vault", now)?;
            let now_unix = current_unix_seconds()?;
            let kdf_params = fresh_kdf_params(inner)?;
            let report = lock_session(inner)?.with_vault_mut(now, |vault| {
                crate::export_vault::export_vault_to_path(
                    vault,
                    crate::export_vault::ExportVaultOptions {
                        format,
                        out_path: &out_path,
                        kdbx_password: kdbx_password.as_ref().map(SensitiveString::as_str),
                        kdf_params: &kdf_params,
                        include_trashed,
                        now_unix,
                    },
                )
            })?;
            Ok(DaemonResponse::VaultExported { report })
        }
        ref secret_req @ (DaemonRequest::CopyItemSecret { id, field }
        | DaemonRequest::RevealItemSecret { id, field }) => {
            let now_unix = current_unix_seconds()?;
            let access_kind = if matches!(secret_req, DaemonRequest::CopyItemSecret { .. }) {
                SecretAccessKind::SecretCopy
            } else {
                SecretAccessKind::SecretFieldReveal
            };
            let value = lock_session(inner)?.with_vault_monitored_item(
                now,
                now_unix,
                id,
                access_kind,
                |_vault, record| {
                    let value = match field {
                        crate::protocol::CopySecretField::PrimarySecret => match record.item_type {
                            ItemType::Login | ItemType::ApiCredential => record.password.clone(),
                            ItemType::SecureNote => record.notes.clone().unwrap_or_default(),
                            ItemType::PaymentCard => match &record.details {
                                Some(ItemDetails::PaymentCard(card)) => card.card_number.clone(),
                                _ => return Err(VaultError::Crypto("item has no card number")),
                            },
                            ItemType::Identity => match &record.details {
                                Some(ItemDetails::Identity(identity)) => {
                                    identity.id_number.clone().unwrap_or_default()
                                }
                                _ => return Err(VaultError::Crypto("item has no identity number")),
                            },
                            ItemType::SshKey => match &record.details {
                                Some(ItemDetails::SshKey(ssh)) => ssh.private_key.clone(),
                                _ => return Err(VaultError::Crypto("item has no private key")),
                            },
                        },
                        crate::protocol::CopySecretField::CardCvv
                        | crate::protocol::CopySecretField::CardPin => match &record.details {
                            Some(ItemDetails::PaymentCard(card)) => {
                                if matches!(field, crate::protocol::CopySecretField::CardCvv) {
                                    card.cvv.clone().unwrap_or_default()
                                } else {
                                    card.pin.clone().unwrap_or_default()
                                }
                            }
                            _ => return Err(VaultError::Crypto("item has no card secret")),
                        },
                        crate::protocol::CopySecretField::CustomField { index } => record
                            .custom_fields
                            .get(index)
                            .ok_or(VaultError::Crypto("custom field not found"))?
                            .value
                            .clone(),
                    };
                    if value.is_empty() {
                        return Err(VaultError::Crypto("requested secret is empty"));
                    }
                    Ok(value)
                },
            )?;
            Ok(DaemonResponse::SecretValue {
                value: SensitiveString::new(value),
            })
        }
        DaemonRequest::TrashItem { id } => {
            let revision =
                lock_session(inner)?.with_vault_mut(now, |vault| vault.trash_item(&id))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_items(&[id]);
            }
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::RestoreItem { id } => {
            let revision =
                lock_session(inner)?.with_vault_mut(now, |vault| vault.restore_item(&id))?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_items(&[id]);
            }
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::TrashFile { file_id } => {
            let (revision, parent_id) = lock_session(inner)?.with_vault_mut(now, |vault| {
                let parent = vault
                    .get_file_summary(&file_id)
                    .ok()
                    .and_then(|f| f.parent_id);
                let rev = vault.trash_file(&file_id)?;
                Ok((rev, parent))
            })?;
            if let Ok(mut session) = lock_session(inner) {
                let parents: Vec<Uuid> = parent_id.into_iter().collect();
                session.sync_summary_index_items(&parents);
            }
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::RestoreFile { file_id } => {
            let (revision, parent_id) = lock_session(inner)?.with_vault_mut(now, |vault| {
                let parent = vault
                    .get_file_summary(&file_id)
                    .ok()
                    .and_then(|f| f.parent_id);
                let rev = vault.restore_file(&file_id)?;
                Ok((rev, parent))
            })?;
            if let Ok(mut session) = lock_session(inner) {
                let parents: Vec<Uuid> = parent_id.into_iter().collect();
                session.sync_summary_index_items(&parents);
            }
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::EmptyTrash => {
            let purged = lock_session(inner)?.with_vault_mut(now, Vault::empty_trash)?;
            Ok(DaemonResponse::TrashEmptied { purged })
        }
        DaemonRequest::SetItemFavorite { id, favorite } => {
            let revision = lock_session(inner)?.with_vault_mut(now, |vault| {
                let mut record = vault.get_item(&id)?;
                if record.trashed_at_unix.is_some() {
                    return Err(VaultError::Crypto("restore item from Trash before editing"));
                }
                record.favorite = favorite;
                vault.update_item(&id, &record)
            })?;
            if let Ok(mut session) = lock_session(inner) {
                session.sync_summary_index_items(&[id]);
            }
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::Import1PuxFromPath {
            ref input_path,
            include_archived,
            include_trashed,
            create_vault_folders,
            dry_run,
        } => {
            let existing_folders = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_personal_folders()?
                    .into_iter()
                    .map(|folder| (folder.folder_id, folder.name.clone()))
                    .collect::<Vec<_>>())
            })?;
            let input_path = validate_1pux_input(inner, input_path, now)?;
            let (created_folders, entries, report) = crate::archive_worker::parse_1pux_in_worker(
                inner.archive_worker_path.as_deref(),
                existing_folders,
                input_path,
                crate::import_1pux::OnePuxImportOptions {
                    include_archived,
                    include_trashed,
                    create_vault_folders,
                    dry_run,
                },
            )?;
            if !dry_run {
                lock_session(inner)?.with_vault_mut(now, |vault| {
                    vault.import_prepared_entries_with_folders(&created_folders, &entries)
                })?;
            }
            Ok(DaemonResponse::OnePuxImported { report })
        }
        DaemonRequest::ImportKdbxFromPath {
            ref input_path,
            ref kdbx_password,
            ref keyfile_path,
            include_recycle_bin,
            create_group_folders,
            dry_run,
        } => {
            let existing_folders = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_personal_folders()?
                    .into_iter()
                    .map(|folder| (folder.folder_id, folder.name.clone()))
                    .collect::<Vec<_>>())
            })?;
            let input_path = validate_kdbx_input(inner, input_path, now)?;
            let keyfile_path = keyfile_path
                .as_deref()
                .map(|kf| validate_kdbx_keyfile_input(inner, kf, &input_path, now))
                .transpose()?;
            let (created_folders, entries, report) = crate::archive_worker::parse_kdbx_in_worker(
                inner.archive_worker_path.as_deref(),
                existing_folders,
                input_path,
                kdbx_password.as_ref().map(SensitiveString::as_str),
                keyfile_path,
                crate::import_kdbx::KdbxImportOptions {
                    include_recycle_bin,
                    create_group_folders,
                    dry_run,
                },
            )?;
            if !dry_run {
                lock_session(inner)?.with_vault_mut(now, |vault| {
                    vault.import_prepared_entries_with_folders(&created_folders, &entries)
                })?;
            }
            Ok(DaemonResponse::KdbxImported { report })
        }
        DaemonRequest::RotateRecoveryKit { ref current } => {
            Ok(rotate_recovery_kit(inner, current, now)?)
        }
        DaemonRequest::RetrievePendingRecoveryKit { ref current } => {
            Ok(retrieve_pending_recovery_kit(inner, current, now)?)
        }
        DaemonRequest::FinalizeRecoveryKitRotation => {
            Ok(finalize_recovery_kit_rotation(inner, now)?)
        }
        DaemonRequest::CompactDataDirectory => Ok(compact_data_directory(inner, now)?),
        DaemonRequest::CompactTombstones { max_age_ms } => {
            let count = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.compact_tombstones(max_age_ms))?;
            Ok(DaemonResponse::Compacted { count })
        }
        DaemonRequest::WatchVaultActivity {
            since_seq,
            known_unlocked,
            timeout_ms,
        } => {
            let clamped_ms = timeout_ms.min(MAX_ACTIVITY_WATCH_TIMEOUT_MS);
            let activity = inner.activity_notifier.wait_for_change(
                since_seq,
                known_unlocked,
                Duration::from_millis(clamped_ms),
            );
            Ok(DaemonResponse::VaultActivity { activity })
        }
        DaemonRequest::GetIntegrationCapabilities => {
            let host_prefs = load_host_preferences(&inner.state_dir);
            let capabilities = lock_session(inner)?.with_vault(now, |vault| {
                let settings = vault.integration_settings()?;
                Ok(inner
                    .provider_registry
                    .capabilities(&settings, host_prefs.hibp_raw_dump_path.as_deref()))
            })?;
            Ok(DaemonResponse::IntegrationCapabilities { capabilities })
        }
        DaemonRequest::UpdateIntegrationSettings {
            simplelogin_mode,
            ref simplelogin_api_key,
            clear_simplelogin_key,
            ref simplelogin_base_url,
            ref simplelogin_default_mailbox_ids,
            simplelogin_share_hostname,
            hibp_account_mode,
            ref hibp_api_key,
            clear_hibp_key,
            hibp_rpm_limit,
            ref hibp_raw_dump_path,
            clear_hibp_raw_dump_path,
        } => {
            let host_prefs = load_host_preferences(&inner.state_dir);
            let capabilities = lock_session(inner)?.with_vault_mut(now, |vault| {
                let existing = vault.integration_settings()?;
                let (updated, next_host_prefs) = build_updated_settings_and_prefs(
                    &existing,
                    host_prefs,
                    &inner.state_dir,
                    &inner.runtime_dir,
                    simplelogin_mode,
                    simplelogin_api_key.as_ref(),
                    clear_simplelogin_key,
                    simplelogin_base_url.as_deref(),
                    simplelogin_default_mailbox_ids.clone(),
                    simplelogin_share_hostname,
                    hibp_account_mode,
                    hibp_api_key.as_ref(),
                    clear_hibp_key,
                    hibp_rpm_limit,
                    hibp_raw_dump_path.as_deref(),
                    clear_hibp_raw_dump_path,
                )?;
                save_host_preferences(&inner.state_dir, &next_host_prefs)?;
                let caps = inner
                    .provider_registry
                    .capabilities(&updated, next_host_prefs.hibp_raw_dump_path.as_deref());
                vault.set_integration_settings(updated)?;
                Ok(caps)
            })?;
            Ok(DaemonResponse::IntegrationCapabilities { capabilities })
        }
        DaemonRequest::FetchAliasOptions {
            ref url_or_host,
            ref title,
        } => {
            let settings = lock_session(inner)?.with_vault(now, Vault::integration_settings)?;
            let options = execute_fetch_alias_options(
                &inner.provider_registry,
                &settings,
                url_or_host.as_deref(),
                title.as_deref(),
            )?;
            drop(settings);
            Ok(DaemonResponse::AliasOptions { options })
        }
        DaemonRequest::CreateRandomAlias { kind, ref note } => {
            let settings = lock_session(inner)?.with_vault(now, Vault::integration_settings)?;
            let created = execute_create_random_alias(
                &inner.provider_registry,
                &settings,
                kind,
                note.as_deref(),
            )?;
            drop(settings);
            Ok(DaemonResponse::AliasCreated { created })
        }
        DaemonRequest::CreateCustomAlias {
            ref alias_prefix,
            ref signed_suffix,
            ref mailbox_ids,
            ref note,
            ref name,
        } => {
            let settings = lock_session(inner)?.with_vault(now, Vault::integration_settings)?;
            let created = execute_create_custom_alias(
                &inner.provider_registry,
                &settings,
                alias_prefix.clone(),
                signed_suffix.clone(),
                mailbox_ids.clone(),
                note.clone(),
                name.clone(),
            )?;
            drop(settings);
            Ok(DaemonResponse::AliasCreated { created })
        }
        DaemonRequest::StartBreachAudit {
            ref auth,
            force_refresh,
        } => {
            let already_verified = lock_session(inner)?.is_lookout_step_up_verified(now);
            if !already_verified {
                let Some(step_up) = auth.as_ref() else {
                    return Err(RequestError::StepUpRequired(
                        "Step-Up authentication is required before checking data breaches",
                    ));
                };
                verify_step_up_auth(
                    inner,
                    step_up,
                    "check vault items against data breaches",
                    now,
                )?;
                lock_session(inner)?.mark_lookout_step_up_verified(now);
            } else if let Some(step_up) = auth.as_ref() {
                verify_step_up_auth(
                    inner,
                    step_up,
                    "check vault items against data breaches",
                    now,
                )?;
            }
            Ok(start_breach_audit(inner, force_refresh, now)?)
        }
        DaemonRequest::GetBreachAuditStatus => Ok(get_breach_audit_status(inner, now)?),
        DaemonRequest::CancelBreachAudit => {
            inner.breach_coordinator.request_cancel();
            Ok(get_breach_audit_status(inner, now)?)
        }
    };
    if let Some(_warning) = lock_session(inner)
        .ok()
        .and_then(|mut session| session.take_vault_maintenance_warning())
        && let Ok(mut slot) = inner.last_sync_error.lock()
    {
        *slot = Some(
            "Local cache checkpoint maintenance could not finish right now, though your change was saved."
                .to_owned(),
        );
    }
    if response.is_ok() {
        if (local_mutation || unlocks)
            && let Ok(response) = &response
        {
            note_local_mutation(inner, &shared_mutation, response);
        } else if local_posture_mutation {
            inner.vault_generation.fetch_add(1, Ordering::SeqCst);
        }
        if let Ok(DaemonResponse::SyncReport { report }) = &response {
            note_sync_report(inner, report);
        }
    }
    response
}

fn self_heal_profile_channel(inner: &ServerInner, profile_id: Uuid, actual_channel: &str) {
    if let Ok(mut session) = inner.session.lock() {
        session.update_active_profile_channel(actual_channel.to_owned());
    }
    if let Ok(mut registry) = VaultProfileRegistry::load(&inner.state_dir)
        && registry
            .get(&profile_id)
            .is_some_and(|entry| entry.blind_channel_id != actual_channel)
    {
        registry.update_channel(&profile_id, actual_channel.to_owned());
        let _ = registry.save(&inner.state_dir);
    }
}

fn item_summary_to_view(mut summary: coyote_vault_core::storage::ItemSummary) -> ItemSummaryView {
    ItemSummaryView {
        id: summary.id,
        revision: summary.revision,
        title: std::mem::take(&mut summary.title),
        username: std::mem::take(&mut summary.username),
        item_type: summary.item_type,
        subtitle: std::mem::take(&mut summary.subtitle),
        has_totp: summary.has_totp,
        has_password: summary.has_password,
        favorite: summary.favorite,
        personal_folder_id: summary.personal_folder_id,
        tags: std::mem::take(&mut summary.tags),
        url: summary.url.take(),
        updated_at_unix: summary.updated_at_unix,
        folder_id: summary.folder_id,
        attachment_count: summary.attachment_count,
        attachment_bytes: summary.attachment_bytes,
        total_size_bytes: summary.total_size_bytes,
        expires_at_unix: summary.expires_at_unix,
        custom_field_labels: std::mem::take(&mut summary.custom_field_labels),
        trashed_at_unix: summary.trashed_at_unix,
        linked_item_ids: std::mem::take(&mut summary.linked_item_ids),
    }
}

fn profile_to_view(entry: &VaultProfileEntry, active_id: Option<Uuid>) -> VaultProfileView {
    VaultProfileView {
        profile_id: entry.profile_id,
        display_name: entry.display_name.clone(),
        data_dir: entry.data_dir.clone(),
        blind_channel_id: entry.blind_channel_id.clone(),
        last_opened_unix: entry.last_opened_unix,
        active: active_id == Some(entry.profile_id),
    }
}

fn list_profiles(inner: &Arc<ServerInner>, now: Instant) -> Result<DaemonResponse, VaultError> {
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let active_id = lock_session(inner)?.status(now)?.active_profile_id;
    let profiles = registry
        .ordered()
        .iter()
        .map(|entry| profile_to_view(entry, active_id))
        .collect();
    Ok(DaemonResponse::Profiles { profiles })
}

fn resolve_requested_profile(
    state_dir: &Path,
    profile_id: Option<Uuid>,
) -> Result<Option<VaultProfileEntry>, VaultError> {
    let registry = VaultProfileRegistry::load(state_dir)?;
    match profile_id {
        Some(id) => Ok(Some(
            registry
                .get(&id)
                .cloned()
                .ok_or(VaultError::AuthenticationFailed)?,
        )),
        None => Ok(registry.most_recent().cloned()),
    }
}

fn inspect_profile(
    inner: &Arc<ServerInner>,
    profile_id: Option<Uuid>,
) -> Result<DaemonResponse, VaultError> {
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let selected = match profile_id {
        Some(id) => registry.get(&id).cloned(),
        None => registry.most_recent().cloned(),
    };
    let Some(profile) = selected else {
        return Ok(DaemonResponse::VaultInspection {
            inspection: VaultInspectionView {
                profile_id: None,
                display_name: None,
                data_dir: None,
                data_dir_accessible: true,
                vault_exists: false,
                valid_vault: false,
                biometric_available: inner.biometric.is_available(),
                biometric_backend: inner.biometric.backend_name().to_owned(),
                keychain_available: inner.keychain.is_available(),
                keychain_backend: inner.keychain.backend_name().to_owned(),
                keychain_key_enrolled: false,
                has_human_password_slot: false,
                biometric_enrolled: false,
                biometric_requires_yubikey: false,
                biometric_requires_fido2: false,
                detected_keyfile_path: None,
                password_requires_keyfile: false,
                password_only_yubikey: false,
                has_yubikey_slot: false,
                has_fido2_slot: false,
                master_password_required: false,
            },
        });
    };
    let resolved_vault_path = if profile
        .cache_vault_path
        .parent()
        .is_some_and(|parent| parent.exists())
    {
        resolve_with_existing_ancestor(&profile.cache_vault_path)?
    } else {
        profile.cache_vault_path.clone()
    };
    let vault_exists = resolved_vault_path.is_file();
    let detected_keyfile_path = [
        default_profile_key_path(&inner.state_dir, &profile.profile_id),
        resolved_vault_path.with_extension("key"),
        inner.state_dir.join("coyote.key"),
    ]
    .into_iter()
    .find(|path| {
        !paths_equal(path, &resolved_vault_path)
            && reject_key_path_inside_data_dirs(path, Some(&profile.data_dir), &registry).is_ok()
            && fs::metadata(path).is_ok_and(|metadata| {
                metadata.is_file() && metadata.len() > 0 && metadata.len() <= MAX_KEYFILE_BYTES
            })
    })
    .and_then(|path| fs::canonicalize(&path).ok().or(Some(path)));
    let now_unix = current_unix_seconds().ok();
    let master_password_required = lock_session(inner)
        .ok()
        .is_some_and(|session| session.is_profile_master_password_required(&profile, now_unix));
    let data_dir_accessible = fs::symlink_metadata(&profile.data_dir)
        .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink());
    let mut inspection = VaultInspectionView {
        profile_id: Some(profile.profile_id),
        display_name: Some(profile.display_name),
        data_dir: Some(profile.data_dir),
        data_dir_accessible,
        vault_exists,
        valid_vault: false,
        biometric_available: inner.biometric.is_available(),
        biometric_backend: inner.biometric.backend_name().to_owned(),
        keychain_available: inner.keychain.is_available(),
        keychain_backend: inner.keychain.backend_name().to_owned(),
        keychain_key_enrolled: false,
        has_human_password_slot: false,
        biometric_enrolled: false,
        biometric_requires_yubikey: false,
        biometric_requires_fido2: false,
        detected_keyfile_path,
        password_requires_keyfile: false,
        password_only_yubikey: false,
        has_yubikey_slot: false,
        has_fido2_slot: false,
        master_password_required,
    };
    if vault_exists && let Ok(slots) = Vault::inspect_preauth_slots(&resolved_vault_path) {
        inspection.valid_vault = true;
        let enrolled = enrolled_biometric_slot_ids(&inner.state_dir);
        let biometric_slots = slots
            .iter()
            .filter(|slot| enrolled.contains(&slot.slot_id))
            .collect::<Vec<_>>();
        inspection.biometric_enrolled = !biometric_slots.is_empty();
        inspection.biometric_requires_yubikey =
            !biometric_slots.is_empty() && biometric_slots.iter().all(|slot| slot.requires_yubikey);
        inspection.biometric_requires_fido2 = !biometric_slots.is_empty()
            && biometric_slots
                .iter()
                .all(|slot| slot.requires_yubikey && slot.is_fido2);
        let non_bio_slots = slots
            .iter()
            .filter(|slot| !enrolled.contains(&slot.slot_id))
            .collect::<Vec<_>>();
        inspection.has_human_password_slot = !non_bio_slots.is_empty();
        inspection.keychain_key_enrolled = inner.keychain.is_available()
            && non_bio_slots
                .iter()
                .any(|slot| slot.requires_keyfile && inner.keychain.has_slot_key(&slot.slot_id));
        inspection.password_requires_keyfile =
            !non_bio_slots.is_empty() && non_bio_slots.iter().all(|slot| slot.requires_keyfile);
        inspection.password_only_yubikey = (!non_bio_slots.is_empty()
            && non_bio_slots.iter().all(|slot| slot.requires_yubikey))
            || (inspection.keychain_key_enrolled
                && non_bio_slots
                    .iter()
                    .filter(|slot| {
                        slot.requires_keyfile && inner.keychain.has_slot_key(&slot.slot_id)
                    })
                    .all(|slot| slot.requires_yubikey));
        inspection.has_yubikey_slot = slots.iter().any(|slot| slot.requires_yubikey);
        inspection.has_fido2_slot = slots.iter().any(|slot| slot.is_fido2);
    }
    Ok(DaemonResponse::VaultInspection { inspection })
}

fn flush_profile_before_switch(
    inner: &Arc<ServerInner>,
    target_profile_id: Option<Uuid>,
    now: Instant,
) -> Result<(), VaultError> {
    let _sync_guard = lock_sync(inner)?;
    let previous = {
        let mut session = lock_session(inner)?;
        if session.status(now)?.state == SessionState::Unlocked {
            session.active_profile(now).ok()
        } else {
            None
        }
    };
    if let Some(previous) = previous
        && target_profile_id != Some(previous.profile_id)
    {
        let _ = sync_pool(inner, &previous.data_dir, false, None);
    }
    Ok(())
}

const FAILED_PASSWORD_TARGET_KDFS: usize = 2;

fn equalize_failed_password_kdfs(params: &KdfParams, candidate: &str, kdf_before: usize) {
    if candidate.is_empty() || candidate.len() > MAX_MASTER_PASSWORD_BYTES {
        return;
    }
    while coyote_vault_core::failpoints::thread_argon2_evaluations().saturating_sub(kdf_before)
        < FAILED_PASSWORD_TARGET_KDFS
    {
        if distress::run_dummy_argon2_equalizer(candidate, params).is_err() {
            break;
        }
    }
}

fn unlock_with_factors(
    inner: &Arc<ServerInner>,
    profile_id: Option<Uuid>,
    credentials: &FactorCredentials,
    target_slot_id: Option<Uuid>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let kdf_before = coyote_vault_core::failpoints::thread_argon2_evaluations();
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let profile = resolve_requested_profile(&inner.state_dir, profile_id)?
        .ok_or(VaultError::AuthenticationFailed)?;
    let candidate_pw = credentials.master_password.as_str();
    validate_master_password(&credentials.master_password)?;
    for key_path in &credentials.keyfile_paths {
        reject_key_path_inside_data_dirs(key_path, Some(&profile.data_dir), &registry)?;
    }
    if let Some(default_path) = credentials.default_keyfile_path.as_deref() {
        reject_key_path_inside_data_dirs(default_path, Some(&profile.data_dir), &registry)?;
    }
    let attempt = (|| -> Result<DaemonResponse, VaultError> {
        let effective_default_key = credentials.default_keyfile_path.clone().or_else(|| {
            let candidate = default_profile_key_path(&inner.state_dir, &profile.profile_id);
            candidate.symlink_metadata().is_ok().then_some(candidate)
        });
        let runtime = DistressRuntime {
            state_dir: &inner.state_dir,
            keychain: inner.keychain.as_ref(),
            biometric: inner.biometric.as_ref(),
            watcher_paused: Some(&inner.watcher_paused),
            external_runtime_dir: None,
        };
        {
            let mut session = lock_session(inner)?;
            let _ = distress::check_and_execute_distress(
                &runtime,
                &mut session,
                &profile.cache_vault_path,
                Some(profile.data_dir.as_path()),
                Some(profile.profile_id),
                candidate_pw,
                &credentials.keyfile_paths,
                effective_default_key.as_deref(),
                now,
            )?;
        }
        flush_profile_before_switch(inner, Some(profile.profile_id), now)?;
        let password = SecretString::from(candidate_pw.to_owned());
        let fido2_pin = credentials
            .fido2_pin
            .as_ref()
            .map(|pin| SensitiveString::new(pin.as_str()));
        let (slot_id, item_count, used_keychain) = lock_session(inner)?.unlock_with_factors(
            profile.clone(),
            password,
            credentials.keyfile_paths.clone(),
            effective_default_key,
            credentials.use_yubikey,
            credentials.yubikey_serial,
            fido2_pin,
            target_slot_id,
            now,
        )?;
        let (actual_channel, has_pending_outbound) =
            lock_session(inner)?.with_vault_background(now, |vault| {
                let state = vault.sync_state()?;
                let channel = state.channel.blind_channel_id_hex()?;
                let pending_outbound = state.pending_capsule.is_some()
                    || !state.dirty_record_ids.is_empty()
                    || !state.pending_file_manifests.is_empty();
                Ok((channel, pending_outbound))
            })?;
        self_heal_profile_channel(inner, profile.profile_id, &actual_channel);
        let mut updated_profile = lock_session(inner)?.active_profile(now).unwrap_or(profile);
        if let Ok(now_unix) = current_unix_seconds() {
            let mut reg = VaultProfileRegistry::load(&inner.state_dir).unwrap_or_default();
            reg.touch_opened(&updated_profile.profile_id, now_unix);
            reg.update_channel(&updated_profile.profile_id, actual_channel);
            reg.set_master_password_schedule(
                &updated_profile.profile_id,
                updated_profile.master_password_due_at_unix,
                false,
            );
            if let Some(saved) = reg.get(&updated_profile.profile_id) {
                updated_profile = saved.clone();
            }
            let _ = reg.save(&inner.state_dir);
        }
        inner.watcher_paused.store(false, Ordering::SeqCst);
        if has_pending_outbound {
            inner.outbound_dirty.store(true, Ordering::SeqCst);
        }
        Ok(DaemonResponse::Unlocked {
            profile: profile_to_view(&updated_profile, Some(updated_profile.profile_id)),
            slot_id,
            item_count,
            state: SessionState::Unlocked,
            used_keychain,
        })
    })();
    if attempt.is_err() {
        equalize_failed_password_kdfs(&inner.kdf_params, candidate_pw, kdf_before);
    }
    attempt
}

fn unlock_with_biometric(
    inner: &Arc<ServerInner>,
    profile_id: Option<Uuid>,
    slot_id: Option<Uuid>,
    yubikey_serial: Option<u32>,
    fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let profile = resolve_requested_profile(&inner.state_dir, profile_id)?
        .ok_or(VaultError::AuthenticationFailed)?;
    flush_profile_before_switch(inner, Some(profile.profile_id), now)?;
    let resume_slot = {
        let mut session = lock_session(inner)?;
        let res = session.prepare_soft_lock_resume(&profile.profile_id, slot_id, now);
        let pending = session.take_pending_forced_password_profiles();
        drop(session);
        if !pending.is_empty() {
            persist_forced_password_profiles(&inner.state_dir, &pending);
        }
        res?
    };

    let (unlocked_slot, item_count) = if let Some(expected_slot) = resume_slot {
        // Interactive Touch ID / Windows Hello prompt runs OUTSIDE `Session`'s mutex.
        let presence_outcome = inner.biometric.verify_presence("unlock your vault");
        let mut session = lock_session(inner)?;
        let outcome = session.finish_soft_lock_resume(
            &profile.profile_id,
            expected_slot,
            presence_outcome,
            yubikey_serial,
            fido2_pin
                .as_ref()
                .map(|pin| SensitiveString::new(pin.as_str())),
            Instant::now().max(now),
        );
        let pending = session.take_pending_forced_password_profiles();
        drop(session);
        if !pending.is_empty() {
            persist_forced_password_profiles(&inner.state_dir, &pending);
        }
        outcome?
    } else {
        let vault_path = lock_session(inner)?.prepare_cold_biometric_unlock(&profile, now)?;
        let pin = fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let provider = inner.hardware_factory.create(yubikey_serial, pin);
        // Interactive OS biometric + hardware-key unwrap runs OUTSIDE `Session`'s mutex.
        let opened = unlock_with_biometric_slot_for_session(
            &vault_path,
            &inner.state_dir,
            inner.biometric.as_ref(),
            slot_id,
            Some(provider.as_ref()),
        );
        let mut session = lock_session(inner)?;
        let outcome = session.finish_cold_biometric_unlock(
            profile.clone(),
            opened,
            fido2_pin
                .as_ref()
                .map(|pin| SensitiveString::new(pin.as_str())),
            yubikey_serial,
            Instant::now().max(now),
        );
        let pending = session.take_pending_forced_password_profiles();
        drop(session);
        if !pending.is_empty() {
            persist_forced_password_profiles(&inner.state_dir, &pending);
        }
        outcome?
    };

    let (actual_channel, has_pending_outbound) =
        lock_session(inner)?.with_vault_background(Instant::now().max(now), |vault| {
            let state = vault.sync_state()?;
            let channel = state.channel.blind_channel_id_hex()?;
            let pending_outbound = state.pending_capsule.is_some()
                || !state.dirty_record_ids.is_empty()
                || !state.pending_file_manifests.is_empty();
            Ok((channel, pending_outbound))
        })?;
    self_heal_profile_channel(inner, profile.profile_id, &actual_channel);
    let mut updated_profile = lock_session(inner)?.active_profile(now).unwrap_or(profile);
    if let Ok(now_unix) = current_unix_seconds() {
        let mut reg = VaultProfileRegistry::load(&inner.state_dir).unwrap_or_default();
        reg.touch_opened(&updated_profile.profile_id, now_unix);
        reg.update_channel(&updated_profile.profile_id, actual_channel);
        reg.set_master_password_schedule(
            &updated_profile.profile_id,
            updated_profile.master_password_due_at_unix,
            false,
        );
        if let Some(saved) = reg.get(&updated_profile.profile_id) {
            updated_profile = saved.clone();
        }
        let _ = reg.save(&inner.state_dir);
    }
    inner.watcher_paused.store(false, Ordering::SeqCst);
    if has_pending_outbound {
        inner.outbound_dirty.store(true, Ordering::SeqCst);
    }
    Ok(DaemonResponse::Unlocked {
        profile: profile_to_view(&updated_profile, Some(updated_profile.profile_id)),
        slot_id: unlocked_slot,
        item_count,
        state: SessionState::Unlocked,
        used_keychain: false,
    })
}

fn require_human_step_up_for_harvest_dismissal(
    inner: &Arc<ServerInner>,
    step_up_auth: &StepUpAuth,
    now: Instant,
) -> Result<(), RequestError> {
    match step_up_auth {
        StepUpAuth::HumanCredentials { credentials } => {
            let _verified = verify_human_credentials_for_security_op(inner, credentials, now)?;
            Ok(())
        }
        StepUpAuth::Biometric { .. } => Err(RequestError::StepUpRequired(
            "dismissing an anti-harvesting security incident requires Master Password verification",
        )),
    }
}

fn require_human_step_up_for_shared_boundary(
    inner: &Arc<ServerInner>,
    step_up_auth: Option<&StepUpAuth>,
    now: Instant,
) -> Result<(), RequestError> {
    match step_up_auth {
        Some(StepUpAuth::HumanCredentials { credentials }) => {
            let _verified = verify_human_credentials_for_security_op(inner, credentials, now)?;
            Ok(())
        }
        Some(StepUpAuth::Biometric { .. }) => Err(RequestError::StepUpRequired(
            "shared-vault membership and item promotion require Master Password verification",
        )),
        None => Err(RequestError::StepUpRequired(
            "human step-up authentication is required for shared-vault boundary changes",
        )),
    }
}

/// Verifies explicit step-up authentication (`Biometric` presence on an enrolled biometric vault,
/// or `HumanCredentials` with Distress PIN pre-screening) before running full-vault scans or exports.
fn verify_step_up_auth(
    inner: &Arc<ServerInner>,
    auth: &StepUpAuth,
    purpose: &str,
    now: Instant,
) -> Result<(), VaultError> {
    lock_session(inner)?.with_vault(now, |_| Ok(()))?;

    match auth {
        StepUpAuth::HumanCredentials { credentials } => {
            let _verified = verify_human_credentials_for_security_op(inner, credentials, now)?;
            Ok(())
        }
        StepUpAuth::Biometric {
            yubikey_serial,
            fido2_pin,
        } => {
            if !inner.biometric.is_available() {
                return Err(VaultError::Crypto(
                    "biometric authentication is unavailable",
                ));
            }
            let enrolled_ids = enrolled_biometric_slot_ids(&inner.state_dir);
            let mut biometric_slots = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_slots()?
                    .into_iter()
                    .filter(|slot| enrolled_ids.contains(&slot.slot_id))
                    .collect::<Vec<_>>())
            })?;
            // Prefer a slot that needs no hardware key; only one biometric prompt is shown.
            biometric_slots.sort_by_key(|slot| {
                (
                    slot.yubikey_config.is_some(),
                    slot.created_at_unix,
                    slot.slot_id,
                )
            });
            let slot = biometric_slots
                .into_iter()
                .next()
                .ok_or(VaultError::AuthenticationFailed)?;
            // Prompt and unwrap the OS-held half OUTSIDE the session lock so a slow or cancelled
            // Touch ID / Windows Hello prompt never blocks other daemon requests.
            let (password, keyfile_factor) = crate::biometrics::load_biometric_slot_factors(
                &inner.state_dir,
                inner.biometric.as_ref(),
                &slot.slot_id,
                purpose,
            )?;
            let provider = slot.yubikey_config.is_some().then(|| {
                let pin = fido2_pin
                    .as_ref()
                    .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
                inner.hardware_factory.create(*yubikey_serial, pin)
            });
            // Cryptographically re-derive this slot's DEK and compare it (constant time) with the
            // open session's DEK. Failure leaves the unlocked session untouched.
            lock_session(inner)?.with_vault(now, |vault| {
                vault
                    .verify_slot(UnlockFactors {
                        master_password: &password,
                        keyfile_factor: &keyfile_factor,
                        hardware_provider: provider.as_deref(),
                        target_slot_id: Some(slot.slot_id),
                    })
                    .map(|_| ())
            })
        }
    }
}

enum VerifiedKeyfileSource {
    Disk,
    Keychain(Zeroizing<String>),
    None,
}

struct VerifiedHumanCredentials {
    slot: KeySlotSummary,
    prepared: PreparedCredentials,
    keyfile_source: VerifiedKeyfileSource,
}

fn verify_human_credentials_for_security_op(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<VerifiedHumanCredentials, VaultError> {
    let kdf_before = coyote_vault_core::failpoints::thread_argon2_evaluations();
    let active_profile = lock_session(inner)?.active_profile(now)?;
    let candidate_pw = current.master_password.as_str();
    validate_master_password(&current.master_password)?;
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    for path in &current.keyfile_paths {
        reject_key_path_inside_data_dirs(path, Some(&active_profile.data_dir), &registry)?;
    }
    if let Some(default_path) = current.default_keyfile_path.as_deref() {
        reject_key_path_inside_data_dirs(default_path, Some(&active_profile.data_dir), &registry)?;
    }
    let attempt = (|| -> Result<VerifiedHumanCredentials, VaultError> {
        if !candidate_pw.is_empty() {
            let effective_default_key = current.default_keyfile_path.clone().or_else(|| {
                let candidate =
                    default_profile_key_path(&inner.state_dir, &active_profile.profile_id);
                candidate.symlink_metadata().is_ok().then_some(candidate)
            });
            let runtime = DistressRuntime {
                state_dir: &inner.state_dir,
                keychain: inner.keychain.as_ref(),
                biometric: inner.biometric.as_ref(),
                watcher_paused: Some(&inner.watcher_paused),
                external_runtime_dir: None,
            };
            let mut session = lock_session(inner)?;
            let _ = distress::check_and_execute_distress(
                &runtime,
                &mut session,
                &active_profile.cache_vault_path,
                Some(active_profile.data_dir.as_path()),
                Some(active_profile.profile_id),
                candidate_pw,
                &current.keyfile_paths,
                effective_default_key.as_deref(),
                now,
            )?;
        }
        let (_vault_path, mut active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
        let profile_default_key =
            default_profile_key_path(&inner.state_dir, &active_profile.profile_id);
        if active_keyfiles.is_empty()
            && fs::symlink_metadata(&profile_default_key).is_ok_and(|meta| {
                meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.len() > 0
                    && meta.len() <= MAX_KEYFILE_BYTES
            })
        {
            active_keyfiles.push(profile_default_key);
        }
        let mut prepared = PreparedCredentials::new(current, inner.hardware_factory.as_ref())?;
        let mut disk_default = if current.keyfile_paths.is_empty() {
            prepared.default_keyfile.take()
        } else {
            None
        };
        let mut session = lock_session(inner)?;
        session.with_vault(now, |vault| {
            let active = vault.unlocked_via_slot_id();
            let mut candidates = vault
                .list_slots()?
                .into_iter()
                .filter(|slot| {
                    !slot.label.starts_with("biometric:")
                        && !biometric_file(&inner.state_dir, &slot.slot_id).is_file()
                })
                .collect::<Vec<_>>();
            let requested_hardware = current.use_yubikey || current.yubikey_serial.is_some();
            let prefer_keychain = current.keyfile_paths.is_empty() && inner.keychain.is_available();
            candidates.sort_by_key(|slot| {
                (
                    slot.slot_id != active,
                    slot.yubikey_config.is_some() != requested_hardware,
                    prefer_keychain
                        && !(slot.requires_keyfile && inner.keychain.has_slot_key(&slot.slot_id)),
                    !slot.requires_keyfile,
                    slot.created_at_unix,
                    slot.slot_id,
                )
            });
            if candidates.is_empty() {
                return Err(VaultError::AuthenticationFailed);
            }
            let mut last_error = VaultError::AuthenticationFailed;
            for slot in &candidates {
                prepared.use_yubikey = current.use_yubikey
                    || current.yubikey_serial.is_some()
                    || slot.yubikey_config.is_some();
                if prepared.keyfile.is_none()
                    && current.keyfile_paths.is_empty()
                    && slot.requires_keyfile
                    && inner.keychain.is_available()
                    && let Ok((factor, material)) =
                        load_slot_locked_key(inner.keychain.as_ref(), &slot.slot_id)
                {
                    prepared.keyfile = Some(factor);
                    match vault.verify_slot(prepared.factors(Some(slot.slot_id))?) {
                        Ok(_) => {
                            return Ok(VerifiedHumanCredentials {
                                slot: slot.clone(),
                                prepared,
                                keyfile_source: VerifiedKeyfileSource::Keychain(material),
                            });
                        }
                        Err(error) => {
                            last_error = error;
                            prepared.keyfile = None;
                            continue;
                        }
                    }
                }
                if prepared.keyfile.is_some() && !slot.requires_keyfile {
                    continue;
                }
                if let Ok(factors) = prepared.factors(Some(slot.slot_id)) {
                    match vault.verify_slot(factors) {
                        Ok(_) => {
                            if slot.requires_keyfile && prepared.keyfile.is_none() {
                                prepared.keyfile = disk_default.take();
                            }
                            let keyfile_source = if slot.requires_keyfile {
                                VerifiedKeyfileSource::Disk
                            } else {
                                VerifiedKeyfileSource::None
                            };
                            return Ok(VerifiedHumanCredentials {
                                slot: slot.clone(),
                                prepared,
                                keyfile_source,
                            });
                        }
                        Err(error) => last_error = error,
                    }
                }
            }
            if prepared.keyfile.is_none() && current.keyfile_paths.is_empty() {
                let mut fallback_candidates = Vec::new();
                if let Some(default_factor) = disk_default.take() {
                    fallback_candidates.push(default_factor);
                }
                if !active_keyfiles.is_empty()
                    && let Some(active_factor) = derive_optional_keyfiles(&active_keyfiles)?
                {
                    fallback_candidates.push(active_factor);
                }
                for factor in fallback_candidates {
                    prepared.keyfile = Some(factor);
                    for slot in &candidates {
                        if !slot.requires_keyfile {
                            continue;
                        }
                        prepared.use_yubikey = current.use_yubikey
                            || current.yubikey_serial.is_some()
                            || slot.yubikey_config.is_some();
                        match vault.verify_slot(prepared.factors(Some(slot.slot_id))?) {
                            Ok(_) => {
                                return Ok(VerifiedHumanCredentials {
                                    slot: slot.clone(),
                                    prepared,
                                    keyfile_source: VerifiedKeyfileSource::Disk,
                                });
                            }
                            Err(error) => last_error = error,
                        }
                    }
                    prepared.keyfile = None;
                }
            }
            Err(last_error)
        })
    })();
    if attempt.is_err() {
        equalize_failed_password_kdfs(&inner.kdf_params, candidate_pw, kdf_before);
    }
    attempt
}

fn generate_recovery_qr(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let slot_id = verified.slot.slot_id;
    let prepared = verified.prepared;
    let bundle = lock_session(inner)?.with_vault(now, |vault| {
        vault.export_recovery_qr(prepared.factors(Some(slot_id))?)
    })?;
    Ok(DaemonResponse::RecoveryQrGenerated {
        qr: recovery_qr_view(&bundle),
    })
}

fn recovery_qr_view(
    bundle: &coyote_vault_core::recovery_qr::RecoveryQrBundle,
) -> RecoveryQrExportView {
    RecoveryQrExportView {
        compact_code: SensitiveString::new(bundle.compact_code.as_str()),
        grouped_code: SensitiveString::new(bundle.grouped_code.as_str()),
        qr_size: bundle.qr_size,
        qr_modules: bundle.qr_modules.clone(),
    }
}

struct CreateVaultOptions<'a> {
    display_name: &'a str,
    data_dir: &'a Path,
    master_password: &'a SensitiveString,
    label: &'a str,
    keyfile_path: Option<&'a PathBuf>,
    remember_in_keychain: bool,
    enroll_biometric_requested: bool,
}

fn validate_isolated_key_destination(
    inner: &ServerInner,
    raw_path: &Path,
    active_data_dir: &Path,
    registry: &VaultProfileRegistry,
    vault_path: &Path,
) -> Result<PathBuf, VaultError> {
    if fs::symlink_metadata(raw_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(VaultError::InvalidKeyfile(
            "keyfile cannot be a symbolic link".into(),
        ));
    }
    reject_key_path_inside_data_dirs(raw_path, Some(active_data_dir), registry)?;
    let resolved = resolve_with_existing_ancestor(raw_path)?;
    reject_key_path_inside_data_dirs(&resolved, Some(active_data_dir), registry)?;
    if resolved
        .extension()
        .and_then(|ext| ext.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("key"))
    {
        return Err(VaultError::InvalidKeyfile(
            "device key file path must end in .key".into(),
        ));
    }
    let runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    let biometrics =
        resolve_with_existing_ancestor(&crate::biometrics::biometric_directory(&inner.state_dir))?;
    let keychain_state = resolve_with_existing_ancestor(&keychain_directory(&inner.state_dir))?;
    let distress_state = resolve_with_existing_ancestor(&inner.state_dir.join("distress"))?;
    let vaults_dir = resolve_with_existing_ancestor(&vaults_directory(&inner.state_dir))?;
    if paths_equal(&resolved, vault_path)
        || path_overlaps_root(&resolved, &runtime)
        || path_overlaps_root(&resolved, &biometrics)
        || path_overlaps_root(&resolved, &keychain_state)
        || path_overlaps_root(&resolved, &distress_state)
        || path_overlaps_root(&resolved, &vaults_dir)
    {
        return Err(VaultError::InvalidKeyfile(
            "device key path overlaps protected daemon state".into(),
        ));
    }
    Ok(resolved)
}

fn cleanup_vault_cache_and_sidecars(vault_path: &Path) {
    let _ = zero_wipe_and_remove_file(vault_path);
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = vault_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = zero_wipe_and_remove_file(&PathBuf::from(sidecar));
    }
}

/// Creates a brand-new Vault Profile backed by a mandatory Vault Data Folder (`data_dir`) and a
/// private local SQLite cache (`state_dir/vaults/<profile_id>.vault`), immediately populating
/// `<data_dir>/<blind_channel_id>/` with an 8-file (`4 MiB`) `512 KiB` quantized pool.
fn create_vault(
    inner: &Arc<ServerInner>,
    options: CreateVaultOptions<'_>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_slot_label(options.label)?;
    reject_reserved_biometric_label(options.label)?;
    validate_master_password(options.master_password)?;
    let canonical_data_dir =
        validate_data_dir_isolation(options.data_dir, &inner.state_dir, &inner.runtime_dir, true)?;
    let display_name = if options.display_name.trim().is_empty() {
        derive_default_display_name(&canonical_data_dir)
    } else {
        validate_profile_display_name(options.display_name)?
    };
    if options.remember_in_keychain && options.keyfile_path.is_some() {
        return Err(VaultError::InvalidKeyfile(
            "keychain initialization cannot also write a disk keyfile".into(),
        ));
    }
    if options.remember_in_keychain && !inner.keychain.is_available() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain is unavailable; choose a separate disk keyfile".into(),
        ));
    }
    // Flush any currently unlocked profile (including re-connecting the same profile_id) to its
    // Vault Data Folder BEFORE reading frames so unsynced local mutations are exported first.
    flush_profile_before_switch(inner, None, now)?;

    let mut registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let profile_id = random_uuid()?;
    create_private_directory(&vaults_directory(&inner.state_dir))?;
    let vault_path =
        resolve_with_existing_ancestor(&default_profile_cache_path(&inner.state_dir, &profile_id))?;
    let disk_keyfile_path = if options.remember_in_keychain {
        None
    } else if let Some(explicit) = options.keyfile_path {
        let resolved = validate_isolated_key_destination(
            inner,
            explicit,
            &canonical_data_dir,
            &registry,
            &vault_path,
        )?;
        Some(resolved)
    } else {
        create_private_directory(&keys_directory(&inner.state_dir))?;
        Some(resolve_with_existing_ancestor(&default_profile_key_path(
            &inner.state_dir,
            &profile_id,
        ))?)
    };

    let mut generated_disk_key = false;
    let mut enrolled_keychain_slot: Option<Uuid> = None;
    let mut created_channel: Option<(BlindSyncPool, String)> = None;

    let outcome = (|| -> Result<DaemonResponse, VaultError> {
        let keychain_material = if options.remember_in_keychain {
            Some(generate_keyfile_bytes()?)
        } else {
            None
        };
        let keyfile_factor = if let Some(material) = &keychain_material {
            derive_keyfile_slices_factor(&[material.as_bytes()])?
        } else {
            let path = disk_keyfile_path.as_ref().ok_or_else(|| {
                VaultError::InvalidKeyfile("a 64-byte device key is required".into())
            })?;
            if path.symlink_metadata().is_ok() {
                derive_keyfiles_factor(&[path.as_path()])?
            } else {
                validate_parent_directory(path)?;
                let generated = generate_keyfile_bytes()?;
                write_new_private_file(path, generated.as_bytes())?;
                generated_disk_key = true;
                derive_keyfile_slices_factor(&[generated.as_bytes()])?
            }
        };

        let password = SecretString::from(options.master_password.as_str().to_owned());
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: options.label.to_owned(),
                master_password: &password,
                keyfile_factor: &keyfile_factor,
                yubikey: None,
                kdf_params: fresh_kdf_params(inner)?,
            },
        )?;
        let pending_capsule = vault
            .pending_sync_capsule()?
            .ok_or(VaultError::AuthenticationFailed)?;
        let channel_hex = vault.sync_channel_id_hex()?;
        let object_bytes = vault.sync_state()?.channel.object_bytes;
        let transport = BlindSyncPool::new(canonical_data_dir.clone())?;
        created_channel = Some((transport.clone(), channel_hex.clone()));
        let capsule_frame = CloudSyncFrame {
            id: pending_capsule.object_id,
            bytes: pending_capsule.bytes.clone(),
        };
        transport.write_object_for_bytes(&channel_hex, &capsule_frame, object_bytes)?;
        vault.commit_pending_sync_capsule(&pending_capsule)?;
        let mut structured = BTreeSet::new();
        structured.insert(pending_capsule.object_id);
        transport.quantize_pool_for_vault(&mut vault, &channel_hex, &structured, object_bytes)?;

        let recovery_bundle = seal_recovery_seed(&vault.recovery_seed()?)?;
        let recovery_qr = recovery_qr_view(&recovery_bundle);
        let public_key = RecipientKeyBundle::from_public_key(vault.public_key());

        if let Some(material) = &keychain_material {
            let slot_id = vault.unlocked_via_slot_id();
            inner.keychain.store_slot_key(&slot_id, material.as_str())?;
            enrolled_keychain_slot = Some(slot_id);
        }

        flush_profile_before_switch(inner, Some(profile_id), now)?;

        let now_unix = current_unix_seconds()?;
        let due_at = vault.record_master_password_verified(now_unix)?;
        let entry = VaultProfileEntry {
            profile_id,
            display_name,
            data_dir: canonical_data_dir.clone(),
            blind_channel_id: channel_hex,
            cache_vault_path: vault_path.clone(),
            last_opened_unix: now_unix,
            master_password_due_at_unix: Some(due_at),
            force_master_password_unlock: false,
        };
        registry.upsert(entry.clone());
        registry.save(&inner.state_dir)?;

        let active_keyfile_paths = disk_keyfile_path.iter().cloned().collect::<Vec<_>>();
        let (slot_id, _) = lock_session(inner)?.adopt_vault(
            vault,
            entry.clone(),
            password,
            Some(keyfile_factor),
            active_keyfile_paths,
            None,
            None,
            now,
        )?;
        inner.watcher_paused.store(false, Ordering::SeqCst);
        inner.outbound_dirty.store(false, Ordering::SeqCst);
        inner.last_synced_unix.store(now_unix, Ordering::SeqCst);

        // Biometric Cancellation Resilience (Section 6.4): keep the new vault unlocked even if
        // Touch ID / Windows Hello prompt is canceled or unavailable during setup.
        let mut biometric_enrolled = false;
        if options.enroll_biometric_requested {
            let current = FactorCredentials {
                master_password: SensitiveString::new(options.master_password.as_str()),
                keyfile_paths: disk_keyfile_path.iter().cloned().collect(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            };
            biometric_enrolled = enroll_biometric(
                inner,
                "This device",
                &current,
                None,
                false,
                None,
                &None,
                now,
            )
            .is_ok();
        }
        Ok(DaemonResponse::VaultCreated {
            profile: profile_to_view(&entry, Some(profile_id)),
            slot_id,
            recovery_qr,
            public_key,
            stored_in_keychain: options.remember_in_keychain,
            keyfile_path: disk_keyfile_path.clone(),
            biometric_enrolled,
        })
    })();

    if outcome.is_err() {
        if let Some(slot_id) = enrolled_keychain_slot {
            let _ = inner.keychain.delete_slot_key(&slot_id);
        }
        if generated_disk_key && let Some(path) = &disk_keyfile_path {
            let _ = zero_wipe_and_remove_file(path);
        }
        cleanup_vault_cache_and_sidecars(&vault_path);
        if let Some((transport, channel_hex)) = created_channel {
            let _ = transport.purge_channel(&channel_hex);
        }
    }
    outcome
}

fn export_device_key_backup(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    out_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let active_profile = lock_session(inner)?.active_profile(now)?;
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let resolved_out = validate_isolated_key_destination(
        inner,
        out_path,
        &active_profile.data_dir,
        &registry,
        &active_profile.cache_vault_path,
    )?;
    validate_parent_directory(&resolved_out)?;
    if resolved_out.symlink_metadata().is_ok() {
        return Err(VaultError::InvalidKeyfile(
            "backup .key destination already exists".into(),
        ));
    }
    let (_vault_path, mut active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    let default_key = default_profile_key_path(&inner.state_dir, &active_profile.profile_id);
    if active_keyfiles.is_empty() && default_key.is_file() {
        active_keyfiles.push(default_key);
    }
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let keychain_material = match verified.keyfile_source {
        VerifiedKeyfileSource::Keychain(material) => Some(material),
        _ => None,
    };
    let factor = verified
        .prepared
        .keyfile
        .as_ref()
        .or(verified.prepared.default_keyfile.as_ref())
        .ok_or(VaultError::AuthenticationFailed)?;
    let bytes = verified_device_key_bytes(
        current,
        keychain_material.as_deref().map(String::as_str),
        &active_keyfiles,
        factor,
    )?;
    write_new_private_file(&resolved_out, &bytes)?;
    Ok(DaemonResponse::PathWritten { path: resolved_out })
}

struct PreparedCredentials {
    password: SecretString,
    keyfile: Option<LockedKey>,
    default_keyfile: Option<LockedKey>,
    provider: Arc<dyn HardwareKeyProvider>,
    use_yubikey: bool,
}

impl PreparedCredentials {
    fn new(
        credentials: &FactorCredentials,
        factory: &dyn HardwareProviderFactory,
    ) -> Result<Self, VaultError> {
        validate_master_password(&credentials.master_password)?;
        let pin = credentials
            .fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let keyfile = derive_optional_keyfiles(&credentials.keyfile_paths)?;
        let default_keyfile = if keyfile.is_none() {
            credentials.default_keyfile_path.as_ref().and_then(|path| {
                let valid = fs::symlink_metadata(path).is_ok_and(|metadata| {
                    metadata.is_file() && metadata.len() > 0 && metadata.len() <= MAX_KEYFILE_BYTES
                });
                if valid {
                    derive_keyfiles_factor(&[path]).ok()
                } else {
                    None
                }
            })
        } else {
            None
        };
        Ok(Self {
            password: SecretString::from(credentials.master_password.as_str().to_owned()),
            keyfile,
            default_keyfile,
            provider: factory.create(credentials.yubikey_serial, pin),
            use_yubikey: credentials.use_yubikey || credentials.yubikey_serial.is_some(),
        })
    }

    fn factors(&self, target_slot_id: Option<Uuid>) -> Result<UnlockFactors<'_>, VaultError> {
        let keyfile_factor = self
            .keyfile
            .as_ref()
            .or(self.default_keyfile.as_ref())
            .ok_or(VaultError::AuthenticationFailed)?;
        Ok(UnlockFactors {
            master_password: &self.password,
            keyfile_factor,
            hardware_provider: if self.use_yubikey {
                Some(self.provider.as_ref())
            } else {
                None
            },
            target_slot_id,
        })
    }
}

fn verified_device_key_bytes(
    current: &FactorCredentials,
    keychain_material: Option<&str>,
    fallback_paths: &[PathBuf],
    expected_factor: &LockedKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let bytes = if let Some(material) = keychain_material {
        Zeroizing::new(material.as_bytes().to_vec())
    } else {
        let path = current
            .keyfile_paths
            .first()
            .or(current.default_keyfile_path.as_ref())
            .or_else(|| fallback_paths.first())
            .ok_or(VaultError::AuthenticationFailed)?;
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > 4096
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        std::io::Read::take(fs::File::open(path)?, 4097)
            .read_to_end(&mut bytes)
            .map_err(VaultError::Io)?;
        bytes
    };
    let factor = derive_keyfile_slices_factor(&[bytes.as_slice()])?;
    if !bool::from(
        factor
            .expose()
            .as_slice()
            .ct_eq(expected_factor.expose().as_slice()),
    ) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(bytes)
}

#[allow(clippy::too_many_arguments)]
fn add_unlock_slot(
    inner: &Arc<ServerInner>,
    label: &str,
    current: &FactorCredentials,
    new_keyfile_path: &Option<PathBuf>,
    generate_keyfile: bool,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_slot_label(label)?;
    reject_reserved_biometric_label(label)?;
    if new_keyfile_path.is_none()
        && !reuse_current_keyfiles
        && yubikey_slot.is_none()
        && !yubikey_fido2
    {
        return Err(VaultError::Crypto(
            "a new unlock slot requires a possession factor",
        ));
    }
    if new_keyfile_path.is_some() && reuse_current_keyfiles {
        return Err(VaultError::Crypto(
            "choose either a new keyfile or the current keyfile",
        ));
    }
    if generate_keyfile && new_keyfile_path.is_none() {
        return Err(VaultError::InvalidKeyfile(
            "a generated keyfile requires an output path".into(),
        ));
    }
    let active_profile = lock_session(inner)?.active_profile(now)?;
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let new_keyfile_path = new_keyfile_path
        .as_ref()
        .map(|path| {
            reject_key_path_inside_data_dirs(path, Some(&active_profile.data_dir), &registry)?;
            let resolved = resolve_with_existing_ancestor(path)?;
            reject_key_path_inside_data_dirs(&resolved, Some(&active_profile.data_dir), &registry)?;
            Ok::<PathBuf, VaultError>(resolved)
        })
        .transpose()?;
    if generate_keyfile && let Some(path) = &new_keyfile_path {
        validate_parent_directory(path)?;
        if path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("generated keyfile path already exists"));
        }
    }
    distress::reject_distress_password(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &active_profile.cache_vault_path,
        current.master_password.as_str(),
    )?;
    let new_pin = new_fido2_pin
        .as_ref()
        .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
    let hardware = hardware_config(
        inner.hardware_factory.as_ref(),
        new_yubikey_serial,
        new_pin,
        yubikey_slot,
        yubikey_fido2,
    )?;
    let (_vault_path, mut active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    let default_key = default_profile_key_path(&inner.state_dir, &active_profile.profile_id);
    if active_keyfiles.is_empty() && default_key.is_file() {
        active_keyfiles.push(default_key);
    }
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let verified_slot = verified.slot;
    let keychain_material = match verified.keyfile_source {
        VerifiedKeyfileSource::Keychain(material) => Some(material),
        _ => None,
    };
    let prepared = verified.prepared;
    let backup_bytes = if generate_keyfile {
        let factor = prepared
            .keyfile
            .as_ref()
            .or(prepared.default_keyfile.as_ref())
            .ok_or(VaultError::AuthenticationFailed)?;
        Some(verified_device_key_bytes(
            current,
            keychain_material.as_deref().map(String::as_str),
            &active_keyfiles,
            factor,
        )?)
    } else {
        None
    };
    let mut session = lock_session(inner)?;
    let vault_path = resolve_with_existing_ancestor(&session.current_vault_path(now)?)?;
    let runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    let biometrics =
        resolve_with_existing_ancestor(&crate::biometrics::biometric_directory(&inner.state_dir))?;
    let keychain_state = resolve_with_existing_ancestor(&keychain_directory(&inner.state_dir))?;
    let distress_state = resolve_with_existing_ancestor(&inner.state_dir.join("distress"))?;
    let vaults_dir = resolve_with_existing_ancestor(&vaults_directory(&inner.state_dir))?;
    let sidecars = ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut path = vault_path.as_os_str().to_os_string();
        path.push(suffix);
        PathBuf::from(path)
    });
    if let Some(path) = &new_keyfile_path
        && (path_overlaps_root(path, &runtime)
            || path_overlaps_root(path, &biometrics)
            || path_overlaps_root(path, &keychain_state)
            || path_overlaps_root(path, &distress_state)
            || path_overlaps_root(path, &vaults_dir)
            || paths_equal(path, &vault_path)
            || sidecars.iter().any(|sidecar| paths_equal(path, sidecar)))
    {
        return Err(VaultError::Crypto(
            "keyfile path overlaps protected daemon state",
        ));
    }
    let slot_password = SecretString::from(current.master_password.as_str().to_owned());
    let mut generated = false;
    let outcome = session.with_vault_mut(now, |vault| {
        vault.add_slot_with(prepared.factors(Some(verified_slot.slot_id))?, || {
            let keyfile_factor = if let Some(path) = &new_keyfile_path {
                if generate_keyfile {
                    let bytes = backup_bytes
                        .as_deref()
                        .ok_or(VaultError::AuthenticationFailed)?;
                    write_new_private_file(path, bytes)?;
                    generated = true;
                }
                derive_keyfiles_factor(&[path.as_path()])?
            } else if reuse_current_keyfiles {
                let factor = prepared
                    .keyfile
                    .as_ref()
                    .or(prepared.default_keyfile.as_ref())
                    .ok_or_else(|| {
                        VaultError::InvalidKeyfile(
                            "the active keyfile is required to reuse it".into(),
                        )
                    })?;
                let mut copied = Zeroizing::new(*factor.expose());
                LockedKey::from_mut_array(&mut copied)?
            } else {
                return Err(VaultError::InvalidKeyfile(
                    "a 64-byte device key is required for every unlock slot".into(),
                ));
            };
            Ok(OwnedSlotEnrollment {
                label: label.to_owned(),
                master_password: slot_password,
                keyfile_factor,
                yubikey: hardware
                    .as_ref()
                    .map(|(config, provider)| (config.clone(), provider.as_ref())),
                kdf_params: fresh_kdf_params(inner)?,
            })
        })
    });
    if outcome.is_err()
        && generated
        && let Some(path) = &new_keyfile_path
    {
        let _ = zero_wipe_and_remove_file(path);
    }
    let slot_id = outcome?;
    if reuse_current_keyfiles
        && new_keyfile_path.is_none()
        && let Some(material) = &keychain_material
    {
        inner.keychain.store_slot_key(&slot_id, material.as_str())?;
    }
    drop(session);
    let added_paths: Vec<PathBuf> = new_keyfile_path.iter().cloned().collect();
    distress::register_enrolled_slot_and_paths(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        Some(slot_id),
        &added_paths,
    );
    Ok(DaemonResponse::SlotAdded {
        slot_id,
        keyfile_path: new_keyfile_path.clone(),
    })
}

fn rotate_master_password(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    new_password: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(new_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let vault_path = lock_session(inner)?.current_vault_path(now)?;
    distress::reject_distress_password(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        new_password.as_str(),
    )?;
    let prepared = verified.prepared;
    let slot = verified.slot;
    let current_keyfile = prepared
        .keyfile
        .as_ref()
        .or(prepared.default_keyfile.as_ref())
        .ok_or(VaultError::AuthenticationFailed)?;
    let mut session = lock_session(inner)?;
    let active_pid = session.active_profile(now)?.profile_id;
    let mut refreshed_due = None;
    let result = session.with_vault_mut(now, |vault| {
        let password = SecretString::from(new_password.as_str().to_owned());
        let rotated = vault.rotate_slot_credentials(
            UnlockFactors {
                master_password: &prepared.password,
                keyfile_factor: current_keyfile,
                hardware_provider: Some(prepared.provider.as_ref()),
                target_slot_id: Some(slot.slot_id),
            },
            NewSlotEnrollment {
                label: slot.label.clone(),
                master_password: &password,
                keyfile_factor: current_keyfile,
                yubikey: slot
                    .yubikey_config
                    .as_ref()
                    .map(|config| (config, prepared.provider.as_ref())),
                kdf_params: fresh_kdf_params(inner)?,
            },
        )?;
        refreshed_due = vault
            .security_state()
            .ok()
            .map(|state| state.master_password_due_at_unix());
        Ok(rotated)
    });
    if result.is_ok() {
        session.clear_soft_capsule();
        if let Some(due_at) = refreshed_due {
            session.update_active_master_password_due(due_at);
        }
    }
    let rotation = result?;
    let slot_id = rotation.slot_id;
    drop(session);
    if let Some(due_at) = refreshed_due
        && let Ok(mut reg) = VaultProfileRegistry::load(&inner.state_dir)
    {
        reg.set_master_password_schedule(&active_pid, Some(due_at), false);
        let _ = reg.save(&inner.state_dir);
    }
    if let Ok(_sync_guard) = lock_sync(inner)
        && let Err(error) = flush_sync_capsule(inner, now, false)
        && let Ok(mut slot) = inner.last_sync_error.lock()
    {
        *slot = Some(error.to_string());
    }
    Ok(DaemonResponse::PasswordRotated { slot_id })
}

fn persist_forced_password_profiles(state_dir: &Path, profile_ids: &[Uuid]) {
    if profile_ids.is_empty() {
        return;
    }
    let Ok(mut registry) = VaultProfileRegistry::load(state_dir) else {
        return;
    };
    let mut dirty = false;
    for pid in profile_ids {
        if let Some(existing) = registry.get(pid)
            && !existing.force_master_password_unlock
        {
            registry.set_master_password_schedule(pid, None, true);
            dirty = true;
        }
    }
    if dirty {
        let _ = registry.save(state_dir);
    }
}

fn reverify_master_password(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let now_unix = current_unix_seconds()?;
    let mut session = lock_session(inner)?;
    let profile_id = session.active_profile(now)?.profile_id;
    let due_at =
        session.with_vault_mut(now, |vault| vault.record_master_password_verified(now_unix))?;
    session.update_active_master_password_due(due_at);
    drop(session);
    if let Ok(mut registry) = VaultProfileRegistry::load(&inner.state_dir) {
        registry.set_master_password_schedule(&profile_id, Some(due_at), false);
        let _ = registry.save(&inner.state_dir);
    }
    Ok(DaemonResponse::Ack)
}

fn set_master_password_cadence(
    inner: &Arc<ServerInner>,
    cadence_secs: u64,
    current: Option<&FactorCredentials>,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    let validated =
        coyote_vault_core::lookout::validate_master_password_cadence_secs(cadence_secs)?;
    let now_unix = current_unix_seconds()?;
    let (profile_id, existing) = {
        let mut session = lock_session(inner)?;
        let pid = session.active_profile(now)?.profile_id;
        let sec = session.with_vault(now, Vault::security_state)?;
        (pid, sec)
    };
    let lengthening = validated > existing.master_password_cadence_secs;
    let projected_due = existing
        .effective_master_password_baseline_unix()
        .saturating_add(i64::try_from(validated).unwrap_or(2_592_000));
    let would_expire_now = now_unix >= projected_due;

    let verified_now = if let Some(creds) = current {
        let _verified = verify_human_credentials_for_security_op(inner, creds, now)?;
        true
    } else if lengthening || would_expire_now {
        return Err(RequestError::StepUpRequired(
            "Confirm your Master Password to update the periodic Master Password schedule.",
        ));
    } else {
        false
    };

    let mut session = lock_session(inner)?;
    let due_at = session.with_vault_mut(now, |vault| {
        if verified_now {
            let _ = vault.record_master_password_verified(now_unix)?;
        }
        vault.set_master_password_cadence(validated)
    })?;
    session.update_active_master_password_due(due_at);
    drop(session);

    if let Ok(mut registry) = VaultProfileRegistry::load(&inner.state_dir) {
        registry.set_master_password_schedule(&profile_id, Some(due_at), false);
        let _ = registry.save(&inner.state_dir);
    }
    Ok(DaemonResponse::Ack)
}

fn revoke_slot(
    inner: &Arc<ServerInner>,
    slot_id: Uuid,
    allow_active: bool,
    current: &FactorCredentials,
    now: Instant,
    biometric_request: bool,
) -> Result<(), VaultError> {
    let target_is_biometric = lock_session(inner)?.with_vault(now, |vault| {
        let active = vault.unlocked_via_slot_id();
        let slots = vault.list_slots()?;
        let target = slots
            .iter()
            .find(|slot| slot.slot_id == slot_id)
            .ok_or(VaultError::SlotNotFound(slot_id))?;
        let is_biometric = target.label.starts_with("biometric:")
            || biometric_file(&inner.state_dir, &slot_id).is_file();
        if biometric_request && !is_biometric {
            return Err(VaultError::Crypto(
                "target slot is not a biometric unlock slot",
            ));
        }
        if !is_biometric {
            let remaining_human = slots
                .iter()
                .filter(|slot| {
                    slot.slot_id != slot_id
                        && !slot.label.starts_with("biometric:")
                        && !biometric_file(&inner.state_dir, &slot.slot_id).is_file()
                })
                .collect::<Vec<_>>();
            if remaining_human.is_empty() {
                return Err(VaultError::LastUnlockSlot);
            }
            if active == slot_id && !allow_active {
                return Err(VaultError::Crypto(
                    "unlock with your backup method first before removing your active Master Password method",
                ));
            }
            if inner.keychain.has_slot_key(&slot_id)
                && !remaining_human.iter().any(|slot| {
                    !slot.requires_keyfile || inner.keychain.has_slot_key(&slot.slot_id)
                })
            {
                return Err(VaultError::Crypto(
                    "this slot holds the only OS Keychain device key usable for local Master Password unlock",
                ));
            }
        }
        Ok(is_biometric)
    })?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let prepared = verified.prepared;
    let human_slot_id = verified.slot.slot_id;
    let mut session = lock_session(inner)?;
    let targets_active_slot = session.with_vault(now, |vault| {
        Ok(vault.unlocked_via_slot_id() == slot_id && allow_active)
    })?;
    let result = session.with_vault_mut(now, |vault| {
        let active = vault.unlocked_via_slot_id();
        if active == slot_id && !allow_active {
            return Err(VaultError::Crypto(
                "revoking the active slot requires explicit confirmation",
            ));
        }
        let factors = prepared.factors(Some(human_slot_id))?;
        if target_is_biometric {
            revoke_biometric_slot(
                vault,
                factors,
                &inner.state_dir,
                inner.biometric.as_ref(),
                &slot_id,
            )?;
        } else {
            vault.revoke_slot(factors, &slot_id)?;
        }
        Ok(())
    });
    if targets_active_slot {
        session.clear_soft_capsule();
    } else if target_is_biometric {
        let _ = session.clear_soft_capsule_if_no_enrolled_biometric();
    }
    result?;
    if !target_is_biometric {
        let _ = inner.keychain.delete_slot_key(&slot_id);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn enroll_biometric(
    inner: &Arc<ServerInner>,
    device_label: &str,
    current: &FactorCredentials,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if !inner.biometric.is_available() {
        return Err(VaultError::Crypto("biometric unlock is unavailable"));
    }
    validate_biometric_device_label(device_label)?;
    let new_pin = new_fido2_pin
        .as_ref()
        .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
    let config = hardware_config(
        inner.hardware_factory.as_ref(),
        new_yubikey_serial,
        new_pin,
        yubikey_slot,
        yubikey_fido2,
    )?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    // Interactive biometric presence prompt runs OUTSIDE `Session`'s mutex so status/ping calls
    // never stall while the user touches the fingerprint sensor.
    inner
        .biometric
        .verify_presence(enroll_biometric_presence_prompt())?;
    let prepared = verified.prepared;
    let human_slot_id = verified.slot.slot_id;
    let human_slot_requires_yubikey = verified.slot.yubikey_config.is_some();
    let post_prompt_now = Instant::now().max(now);
    let (slot_id, enrolled_vault_path) = {
        let mut session = lock_session(inner)?;
        let vpath = session.current_vault_path(post_prompt_now).ok();
        let created = session.with_vault_mut(post_prompt_now, |vault| {
            let factors = prepared.factors(Some(human_slot_id))?;
            enroll_biometric_slot_preverified(
                vault,
                factors,
                &inner.state_dir,
                inner.biometric.as_ref(),
                device_label,
                config
                    .as_ref()
                    .map(|(config, provider)| (config, provider.as_ref())),
                fresh_kdf_params(inner)?,
            )
        })?;
        let _ = session.refresh_soft_capsule_after_enrollment(
            human_slot_id,
            current.master_password.as_str(),
            prepared.keyfile.as_ref(),
            current
                .fido2_pin
                .as_ref()
                .map(|pin| SensitiveString::new(pin.as_str())),
            current.yubikey_serial,
            human_slot_requires_yubikey,
        );
        (created, vpath)
    };
    if let Some(vpath) = enrolled_vault_path {
        distress::register_enrolled_slot_and_paths(
            &inner.state_dir,
            inner.keychain.as_ref(),
            &vpath,
            Some(slot_id),
            &[],
        );
    }
    Ok(DaemonResponse::BiometricEnrolled { slot_id })
}

fn hardware_config(
    factory: &dyn HardwareProviderFactory,
    serial: Option<u32>,
    pin: Option<Zeroizing<String>>,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
) -> Result<HardwareEnrollment, VaultError> {
    if let Some(slot) = yubikey_slot {
        let slot = match slot {
            1 => YubiKeyOtpSlot::Slot1,
            2 => YubiKeyOtpSlot::Slot2,
            _ => return Err(VaultError::Crypto("YubiKey OTP slot must be 1 or 2")),
        };
        let config = YubiKeyConfig::OtpHmacSha1 { slot, serial };
        return Ok(Some((config, factory.create(serial, pin))));
    }
    if yubikey_fido2 {
        let (provider, credential_id) = factory.enroll_fido2(serial, pin, FIDO2_RP_ID)?;
        let config = YubiKeyConfig::Fido2HmacSecret {
            rp_id: FIDO2_RP_ID.into(),
            credential_id,
        };
        config.validate()?;
        return Ok(Some((config, provider)));
    }
    Ok(None)
}

fn reject_reserved_biometric_label(label: &str) -> Result<(), VaultError> {
    if label
        .trim()
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("biometric:"))
    {
        return Err(VaultError::Crypto(
            "human unlock slot labels cannot start with biometric:",
        ));
    }
    Ok(())
}

fn validate_master_password(password: &SensitiveString) -> Result<(), VaultError> {
    if password.as_str().is_empty() || password.as_str().len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    Ok(())
}

fn input_secret(value: Option<&SensitiveString>, existing: Option<&String>) -> String {
    value
        .map(|value| value.as_str().to_owned())
        .or_else(|| existing.cloned())
        .unwrap_or_default()
}

fn optional_input_secret(
    value: Option<&SensitiveString>,
    existing: Option<&String>,
) -> Option<String> {
    let value = input_secret(value, existing);
    (!value.is_empty()).then_some(value)
}

fn details_from_input(
    input: Option<&ItemDetailsInput>,
    existing: Option<&ItemDetails>,
) -> Option<ItemDetails> {
    match input {
        Some(ItemDetailsInput::PaymentCard(card)) => {
            let existing = match existing {
                Some(ItemDetails::PaymentCard(card)) => Some(card),
                _ => None,
            };
            Some(ItemDetails::PaymentCard(CardDetails {
                cardholder_name: card.cardholder_name.clone(),
                brand: card.brand.clone(),
                card_number: input_secret(
                    card.card_number.as_ref(),
                    existing.map(|card| &card.card_number),
                ),
                expiry_month: card.expiry_month,
                expiry_year: card.expiry_year,
                cvv: optional_input_secret(
                    card.cvv.as_ref(),
                    existing.and_then(|card| card.cvv.as_ref()),
                ),
                pin: optional_input_secret(
                    card.pin.as_ref(),
                    existing.and_then(|card| card.pin.as_ref()),
                ),
                billing_zip: card.billing_zip.clone(),
            }))
        }
        Some(ItemDetailsInput::Identity(identity)) => {
            let existing = match existing {
                Some(ItemDetails::Identity(identity)) => Some(identity),
                _ => None,
            };
            Some(ItemDetails::Identity(IdentityDetails {
                full_name: identity.full_name.clone(),
                email: identity.email.clone(),
                phone: identity.phone.clone(),
                company: identity.company.clone(),
                address_line1: identity.address_line1.clone(),
                address_line2: identity.address_line2.clone(),
                city: identity.city.clone(),
                state_or_region: identity.state_or_region.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                id_number: optional_input_secret(
                    identity.id_number.as_ref(),
                    existing.and_then(|identity| identity.id_number.as_ref()),
                ),
            }))
        }
        Some(ItemDetailsInput::SshKey(ssh)) => {
            let existing = match existing {
                Some(ItemDetails::SshKey(ssh)) => Some(ssh),
                _ => None,
            };
            Some(ItemDetails::SshKey(SshKeyDetails {
                public_key: ssh.public_key.clone(),
                private_key: input_secret(
                    ssh.private_key.as_ref(),
                    existing.map(|ssh| &ssh.private_key),
                ),
                fingerprint: ssh.fingerprint.clone(),
                key_type: ssh.key_type.clone(),
            }))
        }
        Some(ItemDetailsInput::ApiCredential(api)) => {
            Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                access_key_id: api.access_key_id.clone(),
                scope: api.scope.clone(),
                expires_at_unix: api.expires_at_unix,
            }))
        }
        None => existing.cloned(),
    }
}

fn custom_fields_from_input(
    input: &[crate::protocol::CustomFieldInput],
    existing: &[CustomField],
) -> Vec<CustomField> {
    input
        .iter()
        .map(|field| {
            let previous = if field.value.is_some() {
                None
            } else if let Some(index) = field.existing_index {
                existing
                    .get(index)
                    .filter(|candidate| candidate.kind == field.kind)
            } else {
                existing.iter().find(|candidate| {
                    candidate.label == field.label && candidate.kind == field.kind
                })
            };
            CustomField {
                label: field.label.clone(),
                kind: field.kind,
                value: input_secret(field.value.as_ref(), previous.map(|field| &field.value)),
            }
        })
        .collect()
}

fn details_view(details: Option<&ItemDetails>, reveal: bool) -> Option<ItemDetailsView> {
    match details {
        Some(ItemDetails::PaymentCard(card)) => {
            Some(ItemDetailsView::PaymentCard(CardDetailsView {
                cardholder_name: card.cardholder_name.clone(),
                brand: card.brand.clone(),
                card_last4: card_last4(&card.card_number),
                has_card_number: !card.card_number.is_empty(),
                card_number: reveal.then(|| SensitiveString::new(card.card_number.as_str())),
                expiry_month: card.expiry_month,
                expiry_year: card.expiry_year,
                has_cvv: card.cvv.as_ref().is_some_and(|value| !value.is_empty()),
                cvv: card
                    .cvv
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
                has_pin: card.pin.as_ref().is_some_and(|value| !value.is_empty()),
                pin: card
                    .pin
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
                billing_zip: card.billing_zip.clone(),
            }))
        }
        Some(ItemDetails::Identity(identity)) => {
            Some(ItemDetailsView::Identity(IdentityDetailsView {
                full_name: identity.full_name.clone(),
                email: identity.email.clone(),
                phone: identity.phone.clone(),
                company: identity.company.clone(),
                address_line1: identity.address_line1.clone(),
                address_line2: identity.address_line2.clone(),
                city: identity.city.clone(),
                state_or_region: identity.state_or_region.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                has_id_number: identity
                    .id_number
                    .as_ref()
                    .is_some_and(|value| !value.is_empty()),
                id_number: identity
                    .id_number
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
            }))
        }
        Some(ItemDetails::SshKey(ssh)) => Some(ItemDetailsView::SshKey(SshKeyDetailsView {
            public_key: ssh.public_key.clone(),
            has_private_key: !ssh.private_key.is_empty(),
            private_key: reveal.then(|| SensitiveString::new(ssh.private_key.as_str())),
            fingerprint: ssh.fingerprint.clone(),
            key_type: ssh.key_type.clone(),
        })),
        Some(ItemDetails::ApiCredential(api)) => {
            Some(ItemDetailsView::ApiCredential(ApiCredentialDetailsView {
                access_key_id: api.access_key_id.clone(),
                scope: api.scope.clone(),
                expires_at_unix: api.expires_at_unix,
            }))
        }
        None => None,
    }
}

fn new_record(
    title: String,
    username: String,
    password: SensitiveString,
    url: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
) -> Result<VaultRecord, VaultError> {
    if title.is_empty()
        || title.chars().count() > 4096
        || username.chars().count() > 4096
        || title
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
        || username
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    {
        return Err(VaultError::Crypto("invalid item title or username"));
    }
    if password.as_str().len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto(
            "entry password exceeds the size boundary",
        ));
    }
    if url.as_ref().is_some_and(|url| {
        url.chars().count() > 64 * 1024
            || url
                .chars()
                .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    }) {
        return Err(VaultError::Crypto("invalid item URL"));
    }
    if notes.as_ref().is_some_and(|notes| {
        notes.chars().count() > 64 * 1024
            || notes.chars().any(|character| {
                coyote_vault_core::envelope::is_bidi_control(character)
                    || (character.is_control() && character != '\n' && character != '\t')
            })
    }) {
        return Err(VaultError::Crypto("invalid item notes"));
    }
    Ok(VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title,
        username,
        password: password.as_str().to_owned(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: HlcTimestamp::default(),
        url,
        notes,
        updated_at_unix: current_unix_seconds()?,
        folder_id,
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        trashed_at_unix: None,
        hlc: HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
        integration_settings: None,
    })
}

fn file_view(file: coyote_vault_core::files::FileSummary) -> FileSummaryView {
    FileSummaryView {
        id: file.id,
        revision: file.revision,
        filename: file.filename.clone(),
        mime_type: file.mime_type.clone(),
        byte_len: file.byte_len,
        notes: file.notes.clone(),
        updated_at_unix: file.updated_at_unix,
        folder_id: file.folder_id,
        parent_id: file.parent_id,
        trashed_at_unix: file.trashed_at_unix,
    }
}

fn current_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

const OUTBOUND_QUIET_DEBOUNCE_MS: u64 = 1_500;
const OUTBOUND_MAX_COALESCE_MS: u64 = 5_000;
const AUTO_COMPACT_IDLE_QUIET_MS: u64 = 30_000;
const AUTO_COMPACT_HARD_CEILING_DELTAS: u32 = 2_048;

fn outbound_debounce_remaining_ms(inner: &ServerInner) -> u64 {
    let now_ms = current_millis();
    let quiet_elapsed = now_ms.saturating_sub(inner.last_local_mutation_ms.load(Ordering::SeqCst));
    if quiet_elapsed >= OUTBOUND_QUIET_DEBOUNCE_MS {
        return 0;
    }
    let first_ms = inner.first_dirty_mutation_ms.load(Ordering::SeqCst);
    if first_ms > 0 {
        let batch_age = now_ms.saturating_sub(first_ms);
        if batch_age >= OUTBOUND_MAX_COALESCE_MS {
            return 0;
        }
        return (OUTBOUND_QUIET_DEBOUNCE_MS - quiet_elapsed)
            .min(OUTBOUND_MAX_COALESCE_MS - batch_age);
    }
    OUTBOUND_QUIET_DEBOUNCE_MS - quiet_elapsed
}

fn random_auto_compact_threshold() -> Result<u32, VaultError> {
    let mut byte = [0u8; 1];
    getrandom::fill(&mut byte).map_err(|_| VaultError::Rng)?;
    let sample = byte.first().copied().unwrap_or(0);
    Ok(512 + u32::from(sample) / 2)
}

fn request_mutates_vault(request: &DaemonRequest) -> bool {
    if let DaemonRequest::Import1PuxFromPath { dry_run, .. }
    | DaemonRequest::ImportKdbxFromPath { dry_run, .. } = request
    {
        return !*dry_run;
    }
    matches!(
        request,
        DaemonRequest::CreateVault { .. }
            | DaemonRequest::RotateRecoveryKit { .. }
            | DaemonRequest::AddItem { .. }
            | DaemonRequest::UpdateItem { .. }
            | DaemonRequest::DeleteItem { .. }
            | DaemonRequest::ClearPasswordHistory { .. }
            | DaemonRequest::TrashItem { .. }
            | DaemonRequest::RestoreItem { .. }
            | DaemonRequest::TrashFile { .. }
            | DaemonRequest::RestoreFile { .. }
            | DaemonRequest::EmptyTrash
            | DaemonRequest::SetItemFavorite { .. }
            | DaemonRequest::AddFileFromPath { .. }
            | DaemonRequest::DeleteFile { .. }
            | DaemonRequest::UpdateFileMetadata { .. }
            | DaemonRequest::ReplaceFileFromPath { .. }
            | DaemonRequest::CreatePersonalFolder { .. }
            | DaemonRequest::RenamePersonalFolder { .. }
            | DaemonRequest::DeletePersonalFolder { .. }
            | DaemonRequest::CreateSharedFolder { .. }
            | DaemonRequest::InviteFolderMemberToPath { .. }
            | DaemonRequest::RevokeFolderMemberToPath { .. }
            | DaemonRequest::AcceptFolderInviteFromPath { .. }
            | DaemonRequest::AddUnlockSlot { .. }
            | DaemonRequest::RotateMasterPassword { .. }
            | DaemonRequest::RevokeSlot { .. }
            | DaemonRequest::EnrollBiometricSlot { .. }
            | DaemonRequest::RevokeBiometricSlot { .. }
            | DaemonRequest::CompactTombstones { .. }
            | DaemonRequest::UpdateIntegrationSettings { .. }
    )
}

enum SharedFolderMutation {
    None,
    Delta {
        folders: BTreeSet<Uuid>,
        known_record_id: Option<Uuid>,
    },
    FullFolders(BTreeSet<Uuid>),
    AllFull,
}

enum SharedPushMode {
    None,
    Delta(BTreeSet<Uuid>),
    FullCheckpoint,
}

fn shared_folder_mutation(
    inner: &Arc<ServerInner>,
    request: &DaemonRequest,
    now: Instant,
) -> Result<SharedFolderMutation, VaultError> {
    if matches!(
        request,
        DaemonRequest::EmptyTrash
            | DaemonRequest::CompactTombstones { .. }
            | DaemonRequest::Import1PuxFromPath { dry_run: false, .. }
            | DaemonRequest::ImportKdbxFromPath { dry_run: false, .. }
    ) {
        return Ok(SharedFolderMutation::AllFull);
    }
    if let DaemonRequest::InviteFolderMemberToPath { folder_id, .. }
    | DaemonRequest::RevokeFolderMemberToPath { folder_id, .. } = request
    {
        let mut folders = BTreeSet::new();
        folders.insert(*folder_id);
        return Ok(SharedFolderMutation::FullFolders(folders));
    }
    let requested = match request {
        DaemonRequest::AddItem { folder_id, .. }
        | DaemonRequest::AddFileFromPath { folder_id, .. }
        | DaemonRequest::UpdateFileMetadata { folder_id, .. } => Some(*folder_id),
        _ => None,
    };
    let mut folders = BTreeSet::new();
    if let Some(folder_id) = requested.flatten() {
        folders.insert(folder_id);
    }
    let item_id = match request {
        DaemonRequest::UpdateItem { id, .. }
        | DaemonRequest::DeleteItem { id }
        | DaemonRequest::ClearPasswordHistory { id }
        | DaemonRequest::TrashItem { id }
        | DaemonRequest::RestoreItem { id }
        | DaemonRequest::SetItemFavorite { id, .. } => Some(*id),
        _ => None,
    };
    if let Some(id) = item_id {
        let previous = lock_session(inner)?.with_vault(now, |vault| {
            Ok(vault.get_item(&id).ok().and_then(|record| record.folder_id))
        })?;
        folders.extend(previous);
        if let DaemonRequest::UpdateItem { folder_id, .. } = request
            && let Some(fid) = *folder_id
        {
            folders.insert(fid);
        }
    }
    let parent_id = match request {
        DaemonRequest::AddFileFromPath { parent_id, .. }
        | DaemonRequest::UpdateFileMetadata { parent_id, .. } => *parent_id,
        _ => None,
    };
    if let Some(parent_id) = parent_id {
        let folder_id = lock_session(inner)?.with_vault(now, |vault| {
            Ok(vault
                .get_item(&parent_id)
                .ok()
                .and_then(|record| record.folder_id))
        })?;
        folders.extend(folder_id);
    }
    let file_id = match request {
        DaemonRequest::TrashFile { file_id }
        | DaemonRequest::RestoreFile { file_id }
        | DaemonRequest::DeleteFile { file_id }
        | DaemonRequest::UpdateFileMetadata { file_id, .. }
        | DaemonRequest::ReplaceFileFromPath { file_id, .. } => Some(*file_id),
        _ => None,
    };
    if let Some(file_id) = file_id {
        let folder_id = lock_session(inner)?.with_vault(now, |vault| {
            Ok(vault
                .get_file_summary(&file_id)
                .ok()
                .and_then(|file| file.folder_id))
        })?;
        folders.extend(folder_id);
    }
    if folders.is_empty() {
        Ok(SharedFolderMutation::None)
    } else {
        Ok(SharedFolderMutation::Delta {
            folders,
            known_record_id: item_id.or(file_id),
        })
    }
}

fn note_local_mutation(
    inner: &Arc<ServerInner>,
    shared: &SharedFolderMutation,
    response: &DaemonResponse,
) {
    inner.vault_generation.fetch_add(1, Ordering::SeqCst);
    let created_record_id = match response {
        DaemonResponse::ItemAdded { id } | DaemonResponse::FileAdded { id } => Some(*id),
        _ => None,
    };
    match shared {
        SharedFolderMutation::None => {}
        SharedFolderMutation::Delta {
            folders,
            known_record_id,
        } => {
            if let Ok(mut dirty) = inner.dirty_shared_folders.lock() {
                dirty.extend(folders.iter().copied());
            }
            if let Some(record_id) = (*known_record_id).or(created_record_id) {
                if let Ok(mut records) = inner.dirty_shared_records.lock() {
                    for fid in folders {
                        records.entry(*fid).or_default().insert(record_id);
                    }
                }
            } else if let Ok(mut full) = inner.full_shared_checkpoint_folders.lock() {
                full.extend(folders.iter().copied());
            }
        }
        SharedFolderMutation::FullFolders(folders) => {
            if let Ok(mut dirty) = inner.dirty_shared_folders.lock() {
                dirty.extend(folders.iter().copied());
            }
            if let Ok(mut full) = inner.full_shared_checkpoint_folders.lock() {
                full.extend(folders.iter().copied());
            }
        }
        SharedFolderMutation::AllFull => {
            if let Ok(folders) = lock_session(inner).and_then(|mut session| {
                session.with_vault_background(Instant::now(), Vault::list_shared_folders)
            }) {
                let all_ids = folders
                    .into_iter()
                    .map(|folder| folder.folder_id)
                    .collect::<Vec<_>>();
                if let Ok(mut dirty) = inner.dirty_shared_folders.lock() {
                    dirty.extend(all_ids.iter().copied());
                }
                if let Ok(mut full) = inner.full_shared_checkpoint_folders.lock() {
                    full.extend(all_ids);
                }
            }
        }
    }
    if let DaemonResponse::FolderCreated { folder_id }
    | DaemonResponse::FolderAccepted { folder_id } = response
    {
        if let Ok(mut dirty) = inner.dirty_shared_folders.lock() {
            dirty.insert(*folder_id);
        }
        if let Ok(mut full) = inner.full_shared_checkpoint_folders.lock() {
            full.insert(*folder_id);
        }
    }
    if !matches!(
        response,
        DaemonResponse::VaultCreated { .. }
            | DaemonResponse::VaultConnected { .. }
            | DaemonResponse::Unlocked { .. }
            | DaemonResponse::RecoveryKitRotated { .. }
    ) && !inner.watcher_paused.load(Ordering::SeqCst)
    {
        let now_ms = current_millis();
        inner.last_local_mutation_ms.store(now_ms, Ordering::SeqCst);
        let _ = inner.first_dirty_mutation_ms.compare_exchange(
            0,
            now_ms,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        inner.outbound_dirty.store(true, Ordering::SeqCst);
    }
}

fn note_sync_report(inner: &ServerInner, report: &SyncReportView) {
    if report.inserted > 0 || report.merged > 0 {
        inner.vault_generation.fetch_add(1, Ordering::SeqCst);
        if !inner.watcher_paused.load(Ordering::SeqCst) {
            inner.outbound_dirty.store(true, Ordering::SeqCst);
        }
    }
}

fn sync_bootstrap_profile(inner: &ServerInner) -> BootstrapKdfProfile {
    if inner.kdf_params.m_cost_kib == coyote_vault_core::crypto::MIN_TEST_M_COST_KIB {
        BootstrapKdfProfile::Testing
    } else {
        BootstrapKdfProfile::Production
    }
}

const MAX_DISTRESS_VERIFY_ATTEMPTS_PER_WINDOW: usize = 5;
const DISTRESS_VERIFY_WINDOW: Duration = Duration::from_secs(60);

fn set_distress_pin(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    pin: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _verified = verify_human_credentials_for_security_op(inner, current, now)?;
    if bool::from(
        pin.as_str()
            .as_bytes()
            .ct_eq(current.master_password.as_str().as_bytes()),
    ) {
        return Err(VaultError::Crypto(
            "distress PIN must differ from the Master Password",
        ));
    }
    let active_profile = lock_session(inner)?.active_profile(now)?;
    let (vault_path, mut paths) = lock_session(inner)?.protected_paths(now)?;
    paths.push(default_profile_key_path(
        &inner.state_dir,
        &active_profile.profile_id,
    ));
    paths.extend(current.keyfile_paths.iter().cloned());
    paths.extend(current.default_keyfile_path.iter().cloned());
    paths.sort();
    paths.dedup();
    let slots = lock_session(inner)?.with_vault(now, |vault| {
        Ok(vault
            .list_slots()?
            .into_iter()
            .map(|slot| slot.slot_id)
            .collect::<Vec<_>>())
    })?;
    let kdf_params = fresh_kdf_params(inner)?;
    distress::set_distress_pin(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        current.master_password.as_str(),
        pin.as_str(),
        kdf_params,
        slots,
        paths,
    )?;
    if let Ok(mut attempts) = inner.distress_verify_attempts.lock() {
        attempts.clear();
    }
    inner.distress_epoch.fetch_add(1, Ordering::SeqCst);
    Ok(DaemonResponse::Ack)
}

fn clear_distress_pin(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (vault_path, _) = lock_session(inner)?.protected_paths(now)?;
    distress::clear_distress_pin(&inner.state_dir, inner.keychain.as_ref(), &vault_path)?;
    if let Ok(mut attempts) = inner.distress_verify_attempts.lock() {
        attempts.clear();
    }
    inner.distress_epoch.fetch_add(1, Ordering::SeqCst);
    Ok(DaemonResponse::Ack)
}

fn verify_distress_pin(
    inner: &Arc<ServerInner>,
    candidate_pin: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (vault_path, _) = lock_session(inner)?.protected_paths(now)?;
    distress::validate_pin(candidate_pin.as_str())?;
    {
        let mut attempts = inner
            .distress_verify_attempts
            .lock()
            .map_err(|_| VaultError::Crypto("distress rate-limiter unavailable"))?;
        while let Some(&front) = attempts.front() {
            if now.saturating_duration_since(front) >= DISTRESS_VERIFY_WINDOW {
                attempts.pop_front();
            } else {
                break;
            }
        }
        if attempts.len() >= MAX_DISTRESS_VERIFY_ATTEMPTS_PER_WINDOW {
            return Err(VaultError::Crypto(
                "too many Distress PIN checks; wait a minute before trying again",
            ));
        }
        attempts.push_back(now);
    }
    let matches = distress::verify_remembered_distress_pin(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        candidate_pin.as_str(),
    )?;
    Ok(DaemonResponse::DistressPinVerified { matches })
}

/// Two-phase `RotateRecoveryKit`:
/// 1. Prepares the new `recovery_seed`, `Setup Capsule`, and full `0x03` checkpoint **without
///    modifying SQLite**.
/// 2. Publishes and quantizes `<data_dir>/<new_channel_id_hex>/` while leaving
///    `<data_dir>/<old_channel_id_hex>/` completely untouched.
/// 3. Commits `SlotsManifest.recovery_seed`, `CloudSyncState`, and `pending_recovery_rotation` in
///    SQLite. Once committed, registry errors never hide the rotated kit, and `<old_channel>/` is
///    retained until acknowledged via `FinalizeRecoveryKitRotation`.
fn rotate_recovery_kit(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let _sync_guard = lock_sync(inner)?;
    let active_profile = lock_session(inner)?.active_profile(now)?;
    let data_dir = validate_data_dir_isolation(
        &active_profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let slot_id = verified.slot.slot_id;
    let prepared_creds = verified.prepared;
    let kdf_profile = sync_bootstrap_profile(inner);

    // Stage 1: Prepare new seed, channel, Setup Capsule, and full checkpoint without touching SQLite.
    let prepared = lock_session(inner)?.with_vault_mut(now, |vault| {
        vault.prepare_recovery_kit_rotation(prepared_creds.factors(Some(slot_id))?, kdf_profile)
    })?;
    let object_bytes = prepared.channel_secrets.object_bytes;
    let transport = BlindSyncPool::new(data_dir)?;

    // Stage 2: Publish and quantize `<data_dir>/<new_channel>/` while `<old_channel>/` stays intact.
    let publish_outcome = (|| -> Result<PoolMaintenance, VaultError> {
        transport.write_object_for_bytes(
            &prepared.new_channel_id_hex,
            &prepared.capsule,
            object_bytes,
        )?;
        for blob in &prepared.checkpoint.blobs {
            transport.write_cas_object_for_bytes(
                &prepared.new_channel_id_hex,
                &blob.frame,
                object_bytes,
                |existing| open_cas_blob(&prepared.channel_secrets, &existing.id, existing).is_ok(),
            )?;
        }
        for frame in &prepared.checkpoint.frames {
            transport.write_object_for_bytes(&prepared.new_channel_id_hex, frame, object_bytes)?;
        }
        let mut new_structured = BTreeSet::new();
        new_structured.insert(prepared.capsule.id);
        new_structured.extend(prepared.checkpoint.token.object_ids.iter().copied());
        new_structured.extend(prepared.checkpoint.blobs.iter().map(|b| b.frame.id));
        transport.ensure_pool_quantized(
            &prepared.new_channel_id_hex,
            &new_structured,
            &BTreeSet::new(),
            object_bytes,
        )
    })();
    let maintenance = match publish_outcome {
        Ok(maintenance) => maintenance,
        Err(error) => {
            if prepared.new_channel_id_hex != prepared.old_channel_id_hex {
                let _ = transport.purge_channel(&prepared.new_channel_id_hex);
            }
            return Err(error);
        }
    };

    // Stage 3: Atomically commit local SQLite state (including `pending_recovery_rotation` and
    // published chaff IDs).
    let new_channel_id_hex = prepared.new_channel_id_hex.clone();
    let old_channel_id_hex = prepared.old_channel_id_hex.clone();
    let rotated_at_unix = current_unix_seconds()?;
    let recovery_qr = match lock_session(inner)?.with_vault_mut(now, |vault| {
        vault.commit_recovery_kit_rotation(prepared, &maintenance.created)
    }) {
        Ok(qr) => qr,
        Err(error) => {
            if new_channel_id_hex != old_channel_id_hex {
                let _ = transport.purge_channel(&new_channel_id_hex);
            }
            return Err(error);
        }
    };

    // Once `commit_recovery_kit_rotation` has committed in SQLite, NEVER fail the rotation
    // response: best-effort persist `profiles.json` channel metadata so the caller always receives
    // the new CYQ1 Recovery Kit.
    lock_session(inner)?.update_active_profile_channel(new_channel_id_hex.clone());
    let mut updated_profile = VaultProfileEntry {
        blind_channel_id: new_channel_id_hex.clone(),
        ..active_profile.clone()
    };
    match VaultProfileRegistry::load(&inner.state_dir) {
        Ok(mut registry) => {
            registry.update_channel(&active_profile.profile_id, new_channel_id_hex);
            if let Err(error) = registry.save(&inner.state_dir) {
                if let Ok(mut slot) = inner.last_sync_error.lock() {
                    *slot = Some(format!(
                        "Recovery Kit rotated; profile registry metadata will self-heal automatically ({error})."
                    ));
                }
            } else if let Some(saved) = registry.get(&active_profile.profile_id) {
                updated_profile = saved.clone();
            }
        }
        Err(error) => {
            if let Ok(mut slot) = inner.last_sync_error.lock() {
                *slot = Some(format!(
                    "Recovery Kit rotated; profile registry metadata will self-heal automatically ({error})."
                ));
            }
        }
    }
    inner
        .last_synced_unix
        .store(rotated_at_unix, Ordering::SeqCst);
    Ok(DaemonResponse::RecoveryKitRotated {
        profile: profile_to_view(&updated_profile, Some(updated_profile.profile_id)),
        qr: recovery_qr_view(&recovery_qr),
    })
}

/// Retrieves a committed-but-unacknowledged rotated `CYQ1` Recovery Kit after an interrupted
/// IPC response or daemon crash.
fn retrieve_pending_recovery_kit(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let active_profile = lock_session(inner)?.active_profile(now)?;
    let (actual_channel, bundle) = lock_session(inner)?.with_vault(now, |vault| {
        let Some((_pending, bundle)) = vault.pending_recovery_rotation()? else {
            return Err(VaultError::Crypto(
                "no pending Recovery Kit rotation awaits confirmation",
            ));
        };
        let channel = vault.sync_channel_id_hex()?;
        Ok((channel, bundle))
    })?;
    self_heal_profile_channel(inner, active_profile.profile_id, &actual_channel);
    Ok(DaemonResponse::RecoveryQrGenerated {
        qr: recovery_qr_view(&bundle),
    })
}

/// Finalizes a two-phase `RotateRecoveryKit` once the user/client confirms receipt of the new
/// `CYQ1` Recovery Kit, purging `<data_dir>/<previous_channel_id>/` idempotently.
fn finalize_recovery_kit_rotation(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _sync_guard = lock_sync(inner)?;
    let active_profile = lock_session(inner)?.active_profile(now)?;
    let actual_channel = lock_session(inner)?.with_vault(now, Vault::sync_channel_id_hex)?;
    self_heal_profile_channel(inner, active_profile.profile_id, &actual_channel);
    let pending = lock_session(inner)?
        .with_vault_mut(now, |vault| vault.acknowledge_pending_recovery_rotation())?;
    let Some(pending) = pending else {
        return Ok(DaemonResponse::Ack);
    };
    if pending.previous_channel_id != pending.new_channel_id {
        let data_dir = validate_data_dir_isolation(
            &active_profile.data_dir,
            &inner.state_dir,
            &inner.runtime_dir,
            false,
        )?;
        let transport = BlindSyncPool::new(data_dir)?;
        if let Err(error) = transport.purge_channel(&pending.previous_channel_id) {
            if let Ok(mut slot) = inner.last_sync_error.lock() {
                *slot = Some(SYNC_WARNING_PURGE_PENDING.to_owned());
            }
            return Err(error);
        }
    }
    lock_session(inner)?.with_vault_mut(now, |vault| {
        vault.clear_pending_recovery_rotation(Some(&pending.previous_channel_id))
    })?;
    if let Ok(mut slot) = inner.last_sync_error.lock()
        && slot.as_deref() == Some(SYNC_WARNING_PURGE_PENDING)
    {
        *slot = None;
    }
    Ok(DaemonResponse::Ack)
}

struct ConnectVaultOptions<'a> {
    display_name: Option<&'a str>,
    data_dir: &'a Path,
    recovery_qr_code: &'a SensitiveString,
    master_password: &'a SensitiveString,
    remember_in_keychain: bool,
    keyfile_path: Option<&'a PathBuf>,
    enroll_biometric_requested: bool,
}

fn overwrite_private_key_file(destination: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = destination.parent() {
        create_private_directory(parent)?;
    }
    if destination
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(VaultError::InvalidKeyfile(
            "invalid device key target".into(),
        ));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| VaultError::InvalidKeyfile("invalid device key parent".into()))?;
    let temporary = parent.join(format!(".key-{}.tmp", Uuid::new_v4()));
    let result = (|| {
        write_new_private_file(&temporary, bytes)?;
        crate::atomic_fs::replace_file(&temporary, destination)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = zero_wipe_and_remove_file(&temporary);
    }
    result
}

/// Unified new-device pairing and local disaster recovery (`ConnectVaultDataFolder`):
/// 1. Validates `CYQ1` CRC-32 pre-KDF and resolves `<selected_dir>` or `<selected_dir>/<blind_channel_id>`.
/// 2. Authenticates the Setup Capsule (`0x01`) under `CYQ1` + current Master Password.
/// 3. Creates a fresh private SQLite cache in `state_dir/vaults/` with a brand-new local `DEK`
///    and a brand-new 512-bit `.key` Device Key (never touching `data_dir` on failure).
/// 4. Merges all personal checkpoints/deltas, CAS attachment slices, and shared-folder pools.
fn connect_vault_data_folder(
    inner: &Arc<ServerInner>,
    options: ConnectVaultOptions<'_>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(options.master_password)?;
    if options.remember_in_keychain && !inner.keychain.is_available() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain is unavailable".into(),
        ));
    }
    if options.remember_in_keychain && options.keyfile_path.is_some() {
        return Err(VaultError::InvalidKeyfile(
            "keychain connection cannot also write a disk keyfile".into(),
        ));
    }
    let recovery_seed = open_recovery_qr(options.recovery_qr_code.as_str())?;
    let sync_root_key = derive_sync_root_key(recovery_seed.expose())?;
    let (canonical_data_dir, object_bytes, channel_hex) = resolve_connect_data_dir(
        options.data_dir,
        &sync_root_key,
        &inner.state_dir,
        &inner.runtime_dir,
    )?;

    // Flush any currently unlocked profile (including re-connecting the same profile_id) to its
    // Vault Data Folder BEFORE reading frames so unsynced local mutations are exported first.
    flush_profile_before_switch(inner, None, now)?;

    let mut registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let existing_profile = registry
        .find_by_data_dir_and_channel(&canonical_data_dir, &channel_hex)
        .cloned();
    let profile_id = existing_profile
        .as_ref()
        .map_or_else(random_uuid, |entry| Ok(entry.profile_id))?;
    let display_name = match options
        .display_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(explicit) => validate_profile_display_name(explicit)?,
        None => existing_profile
            .as_ref()
            .map(|entry| entry.display_name.clone())
            .unwrap_or_else(|| derive_default_display_name(&canonical_data_dir)),
    };

    create_private_directory(&vaults_directory(&inner.state_dir))?;
    let cache_id = if existing_profile.is_none()
        && !default_profile_cache_path(&inner.state_dir, &profile_id).exists()
    {
        profile_id
    } else {
        random_uuid()?
    };
    let target_cache_path =
        resolve_with_existing_ancestor(&default_profile_cache_path(&inner.state_dir, &cache_id))?;

    let explicit_disk_key_path = if options.remember_in_keychain {
        None
    } else if let Some(requested) = options.keyfile_path {
        let resolved = validate_isolated_key_destination(
            inner,
            requested,
            &canonical_data_dir,
            &registry,
            &target_cache_path,
        )?;
        validate_parent_directory(&resolved)?;
        if resolved.symlink_metadata().is_ok() {
            return Err(VaultError::InvalidKeyfile(
                "connection requires a new, unused .key file path".into(),
            ));
        }
        Some(resolved)
    } else {
        None
    };
    let effective_disk_key_path = if options.remember_in_keychain {
        None
    } else if let Some(explicit) = explicit_disk_key_path.clone() {
        Some(explicit)
    } else {
        create_private_directory(&keys_directory(&inner.state_dir))?;
        Some(resolve_with_existing_ancestor(&default_profile_key_path(
            &inner.state_dir,
            &profile_id,
        ))?)
    };

    let transport = BlindSyncPool::new(canonical_data_dir.clone())?;
    let capsule = transport.read_capsule_for_bytes(&sync_root_key, object_bytes)?;
    let kdf_profile = sync_bootstrap_profile(inner);
    let params = fresh_kdf_params(inner)?;
    let generated_material = generate_keyfile_bytes()?;
    let generated_factor = derive_keyfile_slices_factor(&[generated_material.as_bytes()])?;

    let mut vault = Vault::create_from_bootstrap_capsule_with_profile(
        &target_cache_path,
        options.master_password.as_str().as_bytes(),
        &recovery_seed,
        &capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: params,
            keyfile_factor: &generated_factor,
            profile: kdf_profile,
        },
    )?;

    let ingest_outcome = (|| -> Result<(usize, usize), VaultError> {
        let state = vault.sync_state()?;
        let (frames, newly_ignored) = transport.personal_frames(
            &state.channel,
            &state.applied_op_ids,
            &state.ignored_object_ids,
        )?;
        vault.record_sync_ignored_object_ids(&newly_ignored)?;
        let empty_blobs = BTreeMap::new();
        match vault.merge_sync_frames(&frames, &empty_blobs) {
            Ok(_) | Err(VaultError::UpdateRequired { .. }) => {}
            Err(error) => return Err(error),
        }
        let pending = vault.sync_pending_blob_ids()?;
        if !pending.is_empty() {
            let blobs = transport.read_blobs(&channel_hex, &pending)?;
            vault.retry_pending_files(&blobs)?;
        }
        for folder in vault.list_shared_folders()? {
            let Ok(folder_bytes) = vault.shared_folder_object_bytes(&folder.folder_id) else {
                continue;
            };
            let shared_channel = vault
                .shared_folder_sync_channel_id(&folder.folder_id)?
                .to_hex();
            let discovery = vault.shared_folder_discovery_key(&folder.folder_id)?;
            let ignored = vault.sync_ignored_shared_object_ids(&shared_channel)?;
            let (shared_frames, newly_ignored) = transport.shared_frames_filtered(
                &shared_channel,
                &discovery,
                &folder.folder_id,
                folder_bytes,
                &ignored,
            )?;
            if !newly_ignored.is_empty() {
                vault.record_sync_ignored_shared_object_ids(&shared_channel, &newly_ignored)?;
            }
            let mut remaining_shared = shared_frames;
            while !remaining_shared.is_empty() {
                let prev_len = remaining_shared.len();
                let Ok(batch) = coyote_vault_core::sync::open_shared_folder_objects_isolated(
                    &discovery,
                    &folder.folder_id,
                    folder_bytes,
                    &remaining_shared,
                ) else {
                    break;
                };
                let mut objects = batch.objects;
                objects.sort_by_key(|obj| {
                    (obj.bundle.recipient_grants.is_empty(), obj.bundle.key_epoch)
                });
                for object in objects {
                    match vault.merge_shared_folder_bundle(&object.bundle) {
                        Ok(_)
                        | Err(VaultError::AuthenticationFailed)
                        | Err(VaultError::UpdateRequired { .. }) => {}
                        Err(error) if is_invalid_peer_bundle_error(&error) => {}
                        Err(error) => return Err(error),
                    }
                }
                if batch.budget_deferred_object_ids.is_empty() {
                    break;
                }
                let deferred = batch
                    .budget_deferred_object_ids
                    .into_iter()
                    .collect::<BTreeSet<_>>();
                remaining_shared.retain(|frame| deferred.contains(&frame.id));
                if remaining_shared.len() >= prev_len {
                    break;
                }
            }
        }
        let imported_items = vault.item_count()?;
        let imported_files = vault.file_count()?;
        Ok((imported_items, imported_files))
    })();

    let (imported_items, imported_files) = match ingest_outcome {
        Ok(counts) => counts,
        Err(error) => {
            drop(vault);
            cleanup_vault_cache_and_sidecars(&target_cache_path);
            return Err(error);
        }
    };

    let slot_id = vault.unlocked_via_slot_id();
    let mut enrolled_in_keychain = false;
    let enrollment_result = (|| -> Result<(), VaultError> {
        if options.remember_in_keychain {
            inner
                .keychain
                .store_slot_key(&slot_id, generated_material.as_str())?;
            enrolled_in_keychain = true;
        } else if let Some(explicit) = &explicit_disk_key_path {
            write_new_private_file(explicit, generated_material.as_bytes())?;
        } else if let Some(default_key) = &effective_disk_key_path {
            overwrite_private_key_file(default_key, generated_material.as_bytes())?;
        }
        Ok(())
    })();
    if let Err(error) = enrollment_result {
        if enrolled_in_keychain {
            let _ = inner.keychain.delete_slot_key(&slot_id);
        }
        if let Some(explicit) = &explicit_disk_key_path {
            let _ = zero_wipe_and_remove_file(explicit);
        }
        drop(vault);
        cleanup_vault_cache_and_sidecars(&target_cache_path);
        return Err(error);
    }

    flush_profile_before_switch(inner, None, now)?;
    if lock_session(inner)?.status(now)?.state != SessionState::ColdLocked {
        lock_session(inner)?.lock(true, now);
    }

    let now_unix = current_unix_seconds()?;
    let due_at = vault.record_master_password_verified(now_unix)?;
    let entry = VaultProfileEntry {
        profile_id,
        display_name,
        data_dir: canonical_data_dir,
        blind_channel_id: channel_hex,
        cache_vault_path: target_cache_path.clone(),
        last_opened_unix: now_unix,
        master_password_due_at_unix: Some(due_at),
        force_master_password_unlock: false,
    };
    registry.upsert(entry.clone());
    registry.save(&inner.state_dir)?;

    if let Some(previous) = existing_profile
        && !paths_equal(&previous.cache_vault_path, &target_cache_path)
    {
        distress::cleanup_superseded_cache_artifacts(
            &inner.state_dir,
            inner.keychain.as_ref(),
            inner.biometric.as_ref(),
            &previous.cache_vault_path,
            Some(slot_id),
        );
        cleanup_vault_cache_and_sidecars(&previous.cache_vault_path);
    }

    let active_paths = effective_disk_key_path.iter().cloned().collect::<Vec<_>>();
    let password = SecretString::from(options.master_password.as_str().to_owned());
    lock_session(inner)?.adopt_vault(
        vault,
        entry.clone(),
        password,
        Some(generated_factor),
        active_paths,
        None,
        None,
        now,
    )?;
    inner.watcher_paused.store(false, Ordering::SeqCst);
    inner.outbound_dirty.store(false, Ordering::SeqCst);
    inner.last_synced_unix.store(now_unix, Ordering::SeqCst);

    // Biometric Cancellation Resilience (Section 6.4): keep the connected vault unlocked if
    // biometric enrollment is skipped or canceled.
    let mut biometric_enrolled = false;
    if options.enroll_biometric_requested {
        let current = FactorCredentials {
            master_password: SensitiveString::new(options.master_password.as_str()),
            keyfile_paths: effective_disk_key_path.iter().cloned().collect(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        };
        biometric_enrolled = enroll_biometric(
            inner,
            "This device",
            &current,
            None,
            false,
            None,
            &None,
            now,
        )
        .is_ok();
    }
    Ok(DaemonResponse::VaultConnected {
        profile: profile_to_view(&entry, Some(profile_id)),
        slot_id,
        imported_items,
        imported_files,
        used_keychain: options.remember_in_keychain,
        keyfile_path: effective_disk_key_path,
        biometric_enrolled,
    })
}

fn sync_shared_pool(
    inner: &Arc<ServerInner>,
    sync_dir: &Path,
    folder_id: Uuid,
    background: bool,
    mut observed: Option<&mut ObservedPeers>,
    push_mode: SharedPushMode,
) -> Result<SyncReportView, VaultError> {
    let now = Instant::now();
    let transport = BlindSyncPool::new(sync_dir.to_path_buf())?;
    let (channel, discovery, object_bytes, ignored_shared) =
        sync_read(inner, now, background, |vault| {
            let object_bytes = vault.shared_folder_object_bytes(&folder_id)?;
            let channel = vault.shared_folder_sync_channel_id(&folder_id)?.to_hex();
            let ignored = vault.sync_ignored_shared_object_ids(&channel)?;
            Ok((
                channel,
                vault.shared_folder_discovery_key(&folder_id)?,
                object_bytes,
                ignored,
            ))
        })?;
    let (incoming, newly_ignored) = if let Some(observed) = observed.as_deref_mut() {
        let scan = transport.stable_shared_frames(
            &channel,
            &discovery,
            &folder_id,
            object_bytes,
            &ignored_shared,
            observed,
        )?;
        if scan.transient_failures > 0 {
            record_sync_warning(inner, SYNC_WARNING_TRANSIENT);
        }
        if scan.skipped_invalid > 0 {
            record_sync_warning(inner, SYNC_WARNING_INVALID);
        }
        (scan.frames, scan.newly_ignored)
    } else {
        let (frames, newly_ignored) = transport.shared_frames_filtered(
            &channel,
            &discovery,
            &folder_id,
            object_bytes,
            &ignored_shared,
        )?;
        (
            frames
                .into_iter()
                .map(|frame| (frame, PathBuf::new()))
                .collect(),
            newly_ignored,
        )
    };
    if !newly_ignored.is_empty() {
        sync_write(inner, now, background, |vault| {
            vault.record_sync_ignored_shared_object_ids(&channel, &newly_ignored)
        })?;
    }
    let mut effective_ignored = ignored_shared;
    effective_ignored.extend(newly_ignored.iter().copied());
    let paths = incoming
        .iter()
        .map(|(frame, path)| (frame.id, path.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut remaining_frames = incoming
        .into_iter()
        .map(|(frame, _)| frame)
        .collect::<Vec<_>>();
    let mut total = SyncReportView::default();
    let mut local_epoch = sync_read(inner, now, background, |vault| {
        vault
            .shared_folder_record(&folder_id)?
            .shared_folder
            .as_ref()
            .map(|metadata| metadata.key_epoch)
            .ok_or(VaultError::AuthenticationFailed)
    })?;
    let mut merged_groups = Vec::new();
    while !remaining_frames.is_empty() {
        let prev_len = remaining_frames.len();
        let batch = coyote_vault_core::sync::open_shared_folder_objects_isolated(
            &discovery,
            &folder_id,
            object_bytes,
            &remaining_frames,
        )?;
        if !batch.rejected_object_ids.is_empty() {
            total.skipped_invalid = total
                .skipped_invalid
                .saturating_add(batch.rejected_object_ids.len());
            record_sync_warning(inner, SYNC_WARNING_INVALID);
            if let Some(observed) = observed.as_deref_mut() {
                for id in &batch.rejected_object_ids {
                    if let Some(path) = paths.get(id)
                        && !path.as_os_str().is_empty()
                    {
                        transport.mark_object_invalid(observed, Some(folder_id), path);
                    }
                }
            }
        }
        let budget_deferred = batch
            .budget_deferred_object_ids
            .into_iter()
            .collect::<BTreeSet<_>>();
        let mut objects = batch.objects;
        objects.sort_by_key(|object| {
            (
                object.bundle.recipient_grants.is_empty(),
                object.bundle.key_epoch,
            )
        });
        for object in objects {
            if object.bundle.key_epoch < local_epoch {
                if let Some(observed) = observed.as_deref_mut() {
                    for id in &object.object_ids {
                        if let Some(path) = paths.get(id)
                            && !path.as_os_str().is_empty()
                        {
                            transport.mark_object_observed(observed, Some(folder_id), path);
                        }
                    }
                }
                continue;
            }
            let result = sync_write(inner, now, background, |vault| {
                Ok(vault.merge_shared_folder_bundle(&object.bundle))
            })?;
            match result {
                Ok(report) => {
                    local_epoch = local_epoch.max(object.bundle.key_epoch);
                    accumulate_sync_report(&mut total, report);
                    for id in &object.object_ids {
                        if let Some(path) = paths.get(id)
                            && !path.as_os_str().is_empty()
                            && let Some(observed) = observed.as_deref_mut()
                        {
                            transport.mark_object_observed(observed, Some(folder_id), path);
                        }
                    }
                    if object.object_ids.iter().any(|id| {
                        paths
                            .get(id)
                            .is_some_and(|path| !path.as_os_str().is_empty())
                    }) {
                        merged_groups.push((
                            object.object_ids,
                            object.bundle.recipient_grants.is_empty(),
                            object.bundle.key_epoch,
                        ));
                    }
                }
                Err(VaultError::AuthenticationFailed) => {
                    if let Some(observed) = observed.as_deref_mut() {
                        for id in &object.object_ids {
                            if let Some(path) = paths.get(id)
                                && !path.as_os_str().is_empty()
                            {
                                transport.mark_object_observed(observed, Some(folder_id), path);
                            }
                        }
                    }
                }
                Err(error) if is_invalid_peer_bundle_error(&error) => {
                    total.skipped_invalid = total.skipped_invalid.saturating_add(1);
                    record_sync_warning(inner, SYNC_WARNING_INVALID);
                    if let Some(observed) = observed.as_deref_mut() {
                        for id in &object.object_ids {
                            if let Some(path) = paths.get(id)
                                && !path.as_os_str().is_empty()
                            {
                                transport.mark_object_invalid(observed, Some(folder_id), path);
                            }
                        }
                    }
                }
                Err(error) => return Err(error),
            }
        }
        if budget_deferred.is_empty() {
            break;
        }
        remaining_frames.retain(|frame| budget_deferred.contains(&frame.id));
        if remaining_frames.len() >= prev_len {
            break;
        }
    }
    if total.inserted > 0 || total.merged > 0 {
        inner.vault_generation.fetch_add(1, Ordering::SeqCst);
        if matches!(push_mode, SharedPushMode::None) {
            if let Ok(mut dirty) = inner.dirty_shared_folders.lock() {
                dirty.insert(folder_id);
            }
            if let Ok(mut full) = inner.full_shared_checkpoint_folders.lock() {
                full.insert(folder_id);
            }
        }
    }
    if !matches!(push_mode, SharedPushMode::None) {
        let mut can_send_delta = false;
        if let SharedPushMode::Delta(record_ids) = &push_mode
            && !record_ids.is_empty()
        {
            let (has_cp, cp_ignored) = transport.has_shared_checkpoint(
                &channel,
                &discovery,
                &folder_id,
                object_bytes,
                &effective_ignored,
            )?;
            if !cp_ignored.is_empty() {
                sync_write(inner, now, background, |vault| {
                    vault.record_sync_ignored_shared_object_ids(&channel, &cp_ignored)
                })?;
                effective_ignored.extend(cp_ignored);
            }
            can_send_delta = has_cp;
        }
        let (bundle, is_checkpoint) = match &push_mode {
            SharedPushMode::Delta(record_ids) if can_send_delta => {
                let delta_bundle = sync_read(inner, now, background, |vault| {
                    vault.export_shared_folder_delta(&folder_id, record_ids)
                })?;
                (delta_bundle, false)
            }
            _ => {
                let full_bundle = sync_read(inner, now, background, |vault| {
                    vault.export_shared_folder_bundle(&folder_id)
                })?;
                (full_bundle, true)
            }
        };
        let group_id = coyote_vault_core::sync::random_object_id()?;
        let frames = coyote_vault_core::sync::seal_shared_folder_objects(
            &discovery,
            &group_id,
            &bundle,
            is_checkpoint,
        )?;
        for frame in &frames {
            transport.write_object_for_bytes(&channel, frame, object_bytes)?;
        }
        if is_checkpoint {
            for (ids, was_grantless, merged_epoch) in merged_groups {
                if !bundle.recipient_grants.is_empty()
                    || (was_grantless && merged_epoch <= bundle.key_epoch)
                {
                    let _ = transport.delete_objects(&channel, &ids)?;
                }
            }
        }
        let (remaining_frames, post_push_ignored) = transport.shared_frames_filtered(
            &channel,
            &discovery,
            &folder_id,
            object_bytes,
            &effective_ignored,
        )?;
        if !post_push_ignored.is_empty() {
            sync_write(inner, now, background, |vault| {
                vault.record_sync_ignored_shared_object_ids(&channel, &post_push_ignored)
            })?;
        }
        let remaining_shared = remaining_frames
            .into_iter()
            .map(|frame| frame.id)
            .collect::<BTreeSet<_>>();
        let local_chaff = sync_read(inner, now, background, |vault| {
            vault.sync_local_chaff_ids(&channel)
        })?;
        let maintenance = transport.ensure_pool_quantized_with_hook(
            &channel,
            &remaining_shared,
            &local_chaff,
            object_bytes,
            |planned| {
                sync_write(inner, now, background, |vault| {
                    vault.record_sync_pool_maintenance(&channel, planned, &[])
                })
            },
        )?;
        if !maintenance.created.is_empty() || !maintenance.removed.is_empty() {
            sync_write(inner, now, background, |vault| {
                vault.record_sync_pool_maintenance(
                    &channel,
                    &maintenance.created,
                    &maintenance.removed,
                )
            })?;
        }
        if let Some(observed) = observed {
            for frame in frames {
                let path = transport.channel_path(&channel)?.join(format!(
                    "{}.bin",
                    coyote_vault_core::sync::hex_lower(&frame.id)
                ));
                if let Ok(metadata) = fs::symlink_metadata(&path) {
                    observed.insert(
                        (Some(folder_id), path),
                        ObservedPeerState {
                            len: metadata.len(),
                            modified: metadata.modified().ok(),
                            settled: true,
                            rejected_invalid: false,
                        },
                    );
                }
            }
        }
    }
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    Ok(total)
}

/// Flushes a staged Setup Capsule (`RotateMasterPassword`) write-first to `<data_dir>/<channel>/`:
/// writes the new random `.bin` capsule + `2` fresh decoys, unlinks the superseded capsule `.bin`
/// + `2` old decoys, enforces `Quantum: 8` (`>= 3` decoys), and commits in SQLite.
fn flush_sync_capsule(
    inner: &Arc<ServerInner>,
    now: Instant,
    background: bool,
) -> Result<bool, VaultError> {
    let profile = if background {
        match lock_session(inner)?.active_profile(now) {
            Ok(profile) => profile,
            Err(_) => return Ok(false),
        }
    } else {
        lock_session(inner)?.active_profile(now)?
    };
    let pending = sync_read(inner, now, background, Vault::pending_sync_capsule)?;
    let Some(capsule) = pending else {
        return Ok(false);
    };
    let data_dir = validate_data_dir_isolation(
        &profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let (channel_hex, object_bytes, old_capsule_id, structured, local_chaff) =
        sync_read(inner, now, background, |vault| {
            let state = vault.sync_state()?;
            let channel_hex = state.channel.blind_channel_id_hex()?;
            let local_chaff = state
                .local_chaff_ids
                .get(&channel_hex)
                .cloned()
                .unwrap_or_default();
            Ok((
                channel_hex,
                state.channel.object_bytes,
                state.capsule_object_id,
                vault.sync_structured_object_ids()?,
                local_chaff,
            ))
        })?;
    let previous = capsule.previous_object_id.or(Some(old_capsule_id));
    let transport = BlindSyncPool::new(data_dir)?;
    let maintenance = transport
        .rotate_capsule_write_first_with_commit_hook(
            &channel_hex,
            previous,
            &capsule,
            &structured,
            &local_chaff,
            object_bytes,
            |planned| {
                sync_write(inner, now, background, |vault| {
                    vault.record_sync_pool_maintenance(&channel_hex, planned, &[])
                })
            },
            || {
                sync_write(inner, now, background, |vault| {
                    vault.commit_rotated_sync_capsule(&capsule, previous)
                })
            },
        )
        .map_err(|error| sync_io_stage(error, "rotate sync capsule"))?;
    sync_write(inner, now, background, |vault| {
        vault.record_sync_pool_maintenance(&channel_hex, &[], &maintenance.removed)
    })?;
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    Ok(true)
}

fn accumulate_binary_report(total: &mut CloudSyncMergeReport, report: CloudSyncMergeReport) {
    total.inserted = total.inserted.saturating_add(report.inserted);
    total.merged = total.merged.saturating_add(report.merged);
    total.unchanged = total.unchanged.saturating_add(report.unchanged);
    total.imported_files = total.imported_files.saturating_add(report.imported_files);
    total.pending_files = total.pending_files.saturating_add(report.pending_files);
    total.applied_frames = total.applied_frames.saturating_add(report.applied_frames);
}

fn binary_report_view(report: &CloudSyncMergeReport) -> SyncReportView {
    SyncReportView {
        inserted: report.inserted,
        merged: report.merged,
        unchanged: report.unchanged,
        skipped_invalid: 0,
    }
}

fn sync_pool(
    inner: &Arc<ServerInner>,
    sync_dir: &Path,
    background: bool,
    mut observed: Option<&mut ObservedPeers>,
) -> Result<SyncReportView, VaultError> {
    let now = Instant::now();
    flush_sync_capsule(inner, now, background)?;
    let transport = BlindSyncPool::new(sync_dir.to_path_buf())?;
    let generation_at_start = inner.vault_generation.load(Ordering::SeqCst);
    let (channel_id, applied, ignored, channel) = sync_read(inner, now, background, |vault| {
        let state = vault.sync_state()?;
        Ok((
            state.channel.blind_channel_id_hex()?,
            state.applied_op_ids.clone(),
            state.ignored_object_ids.clone(),
            state.channel.clone(),
        ))
    })?;
    let pending = sync_read(inner, now, background, Vault::sync_pending_blob_ids)?;
    let blob_frames = transport.read_blobs(&channel_id, &pending)?;
    let mut skipped_invalid = 0usize;
    let (incoming, newly_ignored) = if let Some(observed) = observed.as_deref_mut() {
        let scan = transport
            .stable_personal_frames(&channel, &applied, &ignored, observed)
            .map_err(|error| sync_io_stage(error, "scan stable personal objects"))?;
        skipped_invalid = scan.skipped_invalid;
        if scan.skipped_invalid > 0 {
            record_sync_warning(inner, SYNC_WARNING_INVALID);
        }
        if scan.transient_failures > 0 {
            record_sync_warning(inner, SYNC_WARNING_TRANSIENT);
        }
        (scan.frames, scan.newly_ignored)
    } else {
        let (frames, newly_ignored) = transport
            .personal_frames(&channel, &applied, &ignored)
            .map_err(|error| sync_io_stage(error, "scan personal objects"))?;
        (
            frames
                .into_iter()
                .map(|frame| (frame, PathBuf::new()))
                .collect(),
            newly_ignored,
        )
    };
    if !newly_ignored.is_empty() {
        sync_write(inner, now, background, |vault| {
            vault.record_sync_ignored_object_ids(&newly_ignored)
        })?;
    }
    let incoming_paths = incoming
        .iter()
        .map(|(frame, path)| (frame.id, path.clone()))
        .collect::<BTreeMap<_, _>>();
    let valid = incoming
        .into_iter()
        .map(|(frame, _)| frame)
        .collect::<Vec<_>>();
    let in_flight_peer_shard_ids = valid.iter().map(|frame| frame.id).collect::<Vec<_>>();
    let isolated = sync_write(inner, now, background, |vault| {
        vault.merge_sync_frames_isolated(&valid, &blob_frames)
    })?;
    if !isolated.rejected_object_ids.is_empty() {
        skipped_invalid = skipped_invalid.saturating_add(isolated.rejected_object_ids.len());
        record_sync_warning(inner, SYNC_WARNING_INVALID);
        if let Some(observed) = observed {
            for id in &isolated.rejected_object_ids {
                if let Some(path) = incoming_paths.get(id)
                    && !path.as_os_str().is_empty()
                {
                    transport.mark_object_invalid(observed, None, path);
                }
            }
        }
    }
    let mut total = isolated.report;
    let pending = sync_read(inner, now, background, Vault::sync_pending_blob_ids)?;
    let blob_frames = transport.read_blobs(&channel_id, &pending)?;
    let has_empty_pending = sync_read(inner, now, background, |vault| {
        Ok(vault
            .sync_state()?
            .pending_file_manifests
            .values()
            .any(|manifest| manifest.total_size == 0))
    })?;
    if !blob_frames.is_empty() || has_empty_pending {
        let retried = sync_write(inner, now, background, |vault| {
            vault.retry_pending_files(&blob_frames)
        })?;
        accumulate_binary_report(&mut total, retried);
    }
    if total.inserted > 0 || total.merged > 0 {
        inner.vault_generation.fetch_add(1, Ordering::SeqCst);
    }
    if !background || inner.outbound_dirty.load(Ordering::SeqCst) {
        let mut batches = 0usize;
        while batches < 256 && !inner.shutdown.load(Ordering::SeqCst) {
            let Some(export) = sync_write(inner, now, background, Vault::export_sync_delta)? else {
                break;
            };
            batches = batches.saturating_add(1);
            for blob in &export.blobs {
                transport.write_cas_object_for_bytes(
                    &channel_id,
                    &blob.frame,
                    channel.object_bytes,
                    |existing| open_cas_blob(&channel, &existing.id, existing).is_ok(),
                )?;
            }
            for frame in &export.frames {
                transport.write_object_for_bytes(&channel_id, frame, channel.object_bytes)?;
            }
            sync_write(inner, now, background, |vault| {
                vault.commit_sync_delta(&export.token)
            })?;
        }
    }
    let (mut structured, local_chaff) = sync_read(inner, now, background, |vault| {
        Ok((
            vault.sync_structured_object_ids()?,
            vault.sync_local_chaff_ids(&channel_id)?,
        ))
    })?;
    structured.extend(in_flight_peer_shard_ids);
    let maintenance = transport
        .ensure_pool_quantized_with_hook(
            &channel_id,
            &structured,
            &local_chaff,
            channel.object_bytes,
            |planned| {
                sync_write(inner, now, background, |vault| {
                    vault.record_sync_pool_maintenance(&channel_id, planned, &[])
                })
            },
        )
        .map_err(|error| sync_io_stage(error, "quantize personal sync pool"))?;
    if !maintenance.created.is_empty() || !maintenance.removed.is_empty() {
        sync_write(inner, now, background, |vault| {
            vault.record_sync_pool_maintenance(
                &channel_id,
                &maintenance.created,
                &maintenance.removed,
            )
        })?;
    }
    if background {
        if inner.vault_generation.load(Ordering::SeqCst) == generation_at_start {
            inner.outbound_dirty.store(false, Ordering::SeqCst);
            inner.first_dirty_mutation_ms.store(0, Ordering::SeqCst);
        } else {
            inner.first_dirty_mutation_ms.store(
                inner.last_local_mutation_ms.load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
        }
    } else if inner.vault_generation.load(Ordering::SeqCst) == generation_at_start {
        inner.outbound_dirty.store(false, Ordering::SeqCst);
        inner.first_dirty_mutation_ms.store(0, Ordering::SeqCst);
    }
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    let mut view = binary_report_view(&total);
    view.skipped_invalid = skipped_invalid;
    Ok(view)
}

fn sync_io_stage(error: VaultError, stage: &'static str) -> VaultError {
    match error {
        VaultError::Io(error) => VaultError::Io(std::io::Error::new(error.kind(), stage)),
        error => error,
    }
}

/// Executes the 4-Step Write-First Compaction protocol over `<data_dir>/<blind_channel_id>/`:
/// 1. **Step 1 (Merged Snapshot):** Records superseded delta/checkpoint shard & group IDs.
/// 2. **Step 2 (Write All New Files First):** Atomically writes the new Checkpoint shard(s), a
///    re-wrapped `512 KiB` Setup Capsule (`capsule_seq + 1`, new random `.bin` filename), and `2`
///    fresh `512 KiB` decoy chaff files before unlinking any existing file.
/// 3. **Step 3 (Delete Superseded Files):** Unlinks superseded checkpoint/delta shards, the old
///    Setup Capsule `.bin`, `2` old decoy chaff `.bin` files, and expired orphaned CAS blobs.
/// 4. **Step 4 (Re-Quantize):** Enforces `Quantum: 8` (`>= 3` decoy chaff) via `ensure_pool_quantized`.
fn compact_pool(
    inner: &Arc<ServerInner>,
    transport: &BlindSyncPool,
    background: bool,
    prepared_capsule: Option<coyote_vault_core::sync::PendingSyncCapsule>,
) -> Result<(usize, usize), VaultError> {
    let now = Instant::now();
    let (channel_hex, channel_secrets, old_capsule_id, applied, existing_structured, local_chaff) =
        sync_read(inner, now, background, |vault| {
            let state = vault.sync_state()?;
            let channel_hex = state.channel.blind_channel_id_hex()?;
            let local_chaff = state
                .local_chaff_ids
                .get(&channel_hex)
                .cloned()
                .unwrap_or_default();
            Ok((
                channel_hex,
                state.channel.clone(),
                state.capsule_object_id,
                state.applied_op_ids.clone(),
                vault.sync_structured_object_ids()?,
                local_chaff,
            ))
        })?;
    let object_bytes = channel_secrets.object_bytes;
    let on_disk_before = transport
        .object_ids(&channel_hex)
        .map_err(|error| sync_io_stage(error, "enumerate compaction objects"))?;
    let superseded_shards = on_disk_before
        .iter()
        .copied()
        .filter(|id| *id != old_capsule_id && applied.contains(id))
        .collect::<Vec<_>>();
    let mut superseded_for_payload = superseded_shards.clone();
    for id in &applied {
        if superseded_for_payload.len() >= MAX_APPLIED_OP_IDS {
            break;
        }
        if *id != old_capsule_id && !superseded_for_payload.contains(id) {
            superseded_for_payload.push(*id);
        }
    }

    let generation_at_start = inner.vault_generation.load(Ordering::SeqCst);
    let (export, referenced_blobs) = sync_write(inner, now, background, |vault| {
        vault.export_sync_checkpoint_skipping_blobs(&superseded_for_payload, &on_disk_before)
    })?;
    let capsule = match prepared_capsule {
        Some(capsule) => capsule,
        None => match sync_read(inner, now, background, Vault::pending_sync_capsule)? {
            Some(pending) => pending,
            None => sync_read(
                inner,
                now,
                background,
                Vault::prepare_sync_capsule_compaction,
            )?,
        },
    };

    // Only chaff this device provably minted may be churned; any other unrecognized object could
    // be a peer's freshly-arrived shard and must survive compaction.
    let old_chaff_victims = on_disk_before
        .intersection(&local_chaff)
        .filter(|id| {
            !existing_structured.contains(*id)
                && !referenced_blobs.contains(*id)
                && **id != old_capsule_id
        })
        .take(SYNC_CHURN_CHAFF_COUNT)
        .copied()
        .collect::<Vec<_>>();

    // Step 2: Write ALL new files (missing CAS slices, Checkpoint shards, renamed Setup Capsule,
    // and 2 fresh decoy chaff objects) BEFORE unlinking anything.
    for blob in &export.blobs {
        transport.write_cas_object_for_bytes(
            &channel_hex,
            &blob.frame,
            object_bytes,
            |existing| open_cas_blob(&channel_secrets, &existing.id, existing).is_ok(),
        )?;
    }
    for frame in &export.frames {
        transport.write_object_for_bytes(&channel_hex, frame, object_bytes)?;
    }
    let capsule_frame = CloudSyncFrame {
        id: capsule.object_id,
        bytes: capsule.bytes.clone(),
    };
    transport.write_object_for_bytes(&channel_hex, &capsule_frame, object_bytes)?;
    let mut planned_churn = Vec::with_capacity(SYNC_CHURN_CHAFF_COUNT);
    for _ in 0..SYNC_CHURN_CHAFF_COUNT {
        planned_churn.push(new_chaff_object_with_bytes(object_bytes)?);
    }
    let planned_churn_ids = planned_churn.iter().map(|c| c.id).collect::<Vec<_>>();
    sync_write(inner, now, background, |vault| {
        vault.record_sync_pool_maintenance(&channel_hex, &planned_churn_ids, &[])
    })?;
    let mut maintenance = PoolMaintenance::default();
    for chaff in planned_churn {
        if transport.write_object_for_bytes(&channel_hex, &chaff, object_bytes)? {
            maintenance.created.push(chaff.id);
        }
    }

    sync_write(inner, now, background, |vault| {
        vault.commit_sync_checkpoint(&export)?;
        vault.commit_pending_sync_capsule(&capsule)
    })?;

    // Step 3: Delete superseded shards, previous Setup Capsule .bin, 2 old decoys, and orphaned CAS blobs.
    let compacted_groups = transport.delete_objects(&channel_hex, &superseded_shards)?;
    if let Some(prev_capsule) = capsule.previous_object_id.or(Some(old_capsule_id))
        && prev_capsule != capsule.object_id
    {
        transport.delete_objects(&channel_hex, &[prev_capsule])?;
    }
    if !old_chaff_victims.is_empty() {
        transport.delete_objects(&channel_hex, &old_chaff_victims)?;
        maintenance
            .removed
            .extend(old_chaff_victims.iter().copied());
    }

    let mut protected_ids = BTreeSet::new();
    protected_ids.insert(capsule.object_id);
    protected_ids.extend(export.token.object_ids.iter().copied());
    protected_ids.extend(referenced_blobs.iter().copied());

    let mut orphaned_cas_ids = BTreeSet::new();
    for id in &on_disk_before {
        if protected_ids.contains(id)
            || superseded_shards.contains(id)
            || old_chaff_victims.contains(id)
            || *id == old_capsule_id
        {
            continue;
        }
        let obj_path = transport
            .channel_path(&channel_hex)?
            .join(format!("{}.bin", coyote_vault_core::sync::hex_lower(id)));
        let age_ready = fs::symlink_metadata(&obj_path)
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|mtime| mtime.elapsed().ok())
            .is_some_and(|age| age >= inner.sync_blob_gc_grace);
        if age_ready
            && let Ok(frame) =
                crate::sync_transport::read_sync_object_for_bytes(&obj_path, *id, object_bytes)
            && open_cas_blob(&channel_secrets, id, &frame).is_ok()
        {
            orphaned_cas_ids.insert(*id);
        }
    }
    let reclaimed_blobs = transport.garbage_collect_blobs(
        &channel_hex,
        &orphaned_cas_ids,
        &protected_ids,
        inner.sync_blob_gc_grace,
    )?;

    // Step 4: Re-quantize directory to exact multiple of 8 (>= 3 decoys), trimming only own chaff.
    let mut own_chaff = local_chaff;
    own_chaff.extend(maintenance.created.iter().copied());
    for id in &maintenance.removed {
        own_chaff.remove(id);
    }
    let requantized = transport
        .ensure_pool_quantized_with_hook(
            &channel_hex,
            &protected_ids,
            &own_chaff,
            object_bytes,
            |planned| {
                sync_write(inner, now, background, |vault| {
                    vault.record_sync_pool_maintenance(&channel_hex, planned, &[])
                })
            },
        )
        .map_err(|error| sync_io_stage(error, "quantize compacted pool"))?;
    maintenance.absorb(requantized);
    sync_write(inner, now, background, |vault| {
        vault.record_sync_pool_maintenance(&channel_hex, &maintenance.created, &maintenance.removed)
    })?;

    if inner.vault_generation.load(Ordering::SeqCst) == generation_at_start {
        inner.outbound_dirty.store(false, Ordering::SeqCst);
        inner.first_dirty_mutation_ms.store(0, Ordering::SeqCst);
    }
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    Ok((compacted_groups, reclaimed_blobs))
}

fn compact_data_directory(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _sync_guard = lock_sync(inner)?;
    let profile = lock_session(inner)?.active_profile(now)?;
    let root = validate_data_dir_isolation(
        &profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    // Step 1: Pull & merge any complete peer shards in <data_dir>/<blind_channel_id>/ first.
    let _ = sync_pool(inner, &root, false, None)?;
    let transport = BlindSyncPool::new(root)?;
    let capsule =
        lock_session(inner)?.with_vault(now, |vault| vault.prepare_sync_capsule_compaction())?;
    let (compacted_groups, reclaimed_blobs) = compact_pool(inner, &transport, false, Some(capsule))
        .map_err(|error| match error {
            VaultError::Io(error) => VaultError::Io(std::io::Error::new(
                error.kind(),
                "compact pool operation failed",
            )),
            error => error,
        })?;
    if let Ok(next_threshold) = random_auto_compact_threshold() {
        inner
            .auto_compact_threshold
            .store(next_threshold, Ordering::SeqCst);
    }
    Ok(DaemonResponse::DataDirectoryCompacted {
        compacted_groups,
        reclaimed_blobs,
    })
}

fn run_auto_sync(inner: &Arc<ServerInner>, observed: &mut ObservedPeers) -> Result<(), VaultError> {
    if inner.watcher_paused.load(Ordering::SeqCst) {
        return Ok(());
    }
    let Ok(_sync_guard) = inner.sync_lock.try_lock() else {
        return Ok(());
    };
    if inner.outbound_dirty.load(Ordering::SeqCst) && outbound_debounce_remaining_ms(inner) > 0 {
        return Ok(());
    }
    let now = Instant::now();
    let Some(profile) = lock_session(inner)?.unlocked_profile_background(now) else {
        return Ok(());
    };
    let data_dir = validate_data_dir_isolation(
        &profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    retry_acknowledged_recovery_purge(inner, &data_dir);
    let _report = sync_pool(inner, &data_dir, true, Some(observed))?;
    if !inner.outbound_dirty.load(Ordering::SeqCst)
        && let Ok(mut session) = lock_session(inner)
    {
        let _ = session.with_vault_background(Instant::now(), |vault| {
            vault.flush_deferred_wal_checkpoint();
            Ok(())
        });
    }

    let applied_deltas = lock_session(inner)?
        .with_vault_background(Instant::now(), Vault::sync_applied_delta_count)?;
    let quiet_ms =
        current_millis().saturating_sub(inner.last_local_mutation_ms.load(Ordering::SeqCst));
    if applied_deltas >= inner.auto_compact_threshold.load(Ordering::SeqCst)
        && (quiet_ms >= AUTO_COMPACT_IDLE_QUIET_MS
            || applied_deltas >= AUTO_COMPACT_HARD_CEILING_DELTAS)
    {
        let transport = BlindSyncPool::new(data_dir.clone())?;
        let capsule = lock_session(inner)?
            .with_vault_background(Instant::now(), Vault::prepare_sync_capsule_compaction)?;
        let _ = compact_pool(inner, &transport, true, Some(capsule))?;
        if let Ok(next_threshold) = random_auto_compact_threshold() {
            inner
                .auto_compact_threshold
                .store(next_threshold, Ordering::SeqCst);
        }
    }

    let has_shared_folders =
        lock_session(inner)?.with_vault_background(Instant::now(), Vault::has_shared_folders)?;
    if !has_shared_folders {
        return Ok(());
    }
    let folders =
        lock_session(inner)?.with_vault_background(Instant::now(), Vault::list_shared_folders)?;
    for folder in folders {
        let dirty = inner
            .dirty_shared_folders
            .lock()
            .map_err(|_| VaultError::Crypto("shared-folder sync state is unavailable"))?
            .remove(&folder.folder_id);
        let needs_full = inner
            .full_shared_checkpoint_folders
            .lock()
            .map_err(|_| VaultError::Crypto("shared-folder sync state is unavailable"))?
            .remove(&folder.folder_id);
        let delta_records = inner
            .dirty_shared_records
            .lock()
            .map_err(|_| VaultError::Crypto("shared-folder sync state is unavailable"))?
            .remove(&folder.folder_id)
            .unwrap_or_default();
        let push_mode = if !dirty && !needs_full && delta_records.is_empty() {
            SharedPushMode::None
        } else if needs_full || delta_records.is_empty() {
            SharedPushMode::FullCheckpoint
        } else {
            SharedPushMode::Delta(delta_records.clone())
        };
        if let Err(error) = sync_shared_pool(
            inner,
            &data_dir,
            folder.folder_id,
            true,
            Some(observed),
            push_mode,
        ) {
            if dirty && let Ok(mut pending) = inner.dirty_shared_folders.lock() {
                pending.insert(folder.folder_id);
            }
            if needs_full && let Ok(mut full) = inner.full_shared_checkpoint_folders.lock() {
                full.insert(folder.folder_id);
            }
            if !delta_records.is_empty()
                && let Ok(mut records) = inner.dirty_shared_records.lock()
            {
                records
                    .entry(folder.folder_id)
                    .or_default()
                    .extend(delta_records);
            }
            if matches!(error, VaultError::UpdateRequired { .. }) {
                continue;
            }
            return Err(error);
        }
    }
    Ok(())
}

fn auto_sync_loop(inner: Arc<ServerInner>, interval: Duration) {
    let mut observed = ObservedPeers::new();
    let mut last_run = Instant::now();
    while !inner.shutdown.load(Ordering::SeqCst) {
        let elapsed = last_run.elapsed();
        if elapsed < interval {
            if inner.wait_shutdown_timeout(interval.saturating_sub(elapsed)) {
                return;
            }
            continue;
        }
        if inner.outbound_dirty.load(Ordering::SeqCst) {
            let remaining_ms = outbound_debounce_remaining_ms(&inner);
            if remaining_ms > 0 {
                if inner.wait_shutdown_timeout(Duration::from_millis(remaining_ms)) {
                    return;
                }
                continue;
            }
        }
        last_run = Instant::now();
        let outcome = run_auto_sync(&inner, &mut observed);
        let warning = inner
            .sync_warning
            .lock()
            .ok()
            .and_then(|mut warning| warning.take());
        let unlocked =
            lock_session(&inner).is_ok_and(|session| session.state() == SessionState::Unlocked);
        if !unlocked {
            observed.clear();
        }
        let message = match outcome {
            Ok(()) => warning.map(str::to_owned),
            // `UpdateRequired` pauses writes and is surfaced via `status.update_required_bytes`.
            Err(VaultError::UpdateRequired { .. }) => warning.map(str::to_owned),
            // `AuthenticationFailed` while locked just means "no session"; while unlocked it means
            // sync data failed verification and must not be hidden from the user.
            Err(VaultError::AuthenticationFailed) if !unlocked => None,
            Err(VaultError::AuthenticationFailed) => Some(SYNC_WARNING_AUTH.to_owned()),
            Err(error) => Some(error.to_string()),
        };
        if let Ok(mut slot) = inner.last_sync_error.lock() {
            *slot = message;
        }
    }
}

/// Some objects could not be read right now and will be retried automatically.
const SYNC_WARNING_TRANSIENT: &str =
    "Some files in your Vault Data Folder could not be read yet. Coyote will retry automatically.";
/// Objects whose header authenticated but whose contents did not; they were skipped.
const SYNC_WARNING_INVALID: &str = "Some sync data in your Vault Data Folder failed verification and was skipped. Affected files may be damaged or still syncing.";
/// A sync pass failed authentication while the vault was unlocked.
const SYNC_WARNING_AUTH: &str =
    "Sync data in your Vault Data Folder failed verification. Your local vault was left unchanged.";
/// The superseded sync folder from an acknowledged Recovery Kit rotation could not be deleted yet.
const SYNC_WARNING_PURGE_PENDING: &str = "Your new Recovery Kit is active, and cleanup of the superseded sync folder will retry when available.";

fn retry_acknowledged_recovery_purge(inner: &Arc<ServerInner>, data_dir: &Path) {
    let now = Instant::now();
    let Ok(Some((pending, _qr))) = sync_read(inner, now, true, Vault::pending_recovery_rotation)
    else {
        return;
    };
    if !pending.acknowledged {
        return;
    }
    if pending.previous_channel_id != pending.new_channel_id {
        let Ok(transport) = BlindSyncPool::new(data_dir.to_path_buf()) else {
            record_sync_warning(inner, SYNC_WARNING_PURGE_PENDING);
            return;
        };
        if transport
            .purge_channel(&pending.previous_channel_id)
            .is_err()
        {
            record_sync_warning(inner, SYNC_WARNING_PURGE_PENDING);
            return;
        }
    }
    let _ = sync_write(inner, now, true, |vault| {
        vault.clear_pending_recovery_rotation(Some(&pending.previous_channel_id))
    });
}

/// Records a non-fatal warning for the current sync pass (see `ServerInner::sync_warning`).
fn record_sync_warning(inner: &ServerInner, warning: &'static str) {
    if let Ok(mut slot) = inner.sync_warning.lock() {
        // Prefer the more serious "failed verification" warning over "retry later".
        if slot.is_none() || warning == SYNC_WARNING_INVALID {
            *slot = Some(warning);
        }
    }
}

fn sync_read<T>(
    inner: &Arc<ServerInner>,
    now: Instant,
    background: bool,
    operation: impl FnOnce(&Vault) -> Result<T, VaultError>,
) -> Result<T, VaultError> {
    if background {
        lock_session(inner)?.with_vault_background(now, operation)
    } else {
        lock_session(inner)?.with_vault(now, operation)
    }
}

fn sync_write<T>(
    inner: &Arc<ServerInner>,
    now: Instant,
    background: bool,
    operation: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
) -> Result<T, VaultError> {
    if background {
        lock_session(inner)?.with_vault_mut_background(now, operation)
    } else {
        lock_session(inner)?.with_vault_mut(now, operation)
    }
}

fn accumulate_sync_report(total: &mut SyncReportView, report: SyncMergeReport) {
    total.inserted = total.inserted.saturating_add(report.inserted);
    total.merged = total.merged.saturating_add(report.merged);
    total.unchanged = total.unchanged.saturating_add(report.unchanged);
}

fn fresh_kdf_params(inner: &ServerInner) -> Result<KdfParams, VaultError> {
    let template = &inner.kdf_params;
    KdfParams::with_costs(template.m_cost_kib, template.t_cost, template.p_cost)
}

fn derive_optional_keyfiles(paths: &[PathBuf]) -> Result<Option<LockedKey>, VaultError> {
    if paths.is_empty() {
        return Ok(None);
    }
    let paths: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    derive_keyfiles_factor(&paths).map(Some)
}

fn lock_sync(inner: &Arc<ServerInner>) -> Result<std::sync::MutexGuard<'_, ()>, VaultError> {
    let guard = inner
        .sync_lock
        .lock()
        .map_err(|_| VaultError::Crypto("sync pipeline lock unavailable"))?;
    if inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(guard)
}

fn lock_session(
    inner: &Arc<ServerInner>,
) -> Result<std::sync::MutexGuard<'_, Session>, VaultError> {
    let guard = inner
        .session
        .lock()
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(guard)
}

fn error_response(error: VaultError) -> DaemonResponse {
    let kind = match error {
        VaultError::AuthenticationFailed
        | VaultError::SlotNotFound(_)
        | VaultError::ItemNotFound(_)
        | VaultError::FileNotFound(_)
        | VaultError::FolderNotFound(_) => DaemonErrorKind::Authentication,
        VaultError::UpdateRequired { .. } => DaemonErrorKind::UpdateRequired,
        VaultError::Io(_) | VaultError::MemoryLock(_) | VaultError::Rng => {
            DaemonErrorKind::Unavailable
        }
        VaultError::Storage(_) | VaultError::Serialization => DaemonErrorKind::Internal,
        VaultError::InvalidPublicKey
        | VaultError::Crypto(_)
        | VaultError::InvalidKeyfile(_)
        | VaultError::HardwareKey(_)
        | VaultError::LastUnlockSlot => DaemonErrorKind::InvalidInput,
    };
    DaemonResponse::Error {
        kind,
        message: error.to_string(),
    }
}

fn extract_update_required_bytes(message: &str) -> Option<u32> {
    let open = message.find('(')?;
    let rest = message.get(open.checked_add(1)?..)?;
    let digits = rest
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect::<String>();
    digits.parse::<u32>().ok().filter(|bytes| *bytes > 0)
}

fn client_error_to_vault(error: DaemonClientError) -> VaultError {
    match error {
        DaemonClientError::Vault(error) => error,
        DaemonClientError::Remote { kind, ref message } => match kind {
            DaemonErrorKind::Authentication | DaemonErrorKind::HarvestLocked => {
                VaultError::AuthenticationFailed
            }
            DaemonErrorKind::UpdateRequired => VaultError::UpdateRequired {
                required_object_bytes: extract_update_required_bytes(message).unwrap_or(1_048_576),
            },
            DaemonErrorKind::InvalidInput => VaultError::Crypto("daemon rejected the request"),
            DaemonErrorKind::StepUpRequired => {
                VaultError::Crypto("human step-up authentication is required")
            }
            // Keep the daemon's sanitized, non-secret diagnostic (for example the failing I/O
            // stage) so platform-specific failures are actionable instead of a generic string.
            DaemonErrorKind::Unavailable => VaultError::Io(std::io::Error::other(
                sanitize_remote_diagnostic("daemon operation is unavailable", message),
            )),
            DaemonErrorKind::Internal => VaultError::Io(std::io::Error::other(
                sanitize_remote_diagnostic("daemon internal operation failed", message),
            )),
        },
    }
}

/// Bounds a daemon-supplied diagnostic to 240 printable characters, prefixed with `context`.
/// Daemon error strings never carry secrets (see `error_response`), but they are still treated
/// as untrusted text and stripped of control characters before reaching terminals or logs.
fn sanitize_remote_diagnostic(context: &str, message: &str) -> String {
    let cleaned = message
        .chars()
        .filter(|character| !character.is_control())
        .take(240)
        .collect::<String>();
    if cleaned.is_empty() {
        context.to_owned()
    } else {
        format!("{context}: {cleaned}")
    }
}

fn validate_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let (vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    let candidate = resolve_with_existing_ancestor(path)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "input overlaps protected vault material",
        ));
    }
    validate_binary_file_input(path)?;
    validate_binary_file_input(&candidate)?;
    Ok(candidate)
}

fn validate_1pux_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let (vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "input overlaps protected vault material",
        ));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    for input in [path, candidate.as_path()] {
        let metadata = fs::symlink_metadata(input)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > crate::import_1pux::MAX_1PUX_ARCHIVE_BYTES as u64
        {
            return Err(VaultError::Crypto("invalid 1PUX input file"));
        }
    }
    if candidate
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("1pux"))
    {
        return Err(VaultError::Crypto("input must be a .1pux file"));
    }
    Ok(candidate)
}

fn validate_kdbx_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let (vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "KDBX input overlaps protected vault material",
        ));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    if path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(&candidate, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "KDBX input must be outside Coyote state and runtime directories",
        ));
    }
    for input in [path, candidate.as_path()] {
        let metadata = fs::symlink_metadata(input)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > crate::import_kdbx::MAX_KDBX_BYTES
        {
            return Err(VaultError::Crypto("invalid KDBX input file"));
        }
    }
    if candidate
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("kdbx"))
    {
        return Err(VaultError::Crypto("input must be a .kdbx file"));
    }
    Ok(candidate)
}

fn validate_kdbx_keyfile_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    kdbx_path: &Path,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let (vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "KDBX keyfile overlaps protected Coyote vault or Device Key material",
        ));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    if paths_equal(&candidate, kdbx_path) {
        return Err(VaultError::Crypto(
            "KDBX keyfile must differ from its .kdbx database",
        ));
    }
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    if path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(&candidate, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "KDBX keyfile must be outside Coyote state and runtime directories",
        ));
    }
    for input in [path, candidate.as_path()] {
        let metadata = fs::symlink_metadata(input)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > crate::import_kdbx::MAX_KDBX_BYTES
        {
            return Err(VaultError::Crypto("invalid KDBX keyfile"));
        }
    }
    Ok(candidate)
}

fn validate_export_output(
    inner: &Arc<ServerInner>,
    path: &Path,
    format: ExportFormat,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let active_profile = lock_session(inner)?.active_profile(now)?;
    let (vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "export destination overlaps protected vault material",
        ));
    }
    validate_parent_directory(path)?;
    if path.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    if candidate.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    if path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(&candidate, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "export destination must be outside Coyote state and runtime directories",
        ));
    }
    let active_data_dir = resolve_with_existing_ancestor(&active_profile.data_dir)?;
    if path_overlaps_root(&candidate, &active_data_dir)
        || path_overlaps_root(path, &active_profile.data_dir)
    {
        return Err(VaultError::Crypto(
            "export destination must be outside your synced Vault Data Folder",
        ));
    }
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    for profile in &registry.profiles {
        let profile_data_dir = resolve_with_existing_ancestor(&profile.data_dir)?;
        if path_overlaps_root(&candidate, &profile_data_dir)
            || path_overlaps_root(path, &profile.data_dir)
        {
            return Err(VaultError::Crypto(
                "export destination must be outside your synced Vault Data Folder",
            ));
        }
    }
    crate::export_vault::validate_export_extension(&candidate, format)?;
    Ok(candidate)
}

fn validate_new_output(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let active_profile = lock_session(inner)?.active_profile(now)?;
    let (vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "output overlaps protected vault material",
        ));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    let active_data_dir = resolve_with_existing_ancestor(&active_profile.data_dir)?;
    if path_overlaps_root(&candidate, &active_data_dir)
        || path_overlaps_root(path, &active_profile.data_dir)
    {
        return Err(VaultError::Crypto(
            "output destination must be outside your synced Vault Data Folder",
        ));
    }
    if candidate.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    validate_new_output_path(path)?;
    reject_protected_extension(
        &candidate,
        &[
            "vault",
            "vault-wal",
            "vault-shm",
            "vault-journal",
            "key",
            "bio",
            "dpapi",
            "kdbx",
            "auth",
            "sock",
        ],
    )?;
    Ok(candidate)
}

fn is_protected_path(
    inner: &ServerInner,
    vault_path: &Path,
    active_keyfiles: &[PathBuf],
    candidate_raw: &Path,
) -> Result<bool, VaultError> {
    let candidate = resolve_with_existing_ancestor(candidate_raw)?;
    let resolved_vault = resolve_with_existing_ancestor(vault_path)?;
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_bio =
        resolve_with_existing_ancestor(&crate::biometrics::biometric_directory(&inner.state_dir))?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    let resolved_keychain = resolve_with_existing_ancestor(&keychain_directory(&inner.state_dir))?;
    let resolved_distress = resolve_with_existing_ancestor(&inner.state_dir.join("distress"))?;
    let resolved_vaults_dir = resolve_with_existing_ancestor(&vaults_directory(&inner.state_dir))?;
    let resolved_keys_dir = resolve_with_existing_ancestor(&keys_directory(&inner.state_dir))?;
    let resolved_profiles = resolve_with_existing_ancestor(&profiles_file_path(&inner.state_dir))?;
    let resolved_default_key = resolve_with_existing_ancestor(&inner.state_dir.join("coyote.key"))?;
    let resolved_desktop_prefs =
        resolve_with_existing_ancestor(&inner.state_dir.join("desktop-prefs.json"))?;
    let resolved_vault_sibling_key = resolved_vault.parent().map(|dir| dir.join("coyote.key"));
    let vault_sidecars = ["-wal", "-shm", "-journal"]
        .iter()
        .map(|suffix| {
            let mut path = resolved_vault.as_os_str().to_os_string();
            path.push(suffix);
            PathBuf::from(path)
        })
        .collect::<Vec<_>>();
    if paths_equal(&candidate, &resolved_vault)
        || vault_sidecars
            .iter()
            .any(|sidecar| paths_equal(&candidate, sidecar))
        || paths_equal(&candidate, &resolved_default_key)
        || paths_equal(&candidate, &resolved_desktop_prefs)
        || paths_equal(&candidate, &resolved_profiles)
        || resolved_vault_sibling_key
            .as_ref()
            .is_some_and(|path| paths_equal(&candidate, path))
        || path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(candidate_raw, &inner.state_dir)
        || path_overlaps_root(&candidate, &resolved_bio)
        || path_overlaps_root(&candidate, &resolved_keychain)
        || path_overlaps_root(&candidate, &resolved_distress)
        || path_overlaps_root(&candidate, &resolved_vaults_dir)
        || path_overlaps_root(&candidate, &resolved_keys_dir)
        || path_overlaps_root(&candidate, &resolved_runtime)
        || path_overlaps_root(candidate_raw, &inner.runtime_dir)
    {
        return Ok(true);
    }
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    for profile in &registry.profiles {
        let resolved_data_dir = resolve_with_existing_ancestor(&profile.data_dir)?;
        if path_overlaps_root(&candidate, &resolved_data_dir)
            || path_overlaps_root(candidate_raw, &profile.data_dir)
        {
            return Ok(true);
        }
        let channel_dir = profile.data_dir.join(&profile.blind_channel_id);
        if path_overlaps_root(&candidate, &channel_dir)
            || path_overlaps_root(candidate_raw, &channel_dir)
        {
            return Ok(true);
        }
    }
    for keyfile in active_keyfiles {
        if paths_equal(&candidate, &resolve_with_existing_ancestor(keyfile)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_binary_file_input(path: &Path) -> Result<(), VaultError> {
    reject_protected_extension(
        path,
        &[
            "vault",
            "vault-wal",
            "vault-shm",
            "vault-journal",
            "key",
            "bio",
            "dpapi",
            "auth",
            "sock",
        ],
    )
}

fn validate_new_output_path(path: &Path) -> Result<(), VaultError> {
    validate_parent_directory(path)?;
    if path.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    reject_protected_extension(
        path,
        &[
            "vault",
            "vault-wal",
            "vault-shm",
            "vault-journal",
            "key",
            "bio",
            "dpapi",
            "kdbx",
            "auth",
            "sock",
        ],
    )
}

fn reject_protected_extension(path: &Path, protected: &[&str]) -> Result<(), VaultError> {
    if path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| {
            protected
                .iter()
                .any(|protected| extension.eq_ignore_ascii_case(protected))
        })
    {
        return Err(VaultError::Crypto("path uses a protected file extension"));
    }
    Ok(())
}

pub(crate) fn validate_parent_directory(path: &Path) -> Result<(), VaultError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !fs::metadata(parent).is_ok_and(|metadata| metadata.is_dir())
    {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "parent directory is unavailable",
        )));
    }
    Ok(())
}

fn read_file_bounded(path: &Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let pre_metadata = fs::symlink_metadata(path)?;
    if pre_metadata.file_type().is_symlink()
        || !pre_metadata.is_file()
        || pre_metadata.len() > maximum
    {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    let file = fs::File::open(path)?;
    let post_metadata = file.metadata()?;
    if !post_metadata.is_file() || post_metadata.len() > maximum {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_metadata.dev() != post_metadata.dev() || pre_metadata.ino() != post_metadata.ino() {
            return Err(VaultError::Crypto("input file changed during bounded read"));
        }
    }
    let capacity = usize::try_from(post_metadata.len()).map_err(|_| VaultError::Serialization)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    Ok(bytes)
}

fn read_json_bounded<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, VaultError> {
    let bytes = read_file_bounded(path, MAX_INPUT_FILE_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|_| VaultError::AuthenticationFailed)
}

fn write_json_new<T: Serialize>(path: &Path, value: &T) -> Result<(), VaultError> {
    let mut serialized =
        Zeroizing::new(serde_json::to_vec_pretty(value).map_err(|_| VaultError::Serialization)?);
    serialized.push(b'\n');
    write_new_private_file(path, &serialized)
}

pub(crate) fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn random_uuid() -> Result<Uuid, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

fn get_breach_audit_status(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let profile = lock_session(inner)?
        .active_profile_background(now)
        .ok_or(VaultError::AuthenticationFailed)?;
    let (candidates, security_state) =
        lock_session(inner)?.with_vault_background(now, |vault| {
            let candidates = vault.collect_breach_audit_candidates()?;
            let security_state = vault.security_state()?;
            Ok((candidates, security_state))
        })?;
    let progress = inner
        .breach_coordinator
        .snapshot_progress(profile.profile_id);
    let status = project_breach_findings(
        &candidates,
        &security_state.breach_cache,
        security_state.last_breach_audit_at_unix,
        progress,
    );
    Ok(DaemonResponse::BreachAuditStatus { status })
}

fn start_breach_audit(
    inner: &Arc<ServerInner>,
    force_refresh: bool,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let profile = lock_session(inner)?
        .active_profile_background(now)
        .ok_or(VaultError::AuthenticationFailed)?;
    let host_prefs = load_host_preferences(&inner.state_dir);
    let forbidden_roots = collect_forbidden_raw_dump_roots(&inner.state_dir, &inner.runtime_dir);
    let (settings, items, existing_cache) =
        lock_session(inner)?.with_vault_background(now, |vault| {
            let settings = vault.integration_settings()?;
            let candidates = vault.collect_breach_audit_candidates()?;
            let security_state = vault.security_state()?;
            let existing_cache = security_state
                .breach_cache
                .clone()
                .into_iter()
                .map(|entry| (entry.item_id, entry))
                .collect();
            let items = prepare_breach_items(candidates);
            Ok((settings, items, existing_cache))
        })?;
    let cancel_flag = inner.breach_coordinator.prepare_job(profile.profile_id)?;
    let job = PreparedBreachJob {
        profile_id: profile.profile_id,
        settings,
        local_raw_dump_path: host_prefs.hibp_raw_dump_path,
        forbidden_roots,
        force_refresh,
        items,
        existing_cache,
    };
    let worker_inner = Arc::clone(inner);
    let worker_flag = Arc::clone(&cancel_flag);
    let profile_id = profile.profile_id;
    let handle = thread::Builder::new()
        .name("coyoted-breach-audit".into())
        .spawn(move || {
            let still_unlocked = || -> bool {
                !worker_inner.shutdown.load(Ordering::SeqCst)
                    && worker_inner
                        .session
                        .lock()
                        .ok()
                        .and_then(|mut s| s.active_profile_background(Instant::now()))
                        .is_some_and(|active| active.profile_id == profile_id)
            };
            match run_breach_job_checks(
                &worker_inner.provider_registry,
                &worker_inner.breach_coordinator,
                job,
                &worker_flag,
                still_unlocked,
            ) {
                Ok((persisted, checked_at_unix)) => {
                    if worker_flag.load(Ordering::SeqCst) {
                        worker_inner.breach_coordinator.finish_job(
                            profile_id,
                            &worker_flag,
                            crate::protocol::BreachAuditPhase::Cancelled,
                            0,
                            0,
                            None,
                        );
                        return;
                    }
                    let saved = worker_inner.session.lock().ok().and_then(|mut s| {
                        let active = s.active_profile_background(Instant::now())?;
                        if active.profile_id != profile_id {
                            return None;
                        }
                        s.with_vault_mut_background(Instant::now(), |vault| {
                            vault.persist_breach_audit_cache(checked_at_unix, persisted)
                        })
                        .ok()
                    });
                    if saved.is_some() {
                        worker_inner.vault_generation.fetch_add(1, Ordering::SeqCst);
                        let (_, _, done, total, _) = worker_inner
                            .breach_coordinator
                            .snapshot_progress(profile_id);
                        worker_inner.breach_coordinator.finish_job(
                            profile_id,
                            &worker_flag,
                            crate::protocol::BreachAuditPhase::Completed,
                            total.max(done),
                            total.max(done),
                            None,
                        );
                    } else {
                        worker_inner.breach_coordinator.finish_job(
                            profile_id,
                            &worker_flag,
                            crate::protocol::BreachAuditPhase::Cancelled,
                            0,
                            0,
                            None,
                        );
                    }
                }
                Err(coyote_vault_integrations::IntegrationError::Cancelled) => {
                    worker_inner.breach_coordinator.finish_job(
                        profile_id,
                        &worker_flag,
                        crate::protocol::BreachAuditPhase::Cancelled,
                        0,
                        0,
                        None,
                    );
                }
                Err(err) => {
                    let message = map_integration_error(err).to_string();
                    let (_, _, done, total, _) = worker_inner
                        .breach_coordinator
                        .snapshot_progress(profile_id);
                    worker_inner.breach_coordinator.finish_job(
                        profile_id,
                        &worker_flag,
                        crate::protocol::BreachAuditPhase::Failed,
                        done,
                        total,
                        Some(message),
                    );
                }
            }
        })
        .map_err(VaultError::Io)?;
    inner.breach_coordinator.attach_worker(&cancel_flag, handle);
    get_breach_audit_status(inner, now)
}

fn current_unix_seconds() -> Result<i64, VaultError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| VaultError::Crypto("system timestamp exceeds range"))
}

use serde::Serialize;
