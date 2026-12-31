// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Flat on-disk `BlindSyncPool` (`<data_dir>/<blind_channel_id>/<object_id_hex>.bin`) and
//! optional out-of-process relay helper transport.
//!
//! Architectural role, trust boundaries, & pool invariants:
//! - Every `.bin` file in `<data_dir>/<blind_channel_id>/` is checked via `symlink_metadata` to be
//!   a regular non-symlink file of exact byte length `channel.object_bytes` (`524,288` bytes =
//!   `512 KiB` in `v1`) **before** allocating heap memory or reading bytes, performing uniform
//!   full-object first-touch reads so file access patterns leak no record category or payload length.
//! - Zero subdirectories exist inside `<blind_channel_id>/`; Setup Capsules, delta shards,
//!   checkpoint shards, CAS attachment slices, shared-folder shards, and decoy chaff files sit
//!   flat in `<blind_channel_id>/` and are written via `.tmp-<uuid>.part` + `fsync` + `rename`.
//! - Pool quantization ([`BlindSyncPool::ensure_pool_quantized`]) pads or trims only locally
//!   provable decoy chaff `.bin` files (`local_chaff`) so total `.bin` count is always an exact
//!   multiple of `SYNC_POOL_QUANTUM` (`8`) with at least `SYNC_MIN_CHAFF_OBJECTS` (`3`) decoys
//!   without ever deleting unrecognized peer objects.
//! - [`RelayHelperTransport`] isolates optional network sync inside a permission-verified
//!   `coyote-sync-relay` child process speaking length-prefixed JSON over stdio with strict frame caps.

use std::{
    collections::{BTreeMap, BTreeSet, BinaryHeap},
    fs,
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, mpsc},
    thread,
    time::{Duration, Instant, SystemTime},
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{
    VaultError,
    sync::{
        CloudSyncFrame, FUTURE_PROBE_OBJECT_BYTES, PendingSyncCapsule, SYNC_BLIND_TAG_BYTES,
        SYNC_CHURN_CHAFF_COUNT, SYNC_MIN_CHAFF_OBJECTS, SYNC_OBJECT_BYTES, SYNC_OBJECT_BYTES_V1,
        SYNC_OUTER_SALT_BYTES, SYNC_POOL_QUANTUM, ShardDescriptor, SyncChannelId,
        SyncChannelSecrets, blind_channel_id_hex, bootstrap_capsule_locator_with_bytes,
        ensure_supported_object_bytes, is_valid_object_bytes_shape, new_chaff_object_with_bytes,
        personal_shard_locator, shared_shard_locator,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{keychain::KeychainProvider, protocol::SensitiveString};

/// Relay helper wire protocol version.
pub const RELAY_HELPER_PROTOCOL_VERSION: u32 = 1;
/// Keychain service identifier for optional sync relay bearer tokens.
pub const RELAY_TOKEN_SERVICE: &str = "coyote.vault.relay-token.v1";
/// Maximum JSON frame size accepted over stdio from `coyote-sync-relay` (`64 MiB`).
pub const MAX_RELAY_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Hard execution deadline for a single `coyote-sync-relay` stdio request (`15` seconds).
const RELAY_TIMEOUT: Duration = Duration::from_secs(15);
/// Byte length of the leading `outer_salt || blind_locator` header prefix inside every sync object (`64` bytes).
const LOCATOR_PREFIX_BYTES: usize = SYNC_OUTER_SALT_BYTES + SYNC_BLIND_TAG_BYTES;
/// Maximum number of `.bin` sync objects permitted in a single `<blind_channel_id>/` directory (`8,192`).
const MAX_SYNC_POOL_OBJECTS: usize = 8192;
/// Maximum number of `<64-hex>` subchannel directories scanned during `0x07` emergency capsule discovery (`4,352`).
const MAX_EMERGENCY_SCAN_SUBCHANNELS: usize = 4_352;

/// Validates an ASCII sync relay token (`1..=512` chars, free of whitespace, quotes, backslashes, or control chars).
///
/// # Arguments
/// * `token` - Raw relay bearer token supplied by the caller.
///
/// # Returns
/// * `Ok(Zeroizing<String>)` containing the trimmed canonical ASCII token, or `Err(VaultError::Crypto)` if invalid.
pub fn validate_relay_token(token: &str) -> Result<Zeroizing<String>, VaultError> {
    let trimmed = token.trim_ascii();
    if !(1..=512).contains(&trimmed.len())
        || !trimmed.is_ascii()
        || trimmed.chars().any(|character| {
            character.is_control()
                || character.is_whitespace()
                || character == '"'
                || character == '\''
                || character == '\\'
        })
    {
        return Err(VaultError::Crypto("invalid relay token"));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Abstract binary object transport keyed by `(channel_id_hex, object_id_hex)`.
pub trait SyncTransport: Send + Sync {
    /// Returns a static diagnostic identifier for this sync transport backend.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Static transport backend name `&'static str`.
    fn transport_name(&self) -> &'static str;

    /// Uploads a uniform `512 KiB` encrypted [`CloudSyncFrame`] into `channel_id_hex`.
    ///
    /// # Arguments
    /// * `channel_id_hex` - 64-character lowercase hex blind channel identifier.
    /// * `frame` - Uniform-sized encrypted sync object frame to push.
    ///
    /// # Returns
    /// * `Ok(())` when acknowledged by the transport, or `Err(VaultError)` on validation or transport failure.
    fn push_object(&self, channel_id_hex: &str, frame: &CloudSyncFrame) -> Result<(), VaultError>;

    /// Downloads all encrypted [`CloudSyncFrame`] objects currently stored under `channel_id_hex`.
    ///
    /// # Arguments
    /// * `channel_id_hex` - 64-character lowercase hex blind channel identifier.
    ///
    /// # Returns
    /// * `Ok(Vec<CloudSyncFrame>)` containing validated uniform sync frames, or `Err(VaultError)` on failure.
    fn pull_objects(&self, channel_id_hex: &str) -> Result<Vec<CloudSyncFrame>, VaultError>;
}

/// Identifies non-fatal peer bundle deserialization/key errors in shared-folder pools.
///
/// # Arguments
/// * `error` - [`VaultError`] returned while decoding or verifying a candidate peer bundle.
///
/// # Returns
/// * `true` for [`VaultError::Serialization`] or [`VaultError::InvalidPublicKey`]; `false` otherwise.
pub fn is_invalid_peer_bundle_error(error: &VaultError) -> bool {
    matches!(
        error,
        VaultError::Serialization | VaultError::InvalidPublicKey
    )
}

/// Per-file background watcher state across consecutive ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedPeerState {
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub settled: bool,
    pub rejected_invalid: bool,
}

/// Tracks `(scope, path) -> ObservedPeerState` across watcher ticks so partially-synced cloud files
/// settle across two consecutive ticks before header/body reads, and corrupt objects keep their
/// warning surfaced until removed or replaced without re-reading 512 KiB bodies on every tick.
pub type ObservedPeers = BTreeMap<(Option<Uuid>, PathBuf), ObservedPeerState>;

/// Output of a settled watcher scan.
///
/// Every object falls into exactly one bucket so nothing is silently suppressed:
/// - `frames`: authenticated-locator objects whose full body was read (to be merged).
/// - `newly_ignored`: objects whose header is *not* one of ours (CAS slices or chaff).
/// - `skipped_invalid`: objects whose header authenticated but whose body was malformed; they are
///   remembered for this observer so a corrupted file is not re-read every tick, and the count is
///   surfaced to the user as a bounded, non-secret sync warning.
/// - `transient_failures`: objects that could not be read right now (I/O); they are retried on the
///   next tick instead of being marked as settled.
#[derive(Default)]
pub struct StableScanOutput {
    pub frames: Vec<(CloudSyncFrame, PathBuf)>,
    pub newly_ignored: Vec<[u8; 16]>,
    pub skipped_invalid: usize,
    pub transient_failures: usize,
}

/// Result of one pool-maintenance pass: chaff objects this device just minted and chaff objects
/// it just removed. Callers persist both via `Vault::record_sync_pool_maintenance` so the
/// device's provable-chaff set stays exact.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct PoolMaintenance {
    pub created: Vec<[u8; 16]>,
    pub removed: Vec<[u8; 16]>,
}

impl PoolMaintenance {
    /// Folds a later maintenance pass into this one, cancelling chaff created then removed.
    ///
    /// # Arguments
    /// * `later` - Subsequent [`PoolMaintenance`] delta to merge into `self`.
    ///
    /// # Returns
    /// * `()` after updating `self.created` and `self.removed` in place.
    pub fn absorb(&mut self, later: PoolMaintenance) {
        for id in later.removed {
            if let Some(position) = self.created.iter().position(|created| *created == id) {
                self.created.swap_remove(position);
            } else if !self.removed.contains(&id) {
                self.removed.push(id);
            }
        }
        for id in later.created {
            if !self.created.contains(&id) {
                self.created.push(id);
            }
        }
    }
}

/// Error message used internally when an object ID already exists with different content.
const CONFLICTING_OBJECT: &str = "a different sync object already exists with this name";

/// Number of attempts for filesystem calls that can fail transiently on Windows.
const TRANSIENT_IO_ATTEMPTS: u32 = if cfg!(windows) { 20 } else { 1 };

/// Partitioned `(valid_objects, anomalous_paths)` directory listing for a blind sync channel.
type ClassifiedChannelEntries = (Vec<(PathBuf, [u8; 16])>, Vec<PathBuf>);

/// On Windows, a `.bin` file that another process (a peer daemon on the same machine, or a cloud
/// sync client) is deleting enters a *delete-pending* state in which `metadata`/`open` fail with
/// `ERROR_ACCESS_DENIED` (5), `ERROR_SHARING_VIOLATION` (32), or `ERROR_DELETE_PENDING` (303)
/// until the last handle closes. These clear within milliseconds and must be retried rather than
/// surfaced as a hard sync failure. Always `false` on other platforms.
///
/// # Arguments
/// * `error` - Host OS [`std::io::Error`] returned by `metadata`, `open`, `rename`, or `remove_*`.
///
/// # Returns
/// * `true` on Windows raw OS errors `5`, `32`, or `303`; `false` otherwise.
fn is_transient_windows_io(error: &std::io::Error) -> bool {
    cfg!(windows) && matches!(error.raw_os_error(), Some(5 | 32 | 303))
}

/// Runs `operation`, retrying briefly while it fails with a transient Windows sharing error.
///
/// # Arguments
/// * `operation` - Closure executing a repeatable filesystem call.
///
/// # Returns
/// * `std::io::Result<T>` from the first non-transient attempt or final retry.
fn retry_transient_io<T>(mut operation: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut attempt = 0;
    loop {
        match operation() {
            Err(error)
                if is_transient_windows_io(&error) && attempt + 1 < TRANSIENT_IO_ATTEMPTS =>
            {
                attempt += 1;
                thread::sleep(Duration::from_millis(25));
            }
            result => return result,
        }
    }
}

/// Returns `true` when `error` means the object vanished (deleted by a peer) between listing
/// and reading, which every scanner treats as "skip this object" rather than a failure.
///
/// # Arguments
/// * `error` - [`VaultError`] observed while opening or reading a listed `.bin` object.
///
/// # Returns
/// * `true` when `error` wraps [`std::io::ErrorKind::NotFound`]; `false` otherwise.
fn is_vanished(error: &VaultError) -> bool {
    matches!(error, VaultError::Io(io) if io.kind() == std::io::ErrorKind::NotFound)
}

/// Identifies benign host OS or cloud-sync staging filenames ignored inside `<blind_channel_id>/`.
///
/// # Arguments
/// * `name` - Bare filename inside `<blind_channel_id>/`.
///
/// # Returns
/// * `true` for dotfiles (including `.tmp-*.part` and `.DS_Store`), `thumbs.db`, or `desktop.ini`; `false` otherwise.
fn is_benign_sync_metadata_name(name: &str) -> bool {
    name.starts_with('.')
        || name.eq_ignore_ascii_case("thumbs.db")
        || name.eq_ignore_ascii_case("desktop.ini")
}

#[derive(Default)]
struct ReadTelemetryState {
    target_root: Option<PathBuf>,
    events: Vec<(PathBuf, usize)>,
}

static READ_TELEMETRY: Mutex<ReadTelemetryState> = Mutex::new(ReadTelemetryState {
    target_root: None,
    events: Vec::new(),
});

/// RAII test guard recording `(path, bytes_read)` for every blind-pool object read under `root`.
#[doc(hidden)]
pub struct ReadTelemetryGuard;

/// Installs read-size telemetry scoped to `root` and clears any prior recorded read events.
///
/// # Arguments
/// * `root` - Directory prefix under which blind-pool reads should be recorded.
///
/// # Returns
/// * [`ReadTelemetryGuard`] that clears telemetry state automatically on drop.
#[doc(hidden)]
pub fn install_read_telemetry(root: &Path) -> ReadTelemetryGuard {
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if let Ok(mut guard) = READ_TELEMETRY.lock() {
        guard.target_root = Some(canonical);
        guard.events.clear();
    }
    ReadTelemetryGuard
}

/// Drains and returns all `(path, bytes_read)` events recorded since [`install_read_telemetry`].
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `Vec<(PathBuf, usize)>` of recorded read events in chronological order.
#[doc(hidden)]
pub fn take_read_telemetry_events() -> Vec<(PathBuf, usize)> {
    READ_TELEMETRY
        .lock()
        .ok()
        .map(|mut guard| std::mem::take(&mut guard.events))
        .unwrap_or_default()
}

impl Drop for ReadTelemetryGuard {
    /// Clears the active telemetry root and drains recorded events when the guard leaves scope.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after resetting `READ_TELEMETRY`.
    fn drop(&mut self) {
        if let Ok(mut guard) = READ_TELEMETRY.lock() {
            guard.target_root = None;
            guard.events.clear();
        }
    }
}

/// Appends `(path, byte_len)` to `READ_TELEMETRY` whenever an active telemetry root encloses `path`.
///
/// # Arguments
/// * `path` - Filesystem path of the sync object just read.
/// * `byte_len` - Number of bytes read from `path`.
///
/// # Returns
/// * `()` after recording matching read telemetry.
fn record_read_telemetry(path: &Path, byte_len: usize) {
    if let Ok(mut guard) = READ_TELEMETRY.lock()
        && let Some(root) = guard.target_root.as_ref()
        && path.starts_with(root)
    {
        guard.events.push((path.to_path_buf(), byte_len));
    }
}

/// Deterministic fault injection points for `BlindSyncPool` recovery/crash tests.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncPoolFailpoint {
    /// Fails `write_atomic` with an injected I/O error after `n` successful writes.
    WriteAfterCount(usize),
    /// Immediately aborts the process (`std::process::abort()`) after `n` successful writes.
    AbortAfterWrites(usize),
    /// Fails `purge_channel` with `ErrorKind::PermissionDenied`.
    PurgeChannel,
}

#[derive(Default)]
struct SyncPoolFailpointState {
    target_root: Option<PathBuf>,
    mode: Option<SyncPoolFailpoint>,
    writes_completed: usize,
}

static SYNC_POOL_FAILPOINT: Mutex<SyncPoolFailpointState> = Mutex::new(SyncPoolFailpointState {
    target_root: None,
    mode: None,
    writes_completed: 0,
});

/// RAII test guard scoping a [`SyncPoolFailpoint`] to `root`.
#[doc(hidden)]
pub struct SyncPoolFailpointGuard;

/// Installs a deterministic [`SyncPoolFailpoint`] scoped to writes or purges under `root`.
///
/// # Arguments
/// * `root` - Directory prefix under which the failpoint triggers.
/// * `mode` - [`SyncPoolFailpoint`] behavior to arm.
///
/// # Returns
/// * [`SyncPoolFailpointGuard`] that disarms the failpoint on drop.
#[doc(hidden)]
pub fn install_sync_pool_failpoint(root: &Path, mode: SyncPoolFailpoint) -> SyncPoolFailpointGuard {
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if let Ok(mut guard) = SYNC_POOL_FAILPOINT.lock() {
        guard.target_root = Some(canonical);
        guard.mode = Some(mode);
        guard.writes_completed = 0;
    }
    SyncPoolFailpointGuard
}

impl Drop for SyncPoolFailpointGuard {
    /// Disarms any active [`SyncPoolFailpoint`] and resets the completed-write counter on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after clearing `SYNC_POOL_FAILPOINT`.
    fn drop(&mut self) {
        if let Ok(mut guard) = SYNC_POOL_FAILPOINT.lock() {
            guard.target_root = None;
            guard.mode = None;
            guard.writes_completed = 0;
        }
    }
}

/// Checks whether an armed [`SyncPoolFailpoint::WriteAfterCount`] should fail a write targeting `path`.
///
/// # Arguments
/// * `path` - Destination `.bin` object path about to be written.
///
/// # Returns
/// * `Ok(())` normally, or `Err(VaultError::Io)` when the injected write threshold is reached.
fn check_before_pool_write(path: &Path) -> Result<(), VaultError> {
    if let Ok(guard) = SYNC_POOL_FAILPOINT.lock()
        && let (Some(root), Some(SyncPoolFailpoint::WriteAfterCount(limit))) =
            (guard.target_root.as_ref(), guard.mode)
        && path.starts_with(root)
        && guard.writes_completed >= limit
    {
        return Err(VaultError::Io(std::io::Error::other(
            "injected blind-pool write failure",
        )));
    }
    Ok(())
}

/// Increments the failpoint write counter for `path` and triggers `std::process::abort()` when
/// [`SyncPoolFailpoint::AbortAfterWrites`] reaches its configured count.
///
/// # Arguments
/// * `path` - Destination `.bin` object path whose atomic write just succeeded.
///
/// # Returns
/// * `()` (or aborts the process in crash-recovery failpoint tests).
fn note_after_pool_write(path: &Path) {
    if let Ok(mut guard) = SYNC_POOL_FAILPOINT.lock()
        && let (Some(root), Some(mode)) = (guard.target_root.as_ref(), guard.mode)
        && path.starts_with(root)
    {
        guard.writes_completed = guard.writes_completed.saturating_add(1);
        if let SyncPoolFailpoint::AbortAfterWrites(limit) = mode
            && guard.writes_completed >= limit
        {
            std::process::abort();
        }
    }
}

/// Checks whether [`SyncPoolFailpoint::PurgeChannel`] is armed for `directory`.
///
/// # Arguments
/// * `directory` - Channel directory path about to be purged.
///
/// # Returns
/// * `Ok(())` normally, or `Err(VaultError::Io)` with `PermissionDenied` when armed.
fn check_before_channel_purge(directory: &Path) -> Result<(), VaultError> {
    if let Ok(guard) = SYNC_POOL_FAILPOINT.lock()
        && let (Some(root), Some(SyncPoolFailpoint::PurgeChannel)) =
            (guard.target_root.as_ref(), guard.mode)
        && directory.starts_with(root)
    {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "injected blind-pool channel purge failure",
        )));
    }
    Ok(())
}

/// Ensures `path` exists as a real non-symlink directory inside `<data_dir>` while preserving
/// parent POSIX group/umask and Windows SMB/cloud inherited ACLs (never forcing `0700` or
/// `icacls.exe /inheritance:r` over shared blind-pool directories).
///
/// # Arguments
/// * `path` - `<data_dir>` or `<data_dir>/<blind_channel_id>` directory to create or verify.
///
/// # Returns
/// * `Ok(())` when `path` is a real non-symlink directory, or `Err(VaultError)` on symlink or I/O failure.
fn ensure_sync_channel_directory(path: &Path) -> Result<(), VaultError> {
    if path.as_os_str().is_empty() {
        return Err(VaultError::Crypto("sync directory path cannot be empty"));
    }
    let abs = std::path::absolute(path).map_err(VaultError::Io)?;
    let mut missing: Vec<&Path> = Vec::new();
    let mut cursor = abs.as_path();
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(VaultError::Crypto("sync path must be a real directory"));
                }
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cursor);
                cursor = cursor.parent().ok_or(VaultError::Crypto(
                    "sync directory has no existing ancestor",
                ))?;
            }
            Err(error) => return Err(VaultError::Io(error)),
        }
    }
    for dir in missing.into_iter().rev() {
        match fs::create_dir(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(VaultError::Io(error)),
        }
        let verified = fs::symlink_metadata(dir)?;
        if verified.file_type().is_symlink() || !verified.is_dir() {
            return Err(VaultError::Crypto("sync path must be a real directory"));
        }
    }
    Ok(())
}

/// Exclusively creates a new `.tmp-<uuid>.part` blind-pool ciphertext staging file (`create_new(true)`),
/// writes `bytes`, and flushes `sync_all()` without invoking `icacls.exe /inheritance:r` or forcing
/// `0600` over shared cloud/SMB/POSIX `data_dir` folders.
///
/// # Arguments
/// * `path` - Temporary staging path inside `<data_dir>/<blind_channel_id>/`.
/// * `bytes` - Uniform `512 KiB` (`object_bytes`) AEAD ciphertext frame bytes.
///
/// # Returns
/// * `Ok(())` once durably flushed, or `Err(VaultError)` if `path` already exists or I/O fails.
fn write_new_sync_ciphertext_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    let outcome = (|| -> Result<(), VaultError> {
        use std::io::Write;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = outcome {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

struct ScanFilter<'a> {
    channel: &'a str,
    object_bytes: u32,
    applied: &'a BTreeSet<[u8; 16]>,
    ignored: &'a BTreeSet<[u8; 16]>,
    scope: Option<Uuid>,
}

/// Flat directory-backed `512 KiB` (`Quantum: 8`) blind sync object pool rooted at `data_dir`.
#[derive(Clone)]
pub struct BlindSyncPool {
    root: PathBuf,
}

impl BlindSyncPool {
    /// Opens a `BlindSyncPool` rooted at an existing non-symlink `data_dir`.
    ///
    /// # Arguments
    /// * `root` - Filesystem path to the Vault Data Folder (`data_dir`).
    ///
    /// # Returns
    /// * `Ok(BlindSyncPool)` holding the canonicalized `data_dir` path, or `Err(VaultError)` if `root` is missing, a symlink, or not a directory.
    pub fn new(root: PathBuf) -> Result<Self, VaultError> {
        let metadata = fs::symlink_metadata(&root)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(VaultError::Crypto(
                "Vault Data Folder must be a real directory",
            ));
        }
        Ok(Self {
            root: fs::canonicalize(root)?,
        })
    }

    /// Borrows the canonical `data_dir` root path of this blind sync pool.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Shared `&Path` slice pointing to `data_dir`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Validates a 64-char lowercase hex `<blind_channel_id>` and returns `<data_dir>/<blind_channel_id>`.
    ///
    /// # Arguments
    /// * `blind_channel_id` - 64-character lowercase hex channel directory name.
    ///
    /// # Returns
    /// * `Ok(PathBuf)` pointing to `<data_dir>/<blind_channel_id>`, or `Err(VaultError::Serialization)` if malformed or uppercase.
    pub fn channel_path(&self, blind_channel_id: &str) -> Result<PathBuf, VaultError> {
        let _: [u8; 32] = coyote_vault_core::sync::parse_hex_array(blind_channel_id)?;
        if blind_channel_id
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
        {
            return Err(VaultError::Serialization);
        }
        Ok(self.root.join(blind_channel_id))
    }

    /// Ensures `path` (and its immediate parent if present) exists as a real non-symlink directory
    /// while preserving parent POSIX/SMB/cloud sync ACLs.
    ///
    /// # Arguments
    /// * `path` - Target directory path to create or validate.
    ///
    /// # Returns
    /// * `Ok(())` when `path` is a valid non-symlink directory, or `Err(VaultError)` on symlink or I/O failure.
    fn prepare_directory(&self, path: &Path) -> Result<(), VaultError> {
        if let Some(parent) = path.parent() {
            ensure_sync_channel_directory(parent)?;
        }
        ensure_sync_channel_directory(path)
    }

    /// Validates `channel` and creates `<data_dir>/<channel>` as a private directory if not yet present.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    ///
    /// # Returns
    /// * `Ok(PathBuf)` directory path `<data_dir>/<channel>`, or `Err(VaultError)` on validation/creation failure.
    fn prepare_channel(&self, channel: &str) -> Result<PathBuf, VaultError> {
        let directory = self.channel_path(channel)?;
        self.prepare_directory(&directory)?;
        Ok(directory)
    }

    /// Computes `<data_dir>/<channel>/<object_id_hex>.bin` for a 16-byte object ID.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `id` - 16-byte binary sync object identifier.
    ///
    /// # Returns
    /// * `Ok(PathBuf)` to the `.bin` object file, or `Err(VaultError::Serialization)` if `channel` is invalid.
    pub(crate) fn object_path(&self, channel: &str, id: &[u8; 16]) -> Result<PathBuf, VaultError> {
        Ok(self
            .channel_path(channel)?
            .join(format!("{}.bin", coyote_vault_core::sync::hex_lower(id))))
    }

    /// Atomically stages `bytes` of exact `object_bytes` length via `.tmp-<uuid>.part` (`0600` + `fsync`)
    /// and renames it to `path`, failing closed if `path` already exists.
    ///
    /// # Arguments
    /// * `path` - Destination `<id_hex>.bin` path inside `<data_dir>/<channel>/`.
    /// * `bytes` - Ciphertext frame slice of exact length `object_bytes`.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(())` once renamed and parent-synced, or `Err(VaultError)` on size mismatch, existing destination, failpoint, or I/O error.
    fn write_atomic(path: &Path, bytes: &[u8], object_bytes: u32) -> Result<(), VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        if bytes.len() != object_bytes as usize {
            return Err(VaultError::Serialization);
        }
        check_before_pool_write(path)?;
        let parent = path
            .parent()
            .ok_or(VaultError::Crypto("invalid sync output path"))?;
        let metadata = fs::symlink_metadata(parent)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(VaultError::Crypto("invalid sync parent directory"));
        }
        if path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("sync object already exists"));
        }
        let temporary = parent.join(format!(".tmp-{}.part", Uuid::new_v4()));
        let result = (|| {
            write_new_sync_ciphertext_file(&temporary, bytes)?;
            retry_transient_io(|| fs::rename(&temporary, path))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
            return result;
        }
        crate::atomic_fs::best_effort_sync_parent_dir(parent);
        note_after_pool_write(path);
        Ok(())
    }

    /// Atomically writes a `512 KiB` (`v1`) object frame via `.tmp-<uuid>.part` + `fsync` + `rename`.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `frame` - `512 KiB` encrypted [`CloudSyncFrame`] to persist.
    ///
    /// # Returns
    /// * `Ok(true)` when newly created, `Ok(false)` when an identical retry object already existed, or `Err(VaultError)` on conflict/I/O error.
    pub fn write_object(&self, channel: &str, frame: &CloudSyncFrame) -> Result<bool, VaultError> {
        self.write_object_for_bytes(channel, frame, SYNC_OBJECT_BYTES_V1)
    }

    /// Atomically writes an object frame of `object_bytes` into `<data_dir>/<channel>/<id_hex>.bin`.
    ///
    /// Returns `Ok(false)` only when an object with this ID already exists **and is byte-for-byte
    /// identical** (an idempotent retry). Any other existing object fails closed: a same-sized but
    /// different file is never mistaken for a successful write. Content-addressed CAS slices,
    /// whose bytes legitimately differ between writers, use [`Self::write_cas_object_for_bytes`].
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `frame` - Encrypted [`CloudSyncFrame`] of length `object_bytes`.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(true)` if newly written, `Ok(false)` if byte-identical in constant time, or `Err(VaultError)` on conflict or I/O error.
    pub fn write_object_for_bytes(
        &self,
        channel: &str,
        frame: &CloudSyncFrame,
        object_bytes: u32,
    ) -> Result<bool, VaultError> {
        self.write_object_checked(channel, frame, object_bytes, |existing| {
            bool::from(existing.bytes.as_slice().ct_eq(frame.bytes.as_slice()))
        })
    }

    /// Writes a sealed CAS slice for the channel described by `secrets`, accepting an existing
    /// object only if it authenticates under that channel (see [`Self::write_cas_object_for_bytes`]).
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `frame` - Content-addressed encrypted CAS slice frame (`kind = 0x04`).
    /// * `secrets` - [`SyncChannelSecrets`] used to authenticate any pre-existing same-ID CAS slice.
    ///
    /// # Returns
    /// * `Ok(true)` when newly written or atomically repaired, `Ok(false)` when a valid slice already exists, or `Err(VaultError)`.
    pub fn write_cas_blob(
        &self,
        channel: &str,
        frame: &CloudSyncFrame,
        secrets: &SyncChannelSecrets,
    ) -> Result<bool, VaultError> {
        self.write_cas_object_for_bytes(channel, frame, secrets.object_bytes, |existing| {
            coyote_vault_core::sync::open_cas_blob(secrets, &existing.id, existing).is_ok()
        })
    }

    /// Re-quantizes `channel` using `vault`'s persisted provable-chaff set, pre-recording planned
    /// decoy IDs in SQLite before writing `.bin` files so an abrupt crash mid-quantization never
    /// strands untracked decoys.
    ///
    /// # Arguments
    /// * `vault` - Mutable unlocked [`coyote_vault_core::storage::Vault`] persisting `local_chaff_ids`.
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `structured_ids` - Known real (non-chaff) object IDs currently active for this vault.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(())` once pool quantization and SQLite chaff-tracking commits succeed, or `Err(VaultError)`.
    pub fn quantize_pool_for_vault(
        &self,
        vault: &mut coyote_vault_core::storage::Vault,
        channel: &str,
        structured_ids: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
    ) -> Result<(), VaultError> {
        let local_chaff = vault.sync_local_chaff_ids(channel)?;
        let maintenance = self.ensure_pool_quantized_with_hook(
            channel,
            structured_ids,
            &local_chaff,
            object_bytes,
            |planned_created| vault.record_sync_pool_maintenance(channel, planned_created, &[]),
        )?;
        vault.record_sync_pool_maintenance(channel, &maintenance.created, &maintenance.removed)
    }

    /// Writes a content-addressed CAS attachment slice (`0x04`).
    ///
    /// CAS IDs are derived from the plaintext chunk, but every writer seals it under fresh random
    /// salts, so two devices legitimately produce different bytes for the same ID. An existing
    /// object is therefore accepted only if `existing_is_valid` authenticates it (callers pass
    /// `open_cas_blob`); an existing object that fails authentication is a corrupted or forged
    /// slice and is atomically **replaced** with the freshly sealed one.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `frame` - Newly sealed CAS [`CloudSyncFrame`].
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `existing_is_valid` - Predicate verifying cryptographic authenticity of an already-present `.bin` file.
    ///
    /// # Returns
    /// * `Ok(true)` if created or atomically replaced, `Ok(false)` if an authenticated copy already existed, or `Err(VaultError)`.
    pub fn write_cas_object_for_bytes(
        &self,
        channel: &str,
        frame: &CloudSyncFrame,
        object_bytes: u32,
        existing_is_valid: impl Fn(&CloudSyncFrame) -> bool,
    ) -> Result<bool, VaultError> {
        match self.write_object_checked(channel, frame, object_bytes, &existing_is_valid) {
            Err(VaultError::Crypto(message)) if message == CONFLICTING_OBJECT => {
                let path = self.object_path(channel, &frame.id)?;
                Self::replace_atomic(&path, &frame.bytes, object_bytes)?;
                Ok(true)
            }
            result => result,
        }
    }

    /// Writes `frame` to `<data_dir>/<channel>/<id_hex>.bin` if absent, or validates any existing
    /// object (including concurrent writer races) with `existing_matches`.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `frame` - Encrypted [`CloudSyncFrame`] to write.
    /// * `object_bytes` - Supported uniform object byte size.
    /// * `existing_matches` - Closure returning `true` when an existing `.bin` satisfies idempotency.
    ///
    /// # Returns
    /// * `Ok(true)` when newly written, `Ok(false)` when `existing_matches` accepts an existing file, or `Err(VaultError)` on conflict/I/O error.
    fn write_object_checked(
        &self,
        channel: &str,
        frame: &CloudSyncFrame,
        object_bytes: u32,
        existing_matches: impl Fn(&CloudSyncFrame) -> bool,
    ) -> Result<bool, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        if frame.bytes.len() != object_bytes as usize {
            return Err(VaultError::Serialization);
        }
        self.prepare_channel(channel)?;
        let path = self.object_path(channel, &frame.id)?;
        let verify_existing = || -> Result<bool, VaultError> {
            match read_sync_object_for_bytes(&path, frame.id, object_bytes) {
                Ok(existing) if existing_matches(&existing) => Ok(false),
                Ok(_) | Err(VaultError::AuthenticationFailed) => {
                    Err(VaultError::Crypto(CONFLICTING_OBJECT))
                }
                Err(error) => Err(error),
            }
        };
        if fs::symlink_metadata(&path).is_ok() {
            return verify_existing();
        }
        match Self::write_atomic(&path, &frame.bytes, object_bytes) {
            Ok(()) => Ok(true),
            // Lost a race with another writer creating the same ID: accept only if verified.
            Err(error) => match fs::symlink_metadata(&path) {
                Ok(_) => verify_existing(),
                Err(_) => Err(error),
            },
        }
    }

    /// Atomically replaces an existing (corrupted) regular `.bin` object with `bytes` via temp file + rename.
    ///
    /// # Arguments
    /// * `path` - Existing regular non-symlink `.bin` object path to overwrite.
    /// * `bytes` - Replacement ciphertext slice of exact length `object_bytes`.
    /// * `object_bytes` - Supported uniform object byte size.
    ///
    /// # Returns
    /// * `Ok(())` on durable atomic replacement, or `Err(VaultError)` if `path` is a symlink/non-file or I/O fails.
    fn replace_atomic(path: &Path, bytes: &[u8], object_bytes: u32) -> Result<(), VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        if bytes.len() != object_bytes as usize {
            return Err(VaultError::Serialization);
        }
        check_before_pool_write(path)?;
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(VaultError::Crypto("invalid existing sync object"));
        }
        let parent = path
            .parent()
            .ok_or(VaultError::Crypto("invalid sync output path"))?;
        let temporary = parent.join(format!(".tmp-{}.part", Uuid::new_v4()));
        let result = (|| {
            write_new_sync_ciphertext_file(&temporary, bytes)?;
            crate::atomic_fs::replace_file(&temporary, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
            return result;
        }
        note_after_pool_write(path);
        Ok(())
    }

    /// Locates and authenticates the highest-`policy_epoch` Emergency Capsule (`kind = 0x07`)
    /// across `<data_dir>/<64-hex>/*.bin` (or `<data_dir>/*.bin` when `self.root` itself is named
    /// as a 64-character lowercase hex blind channel directory), capping enumerated `<64-hex>`
    /// subchannels to `MAX_EMERGENCY_SCAN_SUBCHANNELS` (`4,352`).
    ///
    /// Probes the `64`-byte (`outer_salt || blind_locator`) prefix under `locator_key` first on
    /// `SYNC_OBJECT_BYTES_V1` (`524,288`-byte) regular non-symlink objects, reading the full
    /// `512 KiB` frame and authenticating [`coyote_vault_core::emergency::open_emergency_capsule_object`]
    /// strictly when [`coyote_vault_core::emergency::probe_emergency_locator`] matches, and
    /// falling back to `64`-byte locator probes across [`FUTURE_PROBE_OBJECT_BYTES`] (`1..=8 MiB`)
    /// when no `v1` capsule matches so future `0x07` block sizes surface [`VaultError::UpdateRequired`].
    ///
    /// # Arguments
    /// * `locator_key` - 32-byte emergency locator key ($K_{\text{loc}}$) unwrapped from `CYEL1`.
    ///
    /// # Returns
    /// * `Ok((normalized_data_dir, channel_hex, frame, body))` for the highest `(policy_epoch, object_id)`
    ///   authenticated `0x07` capsule, `Err(VaultError::UpdateRequired)` if a future `1..=8 MiB` `0x07`
    ///   capsule authenticates under `locator_key`, or `Err(VaultError::AuthenticationFailed)` if none match.
    pub fn find_latest_emergency_capsule(
        &self,
        locator_key: &[u8; 32],
    ) -> Result<
        (
            PathBuf,
            String,
            CloudSyncFrame,
            coyote_vault_core::emergency::EmergencyCapsuleBody,
        ),
        VaultError,
    > {
        let object_bytes = SYNC_OBJECT_BYTES_V1;
        let mut first_fault: Option<VaultError> = None;
        let mut candidate_pools: Vec<(PathBuf, String)> = Vec::new();
        if let Some(self_name) = self.root.file_name().and_then(|name| name.to_str())
            && validate_channel(self_name).is_ok()
            && let Some(parent) = self.root.parent()
        {
            candidate_pools.push((parent.to_path_buf(), self_name.to_owned()));
        }
        match fs::read_dir(&self.root) {
            Ok(entries) => {
                let mut subchannel_heap: BinaryHeap<String> = BinaryHeap::new();
                for entry in entries {
                    let path = match entry {
                        Ok(entry) => entry.path(),
                        Err(err) => {
                            first_fault.get_or_insert(VaultError::Io(err));
                            continue;
                        }
                    };
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if validate_channel(name).is_err() {
                        continue;
                    }
                    if subchannel_heap.len() >= MAX_EMERGENCY_SCAN_SUBCHANNELS
                        && subchannel_heap
                            .peek()
                            .is_some_and(|max_name| name >= max_name.as_str())
                    {
                        continue;
                    }
                    let meta = match retry_transient_io(|| fs::symlink_metadata(&path)) {
                        Ok(meta) => meta,
                        Err(err) => {
                            first_fault.get_or_insert(VaultError::Io(err));
                            continue;
                        }
                    };
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        if subchannel_heap.len() >= MAX_EMERGENCY_SCAN_SUBCHANNELS {
                            let _ = subchannel_heap.pop();
                        }
                        subchannel_heap.push(name.to_owned());
                    }
                }
                for channel_hex in subchannel_heap.into_sorted_vec() {
                    candidate_pools.push((self.root.clone(), channel_hex));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                first_fault.get_or_insert(VaultError::Io(err));
            }
        }

        let mut latest: Option<(
            PathBuf,
            String,
            CloudSyncFrame,
            coyote_vault_core::emergency::EmergencyCapsuleBody,
        )> = None;
        for (pool_root, channel_hex) in &candidate_pools {
            let Ok(channel_bytes) = coyote_vault_core::sync::parse_hex_array::<32>(channel_hex)
            else {
                continue;
            };
            let pool = match BlindSyncPool::new(pool_root.clone()) {
                Ok(pool) => pool,
                Err(error) => {
                    first_fault.get_or_insert(error);
                    continue;
                }
            };
            let paths = match pool.object_paths_for_bytes(channel_hex, object_bytes) {
                Ok(paths) => paths,
                Err(error) => {
                    first_fault.get_or_insert(error);
                    continue;
                }
            };
            for path in paths {
                let id = match object_id_from_path(&path) {
                    Ok(id) => id,
                    Err(error) => {
                        first_fault.get_or_insert(error);
                        continue;
                    }
                };
                let prefix = match read_sync_locator_prefix_for_bytes(&path, object_bytes) {
                    Ok(prefix) => prefix,
                    Err(error) if is_vanished(&error) => continue,
                    Err(VaultError::AuthenticationFailed | VaultError::Serialization) => continue,
                    Err(VaultError::Io(ref io_err))
                        if io_err.kind() == std::io::ErrorKind::UnexpectedEof =>
                    {
                        continue;
                    }
                    Err(error) => {
                        first_fault.get_or_insert(error);
                        continue;
                    }
                };
                let Ok(Some(_descriptor)) = coyote_vault_core::emergency::probe_emergency_locator(
                    locator_key,
                    &channel_bytes,
                    object_bytes,
                    &id,
                    prefix.as_slice(),
                ) else {
                    continue;
                };
                let frame = match read_sync_object_for_bytes(&path, id, object_bytes) {
                    Ok(frame) => frame,
                    Err(error) if is_vanished(&error) => continue,
                    Err(VaultError::AuthenticationFailed | VaultError::Serialization) => continue,
                    Err(VaultError::Io(ref io_err))
                        if io_err.kind() == std::io::ErrorKind::UnexpectedEof =>
                    {
                        continue;
                    }
                    Err(error) => {
                        first_fault.get_or_insert(error);
                        continue;
                    }
                };
                let Ok(body) = coyote_vault_core::emergency::open_emergency_capsule_object(
                    locator_key,
                    &channel_bytes,
                    object_bytes,
                    &frame,
                ) else {
                    continue;
                };
                if coyote_vault_core::sync::hex_lower(&body.blind_channel_id) != *channel_hex {
                    continue;
                }
                let replace = latest.as_ref().is_none_or(|(_, _, prev_frame, prev_body)| {
                    body.policy_epoch > prev_body.policy_epoch
                        || (body.policy_epoch == prev_body.policy_epoch && id > prev_frame.id)
                });
                if replace {
                    latest = Some((pool_root.clone(), channel_hex.clone(), frame, body));
                }
            }
        }
        if let Some(found) = latest {
            return Ok(found);
        }

        for &future_bytes in FUTURE_PROBE_OBJECT_BYTES {
            for (pool_root, channel_hex) in &candidate_pools {
                let Ok(channel_bytes) = coyote_vault_core::sync::parse_hex_array::<32>(channel_hex)
                else {
                    continue;
                };
                let Ok(pool) = BlindSyncPool::new(pool_root.clone()) else {
                    continue;
                };
                let Ok(paths) = pool.object_paths_for_bytes(channel_hex, future_bytes) else {
                    continue;
                };
                for path in paths {
                    let Ok(id) = object_id_from_path(&path) else {
                        continue;
                    };
                    let Ok(prefix) = read_sync_locator_prefix_for_bytes(&path, future_bytes) else {
                        continue;
                    };
                    if matches!(
                        coyote_vault_core::emergency::probe_emergency_locator(
                            locator_key,
                            &channel_bytes,
                            future_bytes,
                            &id,
                            prefix.as_slice(),
                        ),
                        Ok(Some(_))
                    ) {
                        return Err(VaultError::UpdateRequired {
                            required_object_bytes: future_bytes,
                        });
                    }
                }
            }
        }

        Err(first_fault.unwrap_or(VaultError::AuthenticationFailed))
    }

    /// Locates and reads the highest-sequence Setup Capsule (`kind = 0x01`) in `<data_dir>/<channel>/`.
    ///
    /// # Arguments
    /// * `sync_root_key` - 32-byte sync root key derived from the `CYQ1` recovery seed.
    ///
    /// # Returns
    /// * `Ok(CloudSyncFrame)` for the newest authenticated Setup Capsule, or `Err(VaultError::AuthenticationFailed)` if none exists.
    pub fn read_capsule(&self, sync_root_key: &[u8; 32]) -> Result<CloudSyncFrame, VaultError> {
        self.read_capsule_for_bytes(sync_root_key, SYNC_OBJECT_BYTES_V1)
    }

    /// Locates and reads the highest-sequence Setup Capsule (`0x01`) for `object_bytes` using
    /// uniform full-object (`object_bytes`) reads across all candidates.
    ///
    /// # Arguments
    /// * `sync_root_key` - 32-byte sync root key derived from the `CYQ1` recovery seed.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(CloudSyncFrame)` for the highest `(sequence, object_id)` Setup Capsule, or `Err(VaultError)` if absent or unreadable.
    pub fn read_capsule_for_bytes(
        &self,
        sync_root_key: &[u8; 32],
        object_bytes: u32,
    ) -> Result<CloudSyncFrame, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        let channel = blind_channel_id_hex(sync_root_key, object_bytes)?;
        let mut latest: Option<(u64, CloudSyncFrame)> = None;
        for path in self.object_paths_for_bytes(&channel, object_bytes)? {
            let id = object_id_from_path(&path)?;
            let frame = match read_sync_object_for_bytes(&path, id, object_bytes) {
                Ok(frame) => frame,
                Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let prefix = frame
                .bytes
                .get(..LOCATOR_PREFIX_BYTES)
                .ok_or(VaultError::Serialization)?;
            if let Some(sequence) =
                bootstrap_capsule_locator_with_bytes(sync_root_key, object_bytes, &id, prefix)?
                && latest.as_ref().is_none_or(|(previous, previous_frame)| {
                    sequence > *previous || (sequence == *previous && id > previous_frame.id)
                })
            {
                latest = Some((sequence, frame));
            }
        }
        latest
            .map(|(_, frame)| frame)
            .ok_or(VaultError::AuthenticationFailed)
    }

    /// Scans `<data_dir>/<blind_channel_id>/` immediately for unapplied personal `0x02`/`0x03`
    /// shards, skipping both `applied` and `ignored` object IDs before touching disk and
    /// performing uniform full-object (`object_bytes`) reads on every unclassified `.bin` file.
    ///
    /// # Arguments
    /// * `channel` - [`SyncChannelSecrets`] authenticating personal shard locators.
    /// * `applied` - Object IDs already merged into local SQLite state.
    /// * `ignored` - Object IDs previously classified as non-shard objects (chaff, Setup Capsules, CAS slices).
    ///
    /// # Returns
    /// * `Ok((matching_frames, newly_ignored_ids))`, or `Err(VaultError)` on I/O or format error.
    pub fn personal_frames(
        &self,
        channel: &SyncChannelSecrets,
        applied: &BTreeSet<[u8; 16]>,
        ignored: &BTreeSet<[u8; 16]>,
    ) -> Result<(Vec<CloudSyncFrame>, Vec<[u8; 16]>), VaultError> {
        ensure_supported_object_bytes(channel.object_bytes)?;
        let channel_hex = channel.blind_channel_id_hex()?;
        let mut frames = Vec::new();
        let mut newly_ignored = Vec::new();
        for path in self.object_paths_for_bytes(&channel_hex, channel.object_bytes)? {
            let id = object_id_from_path(&path)?;
            if applied.contains(&id) || ignored.contains(&id) {
                continue;
            }
            let frame = match read_sync_object_for_bytes(&path, id, channel.object_bytes) {
                Ok(frame) => frame,
                Err(error) if is_vanished(&error) => continue,
                Err(error) => return Err(error),
            };
            let prefix = frame
                .bytes
                .get(..LOCATOR_PREFIX_BYTES)
                .ok_or(VaultError::Serialization)?;
            if personal_shard_locator(channel, &id, prefix)?.is_some() {
                frames.push(frame);
            } else {
                newly_ignored.push(id);
            }
        }
        Ok((frames, newly_ignored))
    }

    /// Returns `(has_checkpoint, newly_ignored)` indicating whether `<data_dir>/<channel>/`
    /// already contains at least one authenticated `0x06` shared-folder checkpoint shard, skipping
    /// known `ignored` non-shard IDs and scanning all remaining unclassified candidates uniformly
    /// without early-returning mid-directory.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex shared-folder blind channel ID.
    /// * `discovery_key` - 32-byte shared-folder discovery key authenticating shard locators.
    /// * `folder_id` - Shared folder [`Uuid`].
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `ignored` - Object IDs already classified as non-shard objects.
    ///
    /// # Returns
    /// * `Ok((found_checkpoint, newly_ignored_ids))`, or `Err(VaultError)` on I/O or validation error.
    pub fn has_shared_checkpoint(
        &self,
        channel: &str,
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
        object_bytes: u32,
        ignored: &BTreeSet<[u8; 16]>,
    ) -> Result<(bool, Vec<[u8; 16]>), VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        let mut found_checkpoint = false;
        let mut newly_ignored = Vec::new();
        for path in self.object_paths_for_bytes(channel, object_bytes)? {
            let id = object_id_from_path(&path)?;
            if ignored.contains(&id) {
                continue;
            }
            let frame = match read_sync_object_for_bytes(&path, id, object_bytes) {
                Ok(frame) => frame,
                Err(error) if is_vanished(&error) => continue,
                Err(error) => return Err(error),
            };
            let prefix = frame
                .bytes
                .get(..LOCATOR_PREFIX_BYTES)
                .ok_or(VaultError::Serialization)?;
            match shared_shard_locator(discovery_key, folder_id, object_bytes, &id, prefix)? {
                Some(descriptor) => {
                    if descriptor.kind == 0x06 {
                        found_checkpoint = true;
                    }
                }
                None => newly_ignored.push(id),
            }
        }
        Ok((found_checkpoint, newly_ignored))
    }

    /// Scans a shared-folder channel directory immediately for `0x05`/`0x06` shards, skipping
    /// `ignored` non-matching object IDs and performing uniform full-object first-touch reads.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex shared-folder blind channel ID.
    /// * `discovery_key` - 32-byte shared-folder discovery key.
    /// * `folder_id` - Shared folder [`Uuid`].
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `ignored` - Object IDs previously determined not to be shared shards for `folder_id`.
    ///
    /// # Returns
    /// * `Ok((matching_frames, newly_ignored_ids))`, or `Err(VaultError)` on directory or object read failure.
    pub fn shared_frames_filtered(
        &self,
        channel: &str,
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
        object_bytes: u32,
        ignored: &BTreeSet<[u8; 16]>,
    ) -> Result<(Vec<CloudSyncFrame>, Vec<[u8; 16]>), VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        let mut frames = Vec::new();
        let mut newly_ignored = Vec::new();
        for path in self.object_paths_for_bytes(channel, object_bytes)? {
            let id = object_id_from_path(&path)?;
            if ignored.contains(&id) {
                continue;
            }
            let frame = match read_sync_object_for_bytes(&path, id, object_bytes) {
                Ok(frame) => frame,
                Err(error) if is_vanished(&error) => continue,
                Err(error) => return Err(error),
            };
            let prefix = frame
                .bytes
                .get(..LOCATOR_PREFIX_BYTES)
                .ok_or(VaultError::Serialization)?;
            if shared_shard_locator(discovery_key, folder_id, object_bytes, &id, prefix)?.is_some()
            {
                frames.push(frame);
            } else {
                newly_ignored.push(id);
            }
        }
        Ok((frames, newly_ignored))
    }

    /// Scans a shared-folder channel directory immediately for all `0x05`/`0x06` shards without an ignore filter.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex shared-folder blind channel ID.
    /// * `discovery_key` - 32-byte shared-folder discovery key.
    /// * `folder_id` - Shared folder [`Uuid`].
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(Vec<CloudSyncFrame>)` of authenticated shared-folder shard frames, or `Err(VaultError)`.
    pub fn shared_frames(
        &self,
        channel: &str,
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
        object_bytes: u32,
    ) -> Result<Vec<CloudSyncFrame>, VaultError> {
        let empty = BTreeSet::new();
        let (frames, _) =
            self.shared_frames_filtered(channel, discovery_key, folder_id, object_bytes, &empty)?;
        Ok(frames)
    }

    /// Performs one two-tick-settled background watcher scan over `filter.channel`, waiting for
    /// `(len, mtime)` stability before reading full objects and persisting `rejected_invalid` state
    /// across subsequent ticks so corrupt files keep their warning active without re-reading `512 KiB` bodies.
    ///
    /// # Arguments
    /// * `filter` - [`ScanFilter`] specifying channel, `object_bytes`, `applied`/`ignored` sets, and observer scope.
    /// * `observed` - Mutable [`ObservedPeers`] tracking `(len, modified, settled, rejected_invalid)` across ticks.
    /// * `locator` - Closure authenticating the 64-byte `outer_salt || blind_locator` header prefix.
    ///
    /// # Returns
    /// * `Ok(StableScanOutput)` classifying settled frames, newly ignored IDs, skipped invalid files, and transient I/O retries, or `Err(VaultError)`.
    fn stable_scan<F>(
        &self,
        filter: ScanFilter<'_>,
        observed: &mut ObservedPeers,
        mut locator: F,
    ) -> Result<StableScanOutput, VaultError>
    where
        F: FnMut(&[u8; 16], &[u8]) -> Result<Option<ShardDescriptor>, VaultError>,
    {
        let ScanFilter {
            channel,
            object_bytes,
            applied,
            ignored,
            scope,
        } = filter;
        ensure_supported_object_bytes(object_bytes)?;
        let (valid_entries, anomalies) = self.enumerate_channel_entries(channel, object_bytes)?;
        let mut output = StableScanOutput::default();
        let mut seen = BTreeSet::new();

        // Track partial cloud downloads (`len < object_bytes`) and unexpected foreign entries:
        // actively-changing files remain unsettled without error; entries unchanged across >= 2
        // ticks become `rejected_invalid` (`skipped_invalid`) without aborting the sync loop.
        for path in anomalies {
            let Ok(metadata) = retry_transient_io(|| fs::symlink_metadata(&path)) else {
                continue;
            };
            let signature = (metadata.len(), metadata.modified().ok());
            let key = (scope, path);
            seen.insert(key.clone());
            if let Some(&previous) = observed.get(&key)
                && previous.rejected_invalid
                && previous.len == signature.0
                && previous.modified == signature.1
            {
                output.skipped_invalid = output.skipped_invalid.saturating_add(1);
                continue;
            }
            let stable = observed.get(&key).is_some_and(|previous| {
                previous.len == signature.0 && previous.modified == signature.1
            });
            let state = observed.entry(key).or_insert(ObservedPeerState {
                len: signature.0,
                modified: signature.1,
                settled: false,
                rejected_invalid: false,
            });
            if state.len != signature.0 || state.modified != signature.1 {
                *state = ObservedPeerState {
                    len: signature.0,
                    modified: signature.1,
                    settled: false,
                    rejected_invalid: false,
                };
                continue;
            }
            if stable {
                state.settled = true;
                state.rejected_invalid = true;
                output.skipped_invalid = output.skipped_invalid.saturating_add(1);
            }
        }

        for (path, id) in valid_entries {
            let key = (scope, path.clone());
            if let Some(&previous) = observed.get(&key)
                && previous.rejected_invalid
            {
                let Ok(metadata) = retry_transient_io(|| fs::symlink_metadata(&path)) else {
                    continue;
                };
                let signature = (metadata.len(), metadata.modified().ok());
                if previous.len == signature.0 && previous.modified == signature.1 {
                    seen.insert(key);
                    output.skipped_invalid = output.skipped_invalid.saturating_add(1);
                    continue;
                }
            }
            if applied.contains(&id) || ignored.contains(&id) {
                continue;
            }
            seen.insert(key.clone());
            let Ok(metadata) = retry_transient_io(|| fs::symlink_metadata(&path)) else {
                continue;
            };
            let signature = (metadata.len(), metadata.modified().ok());
            let stable = observed.get(&key).is_some_and(|previous| {
                previous.len == signature.0 && previous.modified == signature.1
            });
            let state = observed.entry(key).or_insert(ObservedPeerState {
                len: signature.0,
                modified: signature.1,
                settled: false,
                rejected_invalid: false,
            });
            if state.len != signature.0 || state.modified != signature.1 {
                *state = ObservedPeerState {
                    len: signature.0,
                    modified: signature.1,
                    settled: false,
                    rejected_invalid: false,
                };
                continue;
            }
            if state.settled || !stable {
                if state.rejected_invalid {
                    output.skipped_invalid = output.skipped_invalid.saturating_add(1);
                }
                continue;
            }
            match read_sync_object_for_bytes(&path, id, object_bytes) {
                Ok(frame) => {
                    let locator_result = frame
                        .bytes
                        .get(..LOCATOR_PREFIX_BYTES)
                        .ok_or(VaultError::Serialization)
                        .and_then(|prefix| locator(&id, prefix));
                    match locator_result {
                        Ok(Some(_)) => output.frames.push((frame, path)),
                        Ok(None) => {
                            state.settled = true;
                            output.newly_ignored.push(id);
                        }
                        Err(_) => {
                            state.settled = true;
                            state.rejected_invalid = true;
                            output.skipped_invalid = output.skipped_invalid.saturating_add(1);
                        }
                    }
                }
                Err(error) if is_vanished(&error) => {}
                // Transient read failure: leave unsettled so the next tick retries it.
                Err(VaultError::Io(_)) => {
                    output.transient_failures = output.transient_failures.saturating_add(1);
                }
                Err(_) => {
                    state.settled = true;
                    state.rejected_invalid = true;
                    output.skipped_invalid = output.skipped_invalid.saturating_add(1);
                }
            }
        }
        observed.retain(|key, _| key.0 != scope || seen.contains(key));
        Ok(output)
    }

    /// Background watcher scan skipping `applied` and `ignored` IDs without opening `.bin` files.
    ///
    /// # Arguments
    /// * `channel` - [`SyncChannelSecrets`] for the active personal sync channel.
    /// * `applied` - Object IDs already applied to local SQLite state.
    /// * `ignored` - Object IDs already classified as non-personal-shard files.
    /// * `observed` - Mutable [`ObservedPeers`] tracking two-tick stability and rejected corrupt files.
    ///
    /// # Returns
    /// * `Ok(StableScanOutput)` for the current personal watcher tick, or `Err(VaultError)`.
    pub fn stable_personal_frames(
        &self,
        channel: &SyncChannelSecrets,
        applied: &BTreeSet<[u8; 16]>,
        ignored: &BTreeSet<[u8; 16]>,
        observed: &mut ObservedPeers,
    ) -> Result<StableScanOutput, VaultError> {
        let channel_hex = channel.blind_channel_id_hex()?;
        self.stable_scan(
            ScanFilter {
                channel: &channel_hex,
                object_bytes: channel.object_bytes,
                applied,
                ignored,
                scope: None,
            },
            observed,
            |id, prefix| personal_shard_locator(channel, id, prefix),
        )
    }

    /// Background watcher scan for shared-folder `0x05`/`0x06` shards.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex shared-folder blind channel ID.
    /// * `discovery_key` - 32-byte shared-folder discovery key.
    /// * `folder_id` - Shared folder [`Uuid`] scoping `observed` entries.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `ignored` - Object IDs already classified as non-shard files for `folder_id`.
    /// * `observed` - Mutable [`ObservedPeers`] tracking two-tick stability and corrupt entries.
    ///
    /// # Returns
    /// * `Ok(StableScanOutput)` for the current shared-folder watcher tick, or `Err(VaultError)`.
    pub fn stable_shared_frames(
        &self,
        channel: &str,
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
        object_bytes: u32,
        ignored: &BTreeSet<[u8; 16]>,
        observed: &mut ObservedPeers,
    ) -> Result<StableScanOutput, VaultError> {
        let empty = BTreeSet::new();
        self.stable_scan(
            ScanFilter {
                channel,
                object_bytes,
                applied: &empty,
                ignored,
                scope: Some(*folder_id),
            },
            observed,
            |id, prefix| shared_shard_locator(discovery_key, folder_id, object_bytes, id, prefix),
        )
    }

    /// Marks `(scope, path)` as settled and valid in `observed` after a shard merge succeeds.
    ///
    /// # Arguments
    /// * `observed` - Mutable [`ObservedPeers`] map owned by the background watcher.
    /// * `scope` - `None` for the personal channel or `Some(folder_id)` for a shared folder.
    /// * `path` - Filesystem path of the merged `.bin` shard.
    ///
    /// # Returns
    /// * `()` after marking the existing observer state `settled = true` and `rejected_invalid = false`.
    pub fn mark_object_observed(
        &self,
        observed: &mut ObservedPeers,
        scope: Option<Uuid>,
        path: &Path,
    ) {
        if let Some(state) = observed.get_mut(&(scope, path.to_path_buf())) {
            state.settled = true;
            state.rejected_invalid = false;
        }
    }

    /// Marks `(scope, path)` as settled and `rejected_invalid` in `observed` when full-frame AEAD
    /// or payload validation fails so subsequent ticks retain the warning without re-reading `512 KiB`.
    ///
    /// # Arguments
    /// * `observed` - Mutable [`ObservedPeers`] map owned by the background watcher.
    /// * `scope` - `None` for the personal channel or `Some(folder_id)` for a shared folder.
    /// * `path` - Filesystem path of the corrupt `.bin` shard.
    ///
    /// # Returns
    /// * `()` after setting `settled = true` and `rejected_invalid = true` on the entry.
    pub fn mark_object_invalid(
        &self,
        observed: &mut ObservedPeers,
        scope: Option<Uuid>,
        path: &Path,
    ) {
        if let Some(state) = observed.get_mut(&(scope, path.to_path_buf())) {
            state.settled = true;
            state.rejected_invalid = true;
        }
    }

    /// Fetches specific CAS attachment slices strictly by `object_id` (from `FileSyncManifest.blob_ids`).
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `ids` - Requested 16-byte CAS slice object IDs.
    ///
    /// # Returns
    /// * `Ok(BTreeMap<[u8; 16], CloudSyncFrame>)` containing every available non-symlink `.bin` slice, or `Err(VaultError)`.
    pub fn read_blobs(
        &self,
        channel: &str,
        ids: &BTreeSet<[u8; 16]>,
    ) -> Result<BTreeMap<[u8; 16], CloudSyncFrame>, VaultError> {
        let mut output = BTreeMap::new();
        for id in ids {
            let path = self.object_path(channel, id)?;
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(VaultError::AuthenticationFailed);
            }
            match read_sync_object(&path, *id) {
                Ok(frame) => {
                    output.insert(*id, frame);
                }
                Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(output)
    }

    /// Enumerates all valid `512 KiB` (`v1`) `.bin` object paths in `<data_dir>/<channel>/`,
    /// ignoring benign OS metadata and isolating partial cloud downloads or foreign conflict files.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    ///
    /// # Returns
    /// * `Ok(Vec<PathBuf>)` sorted ascending by path, or `Err(VaultError)` if invalid or over capacity.
    pub fn object_paths(&self, channel: &str) -> Result<Vec<PathBuf>, VaultError> {
        self.object_paths_for_bytes(channel, SYNC_OBJECT_BYTES_V1)
    }

    /// Enumerates valid `<32-lowercase-hex>.bin` objects of exact `object_bytes` length alongside
    /// any non-benign partial/foreign directory entries so scanners never abort on stray cloud files.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `object_bytes` - Expected exact power-of-two `.bin` file size in bytes (`[512 KiB, 64 MiB]`).
    ///
    /// # Returns
    /// * `Ok((valid_entries, anomalous_paths))` sorted deterministically, or `Err(VaultError)` if `object_bytes` shape is invalid or valid object count exceeds [`MAX_SYNC_POOL_OBJECTS`].
    fn enumerate_channel_entries(
        &self,
        channel: &str,
        object_bytes: u32,
    ) -> Result<ClassifiedChannelEntries, VaultError> {
        if !is_valid_object_bytes_shape(object_bytes) {
            return Err(VaultError::AuthenticationFailed);
        }
        let directory = self.channel_path(channel)?;
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), Vec::new()));
            }
            Err(error) => return Err(VaultError::Io(error)),
        };
        let mut valid = Vec::new();
        let mut anomalies = Vec::new();
        for entry in entries {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                anomalies.push(path);
                continue;
            };
            if is_benign_sync_metadata_name(name) {
                continue;
            }
            let Ok(id) = object_id_from_path(&path) else {
                anomalies.push(path);
                continue;
            };
            let metadata = match retry_transient_io(|| fs::symlink_metadata(&path)) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(VaultError::Io(error)),
            };
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() != u64::from(object_bytes)
            {
                anomalies.push(path);
                continue;
            }
            valid.push((path, id));
        }
        valid.sort_by(|left, right| left.0.cmp(&right.0));
        anomalies.sort();
        if valid.len() > MAX_SYNC_POOL_OBJECTS {
            return Err(VaultError::Crypto("sync object pool exceeds its capacity"));
        }
        Ok((valid, anomalies))
    }

    /// Enumerates all valid `.bin` object paths in `<data_dir>/<channel>/` enforcing exact
    /// `object_bytes` length pre-read while isolating partial cloud files and foreign metadata.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `object_bytes` - Expected exact `.bin` file size in bytes.
    ///
    /// # Returns
    /// * `Ok(Vec<PathBuf>)` sorted ascending by path, or `Err(VaultError)`.
    pub fn object_paths_for_bytes(
        &self,
        channel: &str,
        object_bytes: u32,
    ) -> Result<Vec<PathBuf>, VaultError> {
        let (valid, _) = self.enumerate_channel_entries(channel, object_bytes)?;
        Ok(valid.into_iter().map(|(path, _)| path).collect())
    }

    /// Returns all 16-byte `.bin` object IDs currently present in `<data_dir>/<channel>/`.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    ///
    /// # Returns
    /// * `Ok(BTreeSet<[u8; 16]>)` of valid `512 KiB` object IDs on disk, or `Err(VaultError)`.
    pub fn object_ids(&self, channel: &str) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.object_paths(channel)?
            .iter()
            .map(|path| object_id_from_path(path))
            .collect()
    }

    /// Alias for [`Self::object_ids`] returning all present `.bin` object IDs when checking CAS availability.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    ///
    /// # Returns
    /// * `Ok(BTreeSet<[u8; 16]>)` of valid `512 KiB` object IDs on disk, or `Err(VaultError)`.
    pub fn existing_blob_ids(&self, channel: &str) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.object_ids(channel)
    }

    /// Unlinks superseded or trimmed `.bin` objects, treating `ErrorKind::NotFound` as success so
    /// concurrent two-device compactions remain conflict-free.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `ids` - Slice of 16-byte object IDs to unlink from `<data_dir>/<channel>/`.
    ///
    /// # Returns
    /// * `Ok(usize)` count of `.bin` files actually unlinked on this device, or `Err(VaultError)`.
    pub fn delete_objects(&self, channel: &str, ids: &[[u8; 16]]) -> Result<usize, VaultError> {
        self.delete_objects_guarded(channel, ids, || Ok(()))
    }

    /// Verifies that `<data_dir>/<channel>` currently exists on disk as a live, readable,
    /// non-symlink directory before treating `ErrorKind::NotFound` on child `.bin` objects as
    /// confirmed removal (preventing unmounted shares or Windows `ERROR_PATH_NOT_FOUND` on
    /// non-directory placeholders from prematurely acknowledging retired capsules).
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    ///
    /// # Returns
    /// * `Ok(())` when `<data_dir>/<channel>` is an existing readable non-symlink directory, or
    ///   `Err(VaultError)` if missing, unmounted, unreadable, a symlink, or not a directory.
    pub fn verify_existing_channel_directory(&self, channel: &str) -> Result<(), VaultError> {
        let dir = self.channel_path(channel)?;
        let meta = retry_transient_io(|| fs::symlink_metadata(&dir)).map_err(VaultError::Io)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(VaultError::Crypto("invalid blind channel directory"));
        }
        let _ = retry_transient_io(|| fs::read_dir(&dir)).map_err(VaultError::Io)?;
        Ok(())
    }

    /// Variant of [`Self::delete_objects`] invoking `check_allowed` immediately before each
    /// `.bin` unlink so bounded lock/Distress drains abort stalled background deletes pre-unlink.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `ids` - Slice of 16-byte object IDs to unlink from `<data_dir>/<channel>/`.
    /// * `check_allowed` - Pre-unlink epoch/pause guard evaluated before each filesystem delete.
    ///
    /// # Returns
    /// * `Ok(usize)` count of `.bin` files actually unlinked on this device, or `Err(VaultError)`.
    pub fn delete_objects_guarded(
        &self,
        channel: &str,
        ids: &[[u8; 16]],
        mut check_allowed: impl FnMut() -> Result<(), VaultError>,
    ) -> Result<usize, VaultError> {
        if ids.is_empty() {
            return Ok(0);
        }
        self.verify_existing_channel_directory(channel)?;
        let mut deleted = 0usize;
        for id in ids {
            check_allowed()?;
            if unlink_ciphertext(&self.object_path(channel, id)?)? {
                deleted = deleted.saturating_add(1);
            }
        }
        Ok(deleted)
    }

    /// Enforces the `Quantum: 8` (`>= 3` decoy chaff) quantization rule over `<data_dir>/<channel>/`:
    ///
    /// ```text
    /// preserved    = every .bin this device did NOT provably mint as chaff
    ///                (structured objects + any unrecognized peer object)
    /// target_total = max(ceil((preserved + 3) / 8) * 8, 8)
    /// own_chaff    = target_total - preserved
    /// ```
    ///
    /// **Only chaff listed in `local_chaff` (minted by this device) is ever trimmed.** An object
    /// that is absent from the caller's `structured_ids` snapshot is *not* assumed to be chaff: it
    /// may be a peer's shard, capsule, or CAS slice that landed after the snapshot was taken, and
    /// deleting it would lose data. Such objects are preserved and simply counted toward the
    /// quantum. With several devices each keeping its own `>= 3` chaff the pool still converges to
    /// a multiple of `8`.
    ///
    /// Returns which chaff was minted and removed so the caller can persist them; IDs in
    /// `local_chaff` that are no longer on disk are reported as removed so the set stays tight.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `structured_ids` - Known real (non-chaff) object IDs for this channel.
    /// * `local_chaff` - Decoy chaff IDs provably minted by this local device.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` listing created and removed local chaff IDs, or `Err(VaultError)`.
    pub fn ensure_pool_quantized(
        &self,
        channel: &str,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
    ) -> Result<PoolMaintenance, VaultError> {
        self.ensure_pool_quantized_with_hook(
            channel,
            structured_ids,
            local_chaff,
            object_bytes,
            |_| Ok(()),
        )
    }

    /// Variant of [`Self::ensure_pool_quantized`] that notifies `before_create` with candidate
    /// decoy `object_id`s **before** writing their `.bin` files to disk so callers can persist
    /// `local_chaff_ids` ahead of filesystem mutations.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `structured_ids` - Known real (non-chaff) object IDs for this channel.
    /// * `local_chaff` - Decoy chaff IDs provably minted by this local device.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `before_create` - Callback invoked with planned decoy IDs prior to writing `.bin` files.
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` listing created and removed local chaff IDs, or `Err(VaultError)`.
    pub fn ensure_pool_quantized_with_hook(
        &self,
        channel: &str,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
        before_create: impl FnMut(&[[u8; 16]]) -> Result<(), VaultError>,
    ) -> Result<PoolMaintenance, VaultError> {
        self.ensure_pool_quantized_with_hook_guarded(
            channel,
            structured_ids,
            local_chaff,
            object_bytes,
            before_create,
            || Ok(()),
        )
    }

    /// Variant of [`Self::ensure_pool_quantized_with_hook`] verifying `check_allowed` before
    /// directory creation, before each `512 KiB` chaff write, and before each excess-chaff unlink.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `structured_ids` - Known real (non-chaff) object IDs for this channel.
    /// * `local_chaff` - Decoy chaff IDs provably minted by this local device.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `before_create` - Callback invoked with planned decoy IDs prior to writing `.bin` files.
    /// * `check_allowed` - Pre-mutation epoch/pause guard evaluated before every disk write or unlink.
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` listing created and removed local chaff IDs, or `Err(VaultError)`.
    pub fn ensure_pool_quantized_with_hook_guarded(
        &self,
        channel: &str,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
        mut before_create: impl FnMut(&[[u8; 16]]) -> Result<(), VaultError>,
        mut check_allowed: impl FnMut() -> Result<(), VaultError>,
    ) -> Result<PoolMaintenance, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        check_allowed()?;
        self.prepare_channel(channel)?;
        let mut outcome = PoolMaintenance::default();
        let mut own_chaff = local_chaff.clone();
        for _ in 0..8 {
            check_allowed()?;
            let on_disk = self
                .object_paths_for_bytes(channel, object_bytes)?
                .iter()
                .map(|path| object_id_from_path(path))
                .collect::<Result<BTreeSet<_>, _>>()?;
            // Forget provable chaff that some other actor already removed from disk.
            let vanished = own_chaff.difference(&on_disk).copied().collect::<Vec<_>>();
            for id in vanished {
                own_chaff.remove(&id);
                outcome.absorb(PoolMaintenance {
                    created: Vec::new(),
                    removed: vec![id],
                });
            }
            let own_on_disk = on_disk
                .iter()
                .filter(|id| own_chaff.contains(*id) && !structured_ids.contains(*id))
                .copied()
                .collect::<Vec<_>>();
            let preserved = on_disk.len().saturating_sub(own_on_disk.len());
            let needed = preserved.saturating_add(SYNC_MIN_CHAFF_OBJECTS);
            let target_total = needed
                .div_ceil(SYNC_POOL_QUANTUM)
                .saturating_mul(SYNC_POOL_QUANTUM)
                .max(SYNC_POOL_QUANTUM);
            if target_total > MAX_SYNC_POOL_OBJECTS {
                return Err(VaultError::Crypto("sync object pool exceeds its capacity"));
            }
            let target_own = target_total.saturating_sub(preserved);
            if own_on_disk.len() == target_own {
                return Ok(outcome);
            }
            if own_on_disk.len() < target_own {
                let needed_count = target_own - own_on_disk.len();
                let mut planned = Vec::with_capacity(needed_count);
                for _ in 0..needed_count {
                    planned.push(new_chaff_object_with_bytes(object_bytes)?);
                }
                let planned_ids = planned.iter().map(|frame| frame.id).collect::<Vec<_>>();
                before_create(&planned_ids)?;
                for chaff in planned {
                    check_allowed()?;
                    if self.write_object_for_bytes(channel, &chaff, object_bytes)? {
                        own_chaff.insert(chaff.id);
                        outcome.absorb(PoolMaintenance {
                            created: vec![chaff.id],
                            removed: Vec::new(),
                        });
                    }
                }
            } else {
                let excess = own_on_disk.len() - target_own;
                let victims = own_on_disk.into_iter().take(excess).collect::<Vec<_>>();
                self.delete_objects_guarded(channel, &victims, &mut check_allowed)?;
                for id in victims {
                    own_chaff.remove(&id);
                    outcome.absorb(PoolMaintenance {
                        created: Vec::new(),
                        removed: vec![id],
                    });
                }
            }
        }
        Ok(outcome)
    }

    /// Pads a shared-folder pool up to an exact `SYNC_POOL_QUANTUM` (`8`) multiple with `>= 3`
    /// decoy chaff objects, trimming only chaff this device minted (see
    /// [`Self::ensure_pool_quantized`]).
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex shared-folder blind channel ID.
    /// * `structured_ids` - Known real shard and CAS object IDs in `channel`.
    /// * `local_chaff` - Decoy chaff IDs provably minted by this local device in `channel`.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` recording created and removed local chaff IDs, or `Err(VaultError)`.
    pub fn quantize_shared(
        &self,
        channel: &str,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
    ) -> Result<PoolMaintenance, VaultError> {
        self.ensure_pool_quantized(channel, structured_ids, local_chaff, object_bytes)
    }

    /// Write-first Setup Capsule rotation (`RotateMasterPassword`):
    /// 1. Writes the new `512 KiB` Setup Capsule (`capsule_seq + 1`, new random `.bin` ID) and
    ///    `SYNC_CHURN_CHAFF_COUNT` (`2`) fresh `512 KiB` decoy chaff files FIRST.
    /// 2. Unlinks `previous_id.bin` and up to `2` old decoy chaff files **this device minted**.
    /// 3. Re-quantizes the directory to an exact multiple of `8` (`>= 3` decoys).
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `previous_id` - Optional object ID of the superseded Setup Capsule.
    /// * `capsule` - Newly sealed [`PendingSyncCapsule`] with incremented sequence and fresh random ID.
    /// * `structured_ids` - Active structured object IDs prior to rotation.
    /// * `local_chaff` - Locally minted decoy chaff IDs prior to rotation.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` summarizing created and removed chaff/superseded IDs, or `Err(VaultError)`.
    pub fn rotate_capsule_write_first(
        &self,
        channel: &str,
        previous_id: Option<[u8; 16]>,
        capsule: &PendingSyncCapsule,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
    ) -> Result<PoolMaintenance, VaultError> {
        self.rotate_capsule_write_first_with_hook(
            channel,
            previous_id,
            capsule,
            structured_ids,
            local_chaff,
            object_bytes,
            |_| Ok(()),
        )
    }

    /// Executes crash-safe 4-step Setup Capsule rotation against `vault`:
    /// 1. Pre-records planned churn chaff IDs (plus `capsule.object_id` if not yet in
    ///    `structured_ids`) in SQLite before writing any `.bin` file.
    /// 2. Writes `capsule.object_id.bin` and `2` fresh `512 KiB` decoy chaff files to `data_dir`.
    /// 3. Commits `vault.commit_rotated_sync_capsule(capsule, previous_id)` in SQLite (atomically promoting
    ///    `capsule.object_id` and recording `previous_id` into `local_chaff_ids` before unlinking).
    /// 4. Unlinks `previous_id` and excess `local_chaff_ids`, quantizes to `Quantum: 8`, and
    ///    persists final `maintenance.removed` in SQLite.
    ///
    /// # Arguments
    /// * `vault` - Mutable unlocked [`coyote_vault_core::storage::Vault`] coordinating durable capsule and chaff state.
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `previous_id` - Optional object ID of the superseded Setup Capsule.
    /// * `capsule` - Newly sealed [`PendingSyncCapsule`].
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` once all 4 crash-safe phases complete, or `Err(VaultError)`.
    pub fn rotate_capsule_for_vault(
        &self,
        vault: &mut coyote_vault_core::storage::Vault,
        channel: &str,
        previous_id: Option<[u8; 16]>,
        capsule: &PendingSyncCapsule,
        object_bytes: u32,
    ) -> Result<PoolMaintenance, VaultError> {
        let structured = vault.sync_structured_object_ids()?;
        let local_chaff = vault.sync_local_chaff_ids(channel)?;
        let mut before_vault = &mut *vault;
        let maintenance = {
            let vault_cell = std::cell::RefCell::new(&mut before_vault);
            self.rotate_capsule_write_first_with_commit_hook(
                channel,
                previous_id,
                capsule,
                &structured,
                &local_chaff,
                object_bytes,
                |planned| {
                    vault_cell
                        .borrow_mut()
                        .record_sync_pool_maintenance(channel, planned, &[])
                },
                || {
                    vault_cell
                        .borrow_mut()
                        .commit_rotated_sync_capsule(capsule, previous_id)
                },
            )?
        };
        vault.record_sync_pool_maintenance(channel, &[], &maintenance.removed)?;
        Ok(maintenance)
    }

    /// Executes crash-safe 4-step `0x07` Emergency Capsule publication against `vault` (standalone CLI):
    /// writes `pending.object_id.bin` and fresh churn decoys before committing SQLite state, then
    /// unlinks any superseded `previous_object_id.bin` and quantizes `<data_dir>/<channel>/` to `Quantum: 8`.
    ///
    /// # Arguments
    /// * `vault` - Mutable unlocked [`coyote_vault_core::storage::Vault`] owning `PendingEmergencyCapsule`.
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `pending` - Newly sealed [`coyote_vault_core::sync::PendingEmergencyCapsule`] (`0x07`).
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` once all 4 crash-safe phases complete, or `Err(VaultError)`.
    pub fn rotate_emergency_capsule_for_vault(
        &self,
        vault: &mut coyote_vault_core::storage::Vault,
        channel: &str,
        pending: &coyote_vault_core::sync::PendingEmergencyCapsule,
        object_bytes: u32,
    ) -> Result<PoolMaintenance, VaultError> {
        let structured = vault.sync_structured_object_ids()?;
        let local_chaff = vault.sync_local_chaff_ids(channel)?;
        let mut before_vault = &mut *vault;
        let maintenance = {
            let vault_cell = std::cell::RefCell::new(&mut before_vault);
            self.rotate_emergency_capsule_write_first_guarded(
                channel,
                pending,
                &structured,
                &local_chaff,
                object_bytes,
                |planned| {
                    vault_cell
                        .borrow_mut()
                        .record_sync_pool_maintenance(channel, planned, &[])
                },
                || {
                    vault_cell
                        .borrow_mut()
                        .commit_pending_emergency_capsule(&pending.object_id)
                        .map(|_| ())
                },
                || Ok(()),
            )?
        };
        vault.record_sync_pool_maintenance(channel, &[], &maintenance.removed)?;
        let _ = self.purge_retired_emergency_capsules_for_vault(vault, channel)?;
        Ok(maintenance)
    }

    /// Unlinks any retired `0x07` Emergency Capsule `.bin` files queued in
    /// `CloudSyncState.retired_emergency_capsule_ids` once no `PendingEmergencyCapsule` remains
    /// staged, and acknowledges their removal in SQLite before decoy-chaff quantization runs.
    ///
    /// # Arguments
    /// * `vault` - Mutable unlocked [`coyote_vault_core::storage::Vault`] handle.
    /// * `channel` - 64-character lowercase hex personal blind channel directory name.
    ///
    /// # Returns
    /// * `Ok(usize)` count of retired `0x07` `.bin` files unlinked on disk, or `Err(VaultError)`.
    pub fn purge_retired_emergency_capsules_for_vault(
        &self,
        vault: &mut coyote_vault_core::storage::Vault,
        channel: &str,
    ) -> Result<usize, VaultError> {
        if vault.pending_emergency_capsule()?.is_some() {
            return Ok(0);
        }
        let retired = vault.retired_emergency_capsule_ids()?;
        if retired.is_empty() {
            return Ok(0);
        }
        let deleted = self.delete_objects_guarded(channel, &retired, || Ok(()))?;
        vault.acknowledge_retired_emergency_capsules(channel, &retired)?;
        Ok(deleted)
    }

    /// Full 4-step crash-safe `0x07` Emergency Capsule rotation evaluating `check_allowed` before
    /// every `.bin` write and unlink:
    /// 1. Pre-records planned churn chaff IDs (plus `pending.object_id` if not yet in `structured_ids`).
    /// 2. Writes `pending.object_id.bin` (`512 KiB`) and `2` fresh decoy chaff files to `<data_dir>/<channel>/`.
    /// 3. Commits `commit_capsule` in SQLite (promoting `pending.object_id` and recording `previous_object_id` in `local_chaff_ids`).
    /// 4. Unlinks `previous_object_id` and excess local chaff, then re-quantizes to `Quantum: 8`.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `pending` - Newly sealed [`coyote_vault_core::sync::PendingEmergencyCapsule`].
    /// * `structured_ids` - Active structured object IDs prior to publication.
    /// * `local_chaff` - Locally minted decoy chaff IDs prior to publication.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `before_create` - Pre-write hook persisting planned chaff/capsule IDs in SQLite.
    /// * `commit_capsule` - Post-write, pre-unlink hook committing `pending` in SQLite.
    /// * `check_allowed` - Pre-mutation epoch/pause guard evaluated before each disk write or unlink.
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` summarizing created and removed IDs after re-quantization, or `Err(VaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_emergency_capsule_write_first_guarded(
        &self,
        channel: &str,
        pending: &coyote_vault_core::sync::PendingEmergencyCapsule,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
        mut before_create: impl FnMut(&[[u8; 16]]) -> Result<(), VaultError>,
        commit_capsule: impl FnOnce() -> Result<(), VaultError>,
        mut check_allowed: impl FnMut() -> Result<(), VaultError>,
    ) -> Result<PoolMaintenance, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        if pending.bytes.len() != object_bytes as usize || pending.policy_epoch == 0 {
            return Err(VaultError::Serialization);
        }
        let previous_id = pending.previous_object_id.filter(|id| *id != [0u8; 16]);
        if previous_id.is_some_and(|prev| prev == pending.object_id) {
            return Err(VaultError::Crypto(
                "emergency capsule filename rotation did not occur",
            ));
        }
        let mut next_structured = structured_ids.clone();
        if let Some(prev) = previous_id {
            next_structured.remove(&prev);
        }
        next_structured.insert(pending.object_id);

        check_allowed()?;
        let before_ids = self.object_ids(channel)?;
        let old_chaff_victims = before_ids
            .intersection(local_chaff)
            .filter(|id| !next_structured.contains(*id) && Some(**id) != previous_id)
            .take(SYNC_CHURN_CHAFF_COUNT)
            .copied()
            .collect::<Vec<_>>();

        let mut planned_churn = Vec::with_capacity(SYNC_CHURN_CHAFF_COUNT);
        for _ in 0..SYNC_CHURN_CHAFF_COUNT {
            planned_churn.push(new_chaff_object_with_bytes(object_bytes)?);
        }
        let mut pre_record_ids = Vec::with_capacity(SYNC_CHURN_CHAFF_COUNT + 1);
        if !structured_ids.contains(&pending.object_id) {
            pre_record_ids.push(pending.object_id);
        }
        pre_record_ids.extend(planned_churn.iter().map(|chaff| chaff.id));
        before_create(&pre_record_ids)?;

        let frame = CloudSyncFrame {
            id: pending.object_id,
            bytes: pending.bytes.clone(),
        };
        check_allowed()?;
        self.write_object_for_bytes(channel, &frame, object_bytes)?;
        let mut outcome = PoolMaintenance::default();
        for chaff in planned_churn {
            check_allowed()?;
            if self.write_object_for_bytes(channel, &chaff, object_bytes)? {
                outcome.created.push(chaff.id);
            }
        }

        commit_capsule()?;

        let mut own = local_chaff.clone();
        own.remove(&pending.object_id);
        own.extend(outcome.created.iter().copied());
        if let Some(prev) = previous_id {
            own.insert(prev);
            self.delete_objects_guarded(channel, &[prev], &mut check_allowed)?;
            own.remove(&prev);
            outcome.removed.push(prev);
        }
        if !old_chaff_victims.is_empty() {
            self.delete_objects_guarded(channel, &old_chaff_victims, &mut check_allowed)?;
            for id in &old_chaff_victims {
                own.remove(id);
            }
            outcome.removed.extend(old_chaff_victims.iter().copied());
        }

        let requantized = self.ensure_pool_quantized_with_hook_guarded(
            channel,
            &next_structured,
            &own,
            object_bytes,
            &mut before_create,
            &mut check_allowed,
        )?;
        outcome.absorb(requantized);
        Ok(outcome)
    }

    /// Variant of [`Self::rotate_capsule_write_first`] invoking `before_create` with candidate
    /// decoy IDs before writing decoy `.bin` files to disk.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `previous_id` - Optional superseded Setup Capsule object ID.
    /// * `capsule` - Newly sealed [`PendingSyncCapsule`].
    /// * `structured_ids` - Active structured object IDs prior to rotation.
    /// * `local_chaff` - Locally minted decoy chaff IDs prior to rotation.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `before_create` - Callback invoked with planned decoy IDs prior to creating `.bin` files.
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` recording created and removed chaff/superseded IDs, or `Err(VaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_capsule_write_first_with_hook(
        &self,
        channel: &str,
        previous_id: Option<[u8; 16]>,
        capsule: &PendingSyncCapsule,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
        before_create: impl FnMut(&[[u8; 16]]) -> Result<(), VaultError>,
    ) -> Result<PoolMaintenance, VaultError> {
        self.rotate_capsule_write_first_with_commit_hook(
            channel,
            previous_id,
            capsule,
            structured_ids,
            local_chaff,
            object_bytes,
            before_create,
            || Ok(()),
        )
    }

    /// Full 4-step crash-safe Setup Capsule rotation invoking `before_create` before any disk
    /// write and `commit_capsule` after new files are written/fsynced and *before* unlinking
    /// `previous_id`.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `previous_id` - Optional superseded Setup Capsule object ID (must differ from `capsule.object_id`).
    /// * `capsule` - Newly sealed [`PendingSyncCapsule`] (`sequence > 0`).
    /// * `structured_ids` - Active structured object IDs prior to rotation.
    /// * `local_chaff` - Locally minted decoy chaff IDs prior to rotation.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `before_create` - Pre-write hook persisting planned chaff/capsule IDs in SQLite.
    /// * `commit_capsule` - Post-write, pre-unlink hook promoting `capsule` in SQLite.
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` summarizing created and removed IDs after re-quantization, or `Err(VaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_capsule_write_first_with_commit_hook(
        &self,
        channel: &str,
        previous_id: Option<[u8; 16]>,
        capsule: &PendingSyncCapsule,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
        before_create: impl FnMut(&[[u8; 16]]) -> Result<(), VaultError>,
        commit_capsule: impl FnOnce() -> Result<(), VaultError>,
    ) -> Result<PoolMaintenance, VaultError> {
        self.rotate_capsule_write_first_with_commit_hook_guarded(
            channel,
            previous_id,
            capsule,
            structured_ids,
            local_chaff,
            object_bytes,
            before_create,
            commit_capsule,
            || Ok(()),
        )
    }

    /// Variant of [`Self::rotate_capsule_write_first_with_commit_hook`] evaluating `check_allowed`
    /// immediately before every `.bin` creation and unlink across all 4 rotation steps.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `previous_id` - Optional superseded Setup Capsule object ID (must differ from `capsule.object_id`).
    /// * `capsule` - Newly sealed [`PendingSyncCapsule`] (`sequence > 0`).
    /// * `structured_ids` - Active structured object IDs prior to rotation.
    /// * `local_chaff` - Locally minted decoy chaff IDs prior to rotation.
    /// * `object_bytes` - Supported uniform object byte size (`524,288` in `v1`).
    /// * `before_create` - Pre-write hook persisting planned chaff/capsule IDs in SQLite.
    /// * `commit_capsule` - Post-write, pre-unlink hook promoting `capsule` in SQLite.
    /// * `check_allowed` - Pre-mutation epoch/pause guard evaluated before each disk write or unlink.
    ///
    /// # Returns
    /// * `Ok(PoolMaintenance)` summarizing created and removed IDs after re-quantization, or `Err(VaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_capsule_write_first_with_commit_hook_guarded(
        &self,
        channel: &str,
        previous_id: Option<[u8; 16]>,
        capsule: &PendingSyncCapsule,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
        mut before_create: impl FnMut(&[[u8; 16]]) -> Result<(), VaultError>,
        commit_capsule: impl FnOnce() -> Result<(), VaultError>,
        mut check_allowed: impl FnMut() -> Result<(), VaultError>,
    ) -> Result<PoolMaintenance, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        if capsule.bytes.len() != object_bytes as usize || capsule.sequence == 0 {
            return Err(VaultError::Serialization);
        }
        if previous_id.is_some_and(|prev| prev == capsule.object_id) {
            return Err(VaultError::Crypto(
                "capsule filename rotation did not occur",
            ));
        }
        let mut next_structured = structured_ids.clone();
        if let Some(prev) = previous_id {
            next_structured.remove(&prev);
        }
        next_structured.insert(capsule.object_id);

        check_allowed()?;
        let before_ids = self.object_ids(channel)?;
        let old_chaff_victims = before_ids
            .intersection(local_chaff)
            .filter(|id| !next_structured.contains(*id) && Some(**id) != previous_id)
            .take(SYNC_CHURN_CHAFF_COUNT)
            .copied()
            .collect::<Vec<_>>();

        // Step 1: Pre-record planned churn chaff IDs (and `capsule.object_id` if not already in
        // `structured_ids`) in SQLite BEFORE writing any `.bin` file to disk.
        let mut planned_churn = Vec::with_capacity(SYNC_CHURN_CHAFF_COUNT);
        for _ in 0..SYNC_CHURN_CHAFF_COUNT {
            planned_churn.push(new_chaff_object_with_bytes(object_bytes)?);
        }
        let mut pre_record_ids = Vec::with_capacity(SYNC_CHURN_CHAFF_COUNT + 1);
        if !structured_ids.contains(&capsule.object_id) {
            pre_record_ids.push(capsule.object_id);
        }
        pre_record_ids.extend(planned_churn.iter().map(|chaff| chaff.id));
        before_create(&pre_record_ids)?;

        // Step 2: Write new `512 KiB` `capsule.object_id.bin` and the `2` fresh decoy chaff files.
        let frame = CloudSyncFrame {
            id: capsule.object_id,
            bytes: capsule.bytes.clone(),
        };
        check_allowed()?;
        self.write_object_for_bytes(channel, &frame, object_bytes)?;
        let mut outcome = PoolMaintenance::default();
        for chaff in planned_churn {
            check_allowed()?;
            if self.write_object_for_bytes(channel, &chaff, object_bytes)? {
                outcome.created.push(chaff.id);
            }
        }

        // Step 3: Commit `capsule.object_id` as active in SQLite and record `previous_id` into
        // `local_chaff_ids` BEFORE unlinking `previous_id.bin` from disk.
        commit_capsule()?;

        // Step 4: Unlink `previous_id` and excess `local_chaff_ids`, then re-quantize to Quantum: 8.
        let mut own = local_chaff.clone();
        own.remove(&capsule.object_id);
        own.extend(outcome.created.iter().copied());
        if let Some(prev) = previous_id {
            own.insert(prev);
            self.delete_objects_guarded(channel, &[prev], &mut check_allowed)?;
            own.remove(&prev);
            outcome.removed.push(prev);
        }
        if !old_chaff_victims.is_empty() {
            self.delete_objects_guarded(channel, &old_chaff_victims, &mut check_allowed)?;
            for id in &old_chaff_victims {
                own.remove(id);
            }
            outcome.removed.extend(old_chaff_victims.iter().copied());
        }

        let requantized = self.ensure_pool_quantized_with_hook_guarded(
            channel,
            &next_structured,
            &own,
            object_bytes,
            &mut before_create,
            &mut check_allowed,
        )?;
        outcome.absorb(requantized);
        Ok(outcome)
    }

    /// Reclaims unreferenced CAS attachment slices older than `grace` (protecting in-flight uploads).
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `candidate_blob_ids` - Known CAS object IDs eligible for garbage collection if unreferenced.
    /// * `protected` - Referenced or structured object IDs that must not be unlinked.
    /// * `grace` - Minimum modification age required before unlinking an unreferenced CAS slice.
    ///
    /// # Returns
    /// * `Ok(usize)` count of unlinked CAS `.bin` objects, or `Err(VaultError)` on I/O failure.
    pub fn garbage_collect_blobs(
        &self,
        channel: &str,
        candidate_blob_ids: &BTreeSet<[u8; 16]>,
        protected: &BTreeSet<[u8; 16]>,
        grace: Duration,
    ) -> Result<usize, VaultError> {
        self.garbage_collect_blobs_guarded(channel, candidate_blob_ids, protected, grace, || Ok(()))
    }

    /// Variant of [`Self::garbage_collect_blobs`] evaluating `check_allowed` immediately before
    /// unlinking each aged unreferenced CAS `.bin` file.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier.
    /// * `candidate_blob_ids` - Known CAS object IDs eligible for garbage collection if unreferenced.
    /// * `protected` - Referenced or structured object IDs that must not be unlinked.
    /// * `grace` - Minimum modification age required before unlinking an unreferenced CAS slice.
    /// * `check_allowed` - Pre-unlink epoch/pause guard evaluated before each filesystem delete.
    ///
    /// # Returns
    /// * `Ok(usize)` count of unlinked CAS `.bin` objects, or `Err(VaultError)` on I/O or epoch failure.
    pub fn garbage_collect_blobs_guarded(
        &self,
        channel: &str,
        candidate_blob_ids: &BTreeSet<[u8; 16]>,
        protected: &BTreeSet<[u8; 16]>,
        grace: Duration,
        mut check_allowed: impl FnMut() -> Result<(), VaultError>,
    ) -> Result<usize, VaultError> {
        let mut reclaimed = 0usize;
        for id in candidate_blob_ids {
            if protected.contains(id) {
                continue;
            }
            check_allowed()?;
            let path = self.object_path(channel, id)?;
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(VaultError::Io(error)),
            };
            if metadata
                .modified()
                .ok()
                .and_then(|modified| modified.elapsed().ok())
                .is_none_or(|age| age < grace)
            {
                continue;
            }
            check_allowed()?;
            if unlink_ciphertext(&path)? {
                reclaimed = reclaimed.saturating_add(1);
            }
        }
        Ok(reclaimed)
    }

    /// Removes `<data_dir>/<old_channel>/` after `RotateRecoveryKit` has been finalized,
    /// unlinking all regular files (including partial `.bin` downloads, cloud-provider conflict
    /// copies, temporary `.part` files, and OS metadata) and unlinking symlink entries without
    /// traversing them.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier of the superseded channel.
    ///
    /// # Returns
    /// * `Ok(())` once `<data_dir>/<channel>/` and its flat contents are removed (or already absent), or `Err(VaultError)`.
    pub fn purge_channel(&self, channel: &str) -> Result<(), VaultError> {
        self.purge_channel_guarded(channel, || Ok(()))
    }

    /// Variant of [`Self::purge_channel`] invoking `check_allowed` before directory inspection and
    /// before every file/directory removal so lock or Distress events abort in-flight purges immediately.
    ///
    /// # Arguments
    /// * `channel` - 64-character lowercase hex blind channel identifier of the superseded channel.
    /// * `check_allowed` - Pre-unlink epoch/pause guard evaluated before each filesystem delete.
    ///
    /// # Returns
    /// * `Ok(())` once `<data_dir>/<channel>/` and its flat contents are removed (or already absent), or `Err(VaultError)`.
    pub fn purge_channel_guarded(
        &self,
        channel: &str,
        mut check_allowed: impl FnMut() -> Result<(), VaultError>,
    ) -> Result<(), VaultError> {
        check_allowed()?;
        let directory = self.channel_path(channel)?;
        let dir_meta = match retry_transient_io(|| fs::symlink_metadata(&directory)) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(VaultError::Io(error)),
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(VaultError::Crypto("invalid sync channel contents"));
        }
        check_before_channel_purge(&directory)?;
        for entry in retry_transient_io(|| fs::read_dir(&directory))? {
            check_allowed()?;
            let path = entry?.path();
            let metadata = match retry_transient_io(|| fs::symlink_metadata(&path)) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(VaultError::Io(error)),
            };
            check_allowed()?;
            if metadata.file_type().is_symlink() {
                match retry_transient_io(|| fs::remove_file(&path)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    #[cfg(windows)]
                    Err(_) => match retry_transient_io(|| fs::remove_dir(&path)) {
                        Ok(()) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => return Err(VaultError::Io(err)),
                    },
                    #[cfg(not(windows))]
                    Err(error) => return Err(VaultError::Io(error)),
                }
            } else if metadata.is_file() {
                let _ = unlink_ciphertext(&path)?;
            } else if metadata.is_dir() {
                match retry_transient_io(|| fs::remove_dir(&path)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(VaultError::Crypto("invalid sync channel contents")),
                }
            } else {
                return Err(VaultError::Crypto("invalid sync channel contents"));
            }
        }
        check_allowed()?;
        match retry_transient_io(|| fs::remove_dir(&directory)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(VaultError::Io(error)),
        }
    }
}

/// Parses a `<32-lowercase-hex>.bin` file path into its 16-byte binary object identifier.
///
/// # Arguments
/// * `path` - Candidate `.bin` object path inside a blind sync channel directory.
///
/// # Returns
/// * `Ok([u8; 16])` decoded object ID, or `Err(VaultError::Serialization)` if extension, case, or hex length is invalid.
pub(crate) fn object_id_from_path(path: &Path) -> Result<[u8; 16], VaultError> {
    if path.extension().and_then(|extension| extension.to_str()) != Some("bin") {
        return Err(VaultError::Serialization);
    }
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or(VaultError::Serialization)?;
    if stem.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(VaultError::Serialization);
    }
    coyote_vault_core::sync::parse_hex_array::<16>(stem)
}

/// Opens `path` only after verifying via `symlink_metadata` and post-open handle `metadata`
/// (including Unix `(dev, ino)` equality) that it is a regular non-symlink file of exact `object_bytes` length.
///
/// # Arguments
/// * `path` - Filesystem path to the `.bin` sync object.
/// * `object_bytes` - Expected exact byte size (`524,288` in `v1`).
///
/// # Returns
/// * `Ok(fs::File)` open handle ready for reading, or `Err(VaultError)` if missing, a symlink, wrong size, or swapped mid-open.
fn open_regular_object(path: &Path, object_bytes: u32) -> Result<fs::File, VaultError> {
    let before = retry_transient_io(|| fs::symlink_metadata(path))?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() != u64::from(object_bytes)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let file = retry_transient_io(|| fs::File::open(path))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != before.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != metadata.dev() || before.ino() != metadata.ino() {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    Ok(file)
}

/// Reads the leading `64`-byte (`outer_salt || blind_locator`) prefix from `path` after verifying
/// with [`retry_transient_io`] that `path` is a regular non-symlink file of exact `expected_bytes` length.
///
/// # Arguments
/// * `path` - Filesystem path to the `.bin` sync object.
/// * `expected_bytes` - Expected exact power-of-two `.bin` file size in bytes (`[512 KiB, 64 MiB]`).
///
/// # Returns
/// * `Ok(Zeroizing<[u8; LOCATOR_PREFIX_BYTES]>)` containing the `64`-byte header prefix, or `Err(VaultError)`.
fn read_sync_locator_prefix_for_bytes(
    path: &Path,
    expected_bytes: u32,
) -> Result<Zeroizing<[u8; LOCATOR_PREFIX_BYTES]>, VaultError> {
    if !is_valid_object_bytes_shape(expected_bytes) {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut file = open_regular_object(path, expected_bytes)?;
    let mut prefix = Zeroizing::new([0u8; LOCATOR_PREFIX_BYTES]);
    retry_transient_io(|| {
        file.rewind()?;
        file.read_exact(prefix.as_mut_slice())
    })?;
    record_read_telemetry(path, LOCATOR_PREFIX_BYTES);
    Ok(prefix)
}

/// Reads the 64-byte (`outer_salt || blind_locator`) prefix after verifying exact `512 KiB` length
/// (restricted to unit tests so production scanners always perform uniform full-object first-touch reads).
#[cfg(test)]
#[allow(dead_code)]
fn read_object_prefix(path: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    read_object_prefix_for_bytes(path, SYNC_OBJECT_BYTES_V1)
}

#[cfg(test)]
#[allow(dead_code)]
fn read_object_prefix_for_bytes(
    path: &Path,
    object_bytes: u32,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut file = open_regular_object(path, object_bytes)?;
    let mut bytes = Zeroizing::new(vec![0u8; LOCATOR_PREFIX_BYTES]);
    file.read_exact(bytes.as_mut_slice())?;
    record_read_telemetry(path, LOCATOR_PREFIX_BYTES);
    Ok(bytes)
}

/// Reads a full `512 KiB` (`524,288`-byte) `.bin` object onto the heap (`Zeroizing<Vec<u8>>`).
///
/// # Arguments
/// * `path` - Filesystem path to the `.bin` sync object.
/// * `id` - 16-byte object identifier attached to the returned [`CloudSyncFrame`].
///
/// # Returns
/// * `Ok(CloudSyncFrame)` containing `id` and exact `512 KiB` zeroizing bytes, or `Err(VaultError)`.
pub fn read_sync_object(path: &Path, id: [u8; 16]) -> Result<CloudSyncFrame, VaultError> {
    read_sync_object_for_bytes(path, id, SYNC_OBJECT_BYTES_V1)
}

/// Reads an exact `object_bytes`-length `.bin` object from `path` into a [`Zeroizing`] frame buffer,
/// verifying EOF immediately after `object_bytes` bytes.
///
/// # Arguments
/// * `path` - Filesystem path to the `.bin` sync object.
/// * `id` - 16-byte object identifier attached to the returned [`CloudSyncFrame`].
/// * `object_bytes` - Expected exact byte length (`524,288` in `v1`).
///
/// # Returns
/// * `Ok(CloudSyncFrame)` when `path` is a regular non-symlink file of exact `object_bytes` length, or `Err(VaultError)`.
pub fn read_sync_object_for_bytes(
    path: &Path,
    id: [u8; 16],
    object_bytes: u32,
) -> Result<CloudSyncFrame, VaultError> {
    let mut file = open_regular_object(path, object_bytes)?;
    let mut bytes = Zeroizing::new(vec![0u8; object_bytes as usize]);
    file.read_exact(bytes.as_mut_slice())?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(VaultError::AuthenticationFailed);
    }
    record_read_telemetry(path, object_bytes as usize);
    Ok(CloudSyncFrame { id, bytes })
}

/// Unlinks a regular non-symlink ciphertext file at `path` with transient Windows sharing retries,
/// treating `ErrorKind::NotFound` as `Ok(false)`.
///
/// # Arguments
/// * `path` - Filesystem path to the regular file inside `<data_dir>/<channel>/`.
///
/// # Returns
/// * `Ok(true)` if removed, `Ok(false)` if already absent, or `Err(VaultError)` if `path` is a symlink/directory or removal fails.
fn unlink_ciphertext(path: &Path) -> Result<bool, VaultError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
        Ok(_) => return Err(VaultError::Crypto("invalid cloud ciphertext path")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(VaultError::Io(error)),
    }
    let attempts = if cfg!(windows) { 20 } else { 1 };
    for attempt in 0..attempts {
        match fs::remove_file(path) {
            Ok(()) => return Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error)
                if error.kind() == std::io::ErrorKind::PermissionDenied
                    && attempt + 1 < attempts =>
            {
                thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(VaultError::Io(error)),
        }
    }
    Err(VaultError::Crypto(
        "cloud ciphertext removal did not complete",
    ))
}

/// Raw `object_bytes`-sized binary object envelope transported by `RelayHelperTransport`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RelayObject {
    pub channel_id_hex: String,
    pub object_id_hex: String,
    pub object_base64: SensitiveString,
}

/// Length-prefixed JSON request sent over stdio from `coyoted` to `coyote-sync-relay`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayHelperRequest {
    Capabilities,
    Push {
        auth_token: SensitiveString,
        object: RelayObject,
    },
    Pull {
        auth_token: SensitiveString,
        channel_id_hex: String,
    },
}

/// Structured non-secret error code returned by `coyote-sync-relay` so untrusted server text never crosses into daemon errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayReasonCode {
    Unauthorized,
    SubscriptionInactive,
    QuotaExceeded,
    RateLimited,
    PayloadTooLarge,
    NetworkUnavailable,
    ProtocolMismatch,
}

/// Length-prefixed JSON response returned over stdio by `coyote-sync-relay`.
#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayHelperResponse {
    Capabilities {
        protocol_version: u32,
        max_object_bytes: usize,
        realtime_events: bool,
    },
    Ack,
    Objects {
        objects: Vec<RelayObject>,
    },
    Error {
        reason_code: RelayReasonCode,
    },
}

/// Verifies ownership and non-group/world-writable permissions on an optional relay helper binary
/// and its containing parent directory.
///
/// # Arguments
/// * `override_path` - Optional explicit path to `coyote-sync-relay` (`None` checks alongside `current_exe()`).
///
/// # Returns
/// * `Some(PathBuf)` when the binary exists as a trusted regular executable in a safe parent directory, or `None`.
pub fn locate_verified_relay_helper(override_path: Option<&Path>) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "coyote-sync-relay.exe"
    } else {
        "coyote-sync-relay"
    };
    let candidate = match override_path {
        Some(path) => path.to_path_buf(),
        None => std::env::current_exe().ok()?.parent()?.join(name),
    };
    crate::archive_worker::is_trusted_worker_binary(&candidate).then_some(candidate)
}

/// Serializes `value` as a 4-byte little-endian length-prefixed JSON frame inside a [`Zeroizing`] buffer.
///
/// # Arguments
/// * `value` - Serializable request or response payload (`<= 64 MiB`).
///
/// # Returns
/// * `Ok(Zeroizing<Vec<u8>>)` coalesced `[len_le_u32 || json]` frame, or `Err(VaultError)` if serialization fails or exceeds [`MAX_RELAY_FRAME_BYTES`].
fn encode_frame<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let payload = Zeroizing::new(serde_json::to_vec(value).map_err(|_| VaultError::Serialization)?);
    let length = u32::try_from(payload.len()).map_err(|_| VaultError::Serialization)?;
    if payload.len() > MAX_RELAY_FRAME_BYTES {
        return Err(VaultError::Crypto("relay frame exceeds size limit"));
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(payload.len() + 4));
    frame.extend_from_slice(&length.to_le_bytes());
    frame.extend_from_slice(payload.as_slice());
    Ok(frame)
}

/// Reads and deserializes a 4-byte little-endian length-prefixed JSON frame from `reader` with pre-allocation size checks.
///
/// # Arguments
/// * `reader` - Input byte stream (`stdout` of `coyote-sync-relay`).
///
/// # Returns
/// * `Ok(T)` deserialized frame, or `Err(VaultError)` if empty, over [`MAX_RELAY_FRAME_BYTES`], truncated, or malformed JSON.
fn decode_frame<T: DeserializeOwned>(reader: &mut impl Read) -> Result<T, VaultError> {
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix)?;
    let length = u32::from_le_bytes(prefix) as usize;
    if length == 0 || length > MAX_RELAY_FRAME_BYTES {
        return Err(VaultError::Crypto("relay response exceeds size limit"));
    }
    let mut payload = Zeroizing::new(vec![0u8; length]);
    reader.read_exact(payload.as_mut_slice())?;
    serde_json::from_slice(payload.as_slice()).map_err(|_| VaultError::Serialization)
}

/// Maps a closed-set [`RelayReasonCode`] into a fixed, non-secret [`VaultError::Crypto`] message.
///
/// # Arguments
/// * `code` - Structured error code reported by `coyote-sync-relay`.
///
/// # Returns
/// * Fixed [`VaultError::Crypto`] message free of untrusted server strings.
fn relay_reason(code: RelayReasonCode) -> VaultError {
    VaultError::Crypto(match code {
        RelayReasonCode::Unauthorized => "relay authorization failed",
        RelayReasonCode::SubscriptionInactive => "relay subscription is inactive",
        RelayReasonCode::QuotaExceeded => "relay storage quota exceeded",
        RelayReasonCode::RateLimited => "relay rate limit reached",
        RelayReasonCode::PayloadTooLarge => "relay payload exceeds size limit",
        RelayReasonCode::NetworkUnavailable => "relay network is unavailable",
        RelayReasonCode::ProtocolMismatch => "relay protocol version mismatch",
    })
}

/// Spawns a permission-verified `coyote-sync-relay` subprocess with a scrubbed environment, sends
/// one length-prefixed `request` frame, and awaits one length-prefixed response within `15` seconds.
///
/// # Arguments
/// * `helper_path` - Path to the `coyote-sync-relay` binary verified via [`locate_verified_relay_helper`].
/// * `request` - [`RelayHelperRequest`] to transmit over piped `stdin`.
///
/// # Returns
/// * `Ok(RelayHelperResponse)` for non-error responses, or `Err(VaultError)` if untrusted, timed out, malformed, or rejected by the relay.
pub fn invoke_relay_helper(
    helper_path: &Path,
    request: &RelayHelperRequest,
) -> Result<RelayHelperResponse, VaultError> {
    let helper = locate_verified_relay_helper(Some(helper_path))
        .ok_or(VaultError::Crypto("relay helper binary is not trusted"))?;
    let mut command = Command::new(helper);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear();
    for name in [
        "PATH",
        "SYSTEMROOT",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "HOME",
        "USERPROFILE",
        "LANG",
        "LC_ALL",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let frame = encode_frame(request)?;
    let mut child = command.spawn().map_err(VaultError::Io)?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VaultError::Serialization);
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VaultError::Serialization);
    };
    let (sender, receiver) = mpsc::sync_channel(1);
    let io_thread = thread::Builder::new()
        .name("coyote-relay-io".into())
        .spawn(move || {
            let write_outcome: Result<(), VaultError> = stdin
                .write_all(frame.as_slice())
                .and_then(|()| stdin.flush())
                .map_err(VaultError::Io);
            drop(stdin);
            if let Err(error) = write_outcome {
                let _ = sender.send(Err(error));
                return;
            }
            let _ = sender.send(decode_frame::<RelayHelperResponse>(&mut stdout));
        });
    if let Err(error) = io_thread {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VaultError::Io(error));
    }
    let deadline = Instant::now() + RELAY_TIMEOUT;
    let response = loop {
        match receiver.recv_timeout(Duration::from_millis(25)) {
            Ok(response) => break response,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VaultError::Serialization);
            }
            Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VaultError::Crypto("relay helper timed out"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    let _ = child.wait();
    match response? {
        RelayHelperResponse::Error { reason_code } => Err(relay_reason(reason_code)),
        response => Ok(response),
    }
}

/// Optional out-of-process relay helper transport carrying uniform `512 KiB` binary objects.
pub struct RelayHelperTransport {
    helper_path: PathBuf,
    auth_token: Zeroizing<String>,
}

impl RelayHelperTransport {
    /// Verifies `helper_path` permissions and `auth_token` syntax and constructs a [`RelayHelperTransport`].
    ///
    /// # Arguments
    /// * `helper_path` - Path to the `coyote-sync-relay` binary.
    /// * `auth_token` - Zeroizing ASCII bearer token (`1..=512` chars).
    ///
    /// # Returns
    /// * `Ok(RelayHelperTransport)` when both binary trust and token validation pass, or `Err(VaultError::Crypto)`.
    pub fn new(helper_path: PathBuf, auth_token: Zeroizing<String>) -> Result<Self, VaultError> {
        let helper_path = locate_verified_relay_helper(Some(&helper_path))
            .ok_or(VaultError::Crypto("relay helper binary is not trusted"))?;
        let auth_token = validate_relay_token(&auth_token)?;
        Ok(Self {
            helper_path,
            auth_token,
        })
    }

    /// Queries `coyote-sync-relay` for protocol capabilities and enforces version `1` and exact `512 KiB` object size.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Ok((max_object_bytes, realtime_events))` on protocol match, or `Err(VaultError)` on mismatch or IPC error.
    pub fn capabilities(&self) -> Result<(usize, bool), VaultError> {
        match invoke_relay_helper(&self.helper_path, &RelayHelperRequest::Capabilities)? {
            RelayHelperResponse::Capabilities {
                protocol_version,
                max_object_bytes,
                realtime_events,
            } if protocol_version == RELAY_HELPER_PROTOCOL_VERSION
                && max_object_bytes == SYNC_OBJECT_BYTES =>
            {
                Ok((max_object_bytes, realtime_events))
            }
            RelayHelperResponse::Capabilities { .. } => {
                Err(relay_reason(RelayReasonCode::ProtocolMismatch))
            }
            _ => Err(VaultError::Serialization),
        }
    }
}

/// Validates that `channel_id_hex` is an exact canonical 64-character lowercase hex `SyncChannelId`.
///
/// # Arguments
/// * `channel_id_hex` - Candidate channel identifier string.
///
/// # Returns
/// * `Ok(())` when canonical, or `Err(VaultError::Serialization)` if invalid or non-lowercase.
fn validate_channel(channel_id_hex: &str) -> Result<(), VaultError> {
    let channel = SyncChannelId::from_hex(channel_id_hex)?;
    if channel.to_hex() != channel_id_hex {
        return Err(VaultError::Serialization);
    }
    Ok(())
}

/// Encodes a `512 KiB` [`CloudSyncFrame`] into an unpadded-Base64 [`RelayObject`] for `channel_id_hex`.
///
/// # Arguments
/// * `channel_id_hex` - Canonical 64-character lowercase hex channel identifier.
/// * `frame` - Uniform `512 KiB` encrypted [`CloudSyncFrame`].
///
/// # Returns
/// * `Ok(RelayObject)` ready for JSON transport, or `Err(VaultError::Serialization)` on channel or size mismatch.
fn relay_object(channel_id_hex: &str, frame: &CloudSyncFrame) -> Result<RelayObject, VaultError> {
    validate_channel(channel_id_hex)?;
    if frame.bytes.len() != SYNC_OBJECT_BYTES {
        return Err(VaultError::Serialization);
    }
    Ok(RelayObject {
        channel_id_hex: channel_id_hex.to_owned(),
        object_id_hex: coyote_vault_core::sync::hex_lower(&frame.id),
        object_base64: SensitiveString::new(STANDARD_NO_PAD.encode(frame.bytes.as_slice())),
    })
}

/// Decodes and validates a [`RelayObject`] returned by `coyote-sync-relay` against `expected_channel` and `SYNC_OBJECT_BYTES`.
///
/// # Arguments
/// * `object` - Received [`RelayObject`] envelope.
/// * `expected_channel` - Requested 64-character lowercase hex channel identifier.
///
/// # Returns
/// * `Ok(CloudSyncFrame)` holding the 16-byte ID and `512 KiB` zeroizing ciphertext, or `Err(VaultError::Serialization)`.
fn decode_relay_object(
    object: &RelayObject,
    expected_channel: &str,
) -> Result<CloudSyncFrame, VaultError> {
    if object.channel_id_hex != expected_channel {
        return Err(VaultError::Serialization);
    }
    validate_channel(expected_channel)?;
    let id = coyote_vault_core::sync::parse_hex_array::<16>(&object.object_id_hex)?;
    let bytes = STANDARD_NO_PAD
        .decode(object.object_base64.as_str())
        .map_err(|_| VaultError::Serialization)?;
    if bytes.len() != SYNC_OBJECT_BYTES {
        return Err(VaultError::Serialization);
    }
    Ok(CloudSyncFrame {
        id,
        bytes: Zeroizing::new(bytes),
    })
}

impl SyncTransport for RelayHelperTransport {
    /// Returns the static `"coyote-sync-relay"` transport identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `"coyote-sync-relay"`.
    fn transport_name(&self) -> &'static str {
        "coyote-sync-relay"
    }

    /// Pushes a uniform `512 KiB` [`CloudSyncFrame`] to `channel_id_hex` via `coyote-sync-relay`.
    ///
    /// # Arguments
    /// * `channel_id_hex` - Canonical 64-character lowercase hex channel identifier.
    /// * `frame` - Encrypted `512 KiB` sync object frame.
    ///
    /// # Returns
    /// * `Ok(())` on `RelayHelperResponse::Ack`, or `Err(VaultError)` on validation or relay failure.
    fn push_object(&self, channel_id_hex: &str, frame: &CloudSyncFrame) -> Result<(), VaultError> {
        let request = RelayHelperRequest::Push {
            auth_token: SensitiveString::new(self.auth_token.as_str()),
            object: relay_object(channel_id_hex, frame)?,
        };
        match invoke_relay_helper(&self.helper_path, &request)? {
            RelayHelperResponse::Ack => Ok(()),
            _ => Err(VaultError::Serialization),
        }
    }

    /// Pulls and validates all uniform `512 KiB` [`CloudSyncFrame`] objects for `channel_id_hex` via `coyote-sync-relay`.
    ///
    /// # Arguments
    /// * `channel_id_hex` - Canonical 64-character lowercase hex channel identifier.
    ///
    /// # Returns
    /// * `Ok(Vec<CloudSyncFrame>)` decoded sync frames, or `Err(VaultError)` on validation or relay failure.
    fn pull_objects(&self, channel_id_hex: &str) -> Result<Vec<CloudSyncFrame>, VaultError> {
        validate_channel(channel_id_hex)?;
        let request = RelayHelperRequest::Pull {
            auth_token: SensitiveString::new(self.auth_token.as_str()),
            channel_id_hex: channel_id_hex.to_owned(),
        };
        match invoke_relay_helper(&self.helper_path, &request)? {
            RelayHelperResponse::Objects { objects } => objects
                .iter()
                .map(|object| decode_relay_object(object, channel_id_hex))
                .collect(),
            _ => Err(VaultError::Serialization),
        }
    }
}

/// Validates and stores a sync relay bearer token in the OS credential store via `provider`.
///
/// # Arguments
/// * `provider` - Active [`KeychainProvider`] backend.
/// * `token` - Raw ASCII relay bearer token to validate and store.
///
/// # Returns
/// * `Ok(())` once persisted in the keychain, or `Err(VaultError)` on invalid token or keychain failure.
pub fn store_relay_token(provider: &dyn KeychainProvider, token: &str) -> Result<(), VaultError> {
    let canonical = validate_relay_token(token)?;
    provider.store_relay_token(canonical.as_str())
}

/// Loads the configured sync relay bearer token from `provider` into a [`Zeroizing`] string.
///
/// # Arguments
/// * `provider` - Active [`KeychainProvider`] backend.
///
/// # Returns
/// * `Ok(Zeroizing<String>)` holding the stored relay token, or `Err(VaultError)` if absent or unavailable.
pub fn load_relay_token(provider: &dyn KeychainProvider) -> Result<Zeroizing<String>, VaultError> {
    provider.load_relay_token()
}

/// Deletes any stored sync relay bearer token from `provider`.
///
/// # Arguments
/// * `provider` - Active [`KeychainProvider`] backend.
///
/// # Returns
/// * `Ok(())` once removed (or already absent), or `Err(VaultError)` on keychain failure.
pub fn clear_relay_token(provider: &dyn KeychainProvider) -> Result<(), VaultError> {
    provider.delete_relay_token()
}

#[cfg(test)]
mod tests {
    use std::{fs, io::Cursor};

    use super::{
        MAX_RELAY_FRAME_BYTES, RelayHelperRequest, RelayHelperResponse, RelayReasonCode,
        SYNC_OBJECT_BYTES, decode_frame, encode_frame, locate_verified_relay_helper, relay_reason,
        validate_relay_token,
    };

    #[test]
    fn relay_frames_roundtrip_and_reject_oversized_or_malformed_payloads() {
        let frame = encode_frame(&RelayHelperRequest::Capabilities).unwrap();
        let decoded = decode_frame::<RelayHelperResponse>(&mut Cursor::new(frame.as_slice()));
        assert!(decoded.is_err());

        let capabilities = RelayHelperResponse::Capabilities {
            protocol_version: 1,
            max_object_bytes: SYNC_OBJECT_BYTES,
            realtime_events: false,
        };
        let frame = encode_frame(&capabilities).unwrap();
        assert!(matches!(
            decode_frame::<RelayHelperResponse>(&mut Cursor::new(frame.as_slice())).unwrap(),
            RelayHelperResponse::Capabilities {
                max_object_bytes: SYNC_OBJECT_BYTES,
                ..
            }
        ));
        let oversized = (MAX_RELAY_FRAME_BYTES as u32 + 1).to_le_bytes();
        assert!(decode_frame::<RelayHelperResponse>(&mut Cursor::new(oversized)).is_err());
        assert!(decode_frame::<RelayHelperResponse>(&mut Cursor::new([0u8; 4])).is_err());
        let error = relay_reason(RelayReasonCode::QuotaExceeded).to_string();
        assert!(error.contains("quota"));
        assert!(!error.contains("untrusted-server-text"));
    }

    #[test]
    fn relay_tokens_are_trimmed_without_newlines_and_reject_ambiguous_text() {
        assert_eq!(
            validate_relay_token("  exact-token-123\r\n")
                .unwrap()
                .as_str(),
            "exact-token-123"
        );
        for invalid in ["", "has space", "has\ttab", "double\"quote", "single'quote"] {
            assert!(validate_relay_token(invalid).is_err());
        }
        assert!(validate_relay_token(&"x".repeat(513)).is_err());
        assert!(validate_relay_token("non-ascii-✓").is_err());
    }

    #[test]
    fn locate_verified_relay_helper_enforces_regular_file_and_parent_permissions() {
        let root = tempfile::TempDir::new().unwrap();
        let safe_dir = root.path().join("bin");
        fs::create_dir(&safe_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(locate_verified_relay_helper(Some(&safe_dir)).is_none());
        assert!(locate_verified_relay_helper(Some(&safe_dir.join("missing"))).is_none());

        let helper = safe_dir.join("coyote-sync-relay");
        fs::write(&helper, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                locate_verified_relay_helper(Some(&helper)),
                Some(helper.clone())
            );

            let linked = safe_dir.join("linked-relay");
            symlink(&helper, &linked).unwrap();
            assert!(locate_verified_relay_helper(Some(&linked)).is_none());

            fs::set_permissions(&helper, fs::Permissions::from_mode(0o775)).unwrap();
            assert!(locate_verified_relay_helper(Some(&helper)).is_none());
            fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();

            fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o775)).unwrap();
            assert!(locate_verified_relay_helper(Some(&helper)).is_none());
            fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        assert_eq!(locate_verified_relay_helper(Some(&helper)), Some(helper));
    }
}
