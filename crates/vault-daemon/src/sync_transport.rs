// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Flat on-disk `BlindSyncPool` (`<data_dir>/<blind_channel_id>/<object_id_hex>.bin`) and
//! optional out-of-process relay helper transport.
//!
//! Directory pool invariants:
//! - Every `.bin` file in `<data_dir>/<blind_channel_id>/` is checked via `symlink_metadata` to be
//!   a regular non-symlink file of exact byte length `channel.object_bytes` (`524,288` bytes =
//!   `512 KiB` in `v1`) **before** allocating heap memory or reading bytes.
//! - Zero subdirectories exist inside `<blind_channel_id>/`; Setup Capsules, delta shards,
//!   checkpoint shards, CAS attachment slices, shared-folder shards, and decoy chaff files sit
//!   flat in `<blind_channel_id>/` and are written via `.tmp-<uuid>.part` + `fsync` + `rename`.
//! - Pool quantization ([`BlindSyncPool::ensure_pool_quantized`]) pads or trims decoy chaff `.bin`
//!   files so total `.bin` count is always an exact multiple of `SYNC_POOL_QUANTUM` (`8`) with at
//!   least `SYNC_MIN_CHAFF_OBJECTS` (`3`) decoy chaff files (`8` files = `4 MiB` initial pool).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime},
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{
    VaultError,
    sync::{
        CloudSyncFrame, PendingSyncCapsule, SYNC_BLIND_TAG_BYTES, SYNC_CHURN_CHAFF_COUNT,
        SYNC_MIN_CHAFF_OBJECTS, SYNC_OBJECT_BYTES, SYNC_OBJECT_BYTES_V1, SYNC_OUTER_SALT_BYTES,
        SYNC_POOL_QUANTUM, ShardDescriptor, SyncChannelId, SyncChannelSecrets,
        blind_channel_id_hex, bootstrap_capsule_locator_with_bytes, ensure_supported_object_bytes,
        new_chaff_object_with_bytes, personal_shard_locator, shared_shard_locator,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{keychain::KeychainProvider, protocol::SensitiveString};

/// Relay helper wire protocol version.
pub const RELAY_HELPER_PROTOCOL_VERSION: u32 = 1;
/// Keychain service identifier for optional sync relay bearer tokens.
pub const RELAY_TOKEN_SERVICE: &str = "coyote.vault.relay-token.v1";
/// Maximum JSON frame size accepted over stdio from `coyote-sync-relay` (`64 MiB`).
pub const MAX_RELAY_FRAME_BYTES: usize = 64 * 1024 * 1024;
const RELAY_TIMEOUT: Duration = Duration::from_secs(15);
const LOCATOR_PREFIX_BYTES: usize = SYNC_OUTER_SALT_BYTES + SYNC_BLIND_TAG_BYTES;
const MAX_SYNC_POOL_OBJECTS: usize = 8192;

/// Validates an ASCII sync relay token (`1..=512` chars, free of whitespace, quotes, or control chars).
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
    fn transport_name(&self) -> &'static str;
    fn push_object(&self, channel_id_hex: &str, frame: &CloudSyncFrame) -> Result<(), VaultError>;
    fn pull_objects(&self, channel_id_hex: &str) -> Result<Vec<CloudSyncFrame>, VaultError>;
}

/// Identifies non-fatal peer bundle deserialization/key errors in shared-folder pools.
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

/// On Windows, a `.bin` file that another process (a peer daemon on the same machine, or a cloud
/// sync client) is deleting enters a *delete-pending* state in which `metadata`/`open` fail with
/// `ERROR_ACCESS_DENIED` (5), `ERROR_SHARING_VIOLATION` (32), or `ERROR_DELETE_PENDING` (303)
/// until the last handle closes. These clear within milliseconds and must be retried rather than
/// surfaced as a hard sync failure. Always `false` on other platforms.
fn is_transient_windows_io(error: &std::io::Error) -> bool {
    cfg!(windows) && matches!(error.raw_os_error(), Some(5 | 32 | 303))
}

/// Runs `operation`, retrying briefly while it fails with a transient Windows sharing error.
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
fn is_vanished(error: &VaultError) -> bool {
    matches!(error, VaultError::Io(io) if io.kind() == std::io::ErrorKind::NotFound)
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

    /// Canonical `data_dir` root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Validates a 64-char lowercase hex `<blind_channel_id>` and returns `<data_dir>/<blind_channel_id>`.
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

    fn prepare_directory(&self, path: &Path) -> Result<(), VaultError> {
        if let Some(parent) = path.parent() {
            crate::biometrics::create_private_directory(parent)?;
        }
        crate::biometrics::create_private_directory(path)
    }

    fn prepare_channel(&self, channel: &str) -> Result<PathBuf, VaultError> {
        let directory = self.channel_path(channel)?;
        self.prepare_directory(&directory)?;
        Ok(directory)
    }

    fn object_path(&self, channel: &str, id: &[u8; 16]) -> Result<PathBuf, VaultError> {
        Ok(self
            .channel_path(channel)?
            .join(format!("{}.bin", coyote_vault_core::sync::hex_lower(id))))
    }

    fn write_atomic(path: &Path, bytes: &[u8], object_bytes: u32) -> Result<(), VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        if bytes.len() != object_bytes as usize {
            return Err(VaultError::Serialization);
        }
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
            crate::ipc::write_new_private_file(&temporary, bytes)?;
            fs::rename(&temporary, path)?;
            #[cfg(unix)]
            fs::File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }

    /// Atomically writes a `512 KiB` (`v1`) object frame via `.tmp-<uuid>.part` + `fsync` + `rename`.
    pub fn write_object(&self, channel: &str, frame: &CloudSyncFrame) -> Result<bool, VaultError> {
        self.write_object_for_bytes(channel, frame, SYNC_OBJECT_BYTES_V1)
    }

    /// Atomically writes an object frame of `object_bytes` into `<data_dir>/<channel>/<id_hex>.bin`.
    ///
    /// Returns `Ok(false)` only when an object with this ID already exists **and is byte-for-byte
    /// identical** (an idempotent retry). Any other existing object fails closed: a same-sized but
    /// different file is never mistaken for a successful write. Content-addressed CAS slices,
    /// whose bytes legitimately differ between writers, use [`Self::write_cas_object_for_bytes`].
    pub fn write_object_for_bytes(
        &self,
        channel: &str,
        frame: &CloudSyncFrame,
        object_bytes: u32,
    ) -> Result<bool, VaultError> {
        self.write_object_checked(channel, frame, object_bytes, |existing| {
            existing.bytes.as_slice() == frame.bytes.as_slice()
        })
    }

    /// Writes a sealed CAS slice for the channel described by `secrets`, accepting an existing
    /// object only if it authenticates under that channel (see [`Self::write_cas_object_for_bytes`]).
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

    /// Re-quantizes `channel` using `vault`'s persisted provable-chaff set and records the outcome
    /// (for callers such as the CLI that own the `Vault` directly).
    pub fn quantize_pool_for_vault(
        &self,
        vault: &mut coyote_vault_core::storage::Vault,
        channel: &str,
        structured_ids: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
    ) -> Result<(), VaultError> {
        let local_chaff = vault.sync_local_chaff_ids(channel)?;
        let maintenance =
            self.ensure_pool_quantized(channel, structured_ids, &local_chaff, object_bytes)?;
        vault.record_sync_pool_maintenance(channel, &maintenance.created, &maintenance.removed)
    }

    /// Writes a content-addressed CAS attachment slice (`0x04`).
    ///
    /// CAS IDs are derived from the plaintext chunk, but every writer seals it under fresh random
    /// salts, so two devices legitimately produce different bytes for the same ID. An existing
    /// object is therefore accepted only if `existing_is_valid` authenticates it (callers pass
    /// `open_cas_blob`); an existing object that fails authentication is a corrupted or forged
    /// slice and is atomically **replaced** with the freshly sealed one.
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

    /// Atomically replaces an existing (corrupted) object with `bytes` via temp file + rename.
    fn replace_atomic(path: &Path, bytes: &[u8], object_bytes: u32) -> Result<(), VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        if bytes.len() != object_bytes as usize {
            return Err(VaultError::Serialization);
        }
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(VaultError::Crypto("invalid existing sync object"));
        }
        let parent = path
            .parent()
            .ok_or(VaultError::Crypto("invalid sync output path"))?;
        let temporary = parent.join(format!(".tmp-{}.part", Uuid::new_v4()));
        let result = (|| {
            crate::ipc::write_new_private_file(&temporary, bytes)?;
            retry_transient_io(|| fs::rename(&temporary, path))?;
            #[cfg(unix)]
            fs::File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }

    /// Locates and reads the highest-sequence Setup Capsule (`kind = 0x01`) in `<data_dir>/<channel>/`.
    pub fn read_capsule(&self, sync_root_key: &[u8; 32]) -> Result<CloudSyncFrame, VaultError> {
        self.read_capsule_for_bytes(sync_root_key, SYNC_OBJECT_BYTES_V1)
    }

    /// Locates and reads the highest-sequence Setup Capsule (`0x01`) for `object_bytes`.
    pub fn read_capsule_for_bytes(
        &self,
        sync_root_key: &[u8; 32],
        object_bytes: u32,
    ) -> Result<CloudSyncFrame, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        let channel = blind_channel_id_hex(sync_root_key, object_bytes)?;
        let mut latest: Option<(u64, [u8; 16])> = None;
        for path in self.object_paths_for_bytes(&channel, object_bytes)? {
            let id = object_id_from_path(&path)?;
            let prefix = match read_object_prefix_for_bytes(&path, object_bytes) {
                Ok(prefix) => prefix,
                Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if let Some(sequence) =
                bootstrap_capsule_locator_with_bytes(sync_root_key, object_bytes, &id, &prefix)?
                && latest.is_none_or(|(previous, previous_id)| {
                    sequence > previous || (sequence == previous && id > previous_id)
                })
            {
                latest = Some((sequence, id));
            }
        }
        let (_, id) = latest.ok_or(VaultError::AuthenticationFailed)?;
        match read_sync_object_for_bytes(&self.object_path(&channel, &id)?, id, object_bytes) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(VaultError::AuthenticationFailed)
            }
            result => result,
        }
    }

    /// Scans `<data_dir>/<blind_channel_id>/` immediately for unapplied personal `0x02`/`0x03`
    /// shards, skipping both `applied` and `ignored` object IDs before touching disk headers and
    /// returning newly discovered non-op IDs for caching in `CloudSyncState.ignored_object_ids`.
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
            let prefix = match read_object_prefix_for_bytes(&path, channel.object_bytes) {
                Ok(prefix) => prefix,
                Err(error) if is_vanished(&error) => continue,
                Err(error) => return Err(error),
            };
            if personal_shard_locator(channel, &id, &prefix)?.is_some() {
                match read_sync_object_for_bytes(&path, id, channel.object_bytes) {
                    Ok(frame) => frames.push(frame),
                    Err(error) if is_vanished(&error) => {}
                    Err(error) => return Err(error),
                }
            } else {
                newly_ignored.push(id);
            }
        }
        Ok((frames, newly_ignored))
    }

    /// Returns `true` when `<data_dir>/<channel>/` already contains at least one authenticated
    /// `0x06` shared-folder checkpoint shard header (reading only 64-byte outer prefixes).
    pub fn has_shared_checkpoint(
        &self,
        channel: &str,
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
        object_bytes: u32,
    ) -> Result<bool, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        for path in self.object_paths_for_bytes(channel, object_bytes)? {
            let id = object_id_from_path(&path)?;
            let prefix = match read_object_prefix_for_bytes(&path, object_bytes) {
                Ok(prefix) => prefix,
                Err(error) if is_vanished(&error) => continue,
                Err(error) => return Err(error),
            };
            if shared_shard_locator(discovery_key, folder_id, object_bytes, &id, &prefix)?
                .is_some_and(|descriptor| descriptor.kind == 0x06)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Scans a shared-folder channel directory immediately for `0x05`/`0x06` shards.
    pub fn shared_frames(
        &self,
        channel: &str,
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
        object_bytes: u32,
    ) -> Result<Vec<CloudSyncFrame>, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        let mut frames = Vec::new();
        for path in self.object_paths_for_bytes(channel, object_bytes)? {
            let id = object_id_from_path(&path)?;
            let prefix = match read_object_prefix_for_bytes(&path, object_bytes) {
                Ok(prefix) => prefix,
                Err(error) if is_vanished(&error) => continue,
                Err(error) => return Err(error),
            };
            if shared_shard_locator(discovery_key, folder_id, object_bytes, &id, &prefix)?.is_some()
            {
                match read_sync_object_for_bytes(&path, id, object_bytes) {
                    Ok(frame) => frames.push(frame),
                    Err(error) if is_vanished(&error) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(frames)
    }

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
        let mut output = StableScanOutput::default();
        let mut seen = BTreeSet::new();
        for path in self.object_paths_for_bytes(channel, object_bytes)? {
            let id = object_id_from_path(&path)?;
            let key = (scope, path.clone());
            if let Some(&previous) = observed.get(&key)
                && previous.rejected_invalid
            {
                let Ok(metadata) = fs::symlink_metadata(&path) else {
                    continue;
                };
                let signature = (metadata.len(), metadata.modified().ok());
                if previous.len == signature.0 && previous.modified == signature.1 {
                    seen.insert(key);
                    output.skipped_invalid += 1;
                    continue;
                }
            }
            if applied.contains(&id) || ignored.contains(&id) {
                continue;
            }
            seen.insert(key.clone());
            let Ok(metadata) = fs::symlink_metadata(&path) else {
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
                    output.skipped_invalid += 1;
                }
                continue;
            }
            match read_object_prefix_for_bytes(&path, object_bytes)
                .and_then(|prefix| locator(&id, &prefix))
            {
                Ok(Some(_)) => match read_sync_object_for_bytes(&path, id, object_bytes) {
                    Ok(frame) => output.frames.push((frame, path)),
                    Err(error) if is_vanished(&error) => {}
                    // Transient read failure: leave unsettled so the next tick retries it.
                    Err(VaultError::Io(_)) => output.transient_failures += 1,
                    // Authenticated header, malformed body: settle it and report it.
                    Err(_) => {
                        state.settled = true;
                        state.rejected_invalid = true;
                        output.skipped_invalid += 1;
                    }
                },
                Ok(None) => {
                    state.settled = true;
                    output.newly_ignored.push(id);
                }
                Err(error) if is_vanished(&error) => {}
                Err(VaultError::Io(_)) => output.transient_failures += 1,
                Err(_) => {
                    state.settled = true;
                    state.rejected_invalid = true;
                    output.skipped_invalid += 1;
                }
            }
        }
        observed.retain(|key, _| key.0 != scope || seen.contains(key));
        Ok(output)
    }

    /// Background watcher scan skipping `applied` and `ignored` IDs without opening `.bin` headers.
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
    pub fn stable_shared_frames(
        &self,
        channel: &str,
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
        object_bytes: u32,
        observed: &mut ObservedPeers,
    ) -> Result<StableScanOutput, VaultError> {
        let empty = BTreeSet::new();
        self.stable_scan(
            ScanFilter {
                channel,
                object_bytes,
                applied: &empty,
                ignored: &empty,
                scope: Some(*folder_id),
            },
            observed,
            |id, prefix| shared_shard_locator(discovery_key, folder_id, object_bytes, id, prefix),
        )
    }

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
    /// ignoring dot-prefixed temporary files and rejecting any wrong-sized file or subdirectory
    /// before allocating memory.
    pub fn object_paths(&self, channel: &str) -> Result<Vec<PathBuf>, VaultError> {
        self.object_paths_for_bytes(channel, SYNC_OBJECT_BYTES_V1)
    }

    /// Enumerates all `.bin` object paths in `<data_dir>/<channel>/` enforcing exact `object_bytes`
    /// length pre-read.
    pub fn object_paths_for_bytes(
        &self,
        channel: &str,
        object_bytes: u32,
    ) -> Result<Vec<PathBuf>, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        let directory = self.channel_path(channel)?;
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(VaultError::Io(error)),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                return Err(VaultError::Serialization);
            };
            if name.starts_with('.') {
                continue;
            }
            if !name.ends_with(".bin") {
                return Err(VaultError::AuthenticationFailed);
            }
            let _ = object_id_from_path(&path)?;
            let metadata = match retry_transient_io(|| fs::symlink_metadata(&path)) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(VaultError::Io(error)),
            };
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() != u64::from(object_bytes)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            paths.push(path);
        }
        paths.sort();
        if paths.len() > MAX_SYNC_POOL_OBJECTS {
            return Err(VaultError::Crypto("sync object pool exceeds its capacity"));
        }
        Ok(paths)
    }

    /// Returns all 16-byte `.bin` object IDs currently present in `<data_dir>/<channel>/`.
    pub fn object_ids(&self, channel: &str) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.object_paths(channel)?
            .iter()
            .map(|path| object_id_from_path(path))
            .collect()
    }

    pub fn existing_blob_ids(&self, channel: &str) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.object_ids(channel)
    }

    /// Unlinks superseded or trimmed `.bin` objects, treating `ErrorKind::NotFound` as success so
    /// concurrent two-device compactions remain conflict-free.
    pub fn delete_objects(&self, channel: &str, ids: &[[u8; 16]]) -> Result<usize, VaultError> {
        let mut deleted = 0usize;
        for id in ids {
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
    pub fn ensure_pool_quantized(
        &self,
        channel: &str,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
    ) -> Result<PoolMaintenance, VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        self.prepare_channel(channel)?;
        let mut outcome = PoolMaintenance::default();
        let mut own_chaff = local_chaff.clone();
        for _ in 0..8 {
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
                for _ in 0..target_own - own_on_disk.len() {
                    let chaff = new_chaff_object_with_bytes(object_bytes)?;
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
                self.delete_objects(channel, &victims)?;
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
    pub fn rotate_capsule_write_first(
        &self,
        channel: &str,
        previous_id: Option<[u8; 16]>,
        capsule: &PendingSyncCapsule,
        structured_ids: &BTreeSet<[u8; 16]>,
        local_chaff: &BTreeSet<[u8; 16]>,
        object_bytes: u32,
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

        let before_ids = self.object_ids(channel)?;
        let old_chaff_victims = before_ids
            .intersection(local_chaff)
            .filter(|id| !next_structured.contains(*id) && Some(**id) != previous_id)
            .take(SYNC_CHURN_CHAFF_COUNT)
            .copied()
            .collect::<Vec<_>>();

        // Step 1 (Write-First): write new capsule + 2 fresh decoy chaff objects BEFORE unlinking.
        let frame = CloudSyncFrame {
            id: capsule.object_id,
            bytes: capsule.bytes.clone(),
        };
        self.write_object_for_bytes(channel, &frame, object_bytes)?;
        let mut outcome = PoolMaintenance::default();
        for _ in 0..SYNC_CHURN_CHAFF_COUNT {
            let chaff = new_chaff_object_with_bytes(object_bytes)?;
            if self.write_object_for_bytes(channel, &chaff, object_bytes)? {
                outcome.created.push(chaff.id);
            }
        }

        // Step 2 (Unlink Superseded): unlink previous capsule and 2 old own decoy chaff files.
        if let Some(prev) = previous_id {
            self.delete_objects(channel, &[prev])?;
        }
        if !old_chaff_victims.is_empty() {
            self.delete_objects(channel, &old_chaff_victims)?;
            outcome.removed.extend(old_chaff_victims.iter().copied());
        }

        // Step 3 (Re-Quantize): enforce Quantum: 8 with >= 3 decoys.
        let mut own = local_chaff.clone();
        own.extend(outcome.created.iter().copied());
        for id in &outcome.removed {
            own.remove(id);
        }
        let requantized =
            self.ensure_pool_quantized(channel, &next_structured, &own, object_bytes)?;
        outcome.absorb(requantized);
        Ok(outcome)
    }

    /// Reclaims unreferenced CAS attachment slices older than `grace` (protecting in-flight uploads).
    pub fn garbage_collect_blobs(
        &self,
        channel: &str,
        candidate_blob_ids: &BTreeSet<[u8; 16]>,
        protected: &BTreeSet<[u8; 16]>,
        grace: Duration,
    ) -> Result<usize, VaultError> {
        let mut reclaimed = 0usize;
        for id in candidate_blob_ids {
            if protected.contains(id) {
                continue;
            }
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
            if unlink_ciphertext(&path)? {
                reclaimed = reclaimed.saturating_add(1);
            }
        }
        Ok(reclaimed)
    }

    /// Removes `<data_dir>/<old_channel>/` after `RotateRecoveryKit` has populated `<new_channel>/`.
    pub fn purge_channel(&self, channel: &str) -> Result<(), VaultError> {
        let directory = self.channel_path(channel)?;
        if !directory.exists() {
            return Ok(());
        }
        for path in self.object_paths(channel)? {
            let _ = unlink_ciphertext(&path)?;
        }
        for entry in fs::read_dir(&directory)? {
            let path = entry?.path();
            let name = path.file_name().and_then(|name| name.to_str());
            if name.is_some_and(|name| name.starts_with(".tmp-") && name.ends_with(".part")) {
                let _ = unlink_ciphertext(&path)?;
            } else {
                return Err(VaultError::Crypto("invalid sync channel contents"));
            }
        }
        fs::remove_dir(directory)?;
        Ok(())
    }
}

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

/// Reads the 64-byte (`outer_salt || blind_locator`) prefix after verifying exact `512 KiB` length.
pub fn read_object_prefix(path: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    read_object_prefix_for_bytes(path, SYNC_OBJECT_BYTES_V1)
}

pub fn read_object_prefix_for_bytes(
    path: &Path,
    object_bytes: u32,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut file = open_regular_object(path, object_bytes)?;
    let mut bytes = Zeroizing::new(vec![0u8; LOCATOR_PREFIX_BYTES]);
    file.read_exact(bytes.as_mut_slice())?;
    Ok(bytes)
}

/// Reads a full `512 KiB` (`524,288`-byte) `.bin` object onto the heap (`Zeroizing<Vec<u8>>`).
pub fn read_sync_object(path: &Path, id: [u8; 16]) -> Result<CloudSyncFrame, VaultError> {
    read_sync_object_for_bytes(path, id, SYNC_OBJECT_BYTES_V1)
}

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
    Ok(CloudSyncFrame { id, bytes })
}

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

/// Verifies ownership and non-group/world-writable permissions on an optional relay helper binary.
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
    let metadata = fs::symlink_metadata(&candidate).ok()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return None;
        }
        if let Some(parent) = candidate.parent()
            && let Ok(parent_meta) = fs::symlink_metadata(parent)
            && parent_meta.permissions().mode() & 0o022 != 0
        {
            return None;
        }
    }
    Some(candidate)
}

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
    pub fn new(helper_path: PathBuf, auth_token: Zeroizing<String>) -> Result<Self, VaultError> {
        let helper_path = locate_verified_relay_helper(Some(&helper_path))
            .ok_or(VaultError::Crypto("relay helper binary is not trusted"))?;
        let auth_token = validate_relay_token(&auth_token)?;
        Ok(Self {
            helper_path,
            auth_token,
        })
    }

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

fn validate_channel(channel_id_hex: &str) -> Result<(), VaultError> {
    let channel = SyncChannelId::from_hex(channel_id_hex)?;
    if channel.to_hex() != channel_id_hex {
        return Err(VaultError::Serialization);
    }
    Ok(())
}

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
    fn transport_name(&self) -> &'static str {
        "coyote-sync-relay"
    }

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

pub fn store_relay_token(provider: &dyn KeychainProvider, token: &str) -> Result<(), VaultError> {
    let canonical = validate_relay_token(token)?;
    provider.store_relay_token(canonical.as_str())
}

pub fn load_relay_token(provider: &dyn KeychainProvider) -> Result<Zeroizing<String>, VaultError> {
    provider.load_relay_token()
}

pub fn clear_relay_token(provider: &dyn KeychainProvider) -> Result<(), VaultError> {
    provider.delete_relay_token()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{
        MAX_RELAY_FRAME_BYTES, RelayHelperRequest, RelayHelperResponse, RelayReasonCode,
        SYNC_OBJECT_BYTES, decode_frame, encode_frame, relay_reason, validate_relay_token,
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
}
