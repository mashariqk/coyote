// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! `#![forbid(unsafe_code)]` mobile `512 KiB` (`524,288`-byte) blind-pool synchronization engine
//! supporting both POSIX security-scoped directories (iOS iCloud Drive / FileProvider) and
//! callback-driven Android Storage Access Framework (`DocumentFile`) trees.
//!
//! Preserves Coyote's exact Desktop/CLI wire invariants:
//! - Uniform `524,288`-byte `.bin` objects inside `<data_dir>/<64-hex-blind-channel>/`, bounded to
//!   [`MAX_SYNC_POOL_OBJECTS`] (`8,192`) per channel and streamed in bounded batches.
//! - Personal (`0x01`, `0x02`, `0x03`), CAS (`0x04`), post-quantum Shared Folder (`0x05`, `0x06`),
//!   and Trusted Contact Emergency Capsule (`0x07`) synchronization.
//! - Pool object count quantized to multiples of `SYNC_POOL_QUANTUM` (`8`) with at least
//!   `SYNC_MIN_CHAFF_OBJECTS` (`3`) locally-tracked decoy chaff objects (`local_chaff_ids`), never
//!   deleting unowned peer objects or structured records.

use std::{
    collections::{BTreeMap, BTreeSet, BinaryHeap},
    fs,
    io::{Read, Write},
    path::PathBuf,
};

use coyote_vault_core::{
    VaultError,
    emergency::{EmergencyCapsuleBody, open_emergency_capsule_object, probe_emergency_locator},
    sharing::SharedFolderSyncBundle,
    storage::{PreparedRecoveryKitRotation, Vault},
    sync::{
        CloudSyncFrame, FUTURE_PROBE_OBJECT_BYTES, SYNC_LOCATOR_PREFIX_BYTES,
        SYNC_MIN_CHAFF_OBJECTS, SYNC_OBJECT_BYTES_V1, SYNC_POOL_QUANTUM, SharedFolderPushReceipt,
        blind_channel_id_hex, bootstrap_capsule_locator_with_bytes, hex_lower,
        is_valid_object_bytes_shape, new_chaff_object,
        open_bootstrap_capsule_at_channel_with_bytes, open_cas_blob,
        open_shared_folder_objects_isolated_with_budget, parse_hex_array, personal_shard_locator,
        random_object_id, seal_shared_folder_objects, shared_shard_locator,
    },
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::models::{MobileBlindPoolTransport, MobileSyncReport, MobileVaultError};

/// Hard ceiling (`8,192` objects = `4 GiB` ciphertext) accepted per blind-pool channel directory.
pub const MAX_SYNC_POOL_OBJECTS: usize = 8192;
/// Hard ceiling (`4,352` = `4,096` shared folders + personal channels + headroom) on `<64-hex>`
/// subchannel directories inspected during `0x07` emergency capsule discovery.
const MAX_EMERGENCY_SCAN_SUBCHANNELS: usize = 4352;
/// Bounded number of unseen shard frames (`64` * `512 KiB` = `32 MiB`) held per streaming batch.
const MOBILE_STREAM_BATCH_FRAMES: usize = 64;
/// Bounded decrypted JSON batch budget (`16 MiB`) used during mobile sync merges.
const MOBILE_MERGE_BATCH_BUDGET_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound (`768` shards = `384 MiB`) on deferred incomplete multi-shard group frames retained across batches.
const MAX_RETAINED_DEFERRED_FRAMES: usize = 768;
/// Outer locator header byte width (`64` bytes) as `u32` for FFI prefix reads.
const LOCATOR_PREFIX_BYTES_U32: u32 = SYNC_LOCATOR_PREFIX_BYTES as u32;

/// Local filesystem implementation of [`MobileBlindPoolTransport`] for POSIX directories and tests.
pub struct DirectoryBlindPoolTransport {
    root_dir: PathBuf,
}

impl DirectoryBlindPoolTransport {
    /// Creates a [`DirectoryBlindPoolTransport`] rooted at `root_dir`, verifying `root_dir` is an
    /// existing non-symlink directory.
    ///
    /// # Arguments
    /// * `root_dir` - Root Vault Data Folder path.
    ///
    /// # Returns
    /// * `Ok(Self)` or `Err(MobileVaultError)`.
    pub fn new(root_dir: PathBuf) -> Result<Self, MobileVaultError> {
        let meta = fs::symlink_metadata(&root_dir).map_err(|e| MobileVaultError::Storage {
            reason: e.to_string(),
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(MobileVaultError::InvalidInput {
                reason: "Vault Data Folder must be a real directory (not a symlink).".to_owned(),
            });
        }
        Ok(Self { root_dir })
    }

    /// Resolves `<root_dir>/<channel_hex>` after validating `channel_hex` as 64 lowercase hex chars.
    ///
    /// # Arguments
    /// * `&self` - Transport instance.
    /// * `channel_hex` - Candidate 64-hex channel directory name.
    ///
    /// # Returns
    /// * `Ok(PathBuf)` or `Err(MobileVaultError)`.
    fn channel_dir(&self, channel_hex: &str) -> Result<PathBuf, MobileVaultError> {
        validate_hex_len::<32>(channel_hex)?;
        Ok(self.root_dir.join(channel_hex))
    }

    /// Resolves `<root_dir>/<channel_hex>/<object_id_hex>.bin` after validating both hex components.
    ///
    /// # Arguments
    /// * `&self` - Transport instance.
    /// * `channel_hex` - 64-hex channel directory name.
    /// * `object_id_hex` - 32-hex object stem.
    ///
    /// # Returns
    /// * `Ok(PathBuf)` or `Err(MobileVaultError)`.
    fn object_path(
        &self,
        channel_hex: &str,
        object_id_hex: &str,
    ) -> Result<PathBuf, MobileVaultError> {
        validate_hex_len::<16>(object_id_hex)?;
        Ok(self
            .channel_dir(channel_hex)?
            .join(format!("{object_id_hex}.bin")))
    }

    /// Lists 32-hex `.bin` objects of exact byte length `expected_bytes` inside `<root_dir>/<channel_hex>/`.
    ///
    /// # Arguments
    /// * `&self` - Transport instance.
    /// * `channel_hex` - 64-hex channel directory name.
    /// * `expected_bytes` - Required regular file byte size (`524,288` or a probed power-of-two size).
    ///
    /// # Returns
    /// * `Ok(Vec<String>)` sorted deduplicated 32-hex stems, or `Err(MobileVaultError)`.
    fn list_channel_objects_for_bytes(
        &self,
        channel_hex: &str,
        expected_bytes: u32,
    ) -> Result<Vec<String>, MobileVaultError> {
        if !is_valid_object_bytes_shape(expected_bytes) {
            return Err(MobileVaultError::InvalidInput {
                reason: "Invalid blind-pool object byte size.".to_owned(),
            });
        }
        let dir = self.channel_dir(channel_hex)?;
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(MobileVaultError::Storage {
                    reason: err.to_string(),
                });
            }
        };
        let mut ids = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if file_name.starts_with(".tmp-") || file_name.ends_with(".part") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() != u64::from(expected_bytes)
            {
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("bin") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let lower = stem.to_ascii_lowercase();
            if validate_hex_len::<16>(&lower).is_ok() {
                ids.push(lower);
                if ids.len() > MAX_SYNC_POOL_OBJECTS {
                    return Err(MobileVaultError::Storage {
                        reason: "Blind sync pool exceeds maximum capacity (8,192 objects)."
                            .to_owned(),
                    });
                }
            }
        }
        ids.sort();
        ids.dedup();
        Ok(ids)
    }
}

impl MobileBlindPoolTransport for DirectoryBlindPoolTransport {
    /// Lists 64-lowercase-hex blind channel subdirectories inside `<root_dir>/`.
    ///
    /// # Arguments
    /// * `&self` - Transport instance.
    ///
    /// # Returns
    /// * `Ok(Vec<String>)` sorted 64-hex channel names, or `Err(MobileVaultError)`.
    fn list_channels(&self) -> Result<Vec<String>, MobileVaultError> {
        let entries = match fs::read_dir(&self.root_dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(MobileVaultError::Storage {
                    reason: err.to_string(),
                });
            }
        };
        let mut smallest = BinaryHeap::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if validate_hex_len::<32>(&lower).is_ok() {
                smallest.push(lower);
                if smallest.len() > MAX_EMERGENCY_SCAN_SUBCHANNELS {
                    let _ = smallest.pop();
                }
            }
        }
        let mut channels = smallest.into_sorted_vec();
        channels.dedup();
        Ok(channels)
    }

    /// Lists 32-hex `.bin` objects of exact size `524,288` bytes inside `<root_dir>/<channel_hex>/`.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-hex channel directory name.
    ///
    /// # Returns
    /// * `Ok(Vec<String>)` sorted 32-hex object stems, or `Err(MobileVaultError)`.
    fn list_channel_objects(&self, channel_hex: String) -> Result<Vec<String>, MobileVaultError> {
        self.list_channel_objects_for_bytes(&channel_hex, SYNC_OBJECT_BYTES_V1)
    }

    /// Reads an exact `524,288`-byte ciphertext object from `<root_dir>/<channel_hex>/<object_id_hex>.bin`.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-hex channel directory name.
    /// * `object_id_hex` - 32-hex object stem.
    ///
    /// # Returns
    /// * `Ok(Vec<u8>)` or `Err(MobileVaultError)`.
    fn read_channel_object(
        &self,
        channel_hex: String,
        object_id_hex: String,
    ) -> Result<Vec<u8>, MobileVaultError> {
        let path = self.object_path(&channel_hex, &object_id_hex)?;
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            Err(e) => {
                return Err(MobileVaultError::Storage {
                    reason: e.to_string(),
                });
            }
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() != u64::from(SYNC_OBJECT_BYTES_V1)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(MobileVaultError::AuthenticationFailed)
            }
            Err(e) => Err(MobileVaultError::Storage {
                reason: e.to_string(),
            }),
        }
    }

    /// Validates that `<root_dir>/<channel_hex>/<object_id_hex>.bin` is a regular non-symlink file
    /// of exact size `expected_bytes` and reads strictly its first `prefix_bytes` bytes.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-hex channel directory name.
    /// * `object_id_hex` - 32-hex object stem.
    /// * `expected_bytes` - Required total file size in bytes.
    /// * `prefix_bytes` - Exact prefix length to read in bytes (`64` for locator probes).
    ///
    /// # Returns
    /// * `Ok(Vec<u8>)` of length `prefix_bytes`, or `Err(MobileVaultError)`.
    fn read_channel_object_prefix(
        &self,
        channel_hex: String,
        object_id_hex: String,
        expected_bytes: u32,
        prefix_bytes: u32,
    ) -> Result<Vec<u8>, MobileVaultError> {
        if !is_valid_object_bytes_shape(expected_bytes)
            || prefix_bytes == 0
            || prefix_bytes > expected_bytes
            || prefix_bytes > SYNC_OBJECT_BYTES_V1
        {
            return Err(MobileVaultError::InvalidInput {
                reason: "Invalid blind-pool prefix read bounds.".to_owned(),
            });
        }
        let path = self.object_path(&channel_hex, &object_id_hex)?;
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                MobileVaultError::AuthenticationFailed
            } else {
                MobileVaultError::Storage {
                    reason: e.to_string(),
                }
            }
        })?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() != u64::from(expected_bytes)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let mut file = fs::File::open(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                MobileVaultError::AuthenticationFailed
            } else {
                MobileVaultError::Storage {
                    reason: e.to_string(),
                }
            }
        })?;
        let mut buf = vec![0u8; prefix_bytes as usize];
        file.read_exact(&mut buf)
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        Ok(buf)
    }

    /// Lists 32-hex `.bin` objects of exact size `expected_bytes` inside `<root_dir>/<channel_hex>/`.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-hex channel directory name.
    /// * `expected_bytes` - Exact power-of-two object byte size to match.
    ///
    /// # Returns
    /// * `Ok(Vec<String>)` sorted 32-hex object stems, or `Err(MobileVaultError)`.
    fn probe_future_object_ids(
        &self,
        channel_hex: String,
        expected_bytes: u32,
    ) -> Result<Vec<String>, MobileVaultError> {
        self.list_channel_objects_for_bytes(&channel_hex, expected_bytes)
    }

    /// Atomically writes a `524,288`-byte ciphertext object into `<root_dir>/<channel_hex>/<object_id_hex>.bin`.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-hex channel directory name.
    /// * `object_id_hex` - 32-hex object stem.
    /// * `bytes` - Exact `524,288`-byte ciphertext payload.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    fn write_channel_object(
        &self,
        channel_hex: String,
        object_id_hex: String,
        bytes: Vec<u8>,
    ) -> Result<(), MobileVaultError> {
        if bytes.len() != SYNC_OBJECT_BYTES_V1 as usize {
            return Err(MobileVaultError::InvalidInput {
                reason: "Blind-pool sync objects must be exactly 524,288 bytes.".to_owned(),
            });
        }
        let dir = self.channel_dir(&channel_hex)?;
        fs::create_dir_all(&dir).map_err(|e| MobileVaultError::Storage {
            reason: e.to_string(),
        })?;
        let dest = self.object_path(&channel_hex, &object_id_hex)?;
        if dest
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(MobileVaultError::InvalidInput {
                reason: "Refusing to overwrite symlink in blind sync pool.".to_owned(),
            });
        }
        let tmp = dir.join(format!(".tmp-{}.part", Uuid::new_v4()));
        let res = (|| -> Result<(), std::io::Error> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &dest)?;
            Ok(())
        })();
        if let Err(err) = res {
            let _ = fs::remove_file(&tmp);
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }
        Ok(())
    }

    /// Deletes `<root_dir>/<channel_hex>/<object_id_hex>.bin`, ignoring `NotFound`.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-hex channel directory name.
    /// * `object_id_hex` - 32-hex object stem.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    fn delete_channel_object(
        &self,
        channel_hex: String,
        object_id_hex: String,
    ) -> Result<(), MobileVaultError> {
        let dest = self.object_path(&channel_hex, &object_id_hex)?;
        match fs::remove_file(&dest) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(MobileVaultError::Storage {
                reason: err.to_string(),
            }),
        }
    }
}

/// Lists and validates up to [`MAX_SYNC_POOL_OBJECTS`] 16-byte object IDs in `<channel_hex>`.
///
/// # Arguments
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - 64-character lowercase hex channel identifier.
///
/// # Returns
/// * `Ok(Vec<[u8; 16]>)` sorted deduplicated object IDs, or `Err(MobileVaultError)`.
pub fn list_bounded_channel_ids(
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
) -> Result<Vec<[u8; 16]>, MobileVaultError> {
    validate_hex_len::<32>(channel_hex)?;
    let raw_ids = transport.list_channel_objects(channel_hex.to_owned())?;
    if raw_ids.len() > MAX_SYNC_POOL_OBJECTS {
        return Err(MobileVaultError::Storage {
            reason: "Blind sync pool exceeds maximum capacity (8,192 objects).".to_owned(),
        });
    }
    let mut ids = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let trimmed = raw.trim().to_ascii_lowercase();
        if let Ok(id) = validate_hex_len::<16>(&trimmed) {
            ids.push(id);
        }
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// Lists and validates up to [`MAX_SYNC_POOL_OBJECTS`] 16-byte future-sized object IDs in `<channel_hex>`.
///
/// # Arguments
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - 64-character lowercase hex channel identifier.
/// * `expected_bytes` - Probed power-of-two object byte size (`1..8 MiB`).
///
/// # Returns
/// * `Ok(Vec<[u8; 16]>)` sorted deduplicated object IDs, or `Err(MobileVaultError)`.
fn list_bounded_future_channel_ids(
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
    expected_bytes: u32,
) -> Result<Vec<[u8; 16]>, MobileVaultError> {
    validate_hex_len::<32>(channel_hex)?;
    let raw_ids = transport.probe_future_object_ids(channel_hex.to_owned(), expected_bytes)?;
    if raw_ids.len() > MAX_SYNC_POOL_OBJECTS {
        return Err(MobileVaultError::Storage {
            reason: "Blind sync pool exceeds maximum capacity (8,192 objects).".to_owned(),
        });
    }
    let mut ids = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let trimmed = raw.trim().to_ascii_lowercase();
        if let Ok(id) = validate_hex_len::<16>(&trimmed) {
            ids.push(id);
        }
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// Probes a `64`-byte outer header prefix for a `0x01` Setup Capsule locator at `object_bytes`.
///
/// # Arguments
/// * `sync_root` - 32-byte `sync_root_key` derived from `CYQ1`.
/// * `object_bytes` - Uniform blind-pool object byte size (`524,288` or `1..8 MiB` future size).
/// * `object_id` - 16-byte `.bin` object identifier.
/// * `prefix` - 64-byte `outer_salt || locator` header prefix.
///
/// # Returns
/// * `Ok(Some(capsule_seq))` on authenticated `0x01` Setup Capsule match, `Ok(None)` for chaff or
///   other object kinds, or `Err(VaultError)`.
fn probe_sync_locator(
    sync_root: &[u8; 32],
    object_bytes: u32,
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<u64>, VaultError> {
    bootstrap_capsule_locator_with_bytes(sync_root, object_bytes, object_id, prefix)
}

/// Probes `<channel_hex>` via `64`-byte outer locator prefix reads (`<= MAX_SYNC_POOL_OBJECTS`) to
/// locate and open the highest-sequence authenticated `0x01` Setup Capsule without reading `512 KiB`
/// chaff/delta/CAS bodies, falling back to `FUTURE_PROBE_OBJECT_BYTES` (`1..8 MiB`) to surface
/// [`MobileVaultError::UpdateRequired`] when the remote pool uses a newer object size.
///
/// # Arguments
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - 64-character lowercase hex channel ID derived from `CYQ1`.
/// * `sync_root` - 32-byte `sync_root_key` derived from `CYQ1`.
/// * `master_password` - UTF-8 Master Password bytes authenticating the inner Setup Capsule box.
///
/// # Returns
/// * `Ok(CloudSyncFrame)` for the highest `(capsule_seq, id)` Setup Capsule, or `Err(MobileVaultError)`.
pub fn find_bootstrap_capsule_frame(
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
    sync_root: &[u8; 32],
    master_password: &[u8],
) -> Result<CloudSyncFrame, MobileVaultError> {
    let expected_channel = validate_hex_len::<32>(channel_hex)?;
    let ids = list_bounded_channel_ids(transport, channel_hex)?;
    let mut best: Option<(CloudSyncFrame, u64)> = None;
    let mut saw_v1_capsule_locator = false;
    for id in ids {
        let id_hex = hex_lower(&id);
        let prefix = match transport.read_channel_object_prefix(
            channel_hex.to_owned(),
            id_hex.clone(),
            SYNC_OBJECT_BYTES_V1,
            LOCATOR_PREFIX_BYTES_U32,
        ) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(MobileVaultError::AuthenticationFailed) => continue,
            Err(err) => return Err(err),
        };
        if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
            continue;
        }
        match probe_sync_locator(sync_root, SYNC_OBJECT_BYTES_V1, &id, &prefix) {
            Ok(Some(_)) => {
                saw_v1_capsule_locator = true;
            }
            Ok(None) | Err(VaultError::AuthenticationFailed | VaultError::Serialization) => {
                continue;
            }
            Err(VaultError::UpdateRequired {
                required_object_bytes,
            }) => {
                return Err(MobileVaultError::UpdateRequired {
                    object_bytes: required_object_bytes,
                });
            }
            Err(other) => return Err(other.into()),
        }
        let bytes = match transport.read_channel_object(channel_hex.to_owned(), id_hex) {
            Ok(raw) => Zeroizing::new(raw),
            Err(MobileVaultError::AuthenticationFailed) => continue,
            Err(err) => return Err(err),
        };
        if bytes.len() != SYNC_OBJECT_BYTES_V1 as usize {
            continue;
        }
        let candidate = CloudSyncFrame { id, bytes };
        match open_bootstrap_capsule_at_channel_with_bytes(
            master_password,
            sync_root,
            &expected_channel,
            SYNC_OBJECT_BYTES_V1,
            &candidate,
        ) {
            Ok(opened) => {
                let replace = best.as_ref().is_none_or(|(prev_frame, best_seq)| {
                    opened.capsule_seq > *best_seq
                        || (opened.capsule_seq == *best_seq && candidate.id > prev_frame.id)
                });
                if replace {
                    best = Some((candidate, opened.capsule_seq));
                }
            }
            Err(VaultError::UpdateRequired {
                required_object_bytes,
            }) => {
                return Err(MobileVaultError::UpdateRequired {
                    object_bytes: required_object_bytes,
                });
            }
            Err(_) => {}
        }
    }
    if let Some((frame, _)) = best {
        return Ok(frame);
    }

    if !saw_v1_capsule_locator {
        for &future_bytes in FUTURE_PROBE_OBJECT_BYTES {
            let future_channel = blind_channel_id_hex(sync_root, future_bytes)?;
            let mut candidate_channels = vec![future_channel];
            if !candidate_channels.iter().any(|c| c == channel_hex) {
                candidate_channels.push(channel_hex.to_owned());
            }
            for probe_channel in candidate_channels {
                let future_ids =
                    list_bounded_future_channel_ids(transport, &probe_channel, future_bytes)?;
                for id in future_ids {
                    let prefix = match transport.read_channel_object_prefix(
                        probe_channel.clone(),
                        hex_lower(&id),
                        future_bytes,
                        LOCATOR_PREFIX_BYTES_U32,
                    ) {
                        Ok(bytes) => Zeroizing::new(bytes),
                        Err(MobileVaultError::AuthenticationFailed) => continue,
                        Err(err) => return Err(err),
                    };
                    if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
                        continue;
                    }
                    if let Ok(Some(_)) = probe_sync_locator(sync_root, future_bytes, &id, &prefix) {
                        return Err(MobileVaultError::UpdateRequired {
                            object_bytes: future_bytes,
                        });
                    }
                }
            }
        }
    }

    Err(MobileVaultError::AuthenticationFailed)
}

/// Scans all 64-hex channels on `transport` via `64`-byte outer locator prefix reads to find the
/// highest `(policy_epoch, object_id)` authenticated `0x07` Trusted Contact Emergency Capsule under
/// `locator_key`, probing `FUTURE_PROBE_OBJECT_BYTES` (`1..8 MiB`) to surface
/// [`MobileVaultError::UpdateRequired`] when the remote pool uses a newer object size.
///
/// # Arguments
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `locator_key` - 32-byte Emergency Locator Key ($K_{\text{loc}}$) decapsulated from `CYEL1`.
///
/// # Returns
/// * `Ok((channel_hex, capsule_object_id, EmergencyCapsuleBody))` or `Err(MobileVaultError)`.
pub fn find_latest_emergency_capsule_on_transport(
    transport: &dyn MobileBlindPoolTransport,
    locator_key: &[u8; 32],
) -> Result<(String, [u8; 16], EmergencyCapsuleBody), MobileVaultError> {
    let mut smallest_channels = BinaryHeap::new();
    for raw_channel in transport.list_channels()? {
        let trimmed = raw_channel.trim().to_ascii_lowercase();
        if validate_hex_len::<32>(&trimmed).is_ok() {
            smallest_channels.push(trimmed);
            if smallest_channels.len() > MAX_EMERGENCY_SCAN_SUBCHANNELS {
                let _ = smallest_channels.pop();
            }
        }
    }
    let mut channels = smallest_channels.into_sorted_vec();
    channels.dedup();
    let mut latest: Option<(String, [u8; 16], EmergencyCapsuleBody)> = None;

    for raw_channel in &channels {
        let trimmed = raw_channel.trim().to_ascii_lowercase();
        let Ok(channel_bytes) = validate_hex_len::<32>(&trimmed) else {
            continue;
        };
        let ids = list_bounded_channel_ids(transport, &trimmed)?;
        for id in ids {
            let id_hex = hex_lower(&id);
            let prefix = match transport.read_channel_object_prefix(
                trimmed.clone(),
                id_hex.clone(),
                SYNC_OBJECT_BYTES_V1,
                LOCATOR_PREFIX_BYTES_U32,
            ) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(MobileVaultError::AuthenticationFailed) => continue,
                Err(err) => return Err(err),
            };
            if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
                continue;
            }
            let Ok(Some(_)) = probe_emergency_locator(
                locator_key,
                &channel_bytes,
                SYNC_OBJECT_BYTES_V1,
                &id,
                &prefix,
            ) else {
                continue;
            };
            let bytes = match transport.read_channel_object(trimmed.clone(), id_hex) {
                Ok(raw) => Zeroizing::new(raw),
                Err(MobileVaultError::AuthenticationFailed) => continue,
                Err(err) => return Err(err),
            };
            if bytes.len() != SYNC_OBJECT_BYTES_V1 as usize {
                continue;
            }
            let frame = CloudSyncFrame { id, bytes };
            match open_emergency_capsule_object(
                locator_key,
                &channel_bytes,
                SYNC_OBJECT_BYTES_V1,
                &frame,
            ) {
                Ok(body) => {
                    if hex_lower(&body.blind_channel_id) != trimmed {
                        continue;
                    }
                    let replace = latest.as_ref().is_none_or(|(_, prev_id, prev_body)| {
                        body.policy_epoch > prev_body.policy_epoch
                            || (body.policy_epoch == prev_body.policy_epoch && id > *prev_id)
                    });
                    if replace {
                        latest = Some((trimmed.clone(), id, body));
                    }
                }
                Err(VaultError::UpdateRequired {
                    required_object_bytes,
                }) => {
                    return Err(MobileVaultError::UpdateRequired {
                        object_bytes: required_object_bytes,
                    });
                }
                Err(_) => {}
            }
        }
    }
    if let Some(found) = latest {
        return Ok(found);
    }

    for &future_bytes in FUTURE_PROBE_OBJECT_BYTES {
        for raw_channel in &channels {
            let trimmed = raw_channel.trim().to_ascii_lowercase();
            let Ok(channel_bytes) = validate_hex_len::<32>(&trimmed) else {
                continue;
            };
            let future_ids = list_bounded_future_channel_ids(transport, &trimmed, future_bytes)?;
            for id in future_ids {
                let prefix = match transport.read_channel_object_prefix(
                    trimmed.clone(),
                    hex_lower(&id),
                    future_bytes,
                    LOCATOR_PREFIX_BYTES_U32,
                ) {
                    Ok(bytes) => Zeroizing::new(bytes),
                    Err(MobileVaultError::AuthenticationFailed) => continue,
                    Err(err) => return Err(err),
                };
                if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
                    continue;
                }
                if let Ok(Some(_)) =
                    probe_emergency_locator(locator_key, &channel_bytes, future_bytes, &id, &prefix)
                {
                    return Err(MobileVaultError::UpdateRequired {
                        object_bytes: future_bytes,
                    });
                }
            }
        }
    }

    Err(MobileVaultError::AuthenticationFailed)
}

/// Flushes any staged `0x01` Setup Capsule and `0x07` Trusted Contact Emergency Capsule to
/// `transport`, unlinks retired `0x07` capsules right before quantization, and enforces Quantum-8
/// decoy hygiene on `<channel_hex>`.
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`].
/// * `transport` - Active [`MobileBlindPoolTransport`].
///
/// # Returns
/// * `Ok(MobileSyncReport)` summarizing pushed and chaff objects, or `Err(MobileVaultError)`.
pub fn flush_capsules_and_quantize(
    vault: &mut Vault,
    transport: &dyn MobileBlindPoolTransport,
) -> Result<MobileSyncReport, MobileVaultError> {
    let mut with_vault =
        |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| step(vault);
    let check_preempted = || Ok(());
    flush_capsules_and_quantize_preemptible(&mut with_vault, &check_preempted, transport)
}

/// Ingests `<old_channel>` personal `0x02`/`0x03` shards, `0x04` CAS attachment slices, and
/// post-quantum `0x05`/`0x06` Shared Folder bundles into a staged recovery `vault` in bounded
/// streaming batches prior to `prepare_recovery_kit_rotation_for_cutover`.
///
/// # Arguments
/// * `vault` - Staged unlocked [`Vault`] created via `Vault::create_from_emergency_bootstrap`.
/// * `transport` - Active [`MobileBlindPoolTransport`].
///
/// # Returns
/// * `Ok(())` once all recoverable `<old_channel>` and shared-folder frames are merged, or
///   `Err(MobileVaultError)`.
pub fn ingest_old_channel_for_emergency_cutover(
    vault: &mut Vault,
    transport: &dyn MobileBlindPoolTransport,
) -> Result<(), MobileVaultError> {
    let channel_hex = vault.sync_channel_id_hex()?;
    let mut report = MobileSyncReport {
        channel_id: channel_hex.clone(),
        ..MobileSyncReport::default()
    };
    let disk_ids = list_bounded_channel_ids(transport, &channel_hex)?;
    let disk_id_set: BTreeSet<[u8; 16]> = disk_ids.iter().copied().collect();
    match pull_personal_frames_streaming(vault, transport, &channel_hex, &disk_ids, &mut report) {
        Ok(()) | Err(MobileVaultError::UpdateRequired { .. }) => {}
        Err(err) => return Err(err),
    }
    retry_pending_files_if_needed(vault, transport, &channel_hex, &disk_id_set, &mut report)?;
    sync_inbound_shared_folders(vault, transport, &mut report, true)?;
    Ok(())
}

/// Publishes a staged `PreparedRecoveryKitRotation` (`0x01` Setup Capsule, `0x04` CAS slices,
/// `0x03` checkpoint shards, optional refreshed `0x07` Emergency Capsule, and Quantum-8 decoys)
/// into `<prepared.new_channel_id_hex>` on `transport`, rolling back written objects on failure.
///
/// # Arguments
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `prepared` - Staged [`PreparedRecoveryKitRotation`] from `Vault::prepare_recovery_kit_rotation_for_cutover`.
///
/// # Returns
/// * `Ok(Vec<[u8; 16]>)` containing the minted decoy chaff IDs for `commit_recovery_kit_rotation`,
///   or `Err(MobileVaultError)`.
pub fn publish_emergency_cutover_channel(
    transport: &dyn MobileBlindPoolTransport,
    prepared: &PreparedRecoveryKitRotation,
) -> Result<Vec<[u8; 16]>, MobileVaultError> {
    let new_channel = &prepared.new_channel_id_hex;
    let mut written_ids: Vec<[u8; 16]> = Vec::new();
    let publish_res = (|| -> Result<Vec<[u8; 16]>, MobileVaultError> {
        transport.write_channel_object(
            new_channel.clone(),
            hex_lower(&prepared.capsule.id),
            prepared.capsule.bytes.to_vec(),
        )?;
        written_ids.push(prepared.capsule.id);

        for blob in &prepared.checkpoint.blobs {
            let blob_hex = hex_lower(&blob.frame.id);
            let already_valid = transport
                .read_channel_object(new_channel.clone(), blob_hex.clone())
                .ok()
                .filter(|raw| raw.len() == SYNC_OBJECT_BYTES_V1 as usize)
                .is_some_and(|raw| {
                    let existing = CloudSyncFrame {
                        id: blob.frame.id,
                        bytes: Zeroizing::new(raw),
                    };
                    open_cas_blob(&prepared.channel_secrets, &existing.id, &existing).is_ok()
                });
            if !already_valid {
                transport.write_channel_object(
                    new_channel.clone(),
                    blob_hex,
                    blob.frame.bytes.to_vec(),
                )?;
                written_ids.push(blob.frame.id);
            }
        }

        for frame in &prepared.checkpoint.frames {
            transport.write_channel_object(
                new_channel.clone(),
                hex_lower(&frame.id),
                frame.bytes.to_vec(),
            )?;
            written_ids.push(frame.id);
        }

        if let Some(ref emg_frame) = prepared.emergency_capsule {
            transport.write_channel_object(
                new_channel.clone(),
                hex_lower(&emg_frame.id),
                emg_frame.bytes.to_vec(),
            )?;
            written_ids.push(emg_frame.id);
        }

        let live_ids: BTreeSet<[u8; 16]> = list_bounded_channel_ids(transport, new_channel)?
            .into_iter()
            .collect();
        let preserved = live_ids.len();
        let target_total = preserved
            .saturating_add(SYNC_MIN_CHAFF_OBJECTS)
            .div_ceil(SYNC_POOL_QUANTUM)
            .saturating_mul(SYNC_POOL_QUANTUM)
            .max(SYNC_POOL_QUANTUM);
        if target_total > MAX_SYNC_POOL_OBJECTS {
            return Err(MobileVaultError::Storage {
                reason: "Blind sync pool exceeds maximum capacity (8,192 objects).".to_owned(),
            });
        }
        let needed_chaff = target_total.saturating_sub(preserved);
        let mut minted_ids = Vec::with_capacity(needed_chaff);
        for _ in 0..needed_chaff {
            let chaff = loop {
                let candidate = new_chaff_object()?;
                if !live_ids.contains(&candidate.id) && !minted_ids.contains(&candidate.id) {
                    break candidate;
                }
            };
            transport.write_channel_object(
                new_channel.clone(),
                hex_lower(&chaff.id),
                chaff.bytes.to_vec(),
            )?;
            written_ids.push(chaff.id);
            minted_ids.push(chaff.id);
        }
        Ok(minted_ids)
    })();

    match publish_res {
        Ok(minted) => Ok(minted),
        Err(err) => {
            if prepared.new_channel_id_hex != prepared.old_channel_id_hex {
                for id in written_ids {
                    let _ = transport.delete_channel_object(new_channel.clone(), hex_lower(&id));
                }
            }
            Err(err)
        }
    }
}

/// Exact `O(|delta|)` active passkey RP delta observed across inbound sync merges so mobile
/// callers update `passkey-rp-tags-<profile_id>.bin` without rescanning `100,000` rows on
/// non-passkey syncs and without missing updates when a later outbound upload fails.
#[derive(Debug, Default)]
pub struct PasskeyRpSyncDelta {
    pub added_rps: BTreeSet<String>,
    pub removed_any: bool,
}

/// Synchronizes `vault` bi-directionally against `transport` when the caller already owns `vault`
/// exclusively (e.g., staged bootstrap or vault initialization).
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`].
/// * `transport` - Platform [`MobileBlindPoolTransport`] (directory, iCloud, or Android SAF tree).
///
/// # Returns
/// * `Ok(MobileSyncReport)` summarizing pulled, merged, pushed, and chaff objects, or `Err(MobileVaultError)`.
pub fn sync_vault_with_transport(
    vault: &mut Vault,
    transport: &dyn MobileBlindPoolTransport,
) -> Result<MobileSyncReport, MobileVaultError> {
    let mut with_vault =
        |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| step(vault);
    let check_preempted = || Ok(());
    let mut rp_delta = PasskeyRpSyncDelta::default();
    sync_vault_with_transport_preemptible(
        &mut with_vault,
        &check_preempted,
        transport,
        &mut rp_delta,
    )
}

/// Mutable step closure executed briefly under the controller lock against [`Vault`].
pub type VaultStepFn<'a> = dyn FnMut(&mut Vault) -> Result<(), MobileVaultError> + 'a;
/// Epoch-bound runner executing a [`VaultStepFn`] without holding the lock across transport I/O.
pub type PreemptibleVaultRunner<'a> =
    dyn for<'s> FnMut(&'s mut VaultStepFn<'s>) -> Result<(), MobileVaultError> + 'a;
/// Cooperative lock-preemption callback checked around every cloud/SAF transport operation.
pub type PreemptCheckFn<'a> = dyn Fn() -> Result<(), MobileVaultError> + 'a;

/// Helper invoking a typed read/write step against a preemptible `Vault` accessor closure without
/// holding the controller mutex across cloud/SAF `transport` calls.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor verifying `session_epoch`.
/// * `f` - Closure operating on `&mut Vault`.
///
/// # Returns
/// * `Ok(T)` returned by `f`, or `Err(MobileVaultError)` if locked/preempted.
fn run_vault_step<T>(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    mut f: impl FnMut(&mut Vault) -> Result<T, MobileVaultError>,
) -> Result<T, MobileVaultError> {
    let mut out: Option<T> = None;
    with_vault(&mut |vault| {
        out = Some(f(vault)?);
        Ok(())
    })?;
    out.ok_or(MobileVaultError::AuthenticationFailed)
}

/// Flushes any staged `0x01` Setup Capsule and `0x07` Emergency Capsule, unlinks retired `0x07`
/// capsules, and enforces Quantum-8 decoy hygiene without holding the controller mutex across
/// cloud/SAF `transport` I/O.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor bound to the caller's `session_epoch`.
/// * `check_preempted` - Lock-preemption check executed around every `transport` call.
/// * `transport` - Active [`MobileBlindPoolTransport`].
///
/// # Returns
/// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
pub fn flush_capsules_and_quantize_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
) -> Result<MobileSyncReport, MobileVaultError> {
    let channel_hex = run_vault_step(with_vault, |vault| Ok(vault.sync_channel_id_hex()?))?;
    let mut report = MobileSyncReport {
        channel_id: channel_hex.clone(),
        ..MobileSyncReport::default()
    };
    flush_pending_setup_capsule_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
        &mut report,
    )?;
    flush_pending_emergency_capsule_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
        &mut report,
    )?;
    unlink_retired_emergency_capsules_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
    )?;
    let structured_ids =
        run_vault_step(with_vault, |vault| Ok(vault.sync_structured_object_ids()?))?;
    quantize_channel_pool_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
        &structured_ids,
        &mut report,
    )?;
    Ok(report)
}

/// Publishes a freshly re-keyed [`SharedFolderSyncBundle`] (`0x06` checkpoint) after member
/// revocation and enforces Quantum-8 decoy hygiene on `<shared_channel>` without holding the
/// controller mutex across cloud/SAF I/O.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor bound to `session_epoch`.
/// * `check_preempted` - Lock-preemption check executed around `transport` calls.
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `folder_id` - Revoked shared folder [`Uuid`].
/// * `bundle` - Re-keyed [`SharedFolderSyncBundle`] returned by `Vault::revoke_folder_member`.
///
/// # Returns
/// * `Ok(())` once published and quantized, or `Err(MobileVaultError)`.
pub fn publish_shared_revocation_bundle_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    folder_id: Uuid,
    bundle: &SharedFolderSyncBundle,
) -> Result<(), MobileVaultError> {
    let (object_bytes, shared_channel, discovery, ignored) = run_vault_step(with_vault, |vault| {
        let bytes = vault.shared_folder_object_bytes(&folder_id)?;
        let ch = vault.shared_folder_sync_channel_id(&folder_id)?.to_hex();
        let disc = vault.shared_folder_discovery_key(&folder_id)?;
        let ign = vault.sync_ignored_shared_object_ids(&ch)?;
        Ok((bytes, ch, disc, ign))
    })?;
    if object_bytes != SYNC_OBJECT_BYTES_V1 {
        return Ok(());
    }
    let group_id = random_object_id()?;
    let frames = seal_shared_folder_objects(&discovery, &group_id, bundle, true)?;
    for frame in &frames {
        check_preempted()?;
        transport.write_channel_object(
            shared_channel.clone(),
            hex_lower(&frame.id),
            frame.bytes.to_vec(),
        )?;
    }
    check_preempted()?;
    let scan = collect_shared_structured_ids(
        transport,
        &shared_channel,
        &discovery,
        &folder_id,
        object_bytes,
        &ignored,
    )?;
    if !scan.newly_ignored.is_empty() {
        run_vault_step(with_vault, |vault| {
            vault.record_sync_ignored_shared_object_ids(&shared_channel, &scan.newly_ignored)?;
            Ok(())
        })?;
    }
    let mut dummy_report = MobileSyncReport::default();
    quantize_channel_pool_preemptible(
        with_vault,
        check_preempted,
        transport,
        &shared_channel,
        &scan.structured_shard_ids,
        &mut dummy_report,
    )?;
    Ok(())
}

/// Synchronizes an unlocked vault bi-directionally against `transport` while releasing the
/// controller mutex across every `transport` list/read/write/delete call so `lock()` on app
/// backgrounding preempts immediately without waiting on cloud/SAF I/O.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor bound to `session_epoch`.
/// * `check_preempted` - Cooperative preemption callback checked around every `transport` call.
/// * `transport` - Platform [`MobileBlindPoolTransport`] (directory, iCloud, or Android SAF tree).
/// * `rp_delta` - Accumulator recording exact `O(|delta|)` active passkey RP changes before any outbound step.
///
/// # Returns
/// * `Ok(MobileSyncReport)` summarizing pulled, merged, pushed, and chaff objects, or `Err(MobileVaultError)`.
pub fn sync_vault_with_transport_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    rp_delta: &mut PasskeyRpSyncDelta,
) -> Result<MobileSyncReport, MobileVaultError> {
    let channel_hex = run_vault_step(with_vault, |vault| Ok(vault.sync_channel_id_hex()?))?;
    let mut report = MobileSyncReport {
        channel_id: channel_hex.clone(),
        ..MobileSyncReport::default()
    };

    // 1. Flush any pending `0x01` Setup Capsule.
    flush_pending_setup_capsule_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
        &mut report,
    )?;

    // 2. Flush any pending `0x07` Trusted Contact Emergency Capsule.
    flush_pending_emergency_capsule_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
        &mut report,
    )?;

    // 3. Stream unseen remote `.bin` objects from `<channel_hex>` in bounded batches outside lock.
    check_preempted()?;
    let disk_ids = list_bounded_channel_ids(transport, &channel_hex)?;
    let disk_id_set: BTreeSet<[u8; 16]> = disk_ids.iter().copied().collect();
    pull_personal_frames_streaming_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
        &disk_ids,
        None,
        &mut report,
        rp_delta,
    )?;

    // 4. Materialize pending `0x04` CAS files and zero-byte/stale `pending_file_manifests`.
    retry_pending_files_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
        &disk_id_set,
        &mut report,
    )?;

    // 5. Pull inbound `0x05`/`0x06` Shared Folder bundles across all enrolled shared folders.
    let touched_inbound_shared = sync_inbound_shared_folders_preemptible(
        with_vault,
        check_preempted,
        transport,
        &mut report,
        rp_delta,
    )?;

    // 6. Push local dirty personal deltas (`0x02`) and CAS attachment slices (`0x04`).
    loop {
        check_preempted()?;
        let Some(delta_export) =
            run_vault_step(with_vault, |vault| Ok(vault.export_sync_delta()?))?
        else {
            break;
        };
        for cas_blob in &delta_export.blobs {
            check_preempted()?;
            transport.write_channel_object(
                channel_hex.clone(),
                hex_lower(&cas_blob.blob_id),
                cas_blob.frame.bytes.to_vec(),
            )?;
            report.pushed_objects = report.pushed_objects.saturating_add(1);
        }
        for delta_frame in &delta_export.frames {
            check_preempted()?;
            transport.write_channel_object(
                channel_hex.clone(),
                hex_lower(&delta_frame.id),
                delta_frame.bytes.to_vec(),
            )?;
            report.pushed_objects = report.pushed_objects.saturating_add(1);
        }
        run_vault_step(with_vault, |vault| {
            vault.commit_sync_delta(&delta_export.token)?;
            Ok(())
        })?;
    }

    // 7. Push outbound `0x05`/`0x06` Shared Folder deltas/checkpoints and quantize touched shared pools.
    sync_outbound_and_quantize_shared_folders_preemptible(
        with_vault,
        check_preempted,
        transport,
        &touched_inbound_shared,
        &mut report,
    )?;

    // 8. Unlink retired `0x07` Emergency Capsules right before `quantize_channel_pool_preemptible`.
    unlink_retired_emergency_capsules_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
    )?;

    // 9. Quantize `<channel_hex>` to a multiple of `8` (`SYNC_POOL_QUANTUM`) with `>= 3` own-minted decoys.
    let personal_structured =
        run_vault_step(with_vault, |vault| Ok(vault.sync_structured_object_ids()?))?;
    quantize_channel_pool_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
        &personal_structured,
        &mut report,
    )?;

    Ok(report)
}

/// Jetsam-safe AutoFill extension delta pull: probes unseen remote `.bin` objects using strictly
/// `64`-byte outer locator prefixes, pulls and merges at most `max_new_shards.clamp(1, 16)`
/// matching personal shards (`0x02`), and skips `0x04` attachment blobs and outbound pushes so
/// iOS/Android AutoFill extensions stay well within `< 20 MB` RAM limits.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor bound to `session_epoch`.
/// * `check_preempted` - Cooperative preemption callback checked around every `transport` call.
/// * `transport` - Platform [`MobileBlindPoolTransport`].
/// * `max_new_shards` - Requested upper bound on newly pulled personal shards (`1..=16`).
/// * `rp_delta` - Accumulator recording exact `O(|delta|)` active passkey RP changes.
///
/// # Returns
/// * `Ok(MobileSyncReport)` summarizing newly pulled and merged shards, or `Err(MobileVaultError)`.
pub fn autofill_quick_sync_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    max_new_shards: usize,
    rp_delta: &mut PasskeyRpSyncDelta,
) -> Result<MobileSyncReport, MobileVaultError> {
    let channel_hex = run_vault_step(with_vault, |vault| Ok(vault.sync_channel_id_hex()?))?;
    let mut report = MobileSyncReport {
        channel_id: channel_hex.clone(),
        ..MobileSyncReport::default()
    };
    check_preempted()?;
    let disk_ids = list_bounded_channel_ids(transport, &channel_hex)?;
    let cap = max_new_shards.clamp(1, 16);
    pull_personal_frames_streaming_preemptible(
        with_vault,
        check_preempted,
        transport,
        &channel_hex,
        &disk_ids,
        Some(cap),
        &mut report,
        rp_delta,
    )?;
    Ok(report)
}

/// Flushes any staged `0x01` Setup Capsule outside the controller lock and commits via `Vault::commit_rotated_sync_capsule`.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor.
/// * `check_preempted` - Cooperative lock-preemption callback.
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - Personal 64-hex blind channel ID.
/// * `report` - Mutable [`MobileSyncReport`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn flush_pending_setup_capsule_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
    report: &mut MobileSyncReport,
) -> Result<(), MobileVaultError> {
    let pending = run_vault_step(with_vault, |vault| {
        if let Some(pending_cap) = vault.pending_sync_capsule()? {
            let previous = pending_cap
                .previous_object_id
                .or_else(|| vault.sync_state().ok().map(|s| s.capsule_object_id))
                .filter(|prev| *prev != pending_cap.object_id);
            Ok(Some((pending_cap, previous)))
        } else {
            Ok(None)
        }
    })?;
    if let Some((pending_cap, previous)) = pending {
        check_preempted()?;
        transport.write_channel_object(
            channel_hex.to_owned(),
            hex_lower(&pending_cap.object_id),
            pending_cap.bytes.to_vec(),
        )?;
        run_vault_step(with_vault, |vault| {
            vault.commit_rotated_sync_capsule(&pending_cap, previous)?;
            Ok(())
        })?;
        report.pushed_objects = report.pushed_objects.saturating_add(1);
    }
    Ok(())
}

/// Flushes any staged `0x07` Emergency Capsule outside the controller lock.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor.
/// * `check_preempted` - Cooperative lock-preemption callback.
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - Personal 64-hex blind channel ID.
/// * `report` - Mutable [`MobileSyncReport`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn flush_pending_emergency_capsule_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
    report: &mut MobileSyncReport,
) -> Result<(), MobileVaultError> {
    let pending_emg = run_vault_step(with_vault, |vault| Ok(vault.pending_emergency_capsule()?))?;
    if let Some(pending_emg) = pending_emg {
        check_preempted()?;
        transport.write_channel_object(
            channel_hex.to_owned(),
            hex_lower(&pending_emg.object_id),
            pending_emg.bytes.to_vec(),
        )?;
        run_vault_step(with_vault, |vault| {
            let _ = vault.commit_pending_emergency_capsule(&pending_emg.object_id)?;
            Ok(())
        })?;
        report.pushed_objects = report.pushed_objects.saturating_add(1);
    }
    Ok(())
}

/// Unlinks superseded `0x07` Emergency Capsules outside the controller lock and acknowledges removal.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor.
/// * `check_preempted` - Cooperative lock-preemption callback.
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - Personal 64-hex blind channel ID.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn unlink_retired_emergency_capsules_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
) -> Result<(), MobileVaultError> {
    let retired_emg = run_vault_step(with_vault, |vault| {
        Ok(vault.retired_emergency_capsule_ids()?)
    })?;
    if !retired_emg.is_empty() {
        for old_id in &retired_emg {
            check_preempted()?;
            transport.delete_channel_object(channel_hex.to_owned(), hex_lower(old_id))?;
        }
        run_vault_step(with_vault, |vault| {
            vault.acknowledge_retired_emergency_capsules(channel_hex, &retired_emg)?;
            Ok(())
        })?;
    }
    Ok(())
}

/// Streams unseen personal `0x02`/`0x03` frames in bounded batches outside the controller lock.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor.
/// * `check_preempted` - Cooperative lock-preemption callback.
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - Personal 64-hex blind channel ID.
/// * `disk_ids` - Validated on-disk object IDs (`<= MAX_SYNC_POOL_OBJECTS`).
/// * `report` - Mutable [`MobileSyncReport`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
#[allow(clippy::too_many_arguments)]
fn pull_personal_frames_streaming_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
    disk_ids: &[[u8; 16]],
    max_new_shards: Option<usize>,
    report: &mut MobileSyncReport,
    rp_delta: &mut PasskeyRpSyncDelta,
) -> Result<(), MobileVaultError> {
    let (channel_secrets, known_structured, applied_ops, ignored_ids, local_chaff) =
        run_vault_step(with_vault, |vault| {
            Ok((
                vault.sync_state()?.channel.clone(),
                vault.sync_structured_object_ids()?,
                vault.sync_applied_op_ids()?,
                vault.sync_ignored_object_ids()?,
                vault.sync_local_chaff_ids(channel_hex)?,
            ))
        })?;

    let mut batch_frames: Vec<CloudSyncFrame> = Vec::new();
    let mut newly_ignored: Vec<[u8; 16]> = Vec::new();
    let mut freshly_queued = 0usize;
    let mut total_pulled = 0usize;
    let mut prefix_probes = 0usize;
    let max_prefix_probes = max_new_shards.map(|cap| cap.saturating_mul(8).max(64));

    for &obj_id in disk_ids {
        if let Some(cap) = max_new_shards
            && total_pulled >= cap
        {
            break;
        }
        if let Some(probe_cap) = max_prefix_probes
            && prefix_probes >= probe_cap
        {
            break;
        }
        if known_structured.contains(&obj_id)
            || applied_ops.contains(&obj_id)
            || ignored_ids.contains(&obj_id)
            || local_chaff.contains(&obj_id)
        {
            continue;
        }
        check_preempted()?;
        prefix_probes = prefix_probes.saturating_add(1);
        let obj_hex = hex_lower(&obj_id);
        let prefix = match transport.read_channel_object_prefix(
            channel_hex.to_owned(),
            obj_hex.clone(),
            SYNC_OBJECT_BYTES_V1,
            LOCATOR_PREFIX_BYTES_U32,
        ) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(MobileVaultError::AuthenticationFailed) => continue,
            Err(err) => return Err(err),
        };
        if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
            continue;
        }
        match personal_shard_locator(&channel_secrets, &obj_id, &prefix) {
            Ok(Some(_)) => {
                check_preempted()?;
                let raw = match transport.read_channel_object(channel_hex.to_owned(), obj_hex) {
                    Ok(bytes) => Zeroizing::new(bytes),
                    Err(MobileVaultError::AuthenticationFailed) => continue,
                    Err(err) => return Err(err),
                };
                if raw.len() != SYNC_OBJECT_BYTES_V1 as usize {
                    continue;
                }
                report.pulled_objects = report.pulled_objects.saturating_add(1);
                batch_frames.push(CloudSyncFrame {
                    id: obj_id,
                    bytes: raw,
                });
                freshly_queued = freshly_queued.saturating_add(1);
                total_pulled = total_pulled.saturating_add(1);
            }
            Ok(None) | Err(_) => {
                newly_ignored.push(obj_id);
            }
        }

        if newly_ignored.len() >= MOBILE_STREAM_BATCH_FRAMES {
            let to_record = core::mem::take(&mut newly_ignored);
            run_vault_step(with_vault, |vault| {
                vault.record_sync_ignored_object_ids(&to_record)?;
                Ok(())
            })?;
        }
        if freshly_queued >= MOBILE_STREAM_BATCH_FRAMES {
            run_vault_step(with_vault, |vault| {
                merge_personal_batch(vault, &mut batch_frames, report, rp_delta)
            })?;
            freshly_queued = 0;
        }
    }

    if !newly_ignored.is_empty() {
        run_vault_step(with_vault, |vault| {
            vault.record_sync_ignored_object_ids(&newly_ignored)?;
            Ok(())
        })?;
    }
    if freshly_queued > 0 {
        run_vault_step(with_vault, |vault| {
            merge_personal_batch(vault, &mut batch_frames, report, rp_delta)
        })?;
    }
    Ok(())
}

/// Fetches pending `0x04` CAS attachment slices outside the controller lock and materializes files.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor.
/// * `check_preempted` - Cooperative lock-preemption callback.
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - Personal 64-hex blind channel ID.
/// * `disk_id_set` - Set of 16-byte object IDs currently present in `<channel_hex>`.
/// * `report` - Mutable [`MobileSyncReport`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn retry_pending_files_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
    disk_id_set: &BTreeSet<[u8; 16]>,
    report: &mut MobileSyncReport,
) -> Result<(), MobileVaultError> {
    let (pending_blobs, has_pending_manifests) = run_vault_step(with_vault, |vault| {
        Ok((
            vault.sync_pending_blob_ids()?,
            !vault.sync_state()?.pending_file_manifests.is_empty(),
        ))
    })?;
    if pending_blobs.is_empty() && !has_pending_manifests {
        return Ok(());
    }
    let mut fetched_blobs = BTreeMap::new();
    for blob_id in pending_blobs {
        if disk_id_set.contains(&blob_id) {
            check_preempted()?;
            let raw =
                match transport.read_channel_object(channel_hex.to_owned(), hex_lower(&blob_id)) {
                    Ok(bytes) => Zeroizing::new(bytes),
                    Err(MobileVaultError::AuthenticationFailed) => continue,
                    Err(err) => return Err(err),
                };
            if raw.len() == SYNC_OBJECT_BYTES_V1 as usize {
                fetched_blobs.insert(
                    blob_id,
                    CloudSyncFrame {
                        id: blob_id,
                        bytes: raw,
                    },
                );
            }
        }
    }
    let imported = run_vault_step(with_vault, |vault| {
        let (retry_rep, _) = vault.retry_pending_files_isolated(&fetched_blobs)?;
        Ok(retry_rep.imported_files)
    })?;
    report.applied_items = report
        .applied_items
        .saturating_add(u32::try_from(imported).unwrap_or(0));
    Ok(())
}

/// Pulls inbound `0x05`/`0x06` Shared Folder bundles while performing `transport` reads outside the controller lock.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor.
/// * `check_preempted` - Cooperative lock-preemption callback.
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `report` - Mutable [`MobileSyncReport`].
///
/// # Returns
/// * `Ok(BTreeSet<Uuid>)` of shared folder IDs observed on disk, or `Err(MobileVaultError)`.
fn sync_inbound_shared_folders_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    report: &mut MobileSyncReport,
    rp_delta: &mut PasskeyRpSyncDelta,
) -> Result<BTreeSet<Uuid>, MobileVaultError> {
    let descriptors = run_vault_step(with_vault, |vault| {
        let mut out = Vec::new();
        for folder in vault.list_shared_folders()? {
            let Ok(object_bytes) = vault.shared_folder_object_bytes(&folder.folder_id) else {
                continue;
            };
            if object_bytes != SYNC_OBJECT_BYTES_V1 {
                continue;
            }
            let shared_channel = vault
                .shared_folder_sync_channel_id(&folder.folder_id)?
                .to_hex();
            let discovery = vault.shared_folder_discovery_key(&folder.folder_id)?;
            let ignored = vault.sync_ignored_shared_object_ids(&shared_channel)?;
            let local_chaff = vault.sync_local_chaff_ids(&shared_channel)?;
            out.push((
                folder.folder_id,
                object_bytes,
                shared_channel,
                discovery,
                ignored,
                local_chaff,
            ));
        }
        Ok(out)
    })?;

    let mut active_channels_on_disk = BTreeSet::new();
    for (folder_id, object_bytes, shared_channel, discovery, ignored, local_chaff) in descriptors {
        check_preempted()?;
        let disk_ids = list_bounded_channel_ids(transport, &shared_channel)?;
        if disk_ids.is_empty() {
            continue;
        }
        active_channels_on_disk.insert(folder_id);

        let mut remaining_frames = Vec::new();
        let mut newly_ignored = Vec::new();
        for obj_id in disk_ids {
            if ignored.contains(&obj_id) || local_chaff.contains(&obj_id) {
                continue;
            }
            check_preempted()?;
            let obj_hex = hex_lower(&obj_id);
            let prefix = match transport.read_channel_object_prefix(
                shared_channel.clone(),
                obj_hex.clone(),
                object_bytes,
                LOCATOR_PREFIX_BYTES_U32,
            ) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(MobileVaultError::AuthenticationFailed) => continue,
                Err(err) => return Err(err),
            };
            if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
                continue;
            }
            match shared_shard_locator(&discovery, &folder_id, object_bytes, &obj_id, &prefix) {
                Ok(Some(_)) => {
                    check_preempted()?;
                    let raw = match transport.read_channel_object(shared_channel.clone(), obj_hex) {
                        Ok(bytes) => Zeroizing::new(bytes),
                        Err(MobileVaultError::AuthenticationFailed) => continue,
                        Err(err) => return Err(err),
                    };
                    if raw.len() != object_bytes as usize {
                        continue;
                    }
                    report.pulled_objects = report.pulled_objects.saturating_add(1);
                    remaining_frames.push(CloudSyncFrame {
                        id: obj_id,
                        bytes: raw,
                    });
                }
                Ok(None) | Err(_) => {
                    newly_ignored.push(obj_id);
                }
            }
        }
        if !newly_ignored.is_empty() {
            run_vault_step(with_vault, |vault| {
                vault.record_sync_ignored_shared_object_ids(&shared_channel, &newly_ignored)?;
                Ok(())
            })?;
        }
        if remaining_frames.is_empty() {
            continue;
        }

        let applied_delta = run_vault_step(with_vault, |vault| {
            let folder_rec = vault.shared_folder_record(&folder_id)?;
            let initial_rev = folder_rec.revision;
            let mut local_epoch = folder_rec
                .shared_folder
                .as_ref()
                .map_or(0, |meta| meta.key_epoch);
            let mut any_applied = false;
            let mut changed_items = 0usize;

            while !remaining_frames.is_empty() {
                let prev_len = remaining_frames.len();
                let batch = open_shared_folder_objects_isolated_with_budget(
                    &discovery,
                    &folder_id,
                    object_bytes,
                    &remaining_frames,
                    MOBILE_MERGE_BATCH_BUDGET_BYTES,
                )?;
                if !batch.rejected_object_ids.is_empty() {
                    vault.record_sync_ignored_shared_object_ids(
                        &shared_channel,
                        &batch.rejected_object_ids,
                    )?;
                }
                let deferred: BTreeSet<[u8; 16]> =
                    batch.budget_deferred_object_ids.into_iter().collect();
                let mut objects = batch.objects;
                objects.sort_by_key(|obj| {
                    (obj.bundle.recipient_grants.is_empty(), obj.bundle.key_epoch)
                });

                for object in objects {
                    if object.bundle.key_epoch < local_epoch {
                        continue;
                    }
                    match vault.merge_shared_folder_bundle(&object.bundle) {
                        Ok(merge_rep) => {
                            any_applied = true;
                            local_epoch = local_epoch.max(object.bundle.key_epoch);
                            let delta_changed = merge_rep.inserted.saturating_add(merge_rep.merged);
                            changed_items = changed_items.saturating_add(delta_changed);
                            rp_delta
                                .added_rps
                                .extend(merge_rep.added_active_passkey_rps);
                            rp_delta.removed_any |= merge_rep.removed_active_passkey;
                        }
                        Err(
                            VaultError::AuthenticationFailed
                            | VaultError::UpdateRequired { .. }
                            | VaultError::Serialization
                            | VaultError::Crypto(_),
                        ) => {
                            vault.record_sync_ignored_shared_object_ids(
                                &shared_channel,
                                &object.object_ids,
                            )?;
                        }
                        Err(other) => return Err(other.into()),
                    }
                }

                if deferred.is_empty() {
                    break;
                }
                remaining_frames.retain(|frame| deferred.contains(&frame.id));
                if remaining_frames.len() >= prev_len {
                    break;
                }
            }

            if any_applied {
                let meta_changed = changed_items == 0
                    && vault
                        .shared_folder_record(&folder_id)
                        .is_ok_and(|rec| rec.revision != initial_rev);
                if changed_items > 0 || meta_changed {
                    vault.mark_shared_folder_full_checkpoint_needed(&folder_id)?;
                }
            }
            Ok(changed_items)
        })?;
        report.applied_items = report
            .applied_items
            .saturating_add(u32::try_from(applied_delta).unwrap_or(u32::MAX));
    }
    Ok(active_channels_on_disk)
}

/// Pushes outbound `0x05`/`0x06` Shared Folder bundles and quantizes touched shared pools outside the controller lock.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor.
/// * `check_preempted` - Cooperative lock-preemption callback.
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `inbound_active_folders` - Shared folder UUIDs already observed on disk during inbound pull.
/// * `report` - Mutable [`MobileSyncReport`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn sync_outbound_and_quantize_shared_folders_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    inbound_active_folders: &BTreeSet<Uuid>,
    report: &mut MobileSyncReport,
) -> Result<(), MobileVaultError> {
    let mut folders_to_quantize = inbound_active_folders.clone();
    let pending_pushes =
        run_vault_step(
            with_vault,
            |vault| Ok(vault.pending_shared_folder_pushes()?),
        )?;

    for push in pending_pushes {
        let meta_opt = run_vault_step(with_vault, |vault| {
            if vault.shared_folder_record(&push.folder_id).is_err() {
                return Ok(None);
            }
            let object_bytes = vault.shared_folder_object_bytes(&push.folder_id)?;
            if object_bytes != SYNC_OBJECT_BYTES_V1 {
                return Ok(None);
            }
            let shared_channel = vault
                .shared_folder_sync_channel_id(&push.folder_id)?
                .to_hex();
            let discovery = vault.shared_folder_discovery_key(&push.folder_id)?;
            let ignored = vault.sync_ignored_shared_object_ids(&shared_channel)?;
            Ok(Some((object_bytes, shared_channel, discovery, ignored)))
        })?;
        let Some((object_bytes, shared_channel, discovery, ignored)) = meta_opt else {
            continue;
        };

        let can_send_delta = if !push.full_checkpoint && !push.dirty_record_ids.is_empty() {
            check_preempted()?;
            let (has_cp, newly_ignored) = inspect_shared_channel_shards(
                transport,
                &shared_channel,
                &discovery,
                &push.folder_id,
                object_bytes,
                &ignored,
            )?;
            if !newly_ignored.is_empty() {
                run_vault_step(with_vault, |vault| {
                    vault.record_sync_ignored_shared_object_ids(&shared_channel, &newly_ignored)?;
                    Ok(())
                })?;
            }
            has_cp
        } else {
            false
        };

        let (frames, receipt) = run_vault_step(with_vault, |vault| {
            let (bundle, receipt, is_checkpoint) = if can_send_delta {
                let (b, r) = vault.export_shared_folder_delta_with_receipt(
                    &push.folder_id,
                    &push.dirty_record_ids,
                )?;
                (b, r, false)
            } else {
                let (b, r) = vault.export_shared_folder_bundle_with_receipt(&push.folder_id)?;
                (b, r, true)
            };
            let group_id = random_object_id()?;
            let frames = seal_shared_folder_objects(&discovery, &group_id, &bundle, is_checkpoint)?;
            Ok((frames, receipt))
        })?;

        for frame in &frames {
            check_preempted()?;
            transport.write_channel_object(
                shared_channel.clone(),
                hex_lower(&frame.id),
                frame.bytes.to_vec(),
            )?;
            report.pushed_objects = report.pushed_objects.saturating_add(1);
        }
        run_vault_step(with_vault, |vault| {
            acknowledge_shared_folder_outbound_push(vault, &receipt)
        })?;
        folders_to_quantize.insert(push.folder_id);
    }

    for folder_id in folders_to_quantize {
        let q_meta = run_vault_step(with_vault, |vault| {
            if vault.shared_folder_record(&folder_id).is_err() {
                return Ok(None);
            }
            let Ok(object_bytes) = vault.shared_folder_object_bytes(&folder_id) else {
                return Ok(None);
            };
            if object_bytes != SYNC_OBJECT_BYTES_V1 {
                return Ok(None);
            }
            let shared_channel = vault.shared_folder_sync_channel_id(&folder_id)?.to_hex();
            let discovery = vault.shared_folder_discovery_key(&folder_id)?;
            let ignored = vault.sync_ignored_shared_object_ids(&shared_channel)?;
            Ok(Some((object_bytes, shared_channel, discovery, ignored)))
        })?;
        let Some((object_bytes, shared_channel, discovery, ignored)) = q_meta else {
            continue;
        };
        check_preempted()?;
        let scan = collect_shared_structured_ids(
            transport,
            &shared_channel,
            &discovery,
            &folder_id,
            object_bytes,
            &ignored,
        )?;
        if !scan.newly_ignored.is_empty() {
            run_vault_step(with_vault, |vault| {
                vault
                    .record_sync_ignored_shared_object_ids(&shared_channel, &scan.newly_ignored)?;
                Ok(())
            })?;
        }
        quantize_channel_pool_preemptible(
            with_vault,
            check_preempted,
            transport,
            &shared_channel,
            &scan.structured_shard_ids,
            report,
        )?;
    }
    Ok(())
}

/// Quantizes `<channel_hex>` to a multiple of `8` (`SYNC_POOL_QUANTUM`) with `>= 3` locally-tracked
/// decoy `.bin` objects while performing all `transport` I/O outside the controller lock.
///
/// # Arguments
/// * `with_vault` - Step-scoped mutable [`Vault`] accessor.
/// * `check_preempted` - Cooperative lock-preemption callback.
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - 64-character lowercase hex channel ID.
/// * `structured_ids` - Known real (non-chaff) object IDs for `<channel_hex>`.
/// * `report` - Mutable [`MobileSyncReport`] updated with chaff counts.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn quantize_channel_pool_preemptible(
    with_vault: &mut PreemptibleVaultRunner<'_>,
    check_preempted: &PreemptCheckFn<'_>,
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
    structured_ids: &BTreeSet<[u8; 16]>,
    report: &mut MobileSyncReport,
) -> Result<(), MobileVaultError> {
    check_preempted()?;
    let live_ids: BTreeSet<[u8; 16]> = list_bounded_channel_ids(transport, channel_hex)?
        .into_iter()
        .collect();
    let persisted_chaff = run_vault_step(with_vault, |vault| {
        let current = vault.sync_local_chaff_ids(channel_hex)?;
        let vanished_or_structured: Vec<[u8; 16]> = current
            .iter()
            .copied()
            .filter(|id| !live_ids.contains(id) || structured_ids.contains(id))
            .collect();
        if !vanished_or_structured.is_empty() {
            vault.record_sync_pool_maintenance(channel_hex, &[], &vanished_or_structured)?;
        }
        Ok(current)
    })?;

    let mut owned_on_disk: Vec<[u8; 16]> = live_ids
        .iter()
        .copied()
        .filter(|id| persisted_chaff.contains(id) && !structured_ids.contains(id))
        .collect();

    let preserved = live_ids.len().saturating_sub(owned_on_disk.len());
    let target_total = preserved
        .saturating_add(SYNC_MIN_CHAFF_OBJECTS)
        .div_ceil(SYNC_POOL_QUANTUM)
        .saturating_mul(SYNC_POOL_QUANTUM)
        .max(SYNC_POOL_QUANTUM);
    if target_total > MAX_SYNC_POOL_OBJECTS {
        return Err(MobileVaultError::Storage {
            reason: "Blind sync pool exceeds maximum capacity (8,192 objects).".to_owned(),
        });
    }
    let desired_owned_chaff = target_total.saturating_sub(preserved);

    if owned_on_disk.len() < desired_owned_chaff {
        let to_mint = desired_owned_chaff - owned_on_disk.len();
        let mut added = Vec::with_capacity(to_mint);
        let mut minted_frames = Vec::with_capacity(to_mint);
        for _ in 0..to_mint {
            let chaff = loop {
                let candidate = new_chaff_object()?;
                if !live_ids.contains(&candidate.id)
                    && !structured_ids.contains(&candidate.id)
                    && !added.contains(&candidate.id)
                {
                    break candidate;
                }
            };
            added.push(chaff.id);
            minted_frames.push(chaff);
        }
        run_vault_step(with_vault, |vault| {
            vault.record_sync_pool_maintenance(channel_hex, &added, &[])?;
            Ok(())
        })?;
        for (idx, frame) in minted_frames.iter().enumerate() {
            if let Err(err) = check_preempted().and_then(|()| {
                transport.write_channel_object(
                    channel_hex.to_owned(),
                    hex_lower(&frame.id),
                    frame.bytes.to_vec(),
                )
            }) {
                if let Some(unwritten) = added.get(idx..)
                    && !unwritten.is_empty()
                {
                    let _ = run_vault_step(with_vault, |vault| {
                        vault.record_sync_pool_maintenance(channel_hex, &[], unwritten)?;
                        Ok(())
                    });
                }
                return Err(err);
            }
            report.chaff_written = report.chaff_written.saturating_add(1);
        }
    } else if owned_on_disk.len() > desired_owned_chaff {
        let to_trim = owned_on_disk.len() - desired_owned_chaff;
        let mut removed = Vec::with_capacity(to_trim);
        for _ in 0..to_trim {
            if let Some(chaff_id) = owned_on_disk.pop() {
                if let Err(err) = check_preempted().and_then(|()| {
                    transport.delete_channel_object(channel_hex.to_owned(), hex_lower(&chaff_id))
                }) {
                    if !removed.is_empty() {
                        let _ = run_vault_step(with_vault, |vault| {
                            vault.record_sync_pool_maintenance(channel_hex, &[], &removed)?;
                            Ok(())
                        });
                    }
                    return Err(err);
                }
                removed.push(chaff_id);
                report.chaff_removed = report.chaff_removed.saturating_add(1);
            }
        }
        if !removed.is_empty() {
            run_vault_step(with_vault, |vault| {
                vault.record_sync_pool_maintenance(channel_hex, &[], &removed)?;
                Ok(())
            })?;
        }
    }
    Ok(())
}

/// Streams unseen personal `0x02`/`0x03` frames from `<channel_hex>` in bounded batches, dropping
/// non-shard objects (`chaff`, `0x04` CAS, `0x01`/`0x07` capsules) immediately after locator check.
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`].
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - Personal 64-hex blind channel ID.
/// * `disk_ids` - Validated on-disk object IDs (`<= MAX_SYNC_POOL_OBJECTS`).
/// * `report` - Mutable [`MobileSyncReport`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn pull_personal_frames_streaming(
    vault: &mut Vault,
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
    disk_ids: &[[u8; 16]],
    report: &mut MobileSyncReport,
) -> Result<(), MobileVaultError> {
    let channel_secrets = vault.sync_state()?.channel.clone();
    let known_structured = vault.sync_structured_object_ids()?;
    let applied_ops = vault.sync_applied_op_ids()?;
    let ignored_ids = vault.sync_ignored_object_ids()?;
    let local_chaff = vault.sync_local_chaff_ids(channel_hex)?;

    let mut batch_frames: Vec<CloudSyncFrame> = Vec::new();
    let mut newly_ignored: Vec<[u8; 16]> = Vec::new();
    let mut freshly_queued = 0usize;

    for &obj_id in disk_ids {
        if known_structured.contains(&obj_id)
            || applied_ops.contains(&obj_id)
            || ignored_ids.contains(&obj_id)
            || local_chaff.contains(&obj_id)
        {
            continue;
        }
        let obj_hex = hex_lower(&obj_id);
        let prefix = match transport.read_channel_object_prefix(
            channel_hex.to_owned(),
            obj_hex.clone(),
            SYNC_OBJECT_BYTES_V1,
            LOCATOR_PREFIX_BYTES_U32,
        ) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(MobileVaultError::AuthenticationFailed) => continue,
            Err(err) => return Err(err),
        };
        if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
            continue;
        }
        match personal_shard_locator(&channel_secrets, &obj_id, &prefix) {
            Ok(Some(_)) => {
                let raw = match transport.read_channel_object(channel_hex.to_owned(), obj_hex) {
                    Ok(bytes) => Zeroizing::new(bytes),
                    Err(MobileVaultError::AuthenticationFailed) => continue,
                    Err(err) => return Err(err),
                };
                if raw.len() != SYNC_OBJECT_BYTES_V1 as usize {
                    continue;
                }
                report.pulled_objects = report.pulled_objects.saturating_add(1);
                batch_frames.push(CloudSyncFrame {
                    id: obj_id,
                    bytes: raw,
                });
                freshly_queued = freshly_queued.saturating_add(1);
            }
            Ok(None) | Err(_) => {
                newly_ignored.push(obj_id);
            }
        }

        if newly_ignored.len() >= MOBILE_STREAM_BATCH_FRAMES {
            vault.record_sync_ignored_object_ids(&newly_ignored)?;
            newly_ignored.clear();
        }
        if freshly_queued >= MOBILE_STREAM_BATCH_FRAMES {
            let mut ignored_rp_delta = PasskeyRpSyncDelta::default();
            merge_personal_batch(vault, &mut batch_frames, report, &mut ignored_rp_delta)?;
            freshly_queued = 0;
        }
    }

    if !newly_ignored.is_empty() {
        vault.record_sync_ignored_object_ids(&newly_ignored)?;
    }
    if freshly_queued > 0 {
        let mut ignored_rp_delta = PasskeyRpSyncDelta::default();
        merge_personal_batch(vault, &mut batch_frames, report, &mut ignored_rp_delta)?;
    }
    Ok(())
}

/// Merges a bounded batch of personal `0x02`/`0x03` frames and retains only incomplete multi-shard
/// `deferred_object_ids` (up to [`MAX_RETAINED_DEFERRED_FRAMES`]) for subsequent batches.
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`].
/// * `batch_frames` - Mutable frame buffer drained/retained in place.
/// * `report` - Mutable [`MobileSyncReport`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn merge_personal_batch(
    vault: &mut Vault,
    batch_frames: &mut Vec<CloudSyncFrame>,
    report: &mut MobileSyncReport,
    rp_delta: &mut PasskeyRpSyncDelta,
) -> Result<(), MobileVaultError> {
    let isolated = vault.merge_sync_frames_isolated_with_budget(
        batch_frames,
        &BTreeMap::new(),
        MOBILE_MERGE_BATCH_BUDGET_BYTES,
    )?;
    let applied_total = isolated
        .report
        .inserted
        .saturating_add(isolated.report.merged);
    rp_delta
        .added_rps
        .extend(isolated.report.added_active_passkey_rps);
    rp_delta.removed_any |= isolated.report.removed_active_passkey;
    report.applied_items = report
        .applied_items
        .saturating_add(u32::try_from(applied_total).unwrap_or(u32::MAX));
    let deferred: BTreeSet<[u8; 16]> = isolated.deferred_object_ids.into_iter().collect();
    batch_frames.retain(|frame| deferred.contains(&frame.id));
    if batch_frames.len() > MAX_RETAINED_DEFERRED_FRAMES {
        let drop_n = batch_frames.len() - MAX_RETAINED_DEFERRED_FRAMES;
        batch_frames.drain(..drop_n);
    }
    Ok(())
}

/// Calls `Vault::retry_pending_files_isolated` whenever `!pending_blobs.is_empty()` or
/// `!vault.sync_state()?.pending_file_manifests.is_empty()` (handling both `0x04` CAS slices and
/// zero-byte/superseded file manifests).
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`].
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `channel_hex` - Personal 64-hex blind channel ID.
/// * `disk_id_set` - Set of 16-byte object IDs currently present in `<channel_hex>`.
/// * `report` - Mutable [`MobileSyncReport`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn retry_pending_files_if_needed(
    vault: &mut Vault,
    transport: &dyn MobileBlindPoolTransport,
    channel_hex: &str,
    disk_id_set: &BTreeSet<[u8; 16]>,
    report: &mut MobileSyncReport,
) -> Result<(), MobileVaultError> {
    let pending_blobs = vault.sync_pending_blob_ids()?;
    let has_pending_manifests = !vault.sync_state()?.pending_file_manifests.is_empty();
    if pending_blobs.is_empty() && !has_pending_manifests {
        return Ok(());
    }
    let mut fetched_blobs = BTreeMap::new();
    for blob_id in pending_blobs {
        if disk_id_set.contains(&blob_id) {
            let raw =
                match transport.read_channel_object(channel_hex.to_owned(), hex_lower(&blob_id)) {
                    Ok(bytes) => Zeroizing::new(bytes),
                    Err(MobileVaultError::AuthenticationFailed) => continue,
                    Err(err) => return Err(err),
                };
            if raw.len() == SYNC_OBJECT_BYTES_V1 as usize {
                fetched_blobs.insert(
                    blob_id,
                    CloudSyncFrame {
                        id: blob_id,
                        bytes: raw,
                    },
                );
            }
        }
    }
    let (retry_rep, _) = vault.retry_pending_files_isolated(&fetched_blobs)?;
    report.applied_items = report
        .applied_items
        .saturating_add(u32::try_from(retry_rep.imported_files).unwrap_or(0));
    Ok(())
}

/// Pulls and merges inbound `0x05`/`0x06` Shared Folder bundles across all enrolled shared folders.
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`].
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `report` - Mutable [`MobileSyncReport`].
/// * `cutover_only` - When `true`, skips marking outbound `0x06` convergence checkpoints during emergency recovery cutover.
///
/// # Returns
/// * `Ok(BTreeSet<Uuid>)` of shared folder IDs that had live objects on disk, or `Err(MobileVaultError)`.
fn sync_inbound_shared_folders(
    vault: &mut Vault,
    transport: &dyn MobileBlindPoolTransport,
    report: &mut MobileSyncReport,
    cutover_only: bool,
) -> Result<BTreeSet<Uuid>, MobileVaultError> {
    let mut active_channels_on_disk = BTreeSet::new();
    for folder in vault.list_shared_folders()? {
        let Ok(object_bytes) = vault.shared_folder_object_bytes(&folder.folder_id) else {
            continue;
        };
        if object_bytes != SYNC_OBJECT_BYTES_V1 {
            continue;
        }
        let shared_channel = vault
            .shared_folder_sync_channel_id(&folder.folder_id)?
            .to_hex();
        let discovery = vault.shared_folder_discovery_key(&folder.folder_id)?;
        let ignored = vault.sync_ignored_shared_object_ids(&shared_channel)?;
        let local_chaff = vault.sync_local_chaff_ids(&shared_channel)?;
        let disk_ids = list_bounded_channel_ids(transport, &shared_channel)?;
        if disk_ids.is_empty() {
            continue;
        }
        active_channels_on_disk.insert(folder.folder_id);

        let mut remaining_frames = Vec::new();
        let mut newly_ignored = Vec::new();
        for obj_id in disk_ids {
            if ignored.contains(&obj_id) || local_chaff.contains(&obj_id) {
                continue;
            }
            let obj_hex = hex_lower(&obj_id);
            let prefix = match transport.read_channel_object_prefix(
                shared_channel.clone(),
                obj_hex.clone(),
                object_bytes,
                LOCATOR_PREFIX_BYTES_U32,
            ) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(MobileVaultError::AuthenticationFailed) => continue,
                Err(err) => return Err(err),
            };
            if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
                continue;
            }
            match shared_shard_locator(
                &discovery,
                &folder.folder_id,
                object_bytes,
                &obj_id,
                &prefix,
            ) {
                Ok(Some(_)) => {
                    let raw = match transport.read_channel_object(shared_channel.clone(), obj_hex) {
                        Ok(bytes) => Zeroizing::new(bytes),
                        Err(MobileVaultError::AuthenticationFailed) => continue,
                        Err(err) => return Err(err),
                    };
                    if raw.len() != object_bytes as usize {
                        continue;
                    }
                    report.pulled_objects = report.pulled_objects.saturating_add(1);
                    remaining_frames.push(CloudSyncFrame {
                        id: obj_id,
                        bytes: raw,
                    });
                }
                Ok(None) | Err(_) => {
                    newly_ignored.push(obj_id);
                }
            }
        }
        if !newly_ignored.is_empty() {
            vault.record_sync_ignored_shared_object_ids(&shared_channel, &newly_ignored)?;
        }
        if remaining_frames.is_empty() {
            continue;
        }

        let folder_rec = vault.shared_folder_record(&folder.folder_id)?;
        let initial_rev = folder_rec.revision;
        let mut local_epoch = folder_rec
            .shared_folder
            .as_ref()
            .map_or(0, |meta| meta.key_epoch);
        let mut any_applied = false;
        let mut changed_items = 0usize;

        while !remaining_frames.is_empty() {
            let prev_len = remaining_frames.len();
            let batch = open_shared_folder_objects_isolated_with_budget(
                &discovery,
                &folder.folder_id,
                object_bytes,
                &remaining_frames,
                MOBILE_MERGE_BATCH_BUDGET_BYTES,
            )?;
            if !batch.rejected_object_ids.is_empty() {
                vault.record_sync_ignored_shared_object_ids(
                    &shared_channel,
                    &batch.rejected_object_ids,
                )?;
            }
            let deferred: BTreeSet<[u8; 16]> =
                batch.budget_deferred_object_ids.into_iter().collect();
            let mut objects = batch.objects;
            objects
                .sort_by_key(|obj| (obj.bundle.recipient_grants.is_empty(), obj.bundle.key_epoch));

            for object in objects {
                if object.bundle.key_epoch < local_epoch {
                    continue;
                }
                match vault.merge_shared_folder_bundle(&object.bundle) {
                    Ok(merge_rep) => {
                        any_applied = true;
                        local_epoch = local_epoch.max(object.bundle.key_epoch);
                        let delta_changed = merge_rep.inserted.saturating_add(merge_rep.merged);
                        changed_items = changed_items.saturating_add(delta_changed);
                        report.applied_items = report
                            .applied_items
                            .saturating_add(u32::try_from(delta_changed).unwrap_or(u32::MAX));
                    }
                    Err(
                        VaultError::AuthenticationFailed
                        | VaultError::UpdateRequired { .. }
                        | VaultError::Serialization
                        | VaultError::Crypto(_),
                    ) => {
                        vault.record_sync_ignored_shared_object_ids(
                            &shared_channel,
                            &object.object_ids,
                        )?;
                    }
                    Err(other) => return Err(other.into()),
                }
            }

            if deferred.is_empty() {
                break;
            }
            remaining_frames.retain(|frame| deferred.contains(&frame.id));
            if remaining_frames.len() >= prev_len {
                break;
            }
        }

        if !cutover_only && any_applied {
            let meta_changed = changed_items == 0
                && vault
                    .shared_folder_record(&folder.folder_id)
                    .is_ok_and(|rec| rec.revision != initial_rev);
            if changed_items > 0 || meta_changed {
                vault.mark_shared_folder_full_checkpoint_needed(&folder.folder_id)?;
            }
        }
    }
    Ok(active_channels_on_disk)
}

/// Classification result from scanning `<shared_channel>` in streaming `512 KiB` reads.
struct SharedChannelScan {
    has_checkpoint: bool,
    newly_ignored: Vec<[u8; 16]>,
    structured_shard_ids: BTreeSet<[u8; 16]>,
}

/// Acknowledges a completed outbound Shared Folder push receipt in SQLite.
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`].
/// * `receipt` - [`SharedFolderPushReceipt`] returned when exporting the pushed shared-folder bundle.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn acknowledge_shared_folder_outbound_push(
    vault: &mut Vault,
    receipt: &SharedFolderPushReceipt,
) -> Result<(), MobileVaultError> {
    vault.commit_shared_folder_push(receipt)?;
    Ok(())
}

/// Inspects `<shared_channel>` to check whether at least one `0x06` checkpoint shard exists on disk.
///
/// # Arguments
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `shared_channel` - 64-hex shared-folder channel ID.
/// * `discovery` - 32-byte shared-folder outer discovery key.
/// * `folder_id` - Shared folder [`Uuid`].
/// * `object_bytes` - Uniform object byte size (`524,288`).
/// * `ignored` - Previously classified non-shard object IDs.
///
/// # Returns
/// * `Ok((has_checkpoint, newly_ignored_ids))` or `Err(MobileVaultError)`.
fn inspect_shared_channel_shards(
    transport: &dyn MobileBlindPoolTransport,
    shared_channel: &str,
    discovery: &[u8; 32],
    folder_id: &Uuid,
    object_bytes: u32,
    ignored: &BTreeSet<[u8; 16]>,
) -> Result<(bool, Vec<[u8; 16]>), MobileVaultError> {
    let scan = collect_shared_structured_ids(
        transport,
        shared_channel,
        discovery,
        folder_id,
        object_bytes,
        ignored,
    )?;
    Ok((scan.has_checkpoint, scan.newly_ignored))
}

/// Scans `<shared_channel>` via `64`-byte outer locator prefix reads to classify valid `0x05`/`0x06`
/// shard IDs and non-shard `newly_ignored` IDs without reading `512 KiB` object bodies.
///
/// # Arguments
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `shared_channel` - 64-hex shared-folder channel ID.
/// * `discovery` - 32-byte shared-folder outer discovery key.
/// * `folder_id` - Shared folder [`Uuid`].
/// * `object_bytes` - Uniform object byte size (`524,288`).
/// * `ignored` - Known non-shard object IDs.
///
/// # Returns
/// * `Ok(SharedChannelScan)` or `Err(MobileVaultError)`.
fn collect_shared_structured_ids(
    transport: &dyn MobileBlindPoolTransport,
    shared_channel: &str,
    discovery: &[u8; 32],
    folder_id: &Uuid,
    object_bytes: u32,
    ignored: &BTreeSet<[u8; 16]>,
) -> Result<SharedChannelScan, MobileVaultError> {
    let disk_ids = list_bounded_channel_ids(transport, shared_channel)?;
    let mut has_checkpoint = false;
    let mut newly_ignored = Vec::new();
    let mut structured_shard_ids = BTreeSet::new();
    for obj_id in disk_ids {
        if ignored.contains(&obj_id) {
            continue;
        }
        let prefix = match transport.read_channel_object_prefix(
            shared_channel.to_owned(),
            hex_lower(&obj_id),
            object_bytes,
            LOCATOR_PREFIX_BYTES_U32,
        ) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(MobileVaultError::AuthenticationFailed) => continue,
            Err(err) => return Err(err),
        };
        if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
            continue;
        }
        match shared_shard_locator(discovery, folder_id, object_bytes, &obj_id, &prefix) {
            Ok(Some(desc)) => {
                if desc.kind == 0x06 {
                    has_checkpoint = true;
                }
                structured_shard_ids.insert(obj_id);
            }
            Ok(None) | Err(_) => {
                newly_ignored.push(obj_id);
            }
        }
    }
    Ok(SharedChannelScan {
        has_checkpoint,
        newly_ignored,
        structured_shard_ids,
    })
}

/// Validates that `input` is an exact `2 * N`-character lowercase hexadecimal string.
///
/// # Arguments
/// * `input` - Candidate lowercase hex string.
///
/// # Returns
/// * `Ok([u8; N])` or `Err(MobileVaultError::InvalidInput)`.
fn validate_hex_len<const N: usize>(input: &str) -> Result<[u8; N], MobileVaultError> {
    if input.len() != N * 2
        || !input
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(MobileVaultError::InvalidInput {
            reason: "Invalid hexadecimal blind-pool identifier.".to_owned(),
        });
    }
    parse_hex_array::<N>(input).map_err(MobileVaultError::from)
}
