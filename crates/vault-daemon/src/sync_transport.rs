// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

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
        CloudSyncFrame, PendingSyncCapsule, SYNC_BLIND_TAG_BYTES, SYNC_OBJECT_BYTES,
        SYNC_OUTER_SALT_BYTES, SYNC_POOL_QUANTUM, ShardDescriptor, SyncChannelId,
        SyncChannelSecrets, bootstrap_capsule_locator, new_chaff_object, personal_shard_locator,
        shared_shard_locator,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{keychain::KeychainProvider, protocol::SensitiveString};

pub const RELAY_HELPER_PROTOCOL_VERSION: u32 = 1;
pub const RELAY_TOKEN_SERVICE: &str = "coyote.vault.relay-token.v1";
pub const MAX_RELAY_FRAME_BYTES: usize = 64 * 1024 * 1024;
const RELAY_TIMEOUT: Duration = Duration::from_secs(15);
const LOCATOR_PREFIX_BYTES: usize = SYNC_OUTER_SALT_BYTES + SYNC_BLIND_TAG_BYTES;
const MAX_SYNC_POOL_OBJECTS: usize = 8192;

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

pub trait SyncTransport: Send + Sync {
    fn transport_name(&self) -> &'static str;
    fn push_object(&self, channel_id_hex: &str, frame: &CloudSyncFrame) -> Result<(), VaultError>;
    fn pull_objects(&self, channel_id_hex: &str) -> Result<Vec<CloudSyncFrame>, VaultError>;
}

pub fn is_invalid_peer_bundle_error(error: &VaultError) -> bool {
    matches!(
        error,
        VaultError::Serialization | VaultError::InvalidPublicKey
    )
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoSyncSettings {
    pub enabled: bool,
    pub sync_dir: Option<PathBuf>,
}

pub fn load_auto_sync_settings(state_dir: &Path) -> Result<AutoSyncSettings, VaultError> {
    let path = state_dir.join("auto-sync.json");
    match fs::symlink_metadata(&path) {
        Ok(metadata)
            if !metadata.file_type().is_symlink()
                && metadata.is_file()
                && metadata.len() <= 8192 =>
        {
            let bytes = Zeroizing::new(fs::read(path)?);
            Ok(serde_json::from_slice(&bytes).unwrap_or_default())
        }
        Ok(_) => Ok(AutoSyncSettings::default()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(AutoSyncSettings::default())
        }
        Err(error) => Err(VaultError::Io(error)),
    }
}

pub fn store_auto_sync_settings(
    state_dir: &Path,
    settings: &AutoSyncSettings,
) -> Result<(), VaultError> {
    crate::biometrics::create_private_directory(state_dir)?;
    let destination = state_dir.join("auto-sync.json");
    if destination
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err(VaultError::Crypto("invalid auto-sync settings path"));
    }
    let bytes =
        Zeroizing::new(serde_json::to_vec(settings).map_err(|_| VaultError::Serialization)?);
    let temporary = state_dir.join(format!(".auto-sync.{}.tmp", Uuid::new_v4()));
    let result = (|| {
        crate::ipc::write_new_private_file(&temporary, bytes.as_slice())?;
        #[cfg(windows)]
        if destination.exists() {
            fs::remove_file(&destination)?;
        }
        fs::rename(&temporary, &destination)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

pub type ObservedPeers = BTreeMap<(Option<Uuid>, PathBuf), (u64, Option<SystemTime>, bool)>;

#[derive(Clone)]
pub struct BlindSyncPool {
    root: PathBuf,
}

impl BlindSyncPool {
    pub fn new(root: PathBuf) -> Result<Self, VaultError> {
        let metadata = fs::symlink_metadata(&root)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(VaultError::Crypto("sync root must be a real directory"));
        }
        Ok(Self {
            root: fs::canonicalize(root)?,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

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

    fn channel_for_recovery(&self, recovery_key: &[u8; 32]) -> Result<String, VaultError> {
        Ok(coyote_vault_core::sync::hex_lower(
            &coyote_vault_core::sync::blind_channel_id(recovery_key)?,
        ))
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

    fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
        if bytes.len() != SYNC_OBJECT_BYTES {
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

    pub fn write_object(&self, channel: &str, frame: &CloudSyncFrame) -> Result<bool, VaultError> {
        if frame.bytes.len() != SYNC_OBJECT_BYTES {
            return Err(VaultError::Serialization);
        }
        self.prepare_channel(channel)?;
        let path = self.object_path(channel, &frame.id)?;
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() == SYNC_OBJECT_BYTES as u64
            {
                return Ok(false);
            }
            return Err(VaultError::Crypto("invalid existing sync object"));
        }
        match Self::write_atomic(&path, &frame.bytes) {
            Ok(()) => Ok(true),
            Err(_)
                if fs::symlink_metadata(&path).is_ok_and(|metadata| {
                    metadata.is_file()
                        && !metadata.file_type().is_symlink()
                        && metadata.len() == SYNC_OBJECT_BYTES as u64
                }) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    pub fn read_capsule(&self, recovery_key: &[u8; 32]) -> Result<CloudSyncFrame, VaultError> {
        let channel = self.channel_for_recovery(recovery_key)?;
        let mut latest: Option<(u64, [u8; 16])> = None;
        for path in self.object_paths(&channel)? {
            let id = object_id_from_path(&path)?;
            let prefix = match read_object_prefix(&path) {
                Ok(prefix) => prefix,
                Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if let Some(sequence) = bootstrap_capsule_locator(recovery_key, &id, &prefix)?
                && latest.is_none_or(|(previous, previous_id)| {
                    sequence > previous || (sequence == previous && id > previous_id)
                })
            {
                latest = Some((sequence, id));
            }
        }
        let (_, id) = latest.ok_or(VaultError::AuthenticationFailed)?;
        match read_sync_object(&self.object_path(&channel, &id)?, id) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(VaultError::AuthenticationFailed)
            }
            result => result,
        }
    }

    fn scan_immediate<F>(
        &self,
        channel: &str,
        mut locator: F,
    ) -> Result<Vec<CloudSyncFrame>, VaultError>
    where
        F: FnMut(&[u8; 16], &[u8]) -> Result<Option<ShardDescriptor>, VaultError>,
    {
        let mut frames = Vec::new();
        for path in self.object_paths(channel)? {
            let id = object_id_from_path(&path)?;
            let prefix = match read_object_prefix(&path) {
                Ok(prefix) => prefix,
                Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if locator(&id, &prefix)?.is_some() {
                match read_sync_object(&path, id) {
                    Ok(frame) => frames.push(frame),
                    Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(frames)
    }

    pub fn personal_frames(
        &self,
        channel: &SyncChannelSecrets,
    ) -> Result<Vec<CloudSyncFrame>, VaultError> {
        self.scan_immediate(&channel.blind_channel_id_hex()?, |id, prefix| {
            personal_shard_locator(channel, id, prefix)
        })
    }

    pub fn shared_frames(
        &self,
        channel: &str,
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
    ) -> Result<Vec<CloudSyncFrame>, VaultError> {
        self.scan_immediate(channel, |id, prefix| {
            shared_shard_locator(discovery_key, folder_id, id, prefix)
        })
    }

    fn stable_scan<F>(
        &self,
        channel: &str,
        applied: &BTreeSet<[u8; 16]>,
        scope: Option<Uuid>,
        observed: &mut ObservedPeers,
        mut locator: F,
    ) -> Result<Vec<(CloudSyncFrame, PathBuf)>, VaultError>
    where
        F: FnMut(&[u8; 16], &[u8]) -> Result<Option<ShardDescriptor>, VaultError>,
    {
        let mut output = Vec::new();
        let mut seen = BTreeSet::new();
        for path in self.object_paths(channel)? {
            let id = object_id_from_path(&path)?;
            if applied.contains(&id) {
                continue;
            }
            let key = (scope, path.clone());
            seen.insert(key.clone());
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            let signature = (metadata.len(), metadata.modified().ok());
            let stable = observed
                .get(&key)
                .is_some_and(|previous| previous.0 == signature.0 && previous.1 == signature.1);
            let state = observed
                .entry(key)
                .or_insert((signature.0, signature.1, false));
            if state.0 != signature.0 || state.1 != signature.1 {
                *state = (signature.0, signature.1, false);
                continue;
            }
            if state.2 || !stable {
                continue;
            }
            match read_object_prefix(&path).and_then(|prefix| locator(&id, &prefix)) {
                Ok(Some(_)) => match read_sync_object(&path, id) {
                    Ok(frame) => output.push((frame, path)),
                    Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                        state.2 = false;
                    }
                    Err(_) => state.2 = true,
                },
                Ok(None) => state.2 = true,
                Err(_) => state.2 = true,
            }
        }
        observed.retain(|key, _| key.0 != scope || seen.contains(key));
        Ok(output)
    }

    pub fn stable_personal_frames(
        &self,
        channel: &SyncChannelSecrets,
        applied: &BTreeSet<[u8; 16]>,
        observed: &mut ObservedPeers,
    ) -> Result<Vec<(CloudSyncFrame, PathBuf)>, VaultError> {
        self.stable_scan(
            &channel.blind_channel_id_hex()?,
            applied,
            None,
            observed,
            |id, prefix| personal_shard_locator(channel, id, prefix),
        )
    }

    pub fn stable_shared_frames(
        &self,
        channel: &str,
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
        observed: &mut ObservedPeers,
    ) -> Result<Vec<(CloudSyncFrame, PathBuf)>, VaultError> {
        self.stable_scan(
            channel,
            &BTreeSet::new(),
            Some(*folder_id),
            observed,
            |id, prefix| shared_shard_locator(discovery_key, folder_id, id, prefix),
        )
    }

    pub fn mark_object_observed(
        &self,
        observed: &mut ObservedPeers,
        scope: Option<Uuid>,
        path: &Path,
    ) {
        if let Some(state) = observed.get_mut(&(scope, path.to_path_buf())) {
            state.2 = true;
        }
    }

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

    pub fn object_paths(&self, channel: &str) -> Result<Vec<PathBuf>, VaultError> {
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
                return Err(VaultError::Serialization);
            }
            let _ = object_id_from_path(&path)?;
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(VaultError::Io(error)),
            };
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() != SYNC_OBJECT_BYTES as u64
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

    pub fn object_ids(&self, channel: &str) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.object_paths(channel)?
            .iter()
            .map(|path| object_id_from_path(path))
            .collect()
    }

    pub fn existing_blob_ids(&self, channel: &str) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.object_ids(channel)
    }

    pub fn delete_objects(&self, channel: &str, ids: &[[u8; 16]]) -> Result<usize, VaultError> {
        let mut deleted = 0usize;
        for id in ids {
            if unlink_ciphertext(&self.object_path(channel, id)?)? {
                deleted = deleted.saturating_add(1);
            }
        }
        Ok(deleted)
    }

    pub fn quantize(&self, channel: &str) -> Result<usize, VaultError> {
        self.prepare_channel(channel)?;
        let current = self.object_paths(channel)?.len();
        let target = current
            .max(SYNC_POOL_QUANTUM)
            .div_ceil(SYNC_POOL_QUANTUM)
            .checked_mul(SYNC_POOL_QUANTUM)
            .ok_or(VaultError::Crypto("sync pool size overflow"))?;
        let mut added = 0usize;
        while self.object_paths(channel)?.len() < target {
            let chaff = new_chaff_object()?;
            if self.write_object(channel, &chaff)? {
                added = added.saturating_add(1);
            }
        }
        Ok(added)
    }

    pub fn churn_and_quantize(
        &self,
        channel: &str,
        protected: &BTreeSet<[u8; 16]>,
    ) -> Result<usize, VaultError> {
        self.prepare_channel(channel)?;
        while self.object_ids(channel)?.difference(protected).count() < 2 {
            let chaff = new_chaff_object()?;
            self.write_object(channel, &chaff)?;
        }
        let candidates = self
            .object_ids(channel)?
            .difference(protected)
            .take(2)
            .copied()
            .collect::<Vec<_>>();
        self.delete_objects(channel, &candidates)?;
        for _ in 0..candidates.len() {
            let chaff = new_chaff_object()?;
            self.write_object(channel, &chaff)?;
        }
        self.quantize(channel)
    }

    pub fn rotate_capsule(
        &self,
        channel: &str,
        previous_id: &[u8; 16],
        capsule: &PendingSyncCapsule,
        protected: &BTreeSet<[u8; 16]>,
    ) -> Result<(), VaultError> {
        if capsule.bytes.len() != SYNC_OBJECT_BYTES || capsule.sequence == 0 {
            return Err(VaultError::Serialization);
        }
        let frame = CloudSyncFrame {
            id: capsule.object_id,
            bytes: capsule.bytes.clone(),
        };
        if capsule.object_id == *previous_id || !self.write_object(channel, &frame)? {
            return Err(VaultError::Crypto(
                "capsule filename rotation did not occur",
            ));
        }
        self.delete_objects(channel, &[*previous_id])?;
        let mut protected = protected.clone();
        protected.insert(capsule.object_id);
        protected.remove(previous_id);
        self.churn_and_quantize(channel, &protected)?;
        Ok(())
    }

    pub fn garbage_collect_blobs(
        &self,
        channel: &str,
        protected: &BTreeSet<[u8; 16]>,
        grace: Duration,
    ) -> Result<usize, VaultError> {
        let mut reclaimed = 0usize;
        for path in self.object_paths(channel)? {
            let id = object_id_from_path(&path)?;
            if protected.contains(&id) {
                continue;
            }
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

    pub fn purge_channel(&self, channel: &str) -> Result<(), VaultError> {
        let directory = self.channel_path(channel)?;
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

fn object_id_from_path(path: &Path) -> Result<[u8; 16], VaultError> {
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

fn open_regular_object(path: &Path) -> Result<fs::File, VaultError> {
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() != SYNC_OBJECT_BYTES as u64
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let file = fs::File::open(path)?;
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

pub fn read_object_prefix(path: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut file = open_regular_object(path)?;
    let mut bytes = Zeroizing::new(vec![0u8; LOCATOR_PREFIX_BYTES]);
    file.read_exact(bytes.as_mut_slice())?;
    Ok(bytes)
}

pub fn read_sync_object(path: &Path, id: [u8; 16]) -> Result<CloudSyncFrame, VaultError> {
    let mut file = open_regular_object(path)?;
    let mut bytes = Zeroizing::new(vec![0u8; SYNC_OBJECT_BYTES]);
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
        decode_frame, encode_frame, relay_reason, validate_relay_token,
    };

    #[test]
    fn relay_frames_roundtrip_and_reject_oversized_or_malformed_payloads() {
        let frame = encode_frame(&RelayHelperRequest::Capabilities).unwrap();
        let decoded = decode_frame::<RelayHelperResponse>(&mut Cursor::new(frame.as_slice()));
        assert!(decoded.is_err());

        let capabilities = RelayHelperResponse::Capabilities {
            protocol_version: 1,
            max_object_bytes: 32_768,
            realtime_events: false,
        };
        let frame = encode_frame(&capabilities).unwrap();
        assert!(matches!(
            decode_frame::<RelayHelperResponse>(&mut Cursor::new(frame.as_slice())).unwrap(),
            RelayHelperResponse::Capabilities {
                max_object_bytes: 32_768,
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
