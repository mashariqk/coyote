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

use coyote_vault_core::{VaultError, storage::FORMAT_VERSION, sync::SyncChannelId};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{keychain::KeychainProvider, protocol::SensitiveString};

pub const RELAY_HELPER_PROTOCOL_VERSION: u32 = 1;
pub const RELAY_TOKEN_SERVICE: &str = "coyote.vault.relay-token.v1";
pub const MAX_RELAY_FRAME_BYTES: usize =
    (coyote_vault_core::sync::MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES / 3) * 4 + 131_072;
const MAX_DIRECTORY_OUTBOX_FILES: usize = 128;
const RELAY_TIMEOUT: Duration = Duration::from_secs(15);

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncChannelKind {
    Personal,
    SharedFolder,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportBundleEnvelope {
    pub version: u32,
    pub channel_id_hex: String,
    pub channel_kind: SyncChannelKind,
    pub sender_outbox_id: Uuid,
    pub bundle_id: Uuid,
    pub payload_json: String,
}

pub trait SyncTransport: Send + Sync {
    fn pull_stable_bundles(
        &self,
        folder_id: Option<Uuid>,
        channel_id_hex: &str,
        observed: &mut ObservedPeers,
    ) -> Result<Vec<(TransportBundleEnvelope, Option<PathBuf>)>, VaultError> {
        let _ = (folder_id, observed);
        Ok(self
            .pull_bundles(channel_id_hex)?
            .into_iter()
            .map(|envelope| (envelope, None))
            .collect())
    }

    fn transport_name(&self) -> &'static str;
    fn push_bundle(&self, envelope: &TransportBundleEnvelope) -> Result<(), VaultError>;
    fn pull_bundles(
        &self,
        channel_id_hex: &str,
    ) -> Result<Vec<TransportBundleEnvelope>, VaultError>;
}

pub fn is_invalid_peer_bundle_error(error: &VaultError) -> bool {
    matches!(
        error,
        VaultError::AuthenticationFailed | VaultError::Serialization | VaultError::InvalidPublicKey
    )
}

pub fn sender_outbox_id(state_dir: &Path) -> Result<Uuid, VaultError> {
    let id_path = state_dir.join("sync-outbox-id");
    match fs::symlink_metadata(&id_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 128 {
                return Err(VaultError::Crypto("invalid sync outbox identity file"));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(VaultError::Io(error)),
    }
    match fs::read_to_string(&id_path) {
        Ok(text) => text
            .trim_ascii()
            .parse::<Uuid>()
            .map_err(|_| VaultError::Serialization),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::biometrics::create_private_directory(state_dir)?;
            let id = Uuid::new_v4();
            crate::ipc::write_new_private_file(&id_path, id.to_string().as_bytes())?;
            Ok(id)
        }
        Err(error) => Err(VaultError::Io(error)),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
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

pub struct DirectorySyncTransport {
    sync_root: PathBuf,
    sender_outbox_id: Uuid,
}

impl DirectorySyncTransport {
    pub fn new(sync_root: PathBuf, state_dir: &Path) -> Result<Self, VaultError> {
        let metadata = fs::symlink_metadata(&sync_root)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(VaultError::Crypto("sync root must be a real directory"));
        }
        let sync_root = fs::canonicalize(sync_root)?;
        let sender_outbox_id = sender_outbox_id(state_dir)?;
        Ok(Self {
            sync_root,
            sender_outbox_id,
        })
    }

    pub fn sender_outbox_id(&self) -> Uuid {
        self.sender_outbox_id
    }

    fn channel_directory(&self, channel_id_hex: &str) -> Result<PathBuf, VaultError> {
        let channel = SyncChannelId::from_hex(channel_id_hex)?;
        Ok(self.sync_root.join(channel.to_hex()))
    }

    fn validate_envelope(
        envelope: &TransportBundleEnvelope,
        expected_channel: Option<&str>,
    ) -> Result<(), VaultError> {
        if envelope.version != FORMAT_VERSION
            || envelope.payload_json.len() > MAX_RELAY_FRAME_BYTES
            || expected_channel.is_some_and(|channel| envelope.channel_id_hex != channel)
        {
            return Err(VaultError::Serialization);
        }
        let channel = SyncChannelId::from_hex(&envelope.channel_id_hex)?;
        if channel.to_hex() != envelope.channel_id_hex {
            return Err(VaultError::Serialization);
        }
        Ok(())
    }

    pub fn pull_stable(
        &self,
        folder_id: Option<Uuid>,
        channel_id_hex: &str,
        observed: &mut ObservedPeers,
    ) -> Result<Vec<(TransportBundleEnvelope, PathBuf)>, VaultError> {
        let directory = self.channel_directory(channel_id_hex)?;
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(VaultError::Io(error)),
        };
        let mut paths = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("coyotesync"))
                    && path
                        .file_name()
                        .is_some_and(|name| !name.to_string_lossy().contains(".tmp-"))
            })
            .collect::<Vec<_>>();
        paths.sort();
        paths.truncate(MAX_DIRECTORY_OUTBOX_FILES);
        let mut seen = BTreeSet::new();
        let mut bundles = Vec::new();
        for path in paths {
            let key = (folder_id, path.clone());
            seen.insert(key.clone());
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() > MAX_RELAY_FRAME_BYTES as u64
                || path
                    .file_stem()
                    .is_some_and(|stem| stem.to_string_lossy() == self.sender_outbox_id.to_string())
            {
                continue;
            }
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
            match read_directory_bundle(channel_id_hex, &path) {
                Some(envelope) => bundles.push((envelope, path)),
                None => state.2 = true,
            }
        }
        observed.retain(|key, _| key.0 != folder_id || seen.contains(key));
        Ok(bundles)
    }
}

fn read_directory_bundle(channel_id_hex: &str, path: &Path) -> Option<TransportBundleEnvelope> {
    let before = fs::symlink_metadata(path).ok()?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() > MAX_RELAY_FRAME_BYTES as u64
    {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_RELAY_FRAME_BYTES as u64 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != metadata.dev() || before.ino() != metadata.ino() {
            return None;
        }
    }
    let capacity = usize::try_from(metadata.len()).ok()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    if file
        .take((MAX_RELAY_FRAME_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > MAX_RELAY_FRAME_BYTES
    {
        return None;
    }
    let envelope = serde_json::from_slice::<TransportBundleEnvelope>(&bytes).ok()?;
    DirectorySyncTransport::validate_envelope(&envelope, Some(channel_id_hex)).ok()?;
    Some(envelope)
}

impl SyncTransport for DirectorySyncTransport {
    fn pull_stable_bundles(
        &self,
        folder_id: Option<Uuid>,
        channel_id_hex: &str,
        observed: &mut ObservedPeers,
    ) -> Result<Vec<(TransportBundleEnvelope, Option<PathBuf>)>, VaultError> {
        Ok(self
            .pull_stable(folder_id, channel_id_hex, observed)?
            .into_iter()
            .map(|(envelope, path)| (envelope, Some(path)))
            .collect())
    }

    fn transport_name(&self) -> &'static str {
        "directory-outbox"
    }

    fn push_bundle(&self, envelope: &TransportBundleEnvelope) -> Result<(), VaultError> {
        Self::validate_envelope(envelope, Some(&envelope.channel_id_hex))?;
        let directory = self.channel_directory(&envelope.channel_id_hex)?;
        crate::biometrics::create_private_directory(&directory)?;
        let serialized = Zeroizing::new(
            serde_json::to_vec_pretty(envelope).map_err(|_| VaultError::Serialization)?,
        );
        if serialized.len() > MAX_RELAY_FRAME_BYTES {
            return Err(VaultError::Crypto("sync envelope exceeds transport limit"));
        }
        let temporary = directory.join(format!("{}.tmp-{}", self.sender_outbox_id, Uuid::new_v4()));
        crate::ipc::write_new_private_file(&temporary, serialized.as_slice())?;
        let destination = directory.join(format!("{}.coyotesync", self.sender_outbox_id));
        if let Err(error) = fs::rename(&temporary, &destination) {
            let _ = fs::remove_file(&temporary);
            return Err(VaultError::Io(error));
        }
        Ok(())
    }

    fn pull_bundles(
        &self,
        channel_id_hex: &str,
    ) -> Result<Vec<TransportBundleEnvelope>, VaultError> {
        let directory = self.channel_directory(channel_id_hex)?;
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(VaultError::Io(error)),
        };
        let mut paths = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("coyotesync"))
                    && fs::symlink_metadata(path).is_ok_and(|metadata| {
                        metadata.is_file()
                            && !metadata.file_type().is_symlink()
                            && metadata.len() <= MAX_RELAY_FRAME_BYTES as u64
                    })
            })
            .collect::<Vec<_>>();
        paths.sort();
        paths.truncate(MAX_DIRECTORY_OUTBOX_FILES);
        let mut bundles = Vec::new();
        for path in paths {
            let Ok(pre_metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if pre_metadata.file_type().is_symlink()
                || !pre_metadata.is_file()
                || pre_metadata.len() > MAX_RELAY_FRAME_BYTES as u64
            {
                continue;
            }
            let Ok(file) = fs::File::open(&path) else {
                continue;
            };
            let Ok(metadata) = file.metadata() else {
                continue;
            };
            if !metadata.is_file() || metadata.len() > MAX_RELAY_FRAME_BYTES as u64 {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if pre_metadata.dev() != metadata.dev() || pre_metadata.ino() != metadata.ino() {
                    continue;
                }
            }
            let Ok(capacity) = usize::try_from(metadata.len()) else {
                continue;
            };
            let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
            if file
                .take((MAX_RELAY_FRAME_BYTES as u64).saturating_add(1))
                .read_to_end(&mut bytes)
                .is_err()
                || bytes.len() > MAX_RELAY_FRAME_BYTES
            {
                continue;
            }
            let Ok(envelope) = serde_json::from_slice::<TransportBundleEnvelope>(&bytes) else {
                continue;
            };
            if Self::validate_envelope(&envelope, Some(channel_id_hex)).is_ok() {
                bundles.push(envelope);
            }
        }
        Ok(bundles)
    }
}

#[derive(Clone)]
pub struct Coy2Directory {
    root: PathBuf,
}

impl Coy2Directory {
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

    fn channel_path_for_key(&self, recovery_key: &[u8; 32]) -> PathBuf {
        self.root.join(coyote_vault_core::sync::hex_lower(
            &coyote_vault_core::sync::blind_channel_id(recovery_key),
        ))
    }

    fn prepare_directory(&self, path: &Path) -> Result<(), VaultError> {
        if let Some(parent) = path.parent() {
            crate::biometrics::create_private_directory(parent)?;
        }
        crate::biometrics::create_private_directory(path)
    }

    fn prepare_channel(&self, channel: &str) -> Result<(PathBuf, PathBuf), VaultError> {
        let directory = self.channel_path(channel)?;
        let ops = directory.join("ops");
        let blobs = directory.join("blobs");
        self.prepare_directory(&directory)?;
        self.prepare_directory(&ops)?;
        self.prepare_directory(&blobs)?;
        Ok((ops, blobs))
    }

    fn write_atomic(path: &Path, bytes: &[u8], replace: bool) -> Result<(), VaultError> {
        let parent = path
            .parent()
            .ok_or(VaultError::Crypto("invalid sync output path"))?;
        Self::prepare_file_parent(parent)?;
        if !replace && path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("sync frame already exists"));
        }
        if path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_symlink() || !metadata.is_file())
        {
            return Err(VaultError::Crypto("invalid sync destination"));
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

    fn prepare_file_parent(parent: &Path) -> Result<(), VaultError> {
        let metadata = fs::symlink_metadata(parent)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(VaultError::Crypto("invalid sync parent directory"));
        }
        Ok(())
    }

    pub fn write_capsule(
        &self,
        recovery_key: &[u8; 32],
        bytes: &[u8],
    ) -> Result<PathBuf, VaultError> {
        if bytes.len() != coyote_vault_core::sync::BOOTSTRAP_CAPSULE_BYTES {
            return Err(VaultError::Serialization);
        }
        let channel = coyote_vault_core::sync::hex_lower(
            &coyote_vault_core::sync::blind_channel_id(recovery_key),
        );
        let (ops, _) = self.prepare_channel(&channel)?;
        let id = coyote_vault_core::sync::hex_lower(&coyote_vault_core::sync::capsule_file_id(
            recovery_key,
        ));
        let path = ops.join(format!("{id}.cys"));
        Self::write_atomic(&path, bytes, true)?;
        Ok(path)
    }

    pub fn write_operation(
        &self,
        channel: &str,
        id: &[u8; 16],
        bytes: &[u8],
    ) -> Result<PathBuf, VaultError> {
        let (ops, _) = self.prepare_channel(channel)?;
        let path = ops.join(format!("{}.cys", coyote_vault_core::sync::hex_lower(id)));
        Self::write_atomic(&path, bytes, false)?;
        Ok(path)
    }

    pub fn write_blob(
        &self,
        channel: &str,
        id: &[u8; 32],
        bytes: &[u8],
    ) -> Result<bool, VaultError> {
        if bytes.len() != coyote_vault_core::sync::CAS_BLOB_BYTES {
            return Err(VaultError::Serialization);
        }
        let (_, blobs) = self.prepare_channel(channel)?;
        let path = blobs.join(format!("{}.cys", coyote_vault_core::sync::hex_lower(id)));
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() == coyote_vault_core::sync::CAS_BLOB_BYTES as u64
            {
                return Ok(false);
            }
            return Err(VaultError::Crypto("invalid existing CAS blob"));
        }
        Self::write_atomic(&path, bytes, false)?;
        Ok(true)
    }

    pub fn read_capsule(&self, recovery_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let path = self
            .channel_path_for_key(recovery_key)
            .join("ops")
            .join(format!(
                "{}.cys",
                coyote_vault_core::sync::hex_lower(&coyote_vault_core::sync::capsule_file_id(
                    recovery_key
                ),)
            ));
        read_coy2_file(&path, coyote_vault_core::sync::BOOTSTRAP_CAPSULE_BYTES)
    }

    fn operation_paths(&self, channel: &str) -> Result<Vec<PathBuf>, VaultError> {
        let directory = self.channel_path(channel)?.join("ops");
        match fs::symlink_metadata(&directory) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(VaultError::Crypto(
                    "sync operations path must be a real directory",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(VaultError::Io(error)),
        }
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(VaultError::Io(error)),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let path = entry?.path();
            let valid_name = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| {
                    coyote_vault_core::sync::parse_hex_array::<16>(stem).is_ok()
                        && !stem.bytes().any(|byte| byte.is_ascii_uppercase())
                });
            if path.extension().and_then(|extension| extension.to_str()) == Some("cys")
                && valid_name
                && fs::symlink_metadata(&path)
                    .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
            {
                paths.push(path);
            }
        }
        paths.sort();
        if paths.len() > coyote_vault_core::sync::MAX_SYNC_RECORDS_PER_FRAME {
            return Err(VaultError::Crypto(
                "sync operation directory exceeds its capacity",
            ));
        }
        Ok(paths)
    }

    pub fn all_operations(
        &self,
        channel: &str,
        capsule_id: &[u8; 16],
    ) -> Result<Vec<coyote_vault_core::sync::SyncV2Frame>, VaultError> {
        let mut frames = Vec::new();
        for path in self.operation_paths(channel)? {
            let id = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .map(coyote_vault_core::sync::parse_hex_array::<16>)
                .transpose()?
                .ok_or(VaultError::Serialization)?;
            if id == *capsule_id {
                continue;
            }
            let bytes = read_coy2_file(&path, coyote_vault_core::sync::MAX_CHECKPOINT_BYTES)?;
            frames.push(coyote_vault_core::sync::SyncV2Frame { id, bytes });
        }
        Ok(frames)
    }

    pub fn stable_operations(
        &self,
        channel: &str,
        capsule_id: &[u8; 16],
        applied: &BTreeSet<[u8; 16]>,
        scope: Option<Uuid>,
        observed: &mut ObservedPeers,
    ) -> Result<Vec<(coyote_vault_core::sync::SyncV2Frame, PathBuf)>, VaultError> {
        let mut output = Vec::new();
        let mut seen = BTreeSet::new();
        for path in self.operation_paths(channel)? {
            let id = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .map(coyote_vault_core::sync::parse_hex_array::<16>)
                .transpose()?
                .ok_or(VaultError::Serialization)?;
            if id == *capsule_id || applied.contains(&id) {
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
            match read_coy2_file(&path, coyote_vault_core::sync::MAX_CHECKPOINT_BYTES) {
                Ok(bytes) => {
                    output.push((coyote_vault_core::sync::SyncV2Frame { id, bytes }, path))
                }
                Err(_) => state.2 = true,
            }
        }
        observed.retain(|key, _| key.0 != scope || seen.contains(key));
        Ok(output)
    }

    pub fn mark_operation_observed(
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
        ids: &BTreeSet<[u8; 32]>,
    ) -> Result<BTreeMap<[u8; 32], Zeroizing<Vec<u8>>>, VaultError> {
        let directory = self.channel_path(channel)?.join("blobs");
        let mut output = BTreeMap::new();
        for id in ids {
            let path = directory.join(format!("{}.cys", coyote_vault_core::sync::hex_lower(id)));
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() != coyote_vault_core::sync::CAS_BLOB_BYTES as u64
            {
                continue;
            }
            let bytes = read_coy2_file(&path, coyote_vault_core::sync::CAS_BLOB_BYTES)?;
            output.insert(*id, bytes);
        }
        Ok(output)
    }

    pub fn operation_ids(
        &self,
        channel: &str,
        capsule_id: &[u8; 16],
    ) -> Result<Vec<[u8; 16]>, VaultError> {
        let mut ids = Vec::new();
        for path in self.operation_paths(channel)? {
            let id = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .map(coyote_vault_core::sync::parse_hex_array::<16>)
                .transpose()?
                .ok_or(VaultError::Serialization)?;
            if id != *capsule_id {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    pub fn delete_operations(&self, channel: &str, ids: &[[u8; 16]]) -> Result<usize, VaultError> {
        let directory = self.channel_path(channel)?.join("ops");
        let mut deleted = 0usize;
        for id in ids {
            let path = directory.join(format!("{}.cys", coyote_vault_core::sync::hex_lower(id)));
            if fs::symlink_metadata(&path)
                .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
            {
                crate::biometrics::zero_wipe_and_remove_file(&path)?;
                deleted = deleted.saturating_add(1);
            }
        }
        Ok(deleted)
    }

    pub fn garbage_collect_blobs(
        &self,
        channel: &str,
        referenced: &BTreeSet<[u8; 32]>,
        grace: Duration,
    ) -> Result<usize, VaultError> {
        let directory = self.channel_path(channel)?.join("blobs");
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(VaultError::Io(error)),
        };
        let mut reclaimed = 0usize;
        for entry in entries {
            let path = entry?.path();
            let Some(id) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| coyote_vault_core::sync::parse_hex_array::<32>(stem).ok())
            else {
                continue;
            };
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if referenced.contains(&id)
                || metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() != coyote_vault_core::sync::CAS_BLOB_BYTES as u64
                || metadata
                    .modified()
                    .ok()
                    .and_then(|modified| modified.elapsed().ok())
                    .is_none_or(|age| age < grace)
            {
                continue;
            }
            crate::biometrics::zero_wipe_and_remove_file(&path)?;
            reclaimed = reclaimed.saturating_add(1);
        }
        Ok(reclaimed)
    }

    pub fn purge_channel(&self, channel: &str) -> Result<(), VaultError> {
        let directory = self.channel_path(channel)?;
        for name in ["ops", "blobs"] {
            let child = directory.join(name);
            let metadata = fs::symlink_metadata(&child)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(VaultError::Crypto("invalid channel directory"));
            }
            for entry in fs::read_dir(&child)? {
                let path = entry?.path();
                if fs::symlink_metadata(&path)
                    .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
                {
                    crate::biometrics::zero_wipe_and_remove_file(&path)?;
                }
            }
            fs::remove_dir(child)?;
        }
        fs::remove_dir(directory)?;
        Ok(())
    }
}

pub fn read_coy2_file(path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() < coyote_vault_core::sync::COY2_FRAMING_OVERHEAD as u64
        || before.len() > maximum as u64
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
    let capacity = usize::try_from(metadata.len()).map_err(|_| VaultError::Serialization)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(maximum as u64).read_to_end(&mut bytes)?;
    if bytes.len() != capacity {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(bytes)
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayHelperRequest {
    Capabilities,
    Push {
        auth_token: SensitiveString,
        #[zeroize(skip)]
        envelope: TransportBundleEnvelope,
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
        max_bundle_bytes: usize,
        realtime_events: bool,
    },
    Ack,
    Bundles {
        bundles: Vec<TransportBundleEnvelope>,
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
                max_bundle_bytes,
                realtime_events,
            } if protocol_version == RELAY_HELPER_PROTOCOL_VERSION
                && max_bundle_bytes <= MAX_RELAY_FRAME_BYTES =>
            {
                Ok((max_bundle_bytes, realtime_events))
            }
            RelayHelperResponse::Capabilities { .. } => {
                Err(relay_reason(RelayReasonCode::ProtocolMismatch))
            }
            _ => Err(VaultError::Serialization),
        }
    }
}

impl SyncTransport for RelayHelperTransport {
    fn transport_name(&self) -> &'static str {
        "coyote-sync-relay"
    }

    fn push_bundle(&self, envelope: &TransportBundleEnvelope) -> Result<(), VaultError> {
        DirectorySyncTransport::validate_envelope(envelope, Some(&envelope.channel_id_hex))?;
        let request = RelayHelperRequest::Push {
            auth_token: SensitiveString::new(self.auth_token.as_str()),
            envelope: envelope.clone(),
        };
        match invoke_relay_helper(&self.helper_path, &request)? {
            RelayHelperResponse::Ack => Ok(()),
            _ => Err(VaultError::Serialization),
        }
    }

    fn pull_bundles(
        &self,
        channel_id_hex: &str,
    ) -> Result<Vec<TransportBundleEnvelope>, VaultError> {
        let channel = SyncChannelId::from_hex(channel_id_hex)?;
        let request = RelayHelperRequest::Pull {
            auth_token: SensitiveString::new(self.auth_token.as_str()),
            channel_id_hex: channel.to_hex(),
        };
        match invoke_relay_helper(&self.helper_path, &request)? {
            RelayHelperResponse::Bundles { bundles } => Ok(bundles
                .into_iter()
                .filter(|envelope| {
                    DirectorySyncTransport::validate_envelope(envelope, Some(channel_id_hex))
                        .is_ok()
                })
                .collect()),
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
            max_bundle_bytes: 1024,
            realtime_events: false,
        };
        let frame = encode_frame(&capabilities).unwrap();
        assert!(matches!(
            decode_frame::<RelayHelperResponse>(&mut Cursor::new(frame.as_slice())).unwrap(),
            RelayHelperResponse::Capabilities {
                max_bundle_bytes: 1024,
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
