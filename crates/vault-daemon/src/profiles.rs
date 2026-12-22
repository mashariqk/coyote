// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Local `VaultProfileRegistry` and canonical path-isolation guards for Vault Data Folders.
//!
//! Every Coyote vault is backed by a user-chosen Vault Data Folder (`data_dir`, e.g., inside
//! iCloud Drive, Dropbox, OneDrive, Syncthing, a network share, or a local directory), while the
//! SQLite `.vault` database is managed privately inside `state_dir/vaults/<profile_id>.vault`.
//!
//! Security invariants enforced here:
//! 1. `data_dir` may never resolve inside `state_dir` or `runtime_dir` (raw or canonicalized) and
//!    must be a real directory (never a regular file or symlink).
//! 2. Local 512-bit `.key` Device Key files and exported Recovery Kit files are strictly forbidden
//!    from resolving inside any active or registered `data_dir` so local device secrets can never
//!    be saved into a cloud-synced Vault Data Folder.
//! 3. Connecting an existing Vault Data Folder accepts either `<data_dir>` or one level deeper
//!    (`<data_dir>/<blind_channel_id>`) and normalizes `data_dir` to the parent folder.

use std::{
    fs,
    path::{Path, PathBuf},
};

use coyote_vault_core::{
    VaultError,
    envelope::is_bidi_control,
    sync::{FUTURE_PROBE_OBJECT_BYTES, SUPPORTED_OBJECT_BYTES, blind_channel_id_hex},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    biometrics::create_private_directory,
    ipc::{resolve_path_preserving_leaf, write_new_private_file},
};

/// Subdirectory inside `state_dir` storing private `0600` SQLite `.vault` caches.
pub const VAULTS_DIRECTORY: &str = "vaults";
/// Subdirectory inside `state_dir` storing default `0600` `<profile_id>.key` Device Keys when
/// OS Keychain storage is opted out (`--no-keychain`).
pub const KEYS_DIRECTORY: &str = "keys";
/// Registry filename inside `state_dir` mapping local profiles to their `data_dir` and cache.
pub const PROFILES_FILENAME: &str = "profiles.json";
const MAX_PROFILES_BYTES: u64 = 256 * 1024;
const MAX_PROFILE_COUNT: usize = 256;

/// Persistent metadata for a locally registered Coyote vault profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultProfileEntry {
    pub profile_id: Uuid,
    pub display_name: String,
    pub data_dir: PathBuf,
    pub blind_channel_id: String,
    pub cache_vault_path: PathBuf,
    pub last_opened_unix: i64,
}

/// Atomic `0600` local profile registry persisted at `state_dir/profiles.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultProfileRegistry {
    pub profiles: Vec<VaultProfileEntry>,
}

/// Returns `state_dir/vaults`.
pub fn vaults_directory(state_dir: &Path) -> PathBuf {
    state_dir.join(VAULTS_DIRECTORY)
}

/// Returns `state_dir/keys`.
pub fn keys_directory(state_dir: &Path) -> PathBuf {
    state_dir.join(KEYS_DIRECTORY)
}

/// Returns the default private SQLite cache path `state_dir/vaults/<profile_id>.vault`.
pub fn default_profile_cache_path(state_dir: &Path, profile_id: &Uuid) -> PathBuf {
    vaults_directory(state_dir).join(format!("{profile_id}.vault"))
}

/// Returns the default `0600` disk Device Key path `state_dir/keys/<profile_id>.key`.
pub fn default_profile_key_path(state_dir: &Path, profile_id: &Uuid) -> PathBuf {
    keys_directory(state_dir).join(format!("{profile_id}.key"))
}

/// Returns `state_dir/profiles.json`.
pub fn profiles_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PROFILES_FILENAME)
}

/// Validates a human-readable profile display name (`1..=64` printable characters, no bidi/control).
pub fn validate_profile_display_name(raw_name: &str) -> Result<String, VaultError> {
    let trimmed = raw_name.trim();
    let count = trimmed.chars().count();
    if !(1..=64).contains(&count)
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || is_bidi_control(ch))
    {
        return Err(VaultError::Crypto("invalid vault profile display name"));
    }
    Ok(trimmed.to_owned())
}

/// Derives a friendly default profile display name from `data_dir`'s directory basename.
pub fn derive_default_display_name(data_dir: &Path) -> String {
    data_dir
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| validate_profile_display_name(name).ok())
        .unwrap_or_else(|| "Personal Vault".to_owned())
}

impl VaultProfileRegistry {
    /// Loads `state_dir/profiles.json`, returning an empty registry if not yet created.
    pub fn load(state_dir: &Path) -> Result<Self, VaultError> {
        let path = profiles_file_path(state_dir);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(VaultError::Io(error)),
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_PROFILES_BYTES
        {
            return Err(VaultError::Crypto("invalid vault profile registry file"));
        }
        let bytes = Zeroizing::new(fs::read(&path)?);
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let registry: Self = serde_json::from_slice(&bytes)
            .map_err(|_| VaultError::Crypto("corrupted vault profile registry"))?;
        if registry.profiles.len() > MAX_PROFILE_COUNT {
            return Err(VaultError::Crypto("vault profile registry exceeds maximum"));
        }
        Ok(registry)
    }

    /// Atomically writes `state_dir/profiles.json` with `0600` permissions via a temp file + rename.
    pub fn save(&self, state_dir: &Path) -> Result<(), VaultError> {
        if self.profiles.len() > MAX_PROFILE_COUNT {
            return Err(VaultError::Crypto("vault profile registry exceeds maximum"));
        }
        create_private_directory(state_dir)?;
        let destination = profiles_file_path(state_dir);
        if destination
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_symlink() || !metadata.is_file())
        {
            return Err(VaultError::Crypto("invalid vault profile registry target"));
        }
        let mut serialized =
            Zeroizing::new(serde_json::to_vec_pretty(self).map_err(|_| VaultError::Serialization)?);
        serialized.push(b'\n');
        let temporary = state_dir.join(format!(".profiles.{}.tmp", Uuid::new_v4()));
        let outcome = (|| {
            write_new_private_file(&temporary, &serialized)?;
            #[cfg(windows)]
            if destination.exists() {
                fs::remove_file(&destination)?;
            }
            fs::rename(&temporary, &destination)?;
            Ok(())
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        outcome
    }

    /// Inserts or updates a profile entry, deduplicating by `profile_id` or `(data_dir, blind_channel_id)`.
    pub fn upsert(&mut self, entry: VaultProfileEntry) {
        if let Some(existing) = self.profiles.iter_mut().find(|candidate| {
            candidate.profile_id == entry.profile_id
                || (candidate.data_dir == entry.data_dir
                    && candidate.blind_channel_id == entry.blind_channel_id)
        }) {
            *existing = entry;
            return;
        }
        self.profiles.push(entry);
    }

    /// Looks up a profile by exact `profile_id`.
    pub fn get(&self, profile_id: &Uuid) -> Option<&VaultProfileEntry> {
        self.profiles
            .iter()
            .find(|entry| &entry.profile_id == profile_id)
    }

    /// Finds an existing profile matching canonical `data_dir` and `blind_channel_id`.
    pub fn find_by_data_dir_and_channel(
        &self,
        data_dir: &Path,
        blind_channel_id: &str,
    ) -> Option<&VaultProfileEntry> {
        self.profiles
            .iter()
            .find(|entry| entry.data_dir == data_dir && entry.blind_channel_id == blind_channel_id)
    }

    /// Finds a profile by its SQLite cache file path.
    pub fn find_by_cache_path(&self, cache_path: &Path) -> Option<&VaultProfileEntry> {
        let resolved = resolve_path_preserving_leaf(cache_path).ok();
        self.profiles.iter().find(|entry| {
            entry.cache_vault_path == cache_path
                || resolved.as_ref().is_some_and(|target| {
                    resolve_path_preserving_leaf(&entry.cache_vault_path)
                        .ok()
                        .as_ref()
                        == Some(target)
                })
        })
    }

    /// Resolves a CLI/UI selector matching UUID, case-insensitive `display_name`, or `data_dir`.
    pub fn find_by_selector(&self, selector: &str) -> Option<&VaultProfileEntry> {
        let trimmed = selector.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(id) = Uuid::parse_str(trimmed)
            && let Some(entry) = self.get(&id)
        {
            return Some(entry);
        }
        if let Some(entry) = self
            .profiles
            .iter()
            .find(|entry| entry.display_name.eq_ignore_ascii_case(trimmed))
        {
            return Some(entry);
        }
        let candidate_path = Path::new(trimmed);
        let canonical = fs::canonicalize(candidate_path).ok();
        self.profiles.iter().find(|entry| {
            entry.data_dir == candidate_path
                || canonical
                    .as_ref()
                    .is_some_and(|canon| &entry.data_dir == canon)
        })
    }

    /// Returns the most recently opened profile, if any.
    pub fn most_recent(&self) -> Option<&VaultProfileEntry> {
        self.profiles.iter().max_by(|left, right| {
            left.last_opened_unix
                .cmp(&right.last_opened_unix)
                .then_with(|| left.profile_id.cmp(&right.profile_id))
        })
    }

    /// Returns all registered profiles ordered by most-recently-opened first.
    pub fn ordered(&self) -> Vec<VaultProfileEntry> {
        let mut sorted = self.profiles.clone();
        sorted.sort_by(|left, right| {
            right
                .last_opened_unix
                .cmp(&left.last_opened_unix)
                .then_with(|| {
                    left.display_name
                        .to_ascii_lowercase()
                        .cmp(&right.display_name.to_ascii_lowercase())
                })
                .then_with(|| left.profile_id.cmp(&right.profile_id))
        });
        sorted
    }

    /// Updates `last_opened_unix` for `profile_id`.
    pub fn touch_opened(&mut self, profile_id: &Uuid, now_unix: i64) {
        if let Some(entry) = self
            .profiles
            .iter_mut()
            .find(|entry| &entry.profile_id == profile_id)
        {
            entry.last_opened_unix = entry.last_opened_unix.max(now_unix);
        }
    }

    /// Updates `blind_channel_id` after `RotateRecoveryKit` moves the profile to a new channel.
    pub fn update_channel(&mut self, profile_id: &Uuid, blind_channel_id: String) {
        if let Some(entry) = self
            .profiles
            .iter_mut()
            .find(|entry| &entry.profile_id == profile_id)
        {
            entry.blind_channel_id = blind_channel_id;
        }
    }
}

fn resolve_with_existing_ancestor(path: &Path) -> Result<PathBuf, VaultError> {
    if let Ok(canonical) = fs::canonicalize(path) {
        return Ok(canonical);
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut ancestor = absolute.as_path();
    let mut trailing = Vec::new();
    loop {
        if ancestor.exists() {
            if !ancestor.is_dir() {
                return Err(VaultError::Crypto(
                    "protected path ancestor is not a directory",
                ));
            }
            let mut resolved = fs::canonicalize(ancestor)?;
            for component in trailing.iter().rev() {
                resolved.push(component);
            }
            return Ok(resolved);
        }
        if let Some(component) = ancestor.file_name() {
            trailing.push(component.to_os_string());
        }
        ancestor = ancestor.parent().ok_or(VaultError::Crypto(
            "protected path has no existing ancestor",
        ))?;
    }
}

fn path_overlaps_protected_root(candidate: &Path, protected_root: &Path) -> bool {
    candidate == protected_root || candidate.starts_with(protected_root)
}

/// Validates and canonicalizes a Vault Data Folder (`data_dir`), rejecting symlinks, non-directory
/// files, and any raw or canonical overlap with `state_dir` or `runtime_dir`.
pub fn validate_data_dir_isolation(
    raw_data_dir: &Path,
    state_dir: &Path,
    runtime_dir: &Path,
    create_if_missing: bool,
) -> Result<PathBuf, VaultError> {
    if raw_data_dir.as_os_str().is_empty()
        || raw_data_dir
            .as_os_str()
            .to_string_lossy()
            .chars()
            .any(char::is_control)
    {
        return Err(VaultError::Crypto("invalid Vault Data Folder path"));
    }
    let resolved_state = resolve_with_existing_ancestor(state_dir)?;
    let resolved_runtime = resolve_with_existing_ancestor(runtime_dir)?;
    if path_overlaps_protected_root(raw_data_dir, state_dir)
        || path_overlaps_protected_root(raw_data_dir, runtime_dir)
        || path_overlaps_protected_root(raw_data_dir, &resolved_state)
        || path_overlaps_protected_root(raw_data_dir, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "Vault Data Folder cannot be placed inside private daemon state or runtime directories",
        ));
    }
    match fs::symlink_metadata(raw_data_dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(VaultError::Crypto(
                    "Vault Data Folder must be a real directory, not a file or symbolic link",
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create_if_missing => {
            let parent = raw_data_dir
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let parent_meta = fs::symlink_metadata(parent)?;
            if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
                return Err(VaultError::Crypto(
                    "Vault Data Folder parent must be an existing directory",
                ));
            }
            fs::create_dir(raw_data_dir)?;
        }
        Err(error) => return Err(VaultError::Io(error)),
    }
    let canonical = fs::canonicalize(raw_data_dir)?;
    if path_overlaps_protected_root(&canonical, &resolved_state)
        || path_overlaps_protected_root(&canonical, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "Vault Data Folder cannot resolve inside private daemon state or runtime directories",
        ));
    }
    Ok(canonical)
}

/// Resolves a user-selected folder during `ConnectVaultDataFolder`:
/// 1. Checks `<selected_dir>/<blind_channel_id>/` across `SUPPORTED_OBJECT_BYTES`.
/// 2. If absent, checks whether `<selected_dir>` itself is named `<blind_channel_id>` (normalizing
///    `data_dir` one level up to its parent directory).
/// 3. Probes `FUTURE_PROBE_OBJECT_BYTES` so newer channel formats return
///    [`VaultError::UpdateRequired`] instead of an opaque error.
pub fn resolve_connect_data_dir(
    selected_dir: &Path,
    sync_root_key: &[u8; 32],
    state_dir: &Path,
    runtime_dir: &Path,
) -> Result<(PathBuf, u32, String), VaultError> {
    let canonical_selected =
        validate_data_dir_isolation(selected_dir, state_dir, runtime_dir, false)?;
    for &object_bytes in SUPPORTED_OBJECT_BYTES {
        let channel_hex = blind_channel_id_hex(sync_root_key, object_bytes)?;
        let child = canonical_selected.join(&channel_hex);
        if fs::symlink_metadata(&child)
            .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
        {
            return Ok((canonical_selected, object_bytes, channel_hex));
        }
        if canonical_selected
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(&channel_hex))
        {
            let parent = canonical_selected
                .parent()
                .ok_or(VaultError::AuthenticationFailed)?;
            let normalized_parent =
                validate_data_dir_isolation(parent, state_dir, runtime_dir, false)?;
            return Ok((normalized_parent, object_bytes, channel_hex));
        }
    }
    for &future_bytes in FUTURE_PROBE_OBJECT_BYTES {
        let future_hex = blind_channel_id_hex(sync_root_key, future_bytes)?;
        let child = canonical_selected.join(&future_hex);
        let matched_child = fs::symlink_metadata(&child)
            .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink());
        let matched_self = canonical_selected
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(&future_hex));
        if matched_child || matched_self {
            return Err(VaultError::UpdateRequired {
                required_object_bytes: future_bytes,
            });
        }
    }
    Err(VaultError::AuthenticationFailed)
}

/// Rejects any `.key` Device Key or Recovery Kit file path whose raw or canonical path resolves
/// inside `active_data_dir` or any registered `VaultProfileEntry.data_dir`.
pub fn reject_key_path_inside_data_dirs(
    candidate_raw: &Path,
    active_data_dir: Option<&Path>,
    registry: &VaultProfileRegistry,
) -> Result<(), VaultError> {
    let resolved_candidate = resolve_with_existing_ancestor(candidate_raw).ok();
    let mut forbidden_roots: Vec<PathBuf> = Vec::with_capacity(registry.profiles.len() + 1);
    if let Some(active) = active_data_dir {
        forbidden_roots.push(active.to_path_buf());
    }
    for profile in &registry.profiles {
        forbidden_roots.push(profile.data_dir.clone());
    }
    for root in forbidden_roots {
        let resolved_root = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        let raw_overlap = candidate_raw == root
            || candidate_raw.starts_with(&root)
            || candidate_raw == resolved_root
            || candidate_raw.starts_with(&resolved_root);
        let canonical_overlap = resolved_candidate.as_ref().is_some_and(|cand| {
            cand == &root
                || cand.starts_with(&root)
                || cand == &resolved_root
                || cand.starts_with(&resolved_root)
        });
        if raw_overlap || canonical_overlap {
            return Err(VaultError::InvalidKeyfile(
                "local .key Device Key and recovery files cannot be stored inside a Vault Data Folder"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// Returns `true` when `candidate` resolves inside `active_data_dir` or any registered `data_dir`
/// (used by Emergency Distress PIN execution to ensure `<data_dir>` is never touched).
pub fn is_path_inside_any_data_dir(
    candidate: &Path,
    active_data_dir: Option<&Path>,
    registry: &VaultProfileRegistry,
) -> bool {
    reject_key_path_inside_data_dirs(candidate, active_data_dir, registry).is_err()
}
