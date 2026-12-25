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
    path::{Component, Path, PathBuf},
};

use coyote_vault_core::{
    VaultError,
    envelope::is_bidi_control,
    sync::{FUTURE_PROBE_OBJECT_BYTES, SUPPORTED_OBJECT_BYTES, blind_channel_id_hex},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{biometrics::create_private_directory, ipc::write_new_private_file};

/// Subdirectory inside `state_dir` storing private `0600` SQLite `.vault` caches.
pub const VAULTS_DIRECTORY: &str = "vaults";
/// Subdirectory inside `state_dir` storing default `0600` `<profile_id>.key` Device Keys when
/// OS Keychain storage is opted out (`--no-keychain`).
pub const KEYS_DIRECTORY: &str = "keys";
/// Registry filename inside `state_dir` mapping local profiles to their `data_dir` and cache.
pub const PROFILES_FILENAME: &str = "profiles.json";
const MAX_PROFILES_BYTES: u64 = 256 * 1024;
const MAX_PROFILE_COUNT: usize = 256;

const fn is_false(value: &bool) -> bool {
    !*value
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_password_due_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub force_master_password_unlock: bool,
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
            crate::atomic_fs::replace_file(&temporary, &destination)?;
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
                || (paths_equal(&candidate.data_dir, &entry.data_dir)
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
        self.profiles.iter().find(|entry| {
            paths_equal(&entry.data_dir, data_dir) && entry.blind_channel_id == blind_channel_id
        })
    }

    /// Finds a profile by its SQLite cache file path.
    pub fn find_by_cache_path(&self, cache_path: &Path) -> Option<&VaultProfileEntry> {
        self.profiles
            .iter()
            .find(|entry| paths_equal(&entry.cache_vault_path, cache_path))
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
        self.profiles
            .iter()
            .find(|entry| paths_equal(&entry.data_dir, candidate_path))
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

    /// Updates pre-auth Master Password requirement metadata for `profile_id`.
    pub fn set_master_password_schedule(
        &mut self,
        profile_id: &Uuid,
        due_at_unix: Option<i64>,
        force_unlock: bool,
    ) {
        if let Some(entry) = self
            .profiles
            .iter_mut()
            .find(|entry| &entry.profile_id == profile_id)
        {
            if let Some(due) = due_at_unix {
                entry.master_password_due_at_unix = Some(due);
            }
            entry.force_master_password_unlock = force_unlock;
        }
    }
}

const MAX_SYMLINK_HOPS: u32 = 40;

/// Resolves a path through its existing ancestors, preserving lexical parent components in a
/// missing tail and following dangling symlinks with a bounded hop count.
pub fn resolve_with_existing_ancestor(path: &Path) -> Result<PathBuf, VaultError> {
    if path.as_os_str().is_empty()
        || path
            .as_os_str()
            .to_string_lossy()
            .chars()
            .any(|character| character.is_control() || is_bidi_control(character))
    {
        return Err(VaultError::Crypto("invalid target path"));
    }
    if let Ok(canonical) = fs::canonicalize(path) {
        return Ok(canonical);
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut pending = absolute;
    let mut symlink_hops = 0u32;

    'resolution: loop {
        let mut resolved = PathBuf::new();
        let mut components = pending.components();
        while let Some(component) = components.next() {
            match component {
                Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                    resolved.push(component.as_os_str());
                }
                Component::CurDir => continue,
                Component::ParentDir => {
                    if resolved.has_root() {
                        let _ = resolved.pop();
                    } else if !resolved.pop() {
                        return Err(VaultError::Crypto("path escapes its resolution root"));
                    }
                    continue;
                }
            }
            if matches!(component, Component::Prefix(_)) {
                continue;
            }

            let metadata = match fs::symlink_metadata(&resolved) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(VaultError::Io(error)),
            };
            if metadata.file_type().is_symlink() {
                symlink_hops = symlink_hops
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("too many symbolic link hops"))?;
                if symlink_hops > MAX_SYMLINK_HOPS {
                    return Err(VaultError::Crypto("too many symbolic link hops"));
                }
                let target = fs::read_link(&resolved)?;
                let link_parent = resolved
                    .parent()
                    .ok_or(VaultError::Crypto("symbolic link has no resolution parent"))?;
                let mut next = if target.is_absolute() {
                    target
                } else {
                    link_parent.join(target)
                };
                next.push(components.as_path());
                pending = next;
                continue 'resolution;
            }
            if !metadata.is_dir() && !components.as_path().as_os_str().is_empty() {
                return Err(VaultError::Crypto(
                    "protected path ancestor is not a directory",
                ));
            }
            resolved = fs::canonicalize(&resolved)?;
        }
        if components.as_path().as_os_str().is_empty() {
            if !resolved.is_absolute() {
                return Err(VaultError::Crypto(
                    "path did not resolve to an absolute path",
                ));
            }
            return Ok(resolved);
        }
    }
}

fn folded_prefix(prefix: std::path::Prefix<'_>, case_insensitive: bool) -> String {
    let text = match prefix {
        std::path::Prefix::Disk(drive) | std::path::Prefix::VerbatimDisk(drive) => {
            format!("windows-drive:{}", drive.to_ascii_lowercase())
        }
        std::path::Prefix::UNC(server, share) | std::path::Prefix::VerbatimUNC(server, share) => {
            format!(
                "windows-unc:{}/{}",
                server.to_string_lossy(),
                share.to_string_lossy()
            )
        }
        _ => format!("{prefix:?}"),
    };
    if case_insensitive {
        text.to_lowercase()
    } else {
        text
    }
}

fn folded_component(component: Component<'_>, case_insensitive: bool) -> String {
    let text = match component {
        Component::Prefix(prefix) => folded_prefix(prefix.kind(), case_insensitive),
        Component::RootDir => "/".to_owned(),
        Component::CurDir => ".".to_owned(),
        Component::ParentDir => "..".to_owned(),
        Component::Normal(value) => value.to_string_lossy().into_owned(),
    };
    if case_insensitive {
        text.to_lowercase()
    } else {
        text
    }
}

/// Compares path components with optional case folding, normalizing Windows disk/UNC prefix forms.
pub fn path_starts_with_mode(candidate: &Path, root: &Path, case_insensitive: bool) -> bool {
    if candidate.as_os_str().is_empty() || root.as_os_str().is_empty() {
        return false;
    }
    let mut candidate_components = candidate.components();
    root.components().all(|root_component| {
        candidate_components.next().is_some_and(|component| {
            folded_component(component, case_insensitive)
                == folded_component(root_component, case_insensitive)
        })
    })
}

pub fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    path_starts_with_mode(
        candidate,
        root,
        cfg!(any(target_os = "macos", target_os = "windows")),
    )
}

pub fn paths_equal(left: &Path, right: &Path) -> bool {
    if path_starts_with(left, right) && path_starts_with(right, left) {
        return true;
    }
    match (
        resolve_with_existing_ancestor(left),
        resolve_with_existing_ancestor(right),
    ) {
        (Ok(left), Ok(right)) => path_starts_with(&left, &right) && path_starts_with(&right, &left),
        _ => false,
    }
}

/// Checks raw and ancestor-resolved candidate paths against both representations of `root`.
/// Resolution errors fail closed so an uninspectable path is never treated as safely outside it.
pub fn path_overlaps_root(candidate: &Path, root: &Path) -> bool {
    if candidate.as_os_str().is_empty() || root.as_os_str().is_empty() {
        return true;
    }
    if path_starts_with(candidate, root) {
        return true;
    }
    let raw_candidate = candidate;
    let raw_root = root;
    match (
        resolve_with_existing_ancestor(raw_candidate),
        resolve_with_existing_ancestor(raw_root),
    ) {
        (Ok(candidate), Ok(root)) => {
            path_starts_with(&candidate, &root)
                || path_starts_with(raw_candidate, &root)
                || path_starts_with(&candidate, raw_root)
        }
        _ => true,
    }
}

pub fn paths_overlap_either_direction(left: &Path, right: &Path) -> bool {
    path_overlaps_root(left, right) || path_overlaps_root(right, left)
}

/// Validates and canonicalizes a Vault Data Folder (`data_dir`), rejecting symlinks, non-directory
/// files, and any raw or canonical overlap with `state_dir` or `runtime_dir`.
pub fn validate_data_dir_isolation(
    raw_data_dir: &Path,
    state_dir: &Path,
    runtime_dir: &Path,
    create_if_missing: bool,
) -> Result<PathBuf, VaultError> {
    let resolved_data_dir = resolve_with_existing_ancestor(raw_data_dir)?;
    for protected_root in [state_dir, runtime_dir] {
        if paths_overlap_either_direction(raw_data_dir, protected_root)
            || paths_overlap_either_direction(&resolved_data_dir, protected_root)
        {
            return Err(VaultError::Crypto(
                "Vault Data Folder and private daemon state must not overlap in either direction",
            ));
        }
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
            let parent = resolved_data_dir.parent().ok_or(VaultError::Crypto(
                "Vault Data Folder has no parent directory",
            ))?;
            let parent_meta = fs::symlink_metadata(parent)?;
            if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
                return Err(VaultError::Crypto(
                    "Vault Data Folder parent must be an existing directory",
                ));
            }
            fs::create_dir(&resolved_data_dir)?;
        }
        Err(error) => return Err(VaultError::Io(error)),
    }
    let canonical = fs::canonicalize(&resolved_data_dir)?;
    for protected_root in [state_dir, runtime_dir] {
        if paths_overlap_either_direction(&canonical, protected_root) {
            return Err(VaultError::Crypto(
                "Vault Data Folder and private daemon state must not overlap in either direction",
            ));
        }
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
    let mut forbidden_roots: Vec<PathBuf> = Vec::with_capacity(registry.profiles.len() + 1);
    if let Some(active) = active_data_dir {
        forbidden_roots.push(active.to_path_buf());
    }
    for profile in &registry.profiles {
        forbidden_roots.push(profile.data_dir.clone());
    }
    for root in forbidden_roots {
        if path_overlaps_root(candidate_raw, &root) {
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

#[cfg(test)]
mod tests {
    use std::{ffi::OsStr, path::Prefix};

    use super::{
        folded_prefix, path_overlaps_root, path_starts_with_mode, paths_equal,
        resolve_with_existing_ancestor, validate_data_dir_isolation,
    };

    #[test]
    fn path_comparison_supports_portable_case_folding_and_windows_prefixes() {
        let candidate = std::path::Path::new("/tmp/VaultData/Desktop-Prefs.json");
        let root = std::path::Path::new("/tmp/vaultdata");
        assert!(path_starts_with_mode(candidate, root, true));
        assert!(!path_starts_with_mode(root, candidate, true));
        assert!(!path_starts_with_mode(candidate, root, false));
        let equal_candidate = std::path::Path::new("/tmp/vaultdata/desktop-prefs.json");
        assert_eq!(
            paths_equal(candidate, equal_candidate),
            cfg!(any(target_os = "macos", target_os = "windows"))
        );

        let disk = folded_prefix(Prefix::Disk(b'C'), true);
        let verbatim_disk = folded_prefix(Prefix::VerbatimDisk(b'c'), true);
        assert_eq!(disk, verbatim_disk);
        let unc = folded_prefix(Prefix::UNC(OsStr::new("Server"), OsStr::new("Share")), true);
        let verbatim_unc = folded_prefix(
            Prefix::VerbatimUNC(OsStr::new("server"), OsStr::new("share")),
            true,
        );
        assert_eq!(unc, verbatim_unc);

        #[cfg(windows)]
        {
            assert!(path_starts_with_mode(
                std::path::Path::new(r"C:\VaultData\file.key"),
                std::path::Path::new(r"\\?\c:\vaultdata"),
                true
            ));
            assert!(path_starts_with_mode(
                std::path::Path::new(r"\\server\share\VaultData\file.key"),
                std::path::Path::new(r"\\?\UNC\SERVER\SHARE\vaultdata"),
                true
            ));
        }
    }

    #[test]
    fn resolver_preserves_missing_parent_components_and_follows_dangling_symlinks() {
        let directory = tempfile::TempDir::new().unwrap();
        let safe = directory.path().join("safe");
        std::fs::create_dir(&safe).unwrap();
        let candidate = safe
            .join("nonexistent")
            .join("..")
            .join("VaultData")
            .join("leaked.key");
        let expected = std::fs::canonicalize(&safe)
            .unwrap()
            .join("VaultData")
            .join("leaked.key");
        assert_eq!(
            resolve_with_existing_ancestor(&candidate).unwrap(),
            expected
        );
        assert!(paths_equal(&candidate, &expected));

        #[cfg(unix)]
        {
            let link = safe.join("dangling");
            std::os::unix::fs::symlink("future/device.key", &link).unwrap();
            assert_eq!(
                resolve_with_existing_ancestor(&link).unwrap(),
                std::fs::canonicalize(&safe)
                    .unwrap()
                    .join("future")
                    .join("device.key")
            );
        }
        assert!(resolve_with_existing_ancestor(std::path::Path::new("")).is_err());
        assert!(resolve_with_existing_ancestor(std::path::Path::new("bad\u{202e}path")).is_err());
    }

    #[test]
    fn resolver_handles_canonical_prefixes_and_missing_descendants() {
        let directory = tempfile::TempDir::new().unwrap();
        let separate = directory.path().join("separate");
        std::fs::create_dir(&separate).unwrap();
        let canonical_root = std::fs::canonicalize(directory.path()).unwrap();
        let canonical_separate = std::fs::canonicalize(&separate).unwrap();
        let candidate = canonical_separate.join("missing/../public.json");
        let expected = canonical_separate.join("public.json");
        assert_eq!(
            resolve_with_existing_ancestor(&candidate).unwrap(),
            expected
        );
        assert!(!path_overlaps_root(
            &candidate,
            &canonical_root.join("state")
        ));
        assert!(!path_overlaps_root(
            &expected,
            &canonical_root.join("runtime")
        ));
        assert!(path_overlaps_root(
            &canonical_root.join("state/missing/input.bin"),
            &canonical_root.join("state")
        ));
    }

    #[test]
    fn data_folder_isolation_is_bidirectional_and_creates_nothing_on_rejection() {
        let directory = tempfile::TempDir::new().unwrap();
        let runtime = directory.path().join("runtime");
        let data_dir = directory.path().join("data");
        std::fs::create_dir(&data_dir).unwrap();
        let nested_state = data_dir.join("state");
        assert!(validate_data_dir_isolation(&data_dir, &nested_state, &runtime, true).is_err());
        assert!(!nested_state.exists());

        let state = directory.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let nested_data = state.join("new-data");
        assert!(validate_data_dir_isolation(&nested_data, &state, &runtime, true).is_err());
        assert!(!nested_data.exists());

        assert!(validate_data_dir_isolation(directory.path(), &state, &runtime, false).is_err());

        let safe = directory.path().join("safe");
        std::fs::create_dir(&safe).unwrap();
        let normalized = safe.join("nonexistent/../normalized-data");
        let resolved = validate_data_dir_isolation(&normalized, &state, &runtime, true).unwrap();
        assert_eq!(
            resolved,
            std::fs::canonicalize(&safe)
                .unwrap()
                .join("normalized-data")
        );
        assert!(resolved.is_dir());
        assert!(!safe.join("nonexistent").exists());
    }
}
