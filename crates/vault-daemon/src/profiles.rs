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
/// Maximum serialized byte size accepted when loading `state_dir/profiles.json` (`256 KiB`).
const MAX_PROFILES_BYTES: u64 = 256 * 1024;
/// Maximum number of vault profiles permitted in a single local `VaultProfileRegistry`.
const MAX_PROFILE_COUNT: usize = 256;

/// Serde `skip_serializing_if` predicate omitting `false` boolean fields from `profiles.json`.
///
/// # Arguments
/// * `value` - Boolean field reference inspected during JSON serialization.
///
/// # Returns
/// * `true` when `*value` is `false` (indicating the field should be omitted); `false` otherwise.
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Persistent metadata for a locally registered Coyote vault profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultProfileEntry {
    /// Stable local UUID identifying this profile across IPC, keychain, and cache filenames.
    pub profile_id: Uuid,
    /// Validated human-readable label displayed in the CLI and desktop vault switcher.
    pub display_name: String,
    /// Canonical path to the user-selected Vault Data Folder hosting the `<blind_channel_id>/` pool.
    pub data_dir: PathBuf,
    /// Active 64-character lowercase hex blind sync channel directory name inside `data_dir`.
    pub blind_channel_id: String,
    /// Private local SQLite `.vault` cache path stored under `state_dir/vaults/`.
    pub cache_vault_path: PathBuf,
    /// Unix timestamp (seconds) recording when this profile was most recently opened or unlocked.
    pub last_opened_unix: i64,
    /// Pre-auth mirror of the next Unix timestamp when periodic Master Password re-entry is due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_password_due_at_unix: Option<i64>,
    /// Pre-auth flag disabling biometric cold unlock until a human Master Password unlock succeeds.
    #[serde(default, skip_serializing_if = "is_false")]
    pub force_master_password_unlock: bool,
}

/// Atomic `0600` local profile registry persisted at `state_dir/profiles.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultProfileRegistry {
    /// Registered local vault profiles tracked on this machine.
    pub profiles: Vec<VaultProfileEntry>,
}

/// Computes the private `state_dir/vaults` directory path holding local SQLite `.vault` caches.
///
/// # Arguments
/// * `state_dir` - Root private daemon state directory.
///
/// # Returns
/// * [`PathBuf`] pointing to `<state_dir>/vaults`.
pub fn vaults_directory(state_dir: &Path) -> PathBuf {
    state_dir.join(VAULTS_DIRECTORY)
}

/// Computes the private `state_dir/keys` directory path holding fallback `0600` `.key` Device Keys.
///
/// # Arguments
/// * `state_dir` - Root private daemon state directory.
///
/// # Returns
/// * [`PathBuf`] pointing to `<state_dir>/keys`.
pub fn keys_directory(state_dir: &Path) -> PathBuf {
    state_dir.join(KEYS_DIRECTORY)
}

/// Computes the default private SQLite cache path `state_dir/vaults/<profile_id>.vault`.
///
/// # Arguments
/// * `state_dir` - Root private daemon state directory.
/// * `profile_id` - Local profile UUID naming the `.vault` cache file.
///
/// # Returns
/// * [`PathBuf`] pointing to `<state_dir>/vaults/<profile_id>.vault`.
pub fn default_profile_cache_path(state_dir: &Path, profile_id: &Uuid) -> PathBuf {
    vaults_directory(state_dir).join(format!("{profile_id}.vault"))
}

/// Computes the default `0600` disk Device Key path `state_dir/keys/<profile_id>.key`.
///
/// # Arguments
/// * `state_dir` - Root private daemon state directory.
/// * `profile_id` - Local profile UUID naming the `.key` file.
///
/// # Returns
/// * [`PathBuf`] pointing to `<state_dir>/keys/<profile_id>.key`.
pub fn default_profile_key_path(state_dir: &Path, profile_id: &Uuid) -> PathBuf {
    keys_directory(state_dir).join(format!("{profile_id}.key"))
}

/// Computes the `state_dir/profiles.json` registry file path.
///
/// # Arguments
/// * `state_dir` - Root private daemon state directory.
///
/// # Returns
/// * [`PathBuf`] pointing to `<state_dir>/profiles.json`.
pub fn profiles_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PROFILES_FILENAME)
}

/// Validates and trims a human-readable profile display name (`1..=64` printable chars, no control or bidi chars).
///
/// # Arguments
/// * `raw_name` - Untrusted display name supplied by a CLI or desktop IPC caller.
///
/// # Returns
/// * `Ok(String)` containing the trimmed display name, or `Err(VaultError::Crypto)` if empty, over 64 chars, or containing control/bidi characters.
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

/// Derives a validated default profile display name from `data_dir`'s final directory basename,
/// falling back to `"Personal Vault"` when the basename is absent or invalid.
///
/// # Arguments
/// * `data_dir` - Vault Data Folder path whose final segment is inspected.
///
/// # Returns
/// * Validated human-readable profile display name `String`.
pub fn derive_default_display_name(data_dir: &Path) -> String {
    data_dir
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| validate_profile_display_name(name).ok())
        .unwrap_or_else(|| "Personal Vault".to_owned())
}

impl VaultProfileRegistry {
    /// Loads and validates `state_dir/profiles.json`, returning an empty registry if not yet created.
    ///
    /// Rejects symlinks, non-regular files, files larger than `256 KiB`, malformed JSON, or
    /// registries exceeding `256` profiles.
    ///
    /// # Arguments
    /// * `state_dir` - Root private daemon state directory containing `profiles.json`.
    ///
    /// # Returns
    /// * `Ok(VaultProfileRegistry)` parsed from disk (or empty default if absent), or `Err(VaultError)` on I/O or validation failure.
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

    /// Atomically persists `state_dir/profiles.json` with `0600` permissions via a private temp file and rename.
    ///
    /// # Arguments
    /// * `state_dir` - Root private daemon state directory where `profiles.json` resides.
    ///
    /// # Returns
    /// * `Ok(())` once the replacement file is synced and atomically renamed, or `Err(VaultError)` if capacity, symlink, serialization, or I/O checks fail.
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

    /// Inserts or updates a profile entry in memory, deduplicating by `profile_id` or `(data_dir, blind_channel_id)`.
    ///
    /// # Arguments
    /// * `entry` - [`VaultProfileEntry`] to insert or overwrite in place.
    ///
    /// # Returns
    /// * `()` after mutating `self.profiles`.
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

    /// Removes a registered profile by `profile_id` when rolling back an aborted profile creation.
    ///
    /// # Arguments
    /// * `profile_id` - Target profile UUID to remove from `self.profiles`.
    ///
    /// # Returns
    /// * `true` if at least one matching entry was removed; `false` otherwise.
    pub fn remove(&mut self, profile_id: &Uuid) -> bool {
        let before = self.profiles.len();
        self.profiles
            .retain(|entry| &entry.profile_id != profile_id);
        self.profiles.len() != before
    }

    /// Looks up a registered profile by exact `profile_id`.
    ///
    /// # Arguments
    /// * `profile_id` - Target profile UUID to locate.
    ///
    /// # Returns
    /// * `Some(&VaultProfileEntry)` when registered, or `None` if no matching profile exists.
    pub fn get(&self, profile_id: &Uuid) -> Option<&VaultProfileEntry> {
        self.profiles
            .iter()
            .find(|entry| &entry.profile_id == profile_id)
    }

    /// Finds an existing profile matching canonical `data_dir` and exact `blind_channel_id`.
    ///
    /// # Arguments
    /// * `data_dir` - Vault Data Folder path compared using platform-aware [`paths_equal`].
    /// * `blind_channel_id` - 64-character lowercase hex blind channel identifier.
    ///
    /// # Returns
    /// * `Some(&VaultProfileEntry)` when a matching `(data_dir, blind_channel_id)` entry exists, or `None`.
    pub fn find_by_data_dir_and_channel(
        &self,
        data_dir: &Path,
        blind_channel_id: &str,
    ) -> Option<&VaultProfileEntry> {
        self.profiles.iter().find(|entry| {
            paths_equal(&entry.data_dir, data_dir) && entry.blind_channel_id == blind_channel_id
        })
    }

    /// Finds a registered profile by its private SQLite `.vault` cache file path.
    ///
    /// # Arguments
    /// * `cache_path` - Candidate `.vault` cache path compared via [`paths_equal`].
    ///
    /// # Returns
    /// * `Some(&VaultProfileEntry)` if owned by a registered profile, or `None`.
    pub fn find_by_cache_path(&self, cache_path: &Path) -> Option<&VaultProfileEntry> {
        self.profiles
            .iter()
            .find(|entry| paths_equal(&entry.cache_vault_path, cache_path))
    }

    /// Resolves a CLI or desktop selector matching a profile UUID, case-insensitive `display_name`, or `data_dir` path.
    ///
    /// # Arguments
    /// * `selector` - User-supplied profile UUID, display name, or filesystem path string.
    ///
    /// # Returns
    /// * `Some(&VaultProfileEntry)` for the first matching profile, or `None` if blank or unmatched.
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

    /// Returns the most recently opened profile in the registry, breaking ties by `profile_id`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Some(&VaultProfileEntry)` with the highest `last_opened_unix`, or `None` when empty.
    pub fn most_recent(&self) -> Option<&VaultProfileEntry> {
        self.profiles.iter().max_by(|left, right| {
            left.last_opened_unix
                .cmp(&right.last_opened_unix)
                .then_with(|| left.profile_id.cmp(&right.profile_id))
        })
    }

    /// Clones and sorts all registered profiles by `last_opened_unix` descending, then case-insensitive name and UUID.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Vec<VaultProfileEntry>` ordered most-recently-opened first.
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

    /// Monotonically advances `last_opened_unix` for `profile_id` to at least `now_unix`.
    ///
    /// # Arguments
    /// * `profile_id` - UUID of the profile being opened or unlocked.
    /// * `now_unix` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    /// * `()` after updating the matching entry in place if present.
    pub fn touch_opened(&mut self, profile_id: &Uuid, now_unix: i64) {
        if let Some(entry) = self
            .profiles
            .iter_mut()
            .find(|entry| &entry.profile_id == profile_id)
        {
            entry.last_opened_unix = entry.last_opened_unix.max(now_unix);
        }
    }

    /// Updates `blind_channel_id` after `RotateRecoveryKit` transitions the profile to a new blind channel.
    ///
    /// # Arguments
    /// * `profile_id` - UUID of the profile whose recovery kit and blind channel rotated.
    /// * `blind_channel_id` - New 64-character lowercase hex blind channel directory name.
    ///
    /// # Returns
    /// * `()` after updating the matching entry in place if present.
    pub fn update_channel(&mut self, profile_id: &Uuid, blind_channel_id: String) {
        if let Some(entry) = self
            .profiles
            .iter_mut()
            .find(|entry| &entry.profile_id == profile_id)
        {
            entry.blind_channel_id = blind_channel_id;
        }
    }

    /// Updates pre-auth Master Password cadence and forced-password metadata for `profile_id`.
    ///
    /// # Arguments
    /// * `profile_id` - UUID of the profile being updated.
    /// * `due_at_unix` - Optional next Unix timestamp when Master Password verification becomes mandatory.
    /// * `force_unlock` - Whether biometric cold-unlock must remain blocked until Master Password entry succeeds.
    ///
    /// # Returns
    /// * `()` after updating the matching entry in place if present.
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

/// Maximum symbolic-link hops traversed by [`resolve_with_existing_ancestor`] before failing closed.
const MAX_SYMLINK_HOPS: u32 = 40;

/// Resolves a path through its existing ancestors, preserving lexical parent components in a
/// missing tail and following dangling symlinks with a bounded hop count.
///
/// # Arguments
/// * `path` - Candidate filesystem path (existing or not-yet-created) to canonicalize safely.
///
/// # Returns
/// * `Ok(PathBuf)` containing the normalized absolute path, or `Err(VaultError)` if `path` is empty, contains control/bidi chars, traverses a non-directory ancestor, escapes root, or exceeds `40` symbolic-link hops.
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

/// Normalizes a `std::path::Prefix` (including Windows verbatim vs standard disk/UNC forms) into
/// a canonical string key for component-wise containment checks.
///
/// # Arguments
/// * `prefix` - Parsed path prefix component.
/// * `case_insensitive` - Whether to lowercase the normalized prefix representation.
///
/// # Returns
/// * Canonicalized `String` representation of `prefix`.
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

/// Converts a single path [`Component`] into a normalized string key with optional case folding.
///
/// # Arguments
/// * `component` - Path component to normalize.
/// * `case_insensitive` - Whether to fold Unicode case on component names (enabled on macOS/Windows).
///
/// # Returns
/// * Normalized `String` for component-wise equality checks.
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
///
/// # Arguments
/// * `candidate` - Path being tested for containment under `root`.
/// * `root` - Ancestor prefix path to match component-by-component.
/// * `case_insensitive` - Whether component comparisons ignore case.
///
/// # Returns
/// * `true` if `candidate` begins with every component of `root` (and neither path is empty); `false` otherwise.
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

/// Checks whether `candidate` starts with `root` using host-OS case sensitivity rules
/// (case-insensitive on macOS and Windows, case-sensitive elsewhere).
///
/// # Arguments
/// * `candidate` - Path being tested for containment under `root`.
/// * `root` - Ancestor prefix path.
///
/// # Returns
/// * `true` when `candidate` is equal to or nested inside `root` under host-OS rules; `false` otherwise.
pub fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    path_starts_with_mode(
        candidate,
        root,
        cfg!(any(target_os = "macos", target_os = "windows")),
    )
}

/// Determines whether `left` and `right` designate the same path either lexically or after
/// ancestor-aware canonical resolution.
///
/// # Arguments
/// * `left` - First path to compare.
/// * `right` - Second path to compare.
///
/// # Returns
/// * `true` when both paths resolve to the same normalized location; `false` otherwise.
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
/// Resolution errors fail closed (`true`) so an uninspectable path is never treated as safely outside `root`.
///
/// # Arguments
/// * `candidate` - Untrusted path being checked for containment inside `root`.
/// * `root` - Protected directory or file root.
///
/// # Returns
/// * `true` if `candidate` resolves inside `root` or cannot be safely resolved; `false` when provably disjoint.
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

/// Checks bidirectional containment between `left` and `right`, failing closed if either path
/// nests inside the other or fails ancestor resolution.
///
/// # Arguments
/// * `left` - First directory or file path.
/// * `right` - Second directory or file path.
///
/// # Returns
/// * `true` if `left` overlaps `right` in either direction (or fails resolution); `false` when strictly disjoint.
pub fn paths_overlap_either_direction(left: &Path, right: &Path) -> bool {
    path_overlaps_root(left, right) || path_overlaps_root(right, left)
}

/// Validates and canonicalizes a Vault Data Folder (`data_dir`), rejecting symlinks, non-directory
/// files, and any raw or canonical overlap with `state_dir` or `runtime_dir`.
///
/// # Arguments
/// * `raw_data_dir` - User-supplied Vault Data Folder path.
/// * `state_dir` - Private daemon state directory that must remain strictly disjoint.
/// * `runtime_dir` - Private daemon runtime/socket directory that must remain strictly disjoint.
/// * `create_if_missing` - Whether to create the leaf directory if it does not yet exist under a valid parent directory.
///
/// # Returns
/// * `Ok(PathBuf)` with the canonicalized `data_dir`, or `Err(VaultError)` if isolation or directory checks fail.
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
///
/// # Arguments
/// * `selected_dir` - Folder chosen by the user (either `<data_dir>` or `<data_dir>/<blind_channel_id>`).
/// * `sync_root_key` - 32-byte sync root key derived from the scanned `CYQ1` recovery seed.
/// * `state_dir` - Private daemon state directory enforced as disjoint.
/// * `runtime_dir` - Private daemon runtime directory enforced as disjoint.
///
/// # Returns
/// * `Ok((canonical_data_dir, object_bytes, blind_channel_id_hex))` on match, `Err(VaultError::UpdateRequired)` for a recognized future object size, or `Err(VaultError::AuthenticationFailed)` when no matching channel exists.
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
///
/// # Arguments
/// * `candidate_raw` - Proposed `.key` or Recovery Kit file path to validate.
/// * `active_data_dir` - Optional `data_dir` currently being created, connected, or unlocked.
/// * `registry` - Local [`VaultProfileRegistry`] whose registered `data_dir` roots are also forbidden.
///
/// # Returns
/// * `Ok(())` when `candidate_raw` is strictly outside every Vault Data Folder, or `Err(VaultError::InvalidKeyfile)` on overlap.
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
///
/// # Arguments
/// * `candidate` - Local path being considered for cleanup or inspection.
/// * `active_data_dir` - Optional active session `data_dir`.
/// * `registry` - Local [`VaultProfileRegistry`] containing all registered `data_dir` paths.
///
/// # Returns
/// * `true` if `candidate` overlaps any Vault Data Folder (or fails resolution); `false` when safely outside all of them.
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
