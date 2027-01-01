// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! In-memory `O(1)` `VaultRuntimeIndex` representation, packed Base64 codecs,
//! symmetric structural invariant validation, and verified manifest/block cache structs.
//!
//! Persisted inside `DEK`-encrypted `SlotsManifest` with zero plaintext SQLite metadata columns.

use super::*;

/// Hydrated in-memory structural index mirrored inside `DEK`-encrypted `SlotsManifest.runtime_index`
/// for `O(1)` counts, point lookups, chaff selection, trash purging, and HLC floor enforcement.
#[derive(Clone, Default)]
pub(super) struct InMemoryRuntimeIndex {
    pub(super) non_chaff_rows: u32,
    pub(super) total_real_items: u32,
    pub(super) active_real_items: u32,
    pub(super) max_personal_hlc: HlcTimestamp,
    pub(super) folder_hlc_floors: std::collections::BTreeMap<Uuid, HlcTimestamp>,
    pub(super) chaff_entries: Vec<(Uuid, u64)>,
    pub(super) shared_folder_ids: std::collections::BTreeSet<Uuid>,
    pub(super) personal_folder_ids: std::collections::BTreeSet<Uuid>,
    pub(super) file_parents: std::collections::BTreeMap<Uuid, Option<Uuid>>,
    pub(super) files_by_parent: std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) shared_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) personal_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) unresolved_personal_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) trashed_record_ids: std::collections::BTreeSet<Uuid>,
    pub(super) guardian_pass_ids: std::collections::BTreeSet<Uuid>,
}

impl Zeroize for InMemoryRuntimeIndex {
    /// Scrubs all structural counters, HLC timestamps, chaff revisions, and folder/file/trash maps in RAM.
    ///
    /// # Arguments
    /// * `self` - Mutable runtime index whose counters, clocks, and collections will be cleared.
    ///
    /// # Returns
    /// `()` after zeroizing scalar counters/HLCs and clearing all in-memory index collections.
    fn zeroize(&mut self) {
        self.non_chaff_rows.zeroize();
        self.total_real_items.zeroize();
        self.active_real_items.zeroize();
        self.max_personal_hlc.zeroize();
        for (_, mut floor) in std::mem::take(&mut self.folder_hlc_floors) {
            floor.zeroize();
        }
        for (_, rev) in &mut self.chaff_entries {
            rev.zeroize();
        }
        self.chaff_entries.clear();
        self.shared_folder_ids.clear();
        self.personal_folder_ids.clear();
        self.file_parents.clear();
        self.files_by_parent.clear();
        self.shared_folder_members.clear();
        self.personal_folder_members.clear();
        self.unresolved_personal_folder_members.clear();
        self.trashed_record_ids.clear();
        self.guardian_pass_ids.clear();
    }
}

impl ZeroizeOnDrop for InMemoryRuntimeIndex {}

impl Drop for InMemoryRuntimeIndex {
    /// Automatically scrubs the in-memory runtime index via [`Zeroize::zeroize`] when dropped.
    ///
    /// # Arguments
    /// * `self` - Runtime index instance leaving scope.
    ///
    /// # Returns
    /// `()` after zeroizing all tracked vault structural metadata in memory.
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Packs a sorted `BTreeSet<Uuid>` into unpadded standard Base64 of raw 16-byte big-endian UUIDs
/// using a transient `Zeroizing<Vec<u8>>` staging buffer.
///
/// # Arguments
/// * `ids` - Sorted set of UUIDs to serialize for `VaultRuntimeIndex` persistence.
///
/// # Returns
/// Unpadded standard Base64 string encoding `ids.len() * 16` raw UUID bytes.
pub(super) fn encode_uuid_set_base64(ids: &std::collections::BTreeSet<Uuid>) -> String {
    let mut raw = Zeroizing::new(Vec::with_capacity(ids.len().saturating_mul(16)));
    for id in ids {
        raw.extend_from_slice(id.as_bytes());
    }
    STANDARD_NO_PAD.encode(raw.as_slice())
}

/// Decodes and validates an unpadded Base64-encoded set of unique 16-byte UUIDs from
/// `VaultRuntimeIndex`, rejecting duplicates, trailing bytes, or the reserved singleton
/// `INTEGRATION_SETTINGS_RECORD_ID`.
///
/// # Arguments
/// * `encoded` - Unpadded Base64 string produced by `encode_uuid_set_base64`.
/// * `max_entries` - Maximum number of 16-byte UUID entries allowed before pre-allocation rejection.
///
/// # Returns
/// Validated `BTreeSet<Uuid>`, or `Err(VaultError::AuthenticationFailed)` if malformed or out of bounds.
pub(super) fn decode_uuid_set_base64(
    encoded: &str,
    max_entries: usize,
) -> Result<std::collections::BTreeSet<Uuid>, VaultError> {
    if encoded.is_empty() {
        return Ok(std::collections::BTreeSet::new());
    }
    let max_bytes = max_entries
        .checked_mul(16)
        .ok_or(VaultError::AuthenticationFailed)?;
    let decoded = crate::pqc::decode_base64_bounded(encoded, max_bytes)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let (chunks, remainder) = decoded.as_chunks::<16>();
    if !remainder.is_empty() || chunks.len() > max_entries {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut out = std::collections::BTreeSet::new();
    for chunk in chunks {
        let id = Uuid::from_bytes(*chunk);
        if is_reserved_system_record_id(&id) || !out.insert(id) {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    Ok(out)
}

/// Packs `personal_folder_members` into a single unpadded standard Base64 string encoding
/// contiguous binary frames `[folder_id: 16B][member_count: u32_le][member_id: 16B * member_count]...`
/// sorted strictly ascending by `folder_id` and `member_id`.
///
/// # Arguments
/// * `folder_members` - Map of personal folder UUIDs to their sorted member item UUID sets.
///
/// # Returns
/// Unpadded standard Base64 string (or empty `String` when no non-empty folder sets exist), or
/// `Err(VaultError::Crypto)` if any member count exceeds `u32::MAX`.
pub(super) fn encode_personal_folder_members_base64(
    folder_members: &std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
) -> Result<String, VaultError> {
    let raw_cap = folder_members
        .values()
        .filter(|members| !members.is_empty())
        .fold(0usize, |acc, members| {
            acc.saturating_add(20usize.saturating_add(members.len().saturating_mul(16)))
        });
    if raw_cap == 0 {
        return Ok(String::new());
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(raw_cap));
    for (folder_id, members) in folder_members {
        if members.is_empty() {
            continue;
        }
        let count = u32::try_from(members.len())
            .map_err(|_| VaultError::Crypto("vault structural index capacity limit reached"))?;
        raw.extend_from_slice(folder_id.as_bytes());
        raw.extend_from_slice(&count.to_le_bytes());
        for member_id in members {
            raw.extend_from_slice(member_id.as_bytes());
        }
    }
    Ok(STANDARD_NO_PAD.encode(raw.as_slice()))
}

/// Decodes and validates a packed binary `personal_folder_members_base64` frame stream, rejecting
/// unsorted or duplicate `folder_id`s, `member_count == 0`, unsorted or duplicate `member_id`s,
/// reserved singleton IDs, self-membership, capacity overflows, or trailing bytes.
///
/// # Arguments
/// * `encoded` - Unpadded Base64 string produced by `encode_personal_folder_members_base64`.
///
/// # Returns
/// Validated `BTreeMap<Uuid, BTreeSet<Uuid>>`, or `Err(VaultError::AuthenticationFailed)` if malformed.
pub(super) fn decode_personal_folder_members_base64(
    encoded: &str,
) -> Result<std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>, VaultError> {
    if encoded.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }
    let decoded = crate::pqc::decode_base64_bounded(encoded, MAX_PERSONAL_FOLDER_MEMBERS_RAW_BYTES)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if decoded.is_empty() {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut rest = decoded.as_slice();
    let mut out = std::collections::BTreeMap::new();
    let mut prev_folder: Option<Uuid> = None;
    let mut total_members = 0usize;
    while !rest.is_empty() {
        let (header, after_header) = rest
            .split_at_checked(20)
            .ok_or(VaultError::AuthenticationFailed)?;
        let (fid_bytes, count_bytes) = header
            .split_at_checked(16)
            .ok_or(VaultError::AuthenticationFailed)?;
        let folder_id = Uuid::from_bytes(bytes_to_array(fid_bytes)?);
        if is_reserved_system_record_id(&folder_id)
            || prev_folder.is_some_and(|prev| folder_id <= prev)
            || out.len() >= MAX_INDEX_PERSONAL_FOLDERS
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let member_count = u32::from_le_bytes(bytes_to_array(count_bytes)?) as usize;
        if member_count == 0 || member_count > crate::sync::MAX_CHECKPOINT_RECORDS {
            return Err(VaultError::AuthenticationFailed);
        }
        total_members = total_members
            .checked_add(member_count)
            .ok_or(VaultError::AuthenticationFailed)?;
        if total_members > crate::sync::MAX_CHECKPOINT_RECORDS {
            return Err(VaultError::AuthenticationFailed);
        }
        let member_byte_len = member_count
            .checked_mul(16)
            .ok_or(VaultError::AuthenticationFailed)?;
        let (member_bytes, tail) = after_header
            .split_at_checked(member_byte_len)
            .ok_or(VaultError::AuthenticationFailed)?;
        let (chunks, rem) = member_bytes.as_chunks::<16>();
        if !rem.is_empty() {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut members = std::collections::BTreeSet::new();
        let mut prev_member: Option<Uuid> = None;
        for chunk in chunks {
            let member_id = Uuid::from_bytes(*chunk);
            if is_reserved_system_record_id(&member_id)
                || member_id == folder_id
                || prev_member.is_some_and(|prev| member_id <= prev)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            prev_member = Some(member_id);
            members.insert(member_id);
        }
        prev_folder = Some(folder_id);
        out.insert(folder_id, members);
        rest = tail;
    }
    Ok(out)
}

impl InMemoryRuntimeIndex {
    /// Computes the total expected `vault_items` row count (`non_chaff_rows + chaff_entries.len()`)
    /// with checked `u32` arithmetic.
    ///
    /// # Arguments
    /// * `self` - In-memory runtime index holding non-chaff and chaff counts.
    ///
    /// # Returns
    /// Total `u32` row count in `vault_items`, or `Err(VaultError::AuthenticationFailed)` on overflow.
    pub(super) fn total_rows(&self) -> Result<u32, VaultError> {
        let chaff_len = u32::try_from(self.chaff_entries.len())
            .map_err(|_| VaultError::AuthenticationFailed)?;
        self.non_chaff_rows
            .checked_add(chaff_len)
            .ok_or(VaultError::AuthenticationFailed)
    }

    /// Hydrates and validates an `InMemoryRuntimeIndex` from its `DEK`-decrypted
    /// `VaultRuntimeIndex` representation inside `SlotsManifest`, enforcing 64-row quantization,
    /// `MIN_CHAFF_RESERVE`, uniqueness, and disjointness between chaff and structural IDs.
    ///
    /// # Arguments
    /// * `persisted` - Deserialized `VaultRuntimeIndex` stored inside `SlotsManifest`.
    ///
    /// # Returns
    /// Validated `InMemoryRuntimeIndex`, or `Err(VaultError::AuthenticationFailed)` on any structural tampering.
    pub(super) fn from_persisted(persisted: &VaultRuntimeIndex) -> Result<Self, VaultError> {
        let chaff_raw = crate::pqc::decode_base64_bounded(
            &persisted.chaff_entries_base64,
            MAX_INDEX_CHAFF_BYTES,
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;
        let (chaff_chunks, chaff_rem) = chaff_raw.as_chunks::<24>();
        if !chaff_rem.is_empty() || chaff_chunks.len() < MIN_CHAFF_RESERVE {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut chaff_entries = Vec::with_capacity(chaff_chunks.len());
        let mut seen_chaff = std::collections::BTreeSet::new();
        for entry in chaff_chunks {
            let (id_bytes, rev_bytes) = entry
                .split_at_checked(16)
                .ok_or(VaultError::AuthenticationFailed)?;
            let id = Uuid::from_bytes(bytes_to_array(id_bytes)?);
            let revision = u64::from_le_bytes(bytes_to_array(rev_bytes)?);
            if revision == 0 || is_reserved_system_record_id(&id) || !seen_chaff.insert(id) {
                return Err(VaultError::AuthenticationFailed);
            }
            chaff_entries.push((id, revision));
        }
        let shared_folder_ids = decode_uuid_set_base64(
            &persisted.shared_folder_ids_base64,
            MAX_INDEX_SHARED_FOLDERS,
        )?;
        let personal_folder_ids = decode_uuid_set_base64(
            &persisted.personal_folder_ids_base64,
            MAX_INDEX_PERSONAL_FOLDERS,
        )?;
        if persisted.folder_hlc_floors.len() > MAX_INDEX_SHARED_FOLDERS {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut file_parents = std::collections::BTreeMap::new();
        let mut files_by_parent =
            std::collections::BTreeMap::<Uuid, std::collections::BTreeSet<Uuid>>::new();
        if !persisted.file_parents_base64.is_empty() {
            let max_file_bytes = MAX_INDEX_FILES
                .checked_mul(33)
                .ok_or(VaultError::AuthenticationFailed)?;
            let files_raw =
                crate::pqc::decode_base64_bounded(&persisted.file_parents_base64, max_file_bytes)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
            let (file_chunks, file_rem) = files_raw.as_chunks::<33>();
            if !file_rem.is_empty() || file_chunks.len() > MAX_INDEX_FILES {
                return Err(VaultError::AuthenticationFailed);
            }
            for chunk in file_chunks {
                let (fid_bytes, tail) = chunk
                    .split_at_checked(16)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let (flag_bytes, pid_bytes) = tail
                    .split_at_checked(1)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let file_id = Uuid::from_bytes(bytes_to_array(fid_bytes)?);
                if is_reserved_system_record_id(&file_id) {
                    return Err(VaultError::AuthenticationFailed);
                }
                let flag = flag_bytes.first().copied().unwrap_or(2);
                let parent_raw = bytes_to_array::<16>(pid_bytes)?;
                let parent_id = match flag {
                    0 => {
                        if parent_raw != [0u8; 16] {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        None
                    }
                    1 => {
                        let pid = Uuid::from_bytes(parent_raw);
                        if is_reserved_system_record_id(&pid) || pid == file_id {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        Some(pid)
                    }
                    _ => return Err(VaultError::AuthenticationFailed),
                };
                if file_parents.insert(file_id, parent_id).is_some() {
                    return Err(VaultError::AuthenticationFailed);
                }
                if let Some(pid) = parent_id {
                    files_by_parent.entry(pid).or_default().insert(file_id);
                }
            }
        }
        if persisted.shared_folder_members_base64.len() > MAX_INDEX_SHARED_FOLDERS {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut shared_folder_members = std::collections::BTreeMap::new();
        let mut total_members = 0usize;
        for (folder_id, encoded) in &persisted.shared_folder_members_base64 {
            if !shared_folder_ids.contains(folder_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            let members = decode_uuid_set_base64(encoded, MAX_INDEX_SHARED_MEMBERS)?;
            if members.is_empty() {
                return Err(VaultError::AuthenticationFailed);
            }
            total_members = total_members
                .checked_add(members.len())
                .ok_or(VaultError::AuthenticationFailed)?;
            if total_members > MAX_INDEX_SHARED_MEMBERS {
                return Err(VaultError::AuthenticationFailed);
            }
            shared_folder_members.insert(*folder_id, members);
        }
        let personal_folder_members =
            decode_personal_folder_members_base64(&persisted.personal_folder_members_base64)?;
        let unresolved_personal_folder_members = decode_personal_folder_members_base64(
            &persisted.unresolved_personal_folder_members_base64,
        )?;
        let trashed_record_ids = decode_uuid_set_base64(
            &persisted.trashed_record_ids_base64,
            MAX_INDEX_TRASHED_RECORDS,
        )?;
        let guardian_pass_ids = decode_uuid_set_base64(
            &persisted.guardian_pass_ids_base64,
            MAX_INDEX_GUARDIAN_PASSES,
        )?;
        let index = Self {
            non_chaff_rows: persisted.non_chaff_rows,
            total_real_items: persisted.total_real_items,
            active_real_items: persisted.active_real_items,
            max_personal_hlc: persisted.max_personal_hlc,
            folder_hlc_floors: persisted.folder_hlc_floors.clone(),
            chaff_entries,
            shared_folder_ids,
            personal_folder_ids,
            file_parents,
            files_by_parent,
            shared_folder_members,
            personal_folder_members,
            unresolved_personal_folder_members,
            trashed_record_ids,
            guardian_pass_ids,
        };
        index.validate_structural_invariants(false)?;
        Ok(index)
    }

    /// Enforces symmetric read/write capacity ceilings, 64-row quantization, `MIN_CHAFF_RESERVE`,
    /// strict greenfield trash parity (`trashed_non_files == trashed_real`), reserved-singleton
    /// exclusions, and full UUID disjointness across chaff, folders, files, and trash sets.
    ///
    /// # Arguments
    /// * `self` - Candidate runtime index being hydrated (`is_write == false`) or serialized (`is_write == true`).
    /// * `is_write` - When `true`, returns `VaultError::Crypto` on capacity-limit overflow so a
    ///   mutating transaction rolls back cleanly before committing an unreadable manifest.
    ///
    /// # Returns
    /// `Ok(())` when every structural and capacity invariant holds, or `Err(VaultError)` otherwise.
    pub(super) fn validate_structural_invariants(&self, is_write: bool) -> Result<(), VaultError> {
        let capacity_err = || {
            if is_write {
                VaultError::Crypto("vault structural index capacity limit reached")
            } else {
                VaultError::AuthenticationFailed
            }
        };
        if self
            .chaff_entries
            .len()
            .checked_mul(24)
            .is_none_or(|bytes| bytes > MAX_INDEX_CHAFF_BYTES)
            || self.shared_folder_ids.len() > MAX_INDEX_SHARED_FOLDERS
            || self.folder_hlc_floors.len() > MAX_INDEX_SHARED_FOLDERS
            || self.personal_folder_ids.len() > MAX_INDEX_PERSONAL_FOLDERS
            || self.file_parents.len() > MAX_INDEX_FILES
            || self.shared_folder_members.len() > MAX_INDEX_SHARED_FOLDERS
            || self.personal_folder_members.len() > MAX_INDEX_PERSONAL_FOLDERS
            || self.unresolved_personal_folder_members.len() > MAX_INDEX_PERSONAL_FOLDERS
            || self.trashed_record_ids.len() > MAX_INDEX_TRASHED_RECORDS
            || self.guardian_pass_ids.len() > MAX_INDEX_GUARDIAN_PASSES
        {
            return Err(capacity_err());
        }
        if self.chaff_entries.len() < MIN_CHAFF_RESERVE {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut seen_chaff = std::collections::BTreeSet::new();
        for (id, revision) in &self.chaff_entries {
            if *revision == 0 || is_reserved_system_record_id(id) || !seen_chaff.insert(*id) {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        let mut total_members = 0usize;
        let mut seen_shared_members = std::collections::BTreeSet::new();
        for (folder_id, members) in &self.shared_folder_members {
            if is_reserved_system_record_id(folder_id)
                || !self.shared_folder_ids.contains(folder_id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if members.is_empty() {
                continue;
            }
            total_members = total_members
                .checked_add(members.len())
                .ok_or_else(capacity_err)?;
            if total_members > MAX_INDEX_SHARED_MEMBERS {
                return Err(capacity_err());
            }
            for member_id in members {
                if is_reserved_system_record_id(member_id)
                    || member_id == folder_id
                    || seen_chaff.contains(member_id)
                    || self.shared_folder_ids.contains(member_id)
                    || self.personal_folder_ids.contains(member_id)
                    || self.guardian_pass_ids.contains(member_id)
                    || !seen_shared_members.insert(*member_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
        }
        let mut total_personal_members = 0usize;
        let mut seen_personal_members = std::collections::BTreeSet::new();
        for (folder_id, members) in &self.personal_folder_members {
            if is_reserved_system_record_id(folder_id)
                || !self.personal_folder_ids.contains(folder_id)
                || self
                    .unresolved_personal_folder_members
                    .contains_key(folder_id)
                || seen_chaff.contains(folder_id)
                || self.shared_folder_ids.contains(folder_id)
                || self.file_parents.contains_key(folder_id)
                || self.files_by_parent.contains_key(folder_id)
                || seen_shared_members.contains(folder_id)
                || self.trashed_record_ids.contains(folder_id)
                || self.guardian_pass_ids.contains(folder_id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if members.is_empty() {
                continue;
            }
            total_personal_members = total_personal_members
                .checked_add(members.len())
                .ok_or_else(capacity_err)?;
            if total_personal_members > crate::sync::MAX_CHECKPOINT_RECORDS {
                return Err(capacity_err());
            }
            if total_personal_members > self.total_real_items as usize {
                return Err(VaultError::AuthenticationFailed);
            }
            for member_id in members {
                if is_reserved_system_record_id(member_id)
                    || member_id == folder_id
                    || seen_chaff.contains(member_id)
                    || self.shared_folder_ids.contains(member_id)
                    || self.personal_folder_ids.contains(member_id)
                    || self.personal_folder_members.contains_key(member_id)
                    || self
                        .unresolved_personal_folder_members
                        .contains_key(member_id)
                    || self.file_parents.contains_key(member_id)
                    || seen_shared_members.contains(member_id)
                    || self.guardian_pass_ids.contains(member_id)
                    || !seen_personal_members.insert(*member_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
        }
        for (folder_id, members) in &self.unresolved_personal_folder_members {
            if is_reserved_system_record_id(folder_id)
                || self.personal_folder_ids.contains(folder_id)
                || self.personal_folder_members.contains_key(folder_id)
                || seen_chaff.contains(folder_id)
                || self.shared_folder_ids.contains(folder_id)
                || self.file_parents.contains_key(folder_id)
                || self.files_by_parent.contains_key(folder_id)
                || seen_shared_members.contains(folder_id)
                || self.trashed_record_ids.contains(folder_id)
                || self.guardian_pass_ids.contains(folder_id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if members.is_empty() {
                continue;
            }
            total_personal_members = total_personal_members
                .checked_add(members.len())
                .ok_or_else(capacity_err)?;
            if total_personal_members > crate::sync::MAX_CHECKPOINT_RECORDS {
                return Err(capacity_err());
            }
            if total_personal_members > self.total_real_items as usize {
                return Err(VaultError::AuthenticationFailed);
            }
            for member_id in members {
                if is_reserved_system_record_id(member_id)
                    || member_id == folder_id
                    || seen_chaff.contains(member_id)
                    || self.shared_folder_ids.contains(member_id)
                    || self.personal_folder_ids.contains(member_id)
                    || self.personal_folder_members.contains_key(member_id)
                    || self
                        .unresolved_personal_folder_members
                        .contains_key(member_id)
                    || self.file_parents.contains_key(member_id)
                    || seen_shared_members.contains(member_id)
                    || self.guardian_pass_ids.contains(member_id)
                    || !seen_personal_members.insert(*member_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
        }
        if self
            .shared_folder_ids
            .iter()
            .any(is_reserved_system_record_id)
            || self
                .personal_folder_ids
                .iter()
                .any(is_reserved_system_record_id)
            || self
                .trashed_record_ids
                .iter()
                .any(is_reserved_system_record_id)
            || self
                .guardian_pass_ids
                .iter()
                .any(is_reserved_system_record_id)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        for (file_id, parent_id) in &self.file_parents {
            if is_reserved_system_record_id(file_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(pid) = parent_id
                && (is_reserved_system_record_id(pid)
                    || pid == file_id
                    || seen_chaff.contains(pid)
                    || self.shared_folder_ids.contains(pid)
                    || self.personal_folder_ids.contains(pid)
                    || self.personal_folder_members.contains_key(pid)
                    || self.unresolved_personal_folder_members.contains_key(pid)
                    || self.file_parents.contains_key(pid)
                    || self.guardian_pass_ids.contains(pid))
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        let total = self.total_rows()? as usize;
        let min_structural = self
            .shared_folder_ids
            .len()
            .saturating_add(self.personal_folder_ids.len())
            .saturating_add(self.file_parents.len())
            .saturating_add(self.guardian_pass_ids.len())
            .saturating_add(self.total_real_items as usize);
        let trashed_real = self.total_real_items.saturating_sub(self.active_real_items) as usize;
        let trashed_non_files = self
            .trashed_record_ids
            .iter()
            .filter(|id| !self.file_parents.contains_key(id))
            .count();
        let trashed_valid = trashed_non_files == trashed_real
            && !self.trashed_record_ids.iter().any(|id| {
                self.shared_folder_ids.contains(id)
                    || self.personal_folder_ids.contains(id)
                    || self.guardian_pass_ids.contains(id)
            });
        if total == 0
            || !total.is_multiple_of(CHAFF_BUCKET_QUANTUM)
            || self.active_real_items > self.total_real_items
            || (self.non_chaff_rows as usize) < min_structural
            || !trashed_valid
            || self.shared_folder_ids.iter().any(|id| {
                seen_chaff.contains(id)
                    || self.personal_folder_ids.contains(id)
                    || self.file_parents.contains_key(id)
                    || self.guardian_pass_ids.contains(id)
            })
            || self.personal_folder_ids.iter().any(|id| {
                seen_chaff.contains(id)
                    || self.file_parents.contains_key(id)
                    || self.guardian_pass_ids.contains(id)
            })
            || self
                .file_parents
                .keys()
                .any(|id| seen_chaff.contains(id) || self.guardian_pass_ids.contains(id))
            || self
                .trashed_record_ids
                .iter()
                .any(|id| seen_chaff.contains(id))
            || self
                .guardian_pass_ids
                .iter()
                .any(|id| seen_chaff.contains(id) || self.files_by_parent.contains_key(id))
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Serializes this `InMemoryRuntimeIndex` back into a `VaultRuntimeIndex` ready to be sealed
    /// inside `SlotsManifest`, running [`Self::validate_structural_invariants`] so every read-side
    /// capacity bound and structural rule is enforced symmetrically before commit.
    ///
    /// # Arguments
    /// * `self` - Validated in-memory runtime index to serialize.
    ///
    /// # Returns
    /// `VaultRuntimeIndex` with Base64-packed chaff, folder, file-parent, member, and trash tables,
    /// or `Err(VaultError)` if any capacity ceiling or structural invariant is violated.
    pub(super) fn to_persisted(&self) -> Result<VaultRuntimeIndex, VaultError> {
        self.validate_structural_invariants(true)?;
        let mut chaff_raw = Zeroizing::new(Vec::with_capacity(
            self.chaff_entries.len().saturating_mul(24),
        ));
        for (id, revision) in &self.chaff_entries {
            chaff_raw.extend_from_slice(id.as_bytes());
            chaff_raw.extend_from_slice(&revision.to_le_bytes());
        }
        let mut files_raw = Zeroizing::new(Vec::with_capacity(
            self.file_parents.len().saturating_mul(33),
        ));
        for (file_id, parent_id) in &self.file_parents {
            files_raw.extend_from_slice(file_id.as_bytes());
            match parent_id {
                Some(pid) => {
                    files_raw.push(1);
                    files_raw.extend_from_slice(pid.as_bytes());
                }
                None => {
                    files_raw.push(0);
                    files_raw.extend_from_slice(&[0u8; 16]);
                }
            }
        }
        let mut shared_folder_members_base64 = std::collections::BTreeMap::new();
        for (folder_id, members) in &self.shared_folder_members {
            if !members.is_empty() {
                shared_folder_members_base64.insert(*folder_id, encode_uuid_set_base64(members));
            }
        }
        let personal_folder_members_base64 =
            encode_personal_folder_members_base64(&self.personal_folder_members)?;
        let unresolved_personal_folder_members_base64 =
            encode_personal_folder_members_base64(&self.unresolved_personal_folder_members)?;
        Ok(VaultRuntimeIndex {
            non_chaff_rows: self.non_chaff_rows,
            total_real_items: self.total_real_items,
            active_real_items: self.active_real_items,
            max_personal_hlc: self.max_personal_hlc,
            folder_hlc_floors: self.folder_hlc_floors.clone(),
            chaff_entries_base64: STANDARD_NO_PAD.encode(chaff_raw.as_slice()),
            shared_folder_ids_base64: encode_uuid_set_base64(&self.shared_folder_ids),
            personal_folder_ids_base64: encode_uuid_set_base64(&self.personal_folder_ids),
            file_parents_base64: STANDARD_NO_PAD.encode(files_raw.as_slice()),
            shared_folder_members_base64,
            personal_folder_members_base64,
            unresolved_personal_folder_members_base64,
            trashed_record_ids_base64: encode_uuid_set_base64(&self.trashed_record_ids),
            guardian_pass_ids_base64: encode_uuid_set_base64(&self.guardian_pass_ids),
        })
    }

    /// Incrementally updates structural counters, HLC floors, folder/file lookup sets, and
    /// `shared_folder_members` for a single non-chaff record insert, update, or tombstone deletion.
    ///
    /// # Arguments
    /// * `self` - Mutable runtime index being updated inside a write transaction.
    /// * `id` - Primary-key UUID of the mutated `vault_items` row.
    /// * `previous` - Prior decrypted non-chaff `VaultRecord` when updating or deleting (`None` on insert).
    /// * `current` - New non-chaff `VaultRecord` when inserting or updating (`None` on physical row removal).
    ///
    /// # Returns
    /// `Ok(())` on valid state transition, or `Err(VaultError::AuthenticationFailed)` /
    /// `Err(VaultError::Crypto)` if a `RecordKind::Chaff` record is passed or a counter overflows.
    pub(super) fn apply_record_transition(
        &mut self,
        id: Uuid,
        previous: Option<&VaultRecord>,
        current: Option<&VaultRecord>,
    ) -> Result<(), VaultError> {
        if let Some(prev) = previous {
            if prev.kind == RecordKind::Chaff {
                return Err(VaultError::AuthenticationFailed);
            }
            self.non_chaff_rows = self
                .non_chaff_rows
                .checked_sub(1)
                .ok_or(VaultError::AuthenticationFailed)?;
            match prev.kind {
                RecordKind::Real => {
                    self.total_real_items = self
                        .total_real_items
                        .checked_sub(1)
                        .ok_or(VaultError::AuthenticationFailed)?;
                    if prev.trashed_at_unix.is_none() {
                        self.active_real_items = self
                            .active_real_items
                            .checked_sub(1)
                            .ok_or(VaultError::AuthenticationFailed)?;
                    } else {
                        self.trashed_record_ids.remove(&id);
                    }
                    if let Some(pfid) = prev.personal_folder_id {
                        if let Some(members) = self.personal_folder_members.get_mut(&pfid) {
                            members.remove(&id);
                            if members.is_empty() {
                                self.personal_folder_members.remove(&pfid);
                            }
                        }
                        if let Some(waiting) =
                            self.unresolved_personal_folder_members.get_mut(&pfid)
                        {
                            waiting.remove(&id);
                            if waiting.is_empty() {
                                self.unresolved_personal_folder_members.remove(&pfid);
                            }
                        }
                    }
                }
                RecordKind::SharedFolder => {
                    self.shared_folder_ids.remove(&id);
                }
                RecordKind::PersonalFolder => {
                    self.personal_folder_ids.remove(&id);
                }
                RecordKind::File => {
                    if let Some(Some(prev_pid)) = self.file_parents.remove(&id)
                        && let Some(files) = self.files_by_parent.get_mut(&prev_pid)
                    {
                        files.remove(&id);
                        if files.is_empty() {
                            self.files_by_parent.remove(&prev_pid);
                        }
                    }
                    if prev.trashed_at_unix.is_some() {
                        self.trashed_record_ids.remove(&id);
                    }
                }
                RecordKind::GuardianPass => {
                    self.guardian_pass_ids.remove(&id);
                }
                RecordKind::Tombstone
                | RecordKind::IntegrationSettings
                | RecordKind::EmergencyPolicy => {}
                RecordKind::Chaff => return Err(VaultError::AuthenticationFailed),
            }
            if prev.kind != RecordKind::SharedFolder
                && let Some(fid) = prev.folder_id
                && let Some(members) = self.shared_folder_members.get_mut(&fid)
            {
                members.remove(&id);
                if members.is_empty() {
                    self.shared_folder_members.remove(&fid);
                }
            }
        }
        if let Some(curr) = current {
            if curr.kind == RecordKind::Chaff {
                return Err(VaultError::AuthenticationFailed);
            }
            self.non_chaff_rows = self
                .non_chaff_rows
                .checked_add(1)
                .ok_or(VaultError::Crypto("item count overflow"))?;
            let max_hlc = curr.max_hlc();
            if let Some(fid) = curr.folder_id {
                let floor = self.folder_hlc_floors.entry(fid).or_default();
                if max_hlc > *floor {
                    *floor = max_hlc;
                }
            } else if max_hlc > self.max_personal_hlc {
                self.max_personal_hlc = max_hlc;
            }
            match curr.kind {
                RecordKind::Real => {
                    self.total_real_items = self
                        .total_real_items
                        .checked_add(1)
                        .ok_or(VaultError::Crypto("item count overflow"))?;
                    if curr.trashed_at_unix.is_none() {
                        self.active_real_items = self
                            .active_real_items
                            .checked_add(1)
                            .ok_or(VaultError::Crypto("item count overflow"))?;
                    } else {
                        self.trashed_record_ids.insert(id);
                    }
                    if let Some(pfid) = curr.personal_folder_id {
                        if self.personal_folder_ids.contains(&pfid) {
                            self.personal_folder_members
                                .entry(pfid)
                                .or_default()
                                .insert(id);
                        } else {
                            self.unresolved_personal_folder_members
                                .entry(pfid)
                                .or_default()
                                .insert(id);
                        }
                    }
                }
                RecordKind::SharedFolder => {
                    self.shared_folder_ids.insert(id);
                }
                RecordKind::PersonalFolder => {
                    self.personal_folder_ids.insert(id);
                    if let Some(waiting) = self.unresolved_personal_folder_members.remove(&id)
                        && !waiting.is_empty()
                    {
                        self.personal_folder_members
                            .entry(id)
                            .or_default()
                            .extend(waiting);
                    }
                }
                RecordKind::File => {
                    let parent_id = curr.file.as_ref().and_then(|meta| meta.parent_id);
                    self.file_parents.insert(id, parent_id);
                    if let Some(pid) = parent_id {
                        self.files_by_parent.entry(pid).or_default().insert(id);
                    }
                    if curr.trashed_at_unix.is_some() {
                        self.trashed_record_ids.insert(id);
                    }
                }
                RecordKind::GuardianPass => {
                    self.guardian_pass_ids.insert(id);
                }
                RecordKind::Tombstone
                | RecordKind::IntegrationSettings
                | RecordKind::EmergencyPolicy => {}
                RecordKind::Chaff => return Err(VaultError::AuthenticationFailed),
            }
            if curr.kind != RecordKind::SharedFolder
                && let Some(fid) = curr.folder_id
            {
                self.shared_folder_members
                    .entry(fid)
                    .or_default()
                    .insert(id);
            }
        }
        Ok(())
    }
}

/// Validates a persisted [`VaultRuntimeIndex`] through both hydration (`from_persisted`) and
/// pre-commit serialization (`to_persisted`) so callers and adversarial tests can verify symmetric
/// read/write capacity ceilings and strict greenfield trash parity.
///
/// # Arguments
/// * `persisted` - Candidate [`VaultRuntimeIndex`] payload to validate and round-trip.
///
/// # Returns
/// Canonicalized [`VaultRuntimeIndex`] when all read and write structural invariants hold, or
/// [`VaultError`] on any capacity or integrity violation.
pub fn validate_runtime_index_roundtrip(
    persisted: &VaultRuntimeIndex,
) -> Result<VaultRuntimeIndex, VaultError> {
    let hydrated = InMemoryRuntimeIndex::from_persisted(persisted)?;
    hydrated.to_persisted()
}

/// Nonce- and `data_version`-bound cached [`SlotsManifest`] state avoiding redundant AEAD
/// decryption, JSON deserialization, and `SELECT COUNT(*) FROM vault_items` scans across
/// consecutive same-connection mutations while pinning `recovery_seed`, `SyncChannelSecrets`,
/// and any `emergency_recovery.locator_key` inside a page-isolated
/// [`crate::memory::LockedBuffer<160>`] (with all five 32-byte keys zeroed inside
/// `scrubbed_manifest` so root seeds and sync/locator keys never sit in swappable heap memory).
#[derive(Clone)]
pub(super) struct CachedManifestState {
    pub(super) data_version: i64,
    pub(super) identity_commitment: [u8; 48],
    pub(super) manifest_salt: [u8; 32],
    pub(super) manifest_nonce: [u8; 12],
    pub(super) slots_hash: [u8; 48],
    pub(super) sync_epoch: u64,
    pub(super) object_bytes: u32,
    pub(super) pinned_secrets: std::sync::Arc<crate::memory::LockedBuffer<160>>,
    pub(super) scrubbed_manifest: SlotsManifest,
}

impl CachedManifestState {
    /// Transfers `(recovery_seed, sync_root_key, channel_root_secret, epoch_key, emergency_locator_key)`
    /// from `manifest` into a 64 KiB page-locked [`crate::memory::LockedBuffer<160>`] and zeroes all
    /// five 32-byte secret arrays inside `manifest` before caching it.
    ///
    /// # Arguments
    /// * `data_version` - Verified SQLite `PRAGMA data_version`.
    /// * `identity_commitment` - Verified 48-byte `vault_header` identity commitment.
    /// * `manifest_salt` - Verified 32-byte `slots_manifest_salt`.
    /// * `manifest_nonce` - Verified 12-byte `slots_manifest_nonce`.
    /// * `slots_hash` - Verified 48-byte `slots_sha384` digest.
    /// * `manifest` - Authenticated `SlotsManifest` whose root secrets are moved into locked RAM.
    ///
    /// # Returns
    /// Page-pinned [`CachedManifestState`], or [`VaultError::MemoryLock`] if `region::lock` fails.
    pub(super) fn new(
        data_version: i64,
        identity_commitment: [u8; 48],
        manifest_salt: [u8; 32],
        manifest_nonce: [u8; 12],
        slots_hash: [u8; 48],
        mut manifest: SlotsManifest,
    ) -> Result<Self, VaultError> {
        let mut raw = Zeroizing::new([0u8; 160]);
        if let Some(slice) = raw.get_mut(0..32) {
            slice.copy_from_slice(&manifest.recovery_seed);
        }
        if let Some(slice) = raw.get_mut(32..64) {
            slice.copy_from_slice(manifest.sync_state.channel.sync_root_key.as_slice());
        }
        if let Some(slice) = raw.get_mut(64..96) {
            slice.copy_from_slice(manifest.sync_state.channel.channel_root_secret.as_slice());
        }
        if let Some(slice) = raw.get_mut(96..128) {
            slice.copy_from_slice(manifest.sync_state.channel.epoch_key.as_slice());
        }
        if let (Some(slice), Some(emg)) = (
            raw.get_mut(128..160),
            manifest.sync_state.emergency_recovery.as_ref(),
        ) {
            slice.copy_from_slice(emg.locator_key.as_slice());
        }
        let sync_epoch = manifest.sync_state.channel.sync_epoch;
        let object_bytes = manifest.sync_state.channel.object_bytes;
        manifest.recovery_seed.zeroize();
        manifest.sync_state.channel.sync_root_key.zeroize();
        manifest.sync_state.channel.channel_root_secret.zeroize();
        manifest.sync_state.channel.epoch_key.zeroize();
        if let Some(emg) = manifest.sync_state.emergency_recovery.as_mut() {
            emg.locator_key.zeroize();
        }
        let pinned = std::sync::Arc::new(crate::memory::LockedBuffer::<160>::from_mut_array(
            &mut raw,
        )?);
        Ok(Self {
            data_version,
            identity_commitment,
            manifest_salt,
            manifest_nonce,
            slots_hash,
            sync_epoch,
            object_bytes,
            pinned_secrets: pinned,
            scrubbed_manifest: manifest,
        })
    }

    /// Reconstructs zeroize-on-drop stack copies of `(recovery_seed, SyncChannelSecrets)` from
    /// `self.pinned_secrets` without mutating `self.scrubbed_manifest`.
    ///
    /// # Arguments
    /// * `&self` - Cached manifest state holding the pinned 160-byte root-secret page.
    ///
    /// # Returns
    /// Tuple `(Zeroizing<[u8; 32]>, SyncChannelSecrets)` scrubbed automatically on drop.
    pub(super) fn root_secrets(&self) -> (Zeroizing<[u8; 32]>, crate::sync::SyncChannelSecrets) {
        let raw = self.pinned_secrets.expose();
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut sync_root_key = Zeroizing::new([0u8; 32]);
        let mut channel_root_secret = Zeroizing::new([0u8; 32]);
        let mut epoch_key = Zeroizing::new([0u8; 32]);
        if let Some(slice) = raw.get(0..32) {
            seed.copy_from_slice(slice);
        }
        if let Some(slice) = raw.get(32..64) {
            sync_root_key.copy_from_slice(slice);
        }
        if let Some(slice) = raw.get(64..96) {
            channel_root_secret.copy_from_slice(slice);
        }
        if let Some(slice) = raw.get(96..128) {
            epoch_key.copy_from_slice(slice);
        }
        (
            seed,
            crate::sync::SyncChannelSecrets {
                sync_epoch: self.sync_epoch,
                object_bytes: self.object_bytes,
                sync_root_key,
                channel_root_secret,
                epoch_key,
            },
        )
    }

    /// Reconstructs a zeroize-on-drop stack copy of `emergency_recovery.locator_key` (`bytes 128..160`)
    /// when `scrubbed_manifest.sync_state.emergency_recovery` is present.
    ///
    /// # Arguments
    /// * `&self` - Cached manifest state holding the pinned 160-byte root-secret page.
    ///
    /// # Returns
    /// `Some(Zeroizing<[u8; 32]>)` when `emergency_recovery.is_some()`, else `None`.
    pub(super) fn emergency_locator_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.scrubbed_manifest
            .sync_state
            .emergency_recovery
            .as_ref()?;
        let mut locator_key = Zeroizing::new([0u8; 32]);
        if let Some(slice) = self.pinned_secrets.expose().get(128..160) {
            locator_key.copy_from_slice(slice);
        }
        Some(locator_key)
    }

    /// Consumes this [`CachedManifestState`] into a full transaction-local [`SlotsManifest`]
    /// (`ZeroizeOnDrop`) with `recovery_seed`, `SyncChannelSecrets`, and any
    /// `emergency_recovery.locator_key` restored.
    ///
    /// # Arguments
    /// * `self` - Owned [`CachedManifestState`] taken at the start of a write transaction.
    ///
    /// # Returns
    /// Hydrated [`SlotsManifest`] ready for transaction mutation and re-sealing.
    pub(super) fn into_hydrated_manifest(mut self) -> SlotsManifest {
        let (seed, channel) = self.root_secrets();
        let emergency_loc = self.emergency_locator_key();
        let mut manifest = std::mem::replace(
            &mut self.scrubbed_manifest,
            SlotsManifest {
                version: 0,
                recovery_seed: [0u8; 32],
                slots: Vec::new(),
                sync_state: Box::new(crate::sync::CloudSyncState {
                    channel: crate::sync::SyncChannelSecrets {
                        sync_epoch: 0,
                        object_bytes: 0,
                        sync_root_key: Zeroizing::new([0u8; 32]),
                        channel_root_secret: Zeroizing::new([0u8; 32]),
                        epoch_key: Zeroizing::new([0u8; 32]),
                    },
                    channel_created_at_unix: 0,
                    capsule_seq: 0,
                    capsule_object_id: [0u8; 16],
                    sealed_capsule_box: Zeroizing::new(Vec::new()),
                    pending_capsule: None,
                    last_checkpoint_hlc: HlcTimestamp::default(),
                    dirty_record_ids: std::collections::BTreeSet::new(),
                    applied_op_ids: std::collections::BTreeSet::new(),
                    ignored_object_ids: std::collections::BTreeSet::new(),
                    applied_delta_groups: 0,
                    pending_file_manifests: std::collections::BTreeMap::new(),
                    file_cas_blobs: std::collections::BTreeMap::new(),
                    required_upgrade_object_bytes: None,
                    local_chaff_ids: std::collections::BTreeMap::new(),
                    ignored_shared_object_ids: std::collections::BTreeMap::new(),
                    dirty_shared_records: std::collections::BTreeMap::new(),
                    full_shared_checkpoint_folders: std::collections::BTreeSet::new(),
                    pending_recovery_rotation: None,
                    emergency_recovery: None,
                    retired_emergency_capsule_ids: std::collections::BTreeSet::new(),
                }),
                security_state: crate::lookout::VaultSecurityState::default(),
                runtime_index: VaultRuntimeIndex {
                    non_chaff_rows: 0,
                    total_real_items: 0,
                    active_real_items: 0,
                    max_personal_hlc: HlcTimestamp::default(),
                    folder_hlc_floors: std::collections::BTreeMap::new(),
                    chaff_entries_base64: String::new(),
                    shared_folder_ids_base64: String::new(),
                    personal_folder_ids_base64: String::new(),
                    file_parents_base64: String::new(),
                    shared_folder_members_base64: std::collections::BTreeMap::new(),
                    personal_folder_members_base64: String::new(),
                    unresolved_personal_folder_members_base64: String::new(),
                    trashed_record_ids_base64: String::new(),
                    guardian_pass_ids_base64: String::new(),
                },
            },
        );
        manifest.recovery_seed = *seed;
        manifest.sync_state.channel = channel;
        if let (Some(emg), Some(loc_key)) = (
            manifest.sync_state.emergency_recovery.as_mut(),
            emergency_loc,
        ) {
            emg.locator_key = loc_key;
        }
        manifest
    }
}

impl Drop for CachedManifestState {
    /// Zeroizes `scrubbed_manifest` when dropped; `pinned_secrets` zeroizes before `region` unlock.
    ///
    /// # Arguments
    /// * `&mut self` - [`CachedManifestState`] instance leaving scope.
    ///
    /// # Returns
    /// `()` after scrubbing cached manifest metadata.
    fn drop(&mut self) {
        self.scrubbed_manifest.zeroize();
    }
}

/// Verified in-memory per-block `BLAKE3` row-tag cache avoiding full-table `vault_blocks` reads
/// across same-connection file mutations.
#[derive(Clone)]
pub(super) struct CachedBlocksState {
    pub(super) data_version: i64,
    pub(super) identity_commitment: [u8; 48],
    pub(super) blocks_manifest_salt: [u8; 32],
    pub(super) blocks_manifest_nonce: [u8; 12],
    pub(super) chaff_ids: Vec<Uuid>,
    pub(super) row_tags: std::collections::BTreeMap<Uuid, [u8; 32]>,
}

impl Drop for CachedBlocksState {
    /// Zeroizes all cached 32-byte `BLAKE3` block row tags and clears chaff UUID vectors on drop.
    ///
    /// # Arguments
    /// * `self` - [`CachedBlocksState`] instance being dropped.
    ///
    /// # Returns
    /// `()` after scrubbing every tag entry.
    fn drop(&mut self) {
        for tag in self.row_tags.values_mut() {
            tag.zeroize();
        }
        self.row_tags.clear();
        self.chaff_ids.clear();
    }
}

/// Pre-authentication `(kdf_salt, dek_salt, dek_nonce)` stamp of an unlock slot in `vault_key_slots`.
pub type PreAuthSlotDekStamp = ([u8; 16], [u8; 32], [u8; 12]);

/// Pre-authentication `(identity_commitment, Vec<(slot_id, PreAuthSlotDekStamp)>)` snapshot across
/// all enrolled unlock slots in `vault_key_slots`.
pub type PreAuthAllSlotDekStamps = ([u8; 48], Vec<(Uuid, PreAuthSlotDekStamp)>);
