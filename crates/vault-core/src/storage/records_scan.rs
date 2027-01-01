// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Parallel multi-core `vault_items` metadata scans, streaming summary emission,
//! transaction manifest state loading/committing, row AEAD I/O, and 64-row chaff maintenance.
//!
//! Uses reusable `Zeroizing<Vec<u8>>` scratch buffers and stack AAD for zero-alloc bulk scans.

use super::*;

/// Determines whether a `RecordKind::Real` record carries a non-empty primary secret (`password`,
/// payment `card_number`, identity `id_number`, SSH `private_key`, or note body) for
/// [`ItemSummary::has_password`].
///
/// # Arguments
/// * `record` - Decrypted `VaultRecord` being summarized.
///
/// # Returns
/// `true` if the item's category-appropriate primary secret field is non-empty, or `false` otherwise.
pub(super) fn record_has_primary_secret(record: &VaultRecord) -> bool {
    if !record.password.is_empty() {
        return true;
    }
    match &record.details {
        Some(crate::envelope::ItemDetails::PaymentCard(card)) => !card.card_number.is_empty(),
        Some(crate::envelope::ItemDetails::Identity(identity)) => {
            identity.id_number.as_ref().is_some_and(|id| !id.is_empty())
        }
        Some(crate::envelope::ItemDetails::SshKey(ssh)) => !ssh.private_key.is_empty(),
        Some(crate::envelope::ItemDetails::ApiCredential(_)) | None => {
            record.notes.as_ref().is_some_and(|notes| !notes.is_empty())
        }
    }
}

/// Projects a [`FileSummary`] from a decrypted `RecordKind::File` `VaultRecord` without reading
/// `vault_blocks`.
///
/// # Arguments
/// * `id` - Primary-key UUID of the file record.
/// * `record` - Decrypted `VaultRecord` expected to have `kind == RecordKind::File`.
///
/// # Returns
/// `Some(FileSummary)` when `record` is a valid file metadata record, or `None` otherwise.
pub(super) fn file_summary(id: Uuid, record: &VaultRecord) -> Option<FileSummary> {
    if record.kind != RecordKind::File {
        return None;
    }
    let meta = record.file.as_ref()?;
    Some(FileSummary {
        id,
        revision: record.revision,
        filename: record.title.clone(),
        mime_type: record.username.clone(),
        byte_len: meta.byte_len,
        notes: record.notes.clone(),
        updated_at_unix: record.updated_at_unix,
        trashed_at_unix: record.trashed_at_unix,
        folder_id: record.folder_id,
        parent_id: meta.parent_id,
    })
}

/// Aggregated structural projections and chaff inventory produced by a full `scan_metadata` pass.
pub(super) struct MetadataScan {
    pub(super) real: Vec<ItemSummary>,
    pub(super) files: Vec<FileSummary>,
    pub(super) folders: Vec<SharedFolderSummary>,
    pub(super) personal_folders: Vec<PersonalFolderSummary>,
    pub(super) personal_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) unresolved_personal_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) guardian_pass_ids: std::collections::BTreeSet<Uuid>,
    pub(super) tombstones: Vec<(Uuid, i64, u64)>,
    pub(super) index: Vec<(Uuid, RecordKind, Option<Uuid>, Option<Uuid>)>,
    pub(super) chaff: Vec<(Uuid, u64)>,
    pub(super) live_file_blocks: std::collections::BTreeSet<Uuid>,
}

/// Converts a proleptic Gregorian UTC civil date `(year, month, day)` into days since
/// `1970-01-01` using Howard Hinnant's civil-calendar algorithm.
///
/// # Arguments
/// * `year` - Gregorian year (e.g. `2026`).
/// * `month` - Calendar month in `1..=12`.
/// * `day` - Day of month in `1..=31`.
///
/// # Returns
/// Signed `i64` day offset relative to the Unix epoch (`1970-01-01`).
pub(super) fn days_from_civil_utc(year: i64, month: u8, day: u8) -> i64 {
    let adjusted_year = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = if adjusted_year >= 0 {
        adjusted_year / 400
    } else {
        adjusted_year.saturating_sub(399) / 400
    };
    let year_of_era = adjusted_year.saturating_sub(era.saturating_mul(400));
    let adjusted_month = if month > 2 {
        i64::from(month).saturating_sub(3)
    } else {
        i64::from(month).saturating_add(9)
    };
    let day_of_year = adjusted_month
        .saturating_mul(153)
        .saturating_add(2)
        .div_euclid(5)
        .saturating_add(i64::from(day))
        .saturating_sub(1);
    let day_of_era = year_of_era
        .saturating_mul(365)
        .saturating_add(year_of_era.div_euclid(4))
        .saturating_sub(year_of_era.div_euclid(100))
        .saturating_add(day_of_year);
    era.saturating_mul(146_097)
        .saturating_add(day_of_era)
        .saturating_sub(719_468)
}

/// Computes the effective Unix expiration timestamp for an API credential or payment card item
/// (evaluating payment cards at `23:59:59 UTC` on the last day of their expiry month).
///
/// # Arguments
/// * `record` - Decrypted `VaultRecord` whose structured `details` are inspected.
///
/// # Returns
/// `Some(i64)` Unix epoch second of expiration when configured and within bounds, or `None`.
pub(super) fn record_expires_at_unix(record: &VaultRecord) -> Option<i64> {
    match record.details.as_ref() {
        Some(crate::envelope::ItemDetails::ApiCredential(api)) => api.expires_at_unix,
        Some(crate::envelope::ItemDetails::PaymentCard(card)) => {
            let month = card.expiry_month?;
            let year = card.expiry_year?;
            if !(1..=12).contains(&month) || !(2000..=2200).contains(&year) {
                return None;
            }
            let (next_year, next_month) = if month == 12 {
                (i64::from(year).saturating_add(1), 1)
            } else {
                (i64::from(year), month.saturating_add(1))
            };
            Some(
                days_from_civil_utc(next_year, next_month, 1)
                    .saturating_mul(86_400)
                    .saturating_sub(1),
            )
        }
        _ => None,
    }
}

/// Returns the UTF-8 byte length of an optional `String` as `u64` (`0` when `None`).
///
/// # Arguments
/// * `value` - Optional string reference to measure.
///
/// # Returns
/// `u64` UTF-8 byte length of the string, or `0` if `None`.
pub(super) fn opt_str_bytes(value: Option<&String>) -> u64 {
    value.map_or(0, |text| text.len() as u64)
}

/// Sums the logical UTF-8 byte footprint across all user-facing fields, tags, custom fields,
/// password history entries, and category-specific `ItemDetails` of `record`.
///
/// # Arguments
/// * `record` - Decrypted `VaultRecord` to measure for [`ItemSummary::total_size_bytes`].
///
/// # Returns
/// Saturating `u64` aggregate logical payload byte count (excluding AEAD padding and attachments).
pub(super) fn record_logical_size_bytes(record: &VaultRecord) -> u64 {
    let mut total = (record.title.len() as u64)
        .saturating_add(record.username.len() as u64)
        .saturating_add(record.password.len() as u64)
        .saturating_add(opt_str_bytes(record.totp.as_ref()))
        .saturating_add(opt_str_bytes(record.url.as_ref()))
        .saturating_add(opt_str_bytes(record.notes.as_ref()));
    for tag in &record.tags {
        total = total.saturating_add(tag.len() as u64);
    }
    for field in &record.custom_fields {
        total = total
            .saturating_add(field.label.len() as u64)
            .saturating_add(field.value.len() as u64);
    }
    for entry in &record.password_history {
        total = total.saturating_add(entry.password.len() as u64);
    }
    match record.details.as_ref() {
        Some(crate::envelope::ItemDetails::PaymentCard(card)) => {
            total = total
                .saturating_add(card.cardholder_name.len() as u64)
                .saturating_add(opt_str_bytes(card.brand.as_ref()))
                .saturating_add(card.card_number.len() as u64)
                .saturating_add(opt_str_bytes(card.cvv.as_ref()))
                .saturating_add(opt_str_bytes(card.pin.as_ref()))
                .saturating_add(opt_str_bytes(card.billing_zip.as_ref()));
        }
        Some(crate::envelope::ItemDetails::Identity(identity)) => {
            for value in [
                Some(&identity.full_name),
                identity.email.as_ref(),
                identity.phone.as_ref(),
                identity.company.as_ref(),
                identity.address_line1.as_ref(),
                identity.address_line2.as_ref(),
                identity.city.as_ref(),
                identity.state_or_region.as_ref(),
                identity.postal_code.as_ref(),
                identity.country.as_ref(),
                identity.id_number.as_ref(),
            ] {
                total = total.saturating_add(opt_str_bytes(value));
            }
        }
        Some(crate::envelope::ItemDetails::SshKey(ssh)) => {
            total = total
                .saturating_add(ssh.public_key.len() as u64)
                .saturating_add(ssh.private_key.len() as u64)
                .saturating_add(opt_str_bytes(ssh.fingerprint.as_ref()))
                .saturating_add(opt_str_bytes(ssh.key_type.as_ref()));
        }
        Some(crate::envelope::ItemDetails::ApiCredential(api)) => {
            total = total
                .saturating_add(api.access_key_id.len() as u64)
                .saturating_add(opt_str_bytes(api.scope.as_ref()));
        }
        None => {}
    }
    if let Some(pk) = record.passkey.as_ref() {
        total = total
            .saturating_add(pk.credential_id_b64url.len() as u64)
            .saturating_add(pk.rp_id.len() as u64)
            .saturating_add(pk.rp_name.len() as u64)
            .saturating_add(pk.user_handle_b64url.len() as u64)
            .saturating_add(pk.user_name.len() as u64)
            .saturating_add(pk.user_display_name.len() as u64)
            .saturating_add(pk.private_key_seed_b64url.len() as u64)
            .saturating_add(pk.public_key_cose_b64url.len() as u64);
    }
    total
}

/// Fast-forwards `personal_clock` and per-folder `folder_clocks` to at least the persisted HLC
/// floors stored in `index` so newly minted local ticks never regress below merged history.
///
/// # Arguments
/// * `personal_clock` - Mutable personal-scope `HlcClock` to advance past `index.max_personal_hlc`.
/// * `folder_clocks` - Mutable map of shared-folder `HlcClock` instances keyed by folder UUID.
/// * `index` - Hydrated `InMemoryRuntimeIndex` carrying persisted HLC floors.
///
/// # Returns
/// `()` after observing all personal and shared-folder HLC floor timestamps.
pub(super) fn observe_clocks_from_index(
    personal_clock: &mut HlcClock,
    folder_clocks: &mut std::collections::BTreeMap<Uuid, HlcClock>,
    index: &InMemoryRuntimeIndex,
) {
    personal_clock.observe_local(&index.max_personal_hlc);
    for (fid, floor) in &index.folder_hlc_floors {
        let base = personal_clock.fork_with_same_node_id();
        folder_clocks
            .entry(*fid)
            .or_insert(base)
            .observe_local(floor);
    }
}

/// Verifies in `O(1)` via `SELECT COUNT(*) FROM vault_items` that the physical SQLite item table
/// matches `index.total_rows()`, maintains at least [`MIN_CHAFF_RESERVE`] decoys, and is quantized
/// to [`CHAFF_BUCKET_QUANTUM`].
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `index` - Authenticated `InMemoryRuntimeIndex` loaded from `SlotsManifest`.
///
/// # Returns
/// `Ok(())` when physical row counts match `index` and quantization invariants hold, or
/// [`VaultError::AuthenticationFailed`] if rows were added or deleted outside `SlotsManifest`.
pub(super) fn verify_item_pool_counts(
    conn: &Connection,
    index: &InMemoryRuntimeIndex,
) -> Result<(), VaultError> {
    if index.chaff_entries.len() < MIN_CHAFF_RESERVE {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected = index.total_rows()? as usize;
    if expected == 0 || !expected.is_multiple_of(CHAFF_BUCKET_QUANTUM) {
        return Err(VaultError::AuthenticationFailed);
    }
    let raw_count = conn
        .query_row("SELECT COUNT(*) FROM vault_items", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(VaultError::from)?;
    let actual = usize::try_from(raw_count).map_err(|_| VaultError::AuthenticationFailed)?;
    if actual != expected {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Cross-checks a full decrypted `MetadataScan` against every structural count, chaff
/// `(Uuid, revision)` pair, folder set, `file_parents` entry, and `shared_folder_members` map in
/// `index` to detect any substitution, replay, or partial-rollback tampering.
///
/// # Arguments
/// * `scanned` - Full `vault_items` scan result returned by `scan_metadata`.
/// * `index` - Authenticated `InMemoryRuntimeIndex` from `SlotsManifest`.
///
/// # Returns
/// `Ok(())` if `scanned` and `index` match identically, or `Err(VaultError::AuthenticationFailed)` otherwise.
pub(super) fn verify_scan_matches_index(
    scanned: &MetadataScan,
    index: &InMemoryRuntimeIndex,
) -> Result<(), VaultError> {
    let active_real = scanned
        .real
        .iter()
        .filter(|summary| summary.trashed_at_unix.is_none())
        .count();
    if scanned.index.len() != index.non_chaff_rows as usize
        || scanned.chaff.len() != index.chaff_entries.len()
        || scanned.real.len() != index.total_real_items as usize
        || active_real != index.active_real_items as usize
        || scanned.files.len() != index.file_parents.len()
        || scanned.folders.len() != index.shared_folder_ids.len()
        || scanned.personal_folders.len() != index.personal_folder_ids.len()
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected_chaff: std::collections::HashMap<Uuid, u64> =
        index.chaff_entries.iter().copied().collect();
    if expected_chaff.len() != index.chaff_entries.len()
        || !scanned
            .chaff
            .iter()
            .all(|(id, rev)| expected_chaff.get(id) == Some(rev))
        || !scanned
            .personal_folders
            .iter()
            .all(|pf| index.personal_folder_ids.contains(&pf.folder_id))
        || !scanned
            .folders
            .iter()
            .all(|sf| index.shared_folder_ids.contains(&sf.folder_id))
        || !scanned
            .files
            .iter()
            .all(|file| index.file_parents.get(&file.id) == Some(&file.parent_id))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut scanned_shared_members =
        std::collections::BTreeMap::<Uuid, std::collections::BTreeSet<Uuid>>::new();
    for &(id, kind, folder_id, _) in &scanned.index {
        if kind != RecordKind::SharedFolder
            && let Some(fid) = folder_id
        {
            scanned_shared_members.entry(fid).or_default().insert(id);
        }
    }
    if scanned_shared_members != index.shared_folder_members {
        return Err(VaultError::AuthenticationFailed);
    }
    if scanned.personal_folder_members != index.personal_folder_members
        || scanned.unresolved_personal_folder_members != index.unresolved_personal_folder_members
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut scanned_files_by_parent =
        std::collections::BTreeMap::<Uuid, std::collections::BTreeSet<Uuid>>::new();
    for file in &scanned.files {
        if let Some(pid) = file.parent_id {
            scanned_files_by_parent
                .entry(pid)
                .or_default()
                .insert(file.id);
        }
    }
    if scanned_files_by_parent != index.files_by_parent {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut scanned_trashed = std::collections::BTreeSet::new();
    for summary in &scanned.real {
        if summary.trashed_at_unix.is_some() {
            scanned_trashed.insert(summary.id);
        }
    }
    for file in &scanned.files {
        if file.trashed_at_unix.is_some() {
            scanned_trashed.insert(file.id);
        }
    }
    if scanned_trashed != index.trashed_record_ids
        || scanned.guardian_pass_ids != index.guardian_pass_ids
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Projects an [`ItemSummary`] for `record` inside an active SQLite transaction, reading attached
/// file records only when `index.file_parents` contains entries referencing `id`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `index` - Current `InMemoryRuntimeIndex` supplying `personal_folder_ids` and `file_parents`.
/// * `id` - UUID of the `RecordKind::Real` item being summarized.
/// * `record` - Decrypted `VaultRecord` for `id`.
///
/// # Returns
/// Projected [`ItemSummary`] matching [`Vault::get_item_summary`], or [`VaultError`] on file read failure.
pub(super) fn summarize_item_in_tx(
    conn: &Connection,
    record_key: &LockedKey,
    index: &InMemoryRuntimeIndex,
    id: Uuid,
    record: &VaultRecord,
) -> Result<ItemSummary, VaultError> {
    let effective_personal_folder_id = record
        .personal_folder_id
        .filter(|folder_id| index.personal_folder_ids.contains(folder_id));
    let item_is_trashed = record.trashed_at_unix.is_some();
    let mut attached_count = 0usize;
    let mut attached_bytes = 0u64;
    if let Some(child_ids) = index.files_by_parent.get(&id) {
        for file_id in child_ids {
            if let Some(file_record) = read_record_optional(conn, record_key, file_id)?
                && file_record.kind == RecordKind::File
            {
                let byte_len = file_record
                    .file
                    .as_ref()
                    .map_or(0, |meta| u64::from(meta.byte_len));
                let file_trashed = file_record.trashed_at_unix.is_some();
                if !item_is_trashed && !file_trashed {
                    attached_count = attached_count.saturating_add(1);
                    attached_bytes = attached_bytes.saturating_add(byte_len);
                } else if item_is_trashed {
                    attached_bytes = attached_bytes.saturating_add(byte_len);
                }
            }
        }
    }
    Ok(build_item_summary(
        id,
        record,
        effective_personal_folder_id,
        attached_count,
        attached_bytes,
    ))
}

/// Loads `(Header, Vec<KeySlot>, SlotsManifest, InMemoryRuntimeIndex)` inside an active
/// `BEGIN IMMEDIATE` transaction, reusing the nonce-, `slots_sha384`-, and `data_version`-verified
/// cached [`SlotsManifest`] and [`InMemoryRuntimeIndex`] when no external connection or uncached
/// internal write altered `vault_header`, `vault_key_slots`, or `vault_items`.
///
/// # Arguments
/// * `transaction` - Active `BEGIN IMMEDIATE` SQLite transaction.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `runtime_index` - Cached in-memory runtime index cell matching the prior `SlotsManifest`.
/// * `probe` - Prior `(was_items_verified, prior_cache)` snapshot from [`Vault::take_mutation_cache_probe`].
///
/// # Returns
/// Authenticated tuple `(Header, Vec<KeySlot>, SlotsManifest, InMemoryRuntimeIndex)`, or
/// [`VaultError::AuthenticationFailed`] if any header, slot, manifest, or row-count check fails.
pub(super) fn load_cached_transaction_state(
    transaction: &Transaction<'_>,
    dek: &LockedKey,
    runtime_index: &RefCell<InMemoryRuntimeIndex>,
    probe: (Option<i64>, Option<CachedManifestState>),
) -> Result<(Header, Vec<KeySlot>, SlotsManifest, InMemoryRuntimeIndex), VaultError> {
    let (was_items_verified, prior_cache) = probe;
    let tx_dv = sqlite_data_version(transaction)?;
    let slots = read_slots(transaction)?;
    let slots_hash = slots_sha384(&slots);
    if was_items_verified == Some(tx_dv)
        && let Some(cached) = prior_cache
        && cached.data_version == tx_dv
        && cached.slots_hash == slots_hash
    {
        let stamps = read_header_manifest_stamps(transaction)?;
        if bool::from(
            stamps
                .identity_commitment()
                .ct_eq(&cached.identity_commitment),
        ) && cached.manifest_salt == stamps.slots_manifest_salt
            && cached.manifest_nonce == stamps.slots_manifest_nonce
        {
            let next_index = runtime_index.borrow().clone();
            return Ok((
                stamps.into_stamp_only_header(),
                slots,
                cached.into_hydrated_manifest(),
                next_index,
            ));
        }
    }
    let header = read_header(transaction)?;
    let manifest = verify_slots_manifest(dek, &header, &slots)?;
    let index = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
    verify_item_pool_counts(transaction, &index)?;
    Ok((header, slots, manifest, index))
}

/// Tuple `(slots_manifest_salt, slots_manifest_nonce, slots_sha384)` authenticating a cached [`SlotsManifest`].
pub(super) type ManifestCacheStamp = ([u8; 32], [u8; 12], [u8; 48]);

/// Serializes `index` into `manifest.runtime_index`, records `dirty_ids`, marks rotated Velocity
/// Guard exposure targets remediated, validates sync and security state, seals `manifest` under a
/// fresh single-use subkey, updates `vault_header`, and returns `(salt, nonce, slots_sha384)` for
/// `manifest_cache` stamping.
///
/// # Arguments
/// * `transaction` - Active `BEGIN IMMEDIATE` SQLite transaction.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `header_slots` - Tuple `(&Header, &[KeySlot])` supplying `identity_commitment` and `slots_sha384` AAD.
/// * `manifest` - Mutable `SlotsManifest` to update and re-encrypt.
/// * `index` - Updated `InMemoryRuntimeIndex` reflecting all row transitions in `transaction`.
/// * `dirty_and_rotated` - Tuple `(dirty_ids, rotated_targets)` tracking blind-sync dirty records and remediated secrets.
///
/// # Returns
/// [`ManifestCacheStamp`] once `vault_header` is updated, or [`VaultError`] on dirty-set overflow,
/// validation error, or SQLite failure.
pub(super) fn commit_transaction_manifest_stamped(
    transaction: &Transaction<'_>,
    dek: &LockedKey,
    header_slots: (&Header, &[KeySlot]),
    manifest: &mut SlotsManifest,
    index: &InMemoryRuntimeIndex,
    dirty_and_rotated: (&[Uuid], &[Uuid]),
) -> Result<ManifestCacheStamp, VaultError> {
    let (header, slots) = header_slots;
    let (dirty_ids, rotated_targets) = dirty_and_rotated;
    manifest.runtime_index = index.to_persisted()?;
    for id in dirty_ids {
        manifest.sync_state.dirty_record_ids.insert(*id);
    }
    manifest
        .sync_state
        .dirty_shared_records
        .retain(|fid, ids| index.shared_folder_ids.contains(fid) && !ids.is_empty());
    manifest
        .sync_state
        .full_shared_checkpoint_folders
        .retain(|fid| index.shared_folder_ids.contains(fid));
    let dirty_shared_total = manifest
        .sync_state
        .dirty_shared_records
        .values()
        .map(std::collections::BTreeSet::len)
        .try_fold(0usize, usize::checked_add)
        .ok_or(VaultError::Crypto(
            "too many unsynced changes pending; sync your Vault Data Folder first",
        ))?;
    if manifest.sync_state.dirty_record_ids.len() > sync_engine::MAX_DIRTY_RECORD_IDS
        || dirty_shared_total > sync_engine::MAX_DIRTY_RECORD_IDS
        || manifest.sync_state.dirty_shared_records.len() > MAX_INDEX_SHARED_FOLDERS
        || manifest.sync_state.full_shared_checkpoint_folders.len() > MAX_INDEX_SHARED_FOLDERS
    {
        return Err(VaultError::Crypto(
            "too many unsynced changes pending; sync your Vault Data Folder first",
        ));
    }
    if !rotated_targets.is_empty() {
        for incident in &mut manifest.security_state.harvest_incidents {
            for item in &mut incident.exposed_items {
                if !item.rotated_since_incident && rotated_targets.contains(&item.id) {
                    item.rotated_since_incident = true;
                }
            }
        }
    }
    sync_engine::validate_sync_state(&manifest.sync_state)?;
    manifest.security_state.validate()?;
    let hash = slots_sha384(slots);
    let wrapped = wrap_slots_manifest(
        dek,
        FORMAT_VERSION,
        manifest,
        &header.identity_commitment(),
        &hash,
    )?;
    let updated = transaction.execute(
        "UPDATE vault_header
         SET slots_manifest_salt = ?1, slots_manifest_nonce = ?2, wrapped_slots_manifest = ?3
         WHERE id = 1",
        params![
            wrapped.salt.as_slice(),
            wrapped.nonce.as_slice(),
            wrapped.ciphertext
        ],
    )?;
    if updated != 1 {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok((wrapped.salt, wrapped.nonce, hash))
}

/// Projects a single decrypted [`VaultRecord`] into an optional [`crate::lookout::BreachAuditCandidate`]
/// carrying its zeroizing SHA-1 password digest, normalized email, and `coyote.v2.watchtower-hmac`
/// cache tags (skipping non-`Real` or trashed records).
///
/// # Arguments
/// * `item_id` - Primary-key [`Uuid`] of the decrypted `vault_items` row.
/// * `record` - Validated non-chaff [`VaultRecord`].
/// * `hmac_key` - Page-locked `coyote.v2.watchtower-hmac` session subkey.
///
/// # Returns
/// `Some(BreachAuditCandidate)` for active non-trashed `RecordKind::Real` records, or `None` otherwise.
pub(super) fn project_breach_candidate_from_record(
    item_id: &Uuid,
    record: &VaultRecord,
    hmac_key: &LockedKey,
) -> Option<crate::lookout::BreachAuditCandidate> {
    use sha1::Sha1;

    if record.kind != RecordKind::Real || record.trashed_at_unix.is_some() {
        return None;
    }
    let password_updated_at_unix = record
        .clocks
        .as_ref()
        .and_then(|clocks| {
            (clocks.password.wall_ms > 0)
                .then(|| i64::try_from(clocks.password.wall_ms / 1000).ok())
                .flatten()
        })
        .unwrap_or(record.updated_at_unix);
    let (password_sha1, password_hmac_tag) =
        if matches!(record.item_type, ItemType::Login | ItemType::ApiCredential)
            && !record.password.is_empty()
        {
            let mut sha1_out = Zeroizing::new([0u8; 20]);
            let mut digest = Sha1::digest(record.password.as_bytes());
            sha1_out.copy_from_slice(digest.as_slice());
            digest.zeroize();
            let tag = blake3_keyed_tag(
                hmac_key,
                &[
                    b"breach\0",
                    b"P",
                    item_id.as_bytes(),
                    record.password.as_bytes(),
                ],
            );
            (Some(sha1_out), Some(tag))
        } else {
            (None, None)
        };
    let raw_email = if !record.username.is_empty() && looks_like_email_addr(&record.username) {
        Some(Zeroizing::new(record.username.trim().to_ascii_lowercase()))
    } else if let Some(crate::envelope::ItemDetails::Identity(identity)) = &record.details
        && let Some(addr) = identity.email.as_deref()
        && looks_like_email_addr(addr)
    {
        Some(Zeroizing::new(addr.trim().to_ascii_lowercase()))
    } else {
        None
    };
    let email_hmac_tag = raw_email.as_ref().map(|addr| {
        blake3_keyed_tag(
            hmac_key,
            &[b"breach\0", b"E", item_id.as_bytes(), addr.as_bytes()],
        )
    });
    Some(crate::lookout::BreachAuditCandidate {
        item_id: *item_id,
        title: record.title.clone(),
        item_type: record.item_type,
        password_updated_at_unix,
        url: record.url.clone(),
        email: raw_email,
        password_sha1,
        password_hmac_tag,
        email_hmac_tag,
    })
}

/// Records outbound shared-folder `0x05` delta or `0x06` full-checkpoint dirty queues inside
/// `DEK`-encrypted [`crate::sync::CloudSyncState`] for a local record transition `(previous -> current)`.
///
/// # Arguments
/// * `sync_state` - Mutable [`crate::sync::CloudSyncState`] inside an active `BEGIN IMMEDIATE` transaction.
/// * `index` - Updated [`InMemoryRuntimeIndex`] reflecting `current` in `shared_folder_ids`.
/// * `id` - Primary-key [`Uuid`] of the mutated record.
/// * `previous` - Prior decrypted [`VaultRecord`] (`None` on insert).
/// * `current` - Resulting [`VaultRecord`] (`None` on physical row removal during tombstone compaction).
///
/// # Returns
/// `()` after updating `dirty_shared_records` and `full_shared_checkpoint_folders` in place.
pub(super) fn record_shared_sync_transition(
    sync_state: &mut crate::sync::CloudSyncState,
    index: &InMemoryRuntimeIndex,
    id: Uuid,
    previous: Option<&VaultRecord>,
    current: Option<&VaultRecord>,
) {
    if let Some(prev) = previous {
        if prev.kind == RecordKind::SharedFolder && current.is_none() {
            let fid = prev.folder_id.unwrap_or(id);
            sync_state.dirty_shared_records.remove(&fid);
            sync_state.full_shared_checkpoint_folders.remove(&fid);
        } else if prev.kind != RecordKind::SharedFolder
            && let Some(old_fid) = prev.folder_id
            && (current.is_none() || current.and_then(|rec| rec.folder_id) != Some(old_fid))
        {
            if let Some(records) = sync_state.dirty_shared_records.get_mut(&old_fid) {
                records.remove(&id);
                if records.is_empty() {
                    sync_state.dirty_shared_records.remove(&old_fid);
                }
            }
            if index.shared_folder_ids.contains(&old_fid) {
                sync_state.full_shared_checkpoint_folders.insert(old_fid);
            }
        }
    }
    if let Some(curr) = current {
        if curr.kind == RecordKind::SharedFolder {
            let fid = curr.folder_id.unwrap_or(id);
            sync_state.full_shared_checkpoint_folders.insert(fid);
        } else if matches!(
            curr.kind,
            RecordKind::Real | RecordKind::File | RecordKind::Tombstone
        ) && let Some(fid) = curr.folder_id
            && index.shared_folder_ids.contains(&fid)
        {
            sync_state
                .dirty_shared_records
                .entry(fid)
                .or_default()
                .insert(id);
        }
    }
}

/// Advances and returns a monotonic [`HlcTimestamp`] from either `personal_clock` (`folder_id == None`)
/// or the corresponding `folder_clocks` entry (seeded with the personal HLC floor and node ID).
///
/// # Arguments
/// * `personal_clock` - Mutable personal-scope `HlcClock`.
/// * `folder_clocks` - Mutable map of per-shared-folder `HlcClock` instances.
/// * `folder_id` - Optional shared-folder UUID selecting folder-scoped causality.
///
/// # Returns
/// Next monotonic [`HlcTimestamp`] stamped with the current UTC millisecond wall clock, or
/// [`VaultError`] if system time precedes the Unix epoch or logical counter overflows.
pub(super) fn next_hlc_tick_from_clocks(
    personal_clock: &mut HlcClock,
    folder_clocks: &mut std::collections::BTreeMap<Uuid, HlcClock>,
    folder_id: Option<Uuid>,
) -> Result<HlcTimestamp, VaultError> {
    let now = current_wall_ms()?;
    if let Some(fid) = folder_id {
        let personal_floor = personal_clock.last();
        let base = personal_clock.fork_with_same_node_id();
        let folder_clock = folder_clocks.entry(fid).or_insert(base);
        folder_clock.observe_local(&personal_floor);
        folder_clock.tick(now)
    } else {
        personal_clock.tick(now)
    }
}

/// Borrowed pair of mutable personal and per-shared-folder HLC clocks passed into `scan_metadata`.
pub(super) type ScopedClockRefs<'a> = (
    &'a mut HlcClock,
    &'a mut std::collections::BTreeMap<Uuid, HlcClock>,
);

/// Parses a strictly lowercase hyphenated 36-character UUID string from SQLite primary-key text,
/// rejecting uppercase, non-hyphenated, or non-canonical representations as tampering.
///
/// # Arguments
/// * `raw` - Raw SQLite primary-key string (`slot_id` or `block_id`).
///
/// # Returns
/// Parsed canonical `Uuid`, or `Err(VaultError::AuthenticationFailed)` if `raw` is not lowercase hyphenated.
pub(super) fn parse_canonical_uuid(raw: &str) -> Result<Uuid, VaultError> {
    let parsed = Uuid::parse_str(raw).map_err(|_| VaultError::AuthenticationFailed)?;
    let mut uuid_buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
    if parsed.hyphenated().encode_lower(&mut uuid_buf) != raw {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(parsed)
}

/// Parses a `vault_items.id` primary-key string, mapping `INTEGRATION_SETTINGS_ROW_KEY` to
/// `INTEGRATION_SETTINGS_RECORD_ID` while rejecting raw UUID strings equal to that reserved ID.
///
/// # Arguments
/// * `raw` - Raw `vault_items.id` column text.
///
/// # Returns
/// Canonical `Uuid` for the row, or `Err(VaultError::AuthenticationFailed)` if malformed or colliding.
pub(super) fn parse_record_row_id(raw: &str) -> Result<Uuid, VaultError> {
    if raw == INTEGRATION_SETTINGS_ROW_KEY {
        return Ok(INTEGRATION_SETTINGS_RECORD_ID);
    }
    if raw == EMERGENCY_POLICY_ROW_KEY {
        return Ok(EMERGENCY_POLICY_RECORD_ID);
    }
    let parsed = parse_canonical_uuid(raw)?;
    if is_reserved_system_record_id(&parsed) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(parsed)
}

/// Decodes `FileMeta.local_storage.block_ids_base64`, verifies the chunk count matches
/// `ceil(max(byte_len, 1) / 65536)`, and inserts each unique block UUID into `live_file_blocks`.
///
/// # Arguments
/// * `record` - Decrypted `RecordKind::File` record to inspect.
/// * `live_file_blocks` - Accumulator set enforcing global block-ID uniqueness across all live files.
///
/// # Returns
/// `Ok(())` if the file's local block list is well-formed and disjoint from other files, or
/// `Err(VaultError::AuthenticationFailed)` on count mismatch or duplicate block reuse.
pub(super) fn collect_and_verify_live_file_blocks(
    record: &VaultRecord,
    live_file_blocks: &mut std::collections::BTreeSet<Uuid>,
) -> Result<(), VaultError> {
    let meta = record
        .file
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let Some(storage) = meta.local_storage.as_ref() else {
        return Ok(());
    };
    let block_ids = decode_file_block_ids(&storage.block_ids_base64)?;
    let expected = (meta.byte_len as usize)
        .max(1)
        .div_ceil(crate::files::FILE_BLOCK_SIZE);
    if block_ids.len() != expected {
        return Err(VaultError::AuthenticationFailed);
    }
    for block_id in block_ids {
        if !live_file_blocks.insert(block_id) {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    Ok(())
}

/// Verifies `BlocksManifest` against the sorted `SHA-384` digest of `vault_blocks` and confirms
/// that `live_file_blocks` and `BlocksManifest` chaff block IDs form an exact disjoint partition
/// of all rows in `vault_blocks`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `live_file_blocks` - Set of all `block_id` UUIDs referenced by live `RecordKind::File` rows.
///
/// # Returns
/// `Ok(())` when every `vault_blocks` row is accounted for as either live file data or manifest chaff,
/// or `Err(VaultError::AuthenticationFailed)` on orphan, missing, or overlapping blocks.
pub(super) fn verify_block_pool_partition(
    conn: &Connection,
    dek: &LockedKey,
    live_file_blocks: &std::collections::BTreeSet<Uuid>,
) -> Result<(), VaultError> {
    verify_block_pool_blocks(conn, dek, live_file_blocks, true)
}

/// Streams `vault_blocks`, unwraps `BlocksManifest` under `dek`, and verifies `live_file_blocks`
/// against `chaff_ids` (enforcing exact disjoint partition cardinality when `exact_partition` is
/// `true`, or non-chaff subset membership when `exact_partition` is `false`).
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `live_file_blocks` - Complete or filtered set of `block_id` UUIDs from `RecordKind::File` rows.
/// * `exact_partition` - `true` when `live_file_blocks` covers every `RecordKind::File` in the vault.
///
/// # Returns
/// `Ok(())` when `vault_blocks` and `BlocksManifest` satisfy all block invariants, or
/// `Err(VaultError::AuthenticationFailed)` on orphan, missing, or overlapping blocks.
pub(super) fn verify_block_pool_blocks(
    conn: &Connection,
    dek: &LockedKey,
    live_file_blocks: &std::collections::BTreeSet<Uuid>,
    exact_partition: bool,
) -> Result<(), VaultError> {
    let header = read_header(conn)?;
    let (hash, row_tags) = stream_blocks_row_tags(conn)?;
    let total = row_tags.len();
    let manifest = unwrap_blocks_manifest(
        dek,
        &header.blocks_manifest,
        &header.identity_commitment(),
        &hash,
    )?;
    let chaff_ids = decode_manifest_block_ids(&manifest.chaff_ids_base64)?;
    let unique_chaff: std::collections::BTreeSet<Uuid> = chaff_ids.iter().copied().collect();
    let combined = live_file_blocks.len().saturating_add(unique_chaff.len());
    let count_invalid = if exact_partition {
        combined != total
    } else {
        combined > total
    };
    if manifest.version != FORMAT_VERSION
        || manifest.total_blocks as usize != total
        || chaff_ids.len() < MIN_BLOCK_CHAFF_RESERVE
        || unique_chaff.len() != chaff_ids.len()
        || count_invalid
        || unique_chaff.iter().any(|id| live_file_blocks.contains(id))
        || !unique_chaff.iter().all(|id| row_tags.contains_key(id))
        || !live_file_blocks.iter().all(|id| row_tags.contains_key(id))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Projects a decrypted `RecordKind::Real` `VaultRecord` into a secret-free [`ItemSummary`],
/// extracting `ItemLink` targets, custom field labels, expiration metadata, and total byte size.
///
/// # Arguments
/// * `id` - Primary-key UUID of the item.
/// * `record` - Decrypted `RecordKind::Real` record.
/// * `effective_personal_folder_id` - Validated personal folder UUID (`None` if unfiled or dangling).
/// * `attachment_count` - Active attachment count computed for this item (`0` if the item is trashed).
/// * `attachment_bytes` - Aggregate byte size of attachments counted toward this item.
///
/// # Returns
/// Constructed [`ItemSummary`] ready for list rendering without retaining secret values.
pub(super) fn build_item_summary(
    id: Uuid,
    record: &VaultRecord,
    effective_personal_folder_id: Option<Uuid>,
    attachment_count: usize,
    attachment_bytes: u64,
) -> ItemSummary {
    let record_bytes = record_logical_size_bytes(record);
    let mut linked_item_ids = Vec::new();
    let mut linked_item_labels = Vec::new();
    let mut additional_urls = Vec::new();
    for field in &record.custom_fields {
        if field.kind == CustomFieldKind::Url {
            let trimmed = field.value.trim();
            if !trimmed.is_empty() {
                additional_urls.push(trimmed.to_owned());
            }
        } else if field.kind == CustomFieldKind::ItemLink
            && let Ok(target_id) = Uuid::parse_str(&field.value)
        {
            linked_item_ids.push(target_id);
            let label = field.label.trim();
            linked_item_labels.push(if label.is_empty() {
                "Linked item".to_owned()
            } else {
                label.to_owned()
            });
        }
    }
    let (ssh_public_key_blob_base64, ssh_fingerprint, ssh_agent_enabled) = match &record.details {
        Some(crate::envelope::ItemDetails::SshKey(ssh)) => {
            let (blob_b64, fp) = if ssh.ssh_agent_enabled && !ssh.public_key.trim().is_empty() {
                match crate::ssh::extract_ssh_public_key_blob(Some(ssh.public_key.as_str()), None) {
                    Ok((blob, computed_fp)) => (
                        Some(base64::engine::general_purpose::STANDARD.encode(&blob)),
                        ssh.fingerprint.clone().or(Some(computed_fp)),
                    ),
                    Err(_) => (None, ssh.fingerprint.clone()),
                }
            } else {
                (None, ssh.fingerprint.clone())
            };
            (blob_b64, fp, ssh.ssh_agent_enabled)
        }
        _ => (None, None, false),
    };
    ItemSummary {
        id,
        revision: record.revision,
        title: record.title.clone(),
        username: record.username.clone(),
        item_type: record.item_type,
        subtitle: record.subtitle(),
        has_totp: record.totp.is_some(),
        require_step_up: record.require_step_up,
        has_password: record_has_primary_secret(record),
        favorite: record.favorite,
        personal_folder_id: effective_personal_folder_id,
        tags: record.tags.clone(),
        url: record.url.clone(),
        additional_urls,
        updated_at_unix: record.updated_at_unix,
        trashed_at_unix: record.trashed_at_unix,
        linked_item_ids,
        linked_item_labels,
        ssh_public_key_blob_base64,
        ssh_fingerprint,
        ssh_agent_enabled,
        has_passkey: record.passkey.is_some(),
        passkey_rp_id: record.passkey.as_ref().map(|pk| pk.rp_id.clone()),
        passkey_credential_id_b64url: record
            .passkey
            .as_ref()
            .map(|pk| pk.credential_id_b64url.clone()),
        passkey_user_name: record.passkey.as_ref().map(|pk| pk.user_name.clone()),
        passkey_user_handle_b64url: record
            .passkey
            .as_ref()
            .map(|pk| pk.user_handle_b64url.clone()),
        folder_id: record.folder_id,
        attachment_count,
        attachment_bytes,
        total_size_bytes: record_bytes.saturating_add(attachment_bytes),
        expires_at_unix: record_expires_at_unix(record),
        custom_field_labels: record
            .custom_fields
            .iter()
            .filter(|field| field.kind != CustomFieldKind::ItemLink)
            .map(|field| field.label.clone())
            .collect(),
    }
}

/// Number of encrypted `vault_items` rows streamed per SQLite batch into `project_scan_batch`.
pub(super) const PARALLEL_SCAN_BATCH_ROWS: usize = 4096;
/// Bounded `512`-row cursor batch size used by [`Vault::visit_summaries_streaming`] to keep peak
/// summary memory `< 2 MB` inside `< 20 MB` mobile AutoFill Jetsam envelopes.
pub(super) const STREAMING_SUMMARY_BATCH_ROWS: usize = 512;
/// Minimum batch size (`256` rows) required before spawning scoped parallel worker threads.
pub(super) const PARALLEL_SCAN_MIN_ROWS: usize = 256;
/// Upper cap (`8`) on scoped worker threads used by `project_scan_batch`.
pub(super) const PARALLEL_SCAN_MAX_WORKERS: usize = 8;

/// Raw `(row_id, nonce, ciphertext)` tuple streamed from `vault_items` prior to AEAD decryption.
pub(super) type RawScanRow = (Uuid, [u8; XCHACHA_NONCE_BYTES], Vec<u8>);

/// Per-row summary projection produced by worker threads during `scan_metadata` after zeroizing
/// the transient `VaultRecord`.
pub(super) struct ProjectedScanRow {
    pub(super) id: Uuid,
    pub(super) kind: RecordKind,
    pub(super) folder_id: Option<Uuid>,
    pub(super) max_hlc: HlcTimestamp,
    pub(super) chaff_revision: u64,
    pub(super) parent_id: Option<Uuid>,
    pub(super) file_blocks: Vec<Uuid>,
    pub(super) file_bytes: u64,
    pub(super) file_trashed: bool,
    pub(super) tombstone: Option<(i64, u64)>,
    pub(super) real_summary: Option<ItemSummary>,
    pub(super) file_summary: Option<FileSummary>,
    pub(super) personal_folder: Option<PersonalFolderSummary>,
    pub(super) shared_folder: Option<SharedFolderSummary>,
}

impl Drop for ProjectedScanRow {
    /// Zeroizes any unconsumed summary, folder, HLC, or tombstone metadata remaining inside a
    /// `ProjectedScanRow` (including on early-error unwinds).
    ///
    /// # Arguments
    /// * `self` - Projected scan row leaving scope.
    ///
    /// # Returns
    /// `()` after scrubbing all remaining scalar and summary fields.
    fn drop(&mut self) {
        self.max_hlc.zeroize();
        self.chaff_revision.zeroize();
        self.file_bytes.zeroize();
        self.file_trashed.zeroize();
        if let Some((mut updated_at, mut wall_ms)) = self.tombstone.take() {
            updated_at.zeroize();
            wall_ms.zeroize();
        }
        if let Some(mut summary) = self.real_summary.take() {
            summary.zeroize();
        }
        if let Some(mut summary) = self.file_summary.take() {
            summary.zeroize();
        }
        if let Some(mut folder) = self.personal_folder.take() {
            folder.zeroize();
        }
        if let Some(mut folder) = self.shared_folder.take() {
            folder.name.zeroize();
            folder.key_epoch.zeroize();
            folder.member_count.zeroize();
            folder.is_owner.zeroize();
        }
    }
}

/// Decodes and validates the vector of local `vault_blocks` UUIDs for a `RecordKind::File` record
/// inside a parallel scan worker before cross-row deduplication.
///
/// # Arguments
/// * `record` - Decrypted `RecordKind::File` record.
///
/// # Returns
/// `Vec<Uuid>` of local chunk block IDs (empty if `local_storage` is `None`), or
/// `Err(VaultError::AuthenticationFailed)` if the chunk count disagrees with `byte_len`.
pub(super) fn collect_live_file_blocks_vec(record: &VaultRecord) -> Result<Vec<Uuid>, VaultError> {
    let meta = record
        .file
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let Some(storage) = meta.local_storage.as_ref() else {
        return Ok(Vec::new());
    };
    let block_ids = decode_file_block_ids(&storage.block_ids_base64)?;
    let expected = (meta.byte_len as usize)
        .max(1)
        .div_ceil(crate::files::FILE_BLOCK_SIZE);
    if block_ids.len() != expected {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(block_ids)
}

/// Decrypts a single `RawScanRow` using reusable `scratch` memory, validates its wire schema,
/// projects its non-secret summary/index metadata into a `ProjectedScanRow`, and immediately
/// zeroizes the full `VaultRecord`.
///
/// # Arguments
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `owner_fingerprint` - Optional short public-key fingerprint used to compute `SharedFolderSummary::is_owner`.
/// * `row` - Borrowed `(id, nonce, ciphertext)` tuple read from `vault_items`.
/// * `scratch` - Reusable `Zeroizing<Vec<u8>>` decryption buffer avoiding per-row heap churn.
///
/// # Returns
/// `ProjectedScanRow` containing only non-secret summary and index fields, or
/// [`VaultError::AuthenticationFailed`] if AEAD authentication or wire validation fails.
pub(super) fn project_scan_row(
    record_key: &LockedKey,
    owner_fingerprint: Option<&str>,
    row: &RawScanRow,
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<ProjectedScanRow, VaultError> {
    let (id, nonce, ciphertext) = row;
    let mut record =
        decrypt_record_with_scratch(record_key, id, nonce, ciphertext.as_slice(), scratch)?;
    let kind = record.kind;
    let folder_id = record.folder_id;
    let max_hlc = record.max_hlc();
    if kind == RecordKind::Chaff {
        let chaff_revision = record.revision;
        record.zeroize();
        return Ok(ProjectedScanRow {
            id: *id,
            kind,
            folder_id,
            max_hlc,
            chaff_revision,
            parent_id: None,
            file_blocks: Vec::new(),
            file_bytes: 0,
            file_trashed: false,
            tombstone: None,
            real_summary: None,
            file_summary: None,
            personal_folder: None,
            shared_folder: None,
        });
    }
    if let Err(error) = validate_wire_record(id, &record) {
        record.zeroize();
        return Err(error);
    }
    let file_blocks = if kind == RecordKind::File {
        match collect_live_file_blocks_vec(&record) {
            Ok(blocks) => blocks,
            Err(error) => {
                record.zeroize();
                return Err(error);
            }
        }
    } else {
        Vec::new()
    };
    let parent_id = record.file.as_ref().and_then(|meta| meta.parent_id);
    let file_bytes = record
        .file
        .as_ref()
        .map_or(0, |meta| u64::from(meta.byte_len));
    let file_trashed = record.trashed_at_unix.is_some();
    let tombstone =
        (kind == RecordKind::Tombstone).then_some((record.updated_at_unix, record.hlc.wall_ms));
    let real_summary = (kind == RecordKind::Real)
        .then(|| build_item_summary(*id, &record, record.personal_folder_id, 0, 0));
    let projected_file = file_summary(*id, &record);
    let personal_folder = (kind == RecordKind::PersonalFolder).then(|| PersonalFolderSummary {
        folder_id: *id,
        revision: record.revision,
        name: record.title.clone(),
        updated_at_unix: record.updated_at_unix,
    });
    let shared_folder = if kind == RecordKind::SharedFolder
        && let Some(meta) = &record.shared_folder
    {
        Some(SharedFolderSummary {
            folder_id: record.folder_id.unwrap_or(*id),
            name: record.title.clone(),
            key_epoch: meta.key_epoch,
            member_count: meta.members.len(),
            is_owner: owner_fingerprint
                .is_some_and(|fingerprint| meta.owner_fingerprint == fingerprint),
        })
    } else {
        None
    };
    record.zeroize();
    Ok(ProjectedScanRow {
        id: *id,
        kind,
        folder_id,
        max_hlc,
        chaff_revision: 0,
        parent_id,
        file_blocks,
        file_bytes,
        file_trashed,
        tombstone,
        real_summary,
        file_summary: projected_file,
        personal_folder,
        shared_folder,
    })
}

/// Decrypts and projects a batch of `RawScanRow` items either single-threaded (`< 256` rows) or
/// in parallel across up to `8` scoped worker threads (`std::thread::scope`), giving each worker
/// its own `Zeroizing<Vec<u8>>` scratch buffer and preserving deterministic row order.
///
/// # Arguments
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey shared read-only across workers.
/// * `owner_fingerprint` - Optional short public-key fingerprint for shared-folder ownership flags.
/// * `batch` - Slice of up to `4,096` raw `(id, nonce, ciphertext)` rows read from SQLite.
/// * `scratch` - Caller's reusable `Zeroizing<Vec<u8>>` decryption buffer used on the single-threaded path.
///
/// # Returns
/// Ordered `Vec<ProjectedScanRow>` matching `batch`, or [`VaultError::AuthenticationFailed`] if any
/// row fails AEAD authentication, wire validation, or worker execution.
pub(super) fn project_scan_batch(
    record_key: &LockedKey,
    owner_fingerprint: Option<&str>,
    batch: &[RawScanRow],
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<Vec<ProjectedScanRow>, VaultError> {
    let workers = if batch.len() >= PARALLEL_SCAN_MIN_ROWS {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .clamp(1, PARALLEL_SCAN_MAX_WORKERS)
    } else {
        1
    };
    if workers <= 1 {
        let mut projected = Vec::with_capacity(batch.len());
        for row in batch {
            projected.push(project_scan_row(
                record_key,
                owner_fingerprint,
                row,
                scratch,
            )?);
        }
        return Ok(projected);
    }
    let chunk_len = batch.len().div_ceil(workers).max(1);
    std::thread::scope(|scope| -> Result<Vec<ProjectedScanRow>, VaultError> {
        let mut handles = Vec::with_capacity(workers);
        for slice in batch.chunks(chunk_len) {
            handles.push(
                scope.spawn(move || -> Result<Vec<ProjectedScanRow>, VaultError> {
                    let mut worker_scratch = Zeroizing::new(Vec::with_capacity(2048));
                    let mut out = Vec::with_capacity(slice.len());
                    for row in slice {
                        out.push(project_scan_row(
                            record_key,
                            owner_fingerprint,
                            row,
                            &mut worker_scratch,
                        )?);
                    }
                    Ok(out)
                }),
            );
        }
        let mut combined = Vec::with_capacity(batch.len());
        for handle in handles {
            let chunk = handle
                .join()
                .map_err(|_| VaultError::AuthenticationFailed)??;
            combined.extend(chunk);
        }
        Ok(combined)
    })
}

/// Folds a batch of `ProjectedScanRow` items sequentially into `MetadataScan`, advancing optional
/// HLC clocks, enforcing global `output.live_file_blocks` uniqueness, and accumulating active vs.
/// trashed attachment counts and byte totals per parent item.
///
/// # Arguments
/// * `projected` - Ordered batch of decrypted row projections from `project_scan_batch`.
/// * `output` - Mutable `MetadataScan` accumulator receiving summaries, index entries, tombstones,
///   chaff, and `live_file_blocks`.
/// * `clocks` - Optional mutable personal and per-shared-folder `HlcClock` references to observe row HLCs.
/// * `personal_folder_ids` - Set of discovered `RecordKind::PersonalFolder` UUIDs for post-scan link filtering.
/// * `attachment_totals` - Map from `parent_id` to `(active_count, active_bytes, trashed_bytes)`.
///
/// # Returns
/// `Ok(())` when all batch rows fold cleanly, or `Err(VaultError::AuthenticationFailed)` on duplicate file block IDs.
pub(super) fn fold_projected_scan_rows(
    projected: Vec<ProjectedScanRow>,
    output: &mut MetadataScan,
    clocks: &mut Option<ScopedClockRefs<'_>>,
    personal_folder_ids: &mut std::collections::HashSet<Uuid>,
    attachment_totals: &mut std::collections::HashMap<Uuid, (usize, u64, u64)>,
) -> Result<(), VaultError> {
    for mut row in projected {
        if let Some((personal_clock, folder_clocks)) = clocks.as_mut() {
            if let Some(fid) = row.folder_id {
                let base = personal_clock.fork_with_same_node_id();
                folder_clocks
                    .entry(fid)
                    .or_insert(base)
                    .observe_local(&row.max_hlc);
            } else {
                personal_clock.observe_local(&row.max_hlc);
            }
        }
        if row.kind == RecordKind::Chaff {
            output.chaff.push((row.id, row.chaff_revision));
            continue;
        }
        let file_blocks = std::mem::take(&mut row.file_blocks);
        for block_id in file_blocks {
            if !output.live_file_blocks.insert(block_id) {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        output
            .index
            .push((row.id, row.kind, row.folder_id, row.parent_id));
        if row.kind == RecordKind::File
            && let Some(pid) = row.parent_id
        {
            let totals = attachment_totals.entry(pid).or_insert((0, 0, 0));
            if !row.file_trashed {
                totals.0 = totals.0.saturating_add(1);
                totals.1 = totals.1.saturating_add(row.file_bytes);
            } else {
                totals.2 = totals.2.saturating_add(row.file_bytes);
            }
        }
        if let Some((updated_at_unix, wall_ms)) = row.tombstone.take() {
            output.tombstones.push((row.id, updated_at_unix, wall_ms));
        }
        if let Some(summary) = row.real_summary.take() {
            if let Some(pfid) = summary.personal_folder_id {
                output
                    .personal_folder_members
                    .entry(pfid)
                    .or_default()
                    .insert(row.id);
            }
            output.real.push(summary);
        }
        if let Some(summary) = row.file_summary.take() {
            output.files.push(summary);
        }
        if let Some(pf) = row.personal_folder.take() {
            personal_folder_ids.insert(row.id);
            output.personal_folders.push(pf);
        }
        if let Some(sf) = row.shared_folder.take() {
            output.folders.push(sf);
        }
        if row.kind == RecordKind::GuardianPass {
            output.guardian_pass_ids.insert(row.id);
        }
    }
    Ok(())
}

/// Streams all rows from `vault_items ORDER BY id` in `4,096`-row cursor batches, decrypts and
/// projects summaries across multi-core worker threads, reconciles personal-folder links and
/// attachment byte totals, enforces `64`-row chaff quantization, and optionally verifies the
/// complete `vault_blocks` partition against `BlocksManifest`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `keys` - Borrowed `VaultKeyRing` providing `DEK` and `record_key`.
/// * `clocks` - Optional mutable personal and per-shared-folder `HlcClock` references to observe scanned HLCs.
/// * `owner_fingerprint` - Optional short public-key fingerprint for shared-folder ownership resolution.
/// * `verify_blocks` - When `true`, also runs `verify_block_pool_partition` over discovered file block IDs.
///
/// # Returns
/// Validated `MetadataScan` projection across the entire `vault_items` pool, or
/// [`VaultError::AuthenticationFailed`] if any row, duplicate ID, chaff invariant, or block manifest fails.
pub(super) fn scan_metadata(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    mut clocks: Option<ScopedClockRefs<'_>>,
    owner_fingerprint: Option<&str>,
    verify_blocks: bool,
) -> Result<MetadataScan, VaultError> {
    let mut statement =
        conn.prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
    let mut rows = statement.query([])?;
    let mut output = MetadataScan {
        real: Vec::new(),
        files: Vec::new(),
        folders: Vec::new(),
        personal_folders: Vec::new(),
        personal_folder_members: std::collections::BTreeMap::new(),
        unresolved_personal_folder_members: std::collections::BTreeMap::new(),
        guardian_pass_ids: std::collections::BTreeSet::new(),
        tombstones: Vec::new(),
        index: Vec::new(),
        chaff: Vec::new(),
        live_file_blocks: std::collections::BTreeSet::new(),
    };
    let mut ids = std::collections::HashSet::with_capacity(CHAFF_BUCKET_QUANTUM);
    let mut personal_folder_ids = std::collections::HashSet::new();
    let mut attachment_totals = std::collections::HashMap::<Uuid, (usize, u64, u64)>::new();
    let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
    let mut batch: Vec<RawScanRow> = Vec::with_capacity(PARALLEL_SCAN_BATCH_ROWS);
    while let Some(row) = rows.next()? {
        let raw_id = row
            .get_ref(0)?
            .as_str()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let nonce_slice = row
            .get_ref(1)?
            .as_bytes()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let ciphertext_slice = row
            .get_ref(2)?
            .as_bytes()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let id = parse_record_row_id(raw_id)?;
        if !ids.insert(id) {
            return Err(VaultError::AuthenticationFailed);
        }
        let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(nonce_slice)?;
        batch.push((id, nonce, ciphertext_slice.to_vec()));
        if batch.len() >= PARALLEL_SCAN_BATCH_ROWS {
            crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
            let projected =
                project_scan_batch(keys.record(), owner_fingerprint, &batch, &mut scratch)?;
            batch.clear();
            fold_projected_scan_rows(
                projected,
                &mut output,
                &mut clocks,
                &mut personal_folder_ids,
                &mut attachment_totals,
            )?;
        }
    }
    if !batch.is_empty() {
        crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
        let projected = project_scan_batch(keys.record(), owner_fingerprint, &batch, &mut scratch)?;
        batch.clear();
        fold_projected_scan_rows(
            projected,
            &mut output,
            &mut clocks,
            &mut personal_folder_ids,
            &mut attachment_totals,
        )?;
    }
    let unresolved_keys: Vec<Uuid> = output
        .personal_folder_members
        .keys()
        .filter(|folder_id| !personal_folder_ids.contains(*folder_id))
        .copied()
        .collect();
    for folder_id in unresolved_keys {
        if let Some(members) = output.personal_folder_members.remove(&folder_id) {
            output
                .unresolved_personal_folder_members
                .insert(folder_id, members);
        }
    }
    for summary in &mut output.real {
        summary.personal_folder_id = summary
            .personal_folder_id
            .filter(|folder_id| personal_folder_ids.contains(folder_id));
        if let Some(&(active_count, active_bytes, trashed_bytes)) =
            attachment_totals.get(&summary.id)
        {
            if summary.trashed_at_unix.is_none() {
                summary.attachment_count = active_count;
                summary.attachment_bytes = active_bytes;
                summary.total_size_bytes = summary.total_size_bytes.saturating_add(active_bytes);
            } else {
                let all_bytes = active_bytes.saturating_add(trashed_bytes);
                summary.attachment_count = 0;
                summary.attachment_bytes = all_bytes;
                summary.total_size_bytes = summary.total_size_bytes.saturating_add(all_bytes);
            }
        }
    }
    if output.index.len() + output.chaff.len() == 0
        || !(output.index.len() + output.chaff.len()).is_multiple_of(CHAFF_BUCKET_QUANTUM)
        || output.chaff.len() < MIN_CHAFF_RESERVE
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if verify_blocks {
        verify_block_pool_partition(conn, keys.dek, &output.live_file_blocks)?;
    }
    Ok(output)
}

/// Zeroize-on-drop sorted `(Uuid, revision)` chaff lookup table used by
/// `stream_verified_summaries_in_batches`.
pub(super) struct SortedChaffLookup(Vec<(Uuid, u64)>);

impl SortedChaffLookup {
    /// Builds a UUID-sorted chaff revision table from `entries`, rejecting duplicate chaff UUIDs.
    ///
    /// # Arguments
    /// * `entries` - Slice of `(chaff_id, revision)` pairs from `InMemoryRuntimeIndex`.
    ///
    /// # Returns
    /// Sorted `SortedChaffLookup`, or `Err(VaultError::AuthenticationFailed)` on duplicate UUIDs.
    pub(super) fn from_entries(entries: &[(Uuid, u64)]) -> Result<Self, VaultError> {
        let mut sorted = entries.to_vec();
        sorted.sort_unstable_by_key(|&(id, _)| id);
        for pair in sorted.windows(2) {
            if let [left, right] = pair
                && left.0 == right.0
            {
                for (_, rev) in &mut sorted {
                    rev.zeroize();
                }
                return Err(VaultError::AuthenticationFailed);
            }
        }
        Ok(Self(sorted))
    }

    /// Verifies that `(id, revision)` matches an expected chaff row in `O(log |chaff|)`.
    ///
    /// # Arguments
    /// * `self` - Sorted chaff revision lookup table.
    /// * `id` - Candidate `RecordKind::Chaff` row UUID.
    /// * `revision` - Decrypted chaff revision counter.
    ///
    /// # Returns
    /// `Ok(())` when `(id, revision)` matches `InMemoryRuntimeIndex`, or
    /// `Err(VaultError::AuthenticationFailed)` otherwise.
    pub(super) fn verify_row(&self, id: &Uuid, revision: u64) -> Result<(), VaultError> {
        let pos = self
            .0
            .binary_search_by_key(id, |&(cid, _)| cid)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if self.0.get(pos).map(|&(_, rev)| rev) != Some(revision) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Returns the number of expected chaff rows in `self`.
    ///
    /// # Arguments
    /// * `self` - Sorted chaff revision lookup table.
    ///
    /// # Returns
    /// Expected chaff row count.
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
}

impl Drop for SortedChaffLookup {
    /// Zeroizes all cached chaff revision counters when `SortedChaffLookup` leaves scope.
    ///
    /// # Arguments
    /// * `self` - Mutable `SortedChaffLookup` being dropped.
    ///
    /// # Returns
    /// `()` after scrubbing every chaff revision counter.
    fn drop(&mut self) {
        for (_, rev) in &mut self.0 {
            rev.zeroize();
        }
        self.0.clear();
    }
}

/// Incremental structural parity counters and live block accumulator checked against
/// `InMemoryRuntimeIndex` during `stream_verified_summaries_in_batches` so `100,000`-item scans
/// require `O(1)` counter RAM.
#[derive(Default)]
pub(super) struct StreamingIndexCounters {
    pub(super) non_chaff_rows: usize,
    pub(super) chaff_rows: usize,
    pub(super) real_rows: usize,
    pub(super) active_real_rows: usize,
    pub(super) file_rows: usize,
    pub(super) files_with_parent_rows: usize,
    pub(super) shared_folder_rows: usize,
    pub(super) personal_folder_rows: usize,
    pub(super) shared_member_rows: usize,
    pub(super) resolved_pf_member_rows: usize,
    pub(super) unresolved_pf_member_rows: usize,
    pub(super) trashed_rows: usize,
    pub(super) guardian_pass_rows: usize,
    pub(super) live_file_blocks: std::collections::BTreeSet<Uuid>,
}

/// Folds one `512`-row batch of decrypted `ProjectedScanRow` items against `index`, resolving
/// `personal_folder_id` and `files_by_parent` attachment totals in `O(1)` / `O(|item_attachments|)`
/// and emitting each verified [`ItemSummary`] immediately to `on_summary` before the batch drops.
///
/// # Arguments
/// * `conn` - Open SQLite connection used only when an item has attached `files_by_parent` entries.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `index` - Authenticated `InMemoryRuntimeIndex` from `SlotsManifest`.
/// * `expected_chaff` - Sorted `(Uuid, revision)` chaff lookup table from `index.chaff_entries`.
/// * `projected` - Decrypted batch of up to `512` `ProjectedScanRow` items.
/// * `counters` - Mutable structural parity counters and live file block set accumulated across batches.
/// * `on_summary` - Caller visitor receiving each `RecordKind::Real` [`ItemSummary`].
///
/// # Returns
/// `Ok(())` when all rows in `projected` pass structural verification and `on_summary`, or
/// [`VaultError`] on tampering or callback error.
pub(super) fn fold_and_emit_streaming_batch<F>(
    conn: &Connection,
    record_key: &LockedKey,
    index: &InMemoryRuntimeIndex,
    expected_chaff: &SortedChaffLookup,
    projected: Vec<ProjectedScanRow>,
    counters: &mut StreamingIndexCounters,
    on_summary: &mut F,
) -> Result<(), VaultError>
where
    F: FnMut(ItemSummary) -> Result<(), VaultError>,
{
    for mut row in projected {
        if row.kind == RecordKind::Chaff {
            expected_chaff.verify_row(&row.id, row.chaff_revision)?;
            counters.chaff_rows = counters.chaff_rows.saturating_add(1);
            continue;
        }
        counters.non_chaff_rows = counters.non_chaff_rows.saturating_add(1);
        for block_id in std::mem::take(&mut row.file_blocks) {
            if !counters.live_file_blocks.insert(block_id) {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        if row.kind != RecordKind::SharedFolder
            && let Some(fid) = row.folder_id
        {
            if !index
                .shared_folder_members
                .get(&fid)
                .is_some_and(|set| set.contains(&row.id))
            {
                return Err(VaultError::AuthenticationFailed);
            }
            counters.shared_member_rows = counters.shared_member_rows.saturating_add(1);
        }
        match row.kind {
            RecordKind::Real => {
                let Some(mut summary) = row.real_summary.take() else {
                    return Err(VaultError::AuthenticationFailed);
                };
                counters.real_rows = counters.real_rows.saturating_add(1);
                if summary.trashed_at_unix.is_some() {
                    if !index.trashed_record_ids.contains(&row.id) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    counters.trashed_rows = counters.trashed_rows.saturating_add(1);
                } else {
                    if index.trashed_record_ids.contains(&row.id) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    counters.active_real_rows = counters.active_real_rows.saturating_add(1);
                }
                if let Some(raw_pfid) = summary.personal_folder_id {
                    if index.personal_folder_ids.contains(&raw_pfid) {
                        if !index
                            .personal_folder_members
                            .get(&raw_pfid)
                            .is_some_and(|set| set.contains(&row.id))
                        {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        counters.resolved_pf_member_rows =
                            counters.resolved_pf_member_rows.saturating_add(1);
                    } else {
                        if !index
                            .unresolved_personal_folder_members
                            .get(&raw_pfid)
                            .is_some_and(|set| set.contains(&row.id))
                        {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        counters.unresolved_pf_member_rows =
                            counters.unresolved_pf_member_rows.saturating_add(1);
                        summary.personal_folder_id = None;
                    }
                }
                if let Some(child_ids) = index.files_by_parent.get(&summary.id) {
                    let mut active_count = 0usize;
                    let mut active_bytes = 0u64;
                    let mut trashed_bytes = 0u64;
                    for file_id in child_ids {
                        let Some(mut file_record) =
                            read_record_optional(conn, record_key, file_id)?
                        else {
                            return Err(VaultError::AuthenticationFailed);
                        };
                        if file_record.kind != RecordKind::File
                            || file_record.file.as_ref().and_then(|m| m.parent_id)
                                != Some(summary.id)
                        {
                            file_record.zeroize();
                            return Err(VaultError::AuthenticationFailed);
                        }
                        let byte_len = file_record
                            .file
                            .as_ref()
                            .map_or(0, |meta| u64::from(meta.byte_len));
                        let file_trashed = file_record.trashed_at_unix.is_some();
                        file_record.zeroize();
                        if !file_trashed {
                            active_count = active_count.saturating_add(1);
                            active_bytes = active_bytes.saturating_add(byte_len);
                        } else {
                            trashed_bytes = trashed_bytes.saturating_add(byte_len);
                        }
                    }
                    if summary.trashed_at_unix.is_none() {
                        summary.attachment_count = active_count;
                        summary.attachment_bytes = active_bytes;
                        summary.total_size_bytes =
                            summary.total_size_bytes.saturating_add(active_bytes);
                    } else {
                        let all_bytes = active_bytes.saturating_add(trashed_bytes);
                        summary.attachment_count = 0;
                        summary.attachment_bytes = all_bytes;
                        summary.total_size_bytes =
                            summary.total_size_bytes.saturating_add(all_bytes);
                    }
                }
                on_summary(summary)?;
            }
            RecordKind::File => {
                if row.file_summary.is_none()
                    || index.file_parents.get(&row.id) != Some(&row.parent_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                counters.file_rows = counters.file_rows.saturating_add(1);
                if let Some(pid) = row.parent_id {
                    if !index
                        .files_by_parent
                        .get(&pid)
                        .is_some_and(|set| set.contains(&row.id))
                    {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    counters.files_with_parent_rows =
                        counters.files_with_parent_rows.saturating_add(1);
                }
                if row.file_trashed {
                    if !index.trashed_record_ids.contains(&row.id) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    counters.trashed_rows = counters.trashed_rows.saturating_add(1);
                } else if index.trashed_record_ids.contains(&row.id) {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
            RecordKind::PersonalFolder => {
                if row.personal_folder.is_none() || !index.personal_folder_ids.contains(&row.id) {
                    return Err(VaultError::AuthenticationFailed);
                }
                counters.personal_folder_rows = counters.personal_folder_rows.saturating_add(1);
            }
            RecordKind::SharedFolder => {
                let Some(ref sf) = row.shared_folder else {
                    return Err(VaultError::AuthenticationFailed);
                };
                if !index.shared_folder_ids.contains(&sf.folder_id) {
                    return Err(VaultError::AuthenticationFailed);
                }
                counters.shared_folder_rows = counters.shared_folder_rows.saturating_add(1);
            }
            RecordKind::GuardianPass => {
                if !index.guardian_pass_ids.contains(&row.id) {
                    return Err(VaultError::AuthenticationFailed);
                }
                counters.guardian_pass_rows = counters.guardian_pass_rows.saturating_add(1);
            }
            RecordKind::Tombstone
            | RecordKind::IntegrationSettings
            | RecordKind::EmergencyPolicy => {}
            RecordKind::Chaff => return Err(VaultError::AuthenticationFailed),
        }
    }
    Ok(())
}

/// Streams `vault_items ORDER BY id` in bounded `512`-row batches across scoped parallel decryption
/// workers, verifying strict primary-key monotonicity (`O(1)` uniqueness without a `100k` `HashSet`),
/// `64`-row chaff quantization, and exact structural equivalence with `index` while invoking
/// `on_summary` immediately after each batch.
///
/// # Arguments
/// * `conn` - Open SQLite connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `index` - Authenticated `InMemoryRuntimeIndex` from `SlotsManifest`.
/// * `on_summary` - Visitor callback invoked for each verified `RecordKind::Real` [`ItemSummary`].
///
/// # Returns
/// `BTreeSet<Uuid>` of live `vault_blocks` chunk IDs discovered across `RecordKind::File` rows, or
/// [`VaultError`] if any row, chaff reserve, index cardinality, or visitor callback fails.
pub(super) fn stream_verified_summaries_in_batches<F>(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    index: &InMemoryRuntimeIndex,
    on_summary: &mut F,
) -> Result<std::collections::BTreeSet<Uuid>, VaultError>
where
    F: FnMut(ItemSummary) -> Result<(), VaultError>,
{
    let expected_chaff = SortedChaffLookup::from_entries(&index.chaff_entries)?;
    let mut statement =
        conn.prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
    let mut rows = statement.query([])?;
    let mut prev_raw_id: Option<String> = None;
    let mut counters = StreamingIndexCounters::default();
    let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
    let mut batch: Vec<RawScanRow> = Vec::with_capacity(STREAMING_SUMMARY_BATCH_ROWS);

    while let Some(row) = rows.next()? {
        let raw_id = row
            .get_ref(0)?
            .as_str()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if prev_raw_id.as_deref().is_some_and(|prev| raw_id <= prev) {
            return Err(VaultError::AuthenticationFailed);
        }
        prev_raw_id = Some(raw_id.to_owned());
        let nonce_slice = row
            .get_ref(1)?
            .as_bytes()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let ciphertext_slice = row
            .get_ref(2)?
            .as_bytes()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let id = parse_record_row_id(raw_id)?;
        let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(nonce_slice)?;
        batch.push((id, nonce, ciphertext_slice.to_vec()));
        if batch.len() >= STREAMING_SUMMARY_BATCH_ROWS {
            crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
            let projected = project_scan_batch(keys.record(), None, &batch, &mut scratch)?;
            batch.clear();
            fold_and_emit_streaming_batch(
                conn,
                keys.record(),
                index,
                &expected_chaff,
                projected,
                &mut counters,
                on_summary,
            )?;
        }
    }
    if !batch.is_empty() {
        crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
        let projected = project_scan_batch(keys.record(), None, &batch, &mut scratch)?;
        batch.clear();
        fold_and_emit_streaming_batch(
            conn,
            keys.record(),
            index,
            &expected_chaff,
            projected,
            &mut counters,
            on_summary,
        )?;
    }

    let total_rows = counters.non_chaff_rows.saturating_add(counters.chaff_rows);
    let expected_shared_members: usize = index
        .shared_folder_members
        .values()
        .map(std::collections::BTreeSet::len)
        .sum();
    let expected_resolved_pf_members: usize = index
        .personal_folder_members
        .values()
        .map(std::collections::BTreeSet::len)
        .sum();
    let expected_unresolved_pf_members: usize = index
        .unresolved_personal_folder_members
        .values()
        .map(std::collections::BTreeSet::len)
        .sum();
    let expected_files_with_parent: usize = index
        .files_by_parent
        .values()
        .map(std::collections::BTreeSet::len)
        .sum();
    if total_rows == 0
        || !total_rows.is_multiple_of(CHAFF_BUCKET_QUANTUM)
        || counters.chaff_rows < MIN_CHAFF_RESERVE
        || counters.non_chaff_rows != index.non_chaff_rows as usize
        || counters.chaff_rows != expected_chaff.len()
        || counters.real_rows != index.total_real_items as usize
        || counters.active_real_rows != index.active_real_items as usize
        || counters.file_rows != index.file_parents.len()
        || counters.files_with_parent_rows != expected_files_with_parent
        || counters.shared_folder_rows != index.shared_folder_ids.len()
        || counters.personal_folder_rows != index.personal_folder_ids.len()
        || counters.shared_member_rows != expected_shared_members
        || counters.resolved_pf_member_rows != expected_resolved_pf_members
        || counters.unresolved_pf_member_rows != expected_unresolved_pf_members
        || counters.trashed_rows != index.trashed_record_ids.len()
        || counters.guardian_pass_rows != index.guardian_pass_ids.len()
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(counters.live_file_blocks)
}

/// Zeroize-capable wrapper around a vector of `(Uuid, VaultRecord)` pairs staged for sync export.
pub(super) struct ExportRecords(pub(super) Vec<(Uuid, VaultRecord)>);

impl Zeroize for ExportRecords {
    /// Zeroizes every `VaultRecord` stored in the export staging vector.
    ///
    /// # Arguments
    /// * `self` - Mutable `ExportRecords` buffer to scrub.
    ///
    /// # Returns
    /// `()` after scrubbing each contained `VaultRecord` in place.
    fn zeroize(&mut self) {
        for (_, record) in &mut self.0 {
            record.zeroize();
        }
    }
}

impl ZeroizeOnDrop for ExportRecords {}

impl Drop for ExportRecords {
    /// Automatically scrubs every staged `VaultRecord` when an `ExportRecords` buffer is dropped.
    ///
    /// # Arguments
    /// * `self` - Mutable `ExportRecords` wrapper leaving scope.
    ///
    /// # Returns
    /// `()` after invoking [`Zeroize::zeroize`].
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Decrypted non-chaff `(Uuid, VaultRecord)` list returned by `scan_items_filtered_inner`.
pub(super) struct ScannedItems {
    pub(super) records: Vec<(Uuid, VaultRecord)>,
}

impl ScannedItems {
    /// Transfers ownership of the decrypted `(Uuid, VaultRecord)` vector without cloning while
    /// leaving an empty `ScannedItems` shell (each moved [`VaultRecord`] zeroizes via its own `Drop`).
    ///
    /// # Arguments
    /// * `self` - Owned `ScannedItems` container to consume.
    ///
    /// # Returns
    /// Extracted `Vec<(Uuid, VaultRecord)>`.
    pub(super) fn into_records(mut self) -> Vec<(Uuid, VaultRecord)> {
        std::mem::take(&mut self.records)
    }
}

impl Zeroize for ScannedItems {
    /// Scrubs every `(Uuid, VaultRecord)` entry in `self.records` and clears the vector.
    ///
    /// # Arguments
    /// * `self` - Mutable `ScannedItems` container to zeroize.
    ///
    /// # Returns
    /// `()` after zeroizing all decrypted records in place.
    fn zeroize(&mut self) {
        for (_, record) in &mut self.records {
            record.zeroize();
        }
        self.records.clear();
    }
}

impl ZeroizeOnDrop for ScannedItems {}

impl Drop for ScannedItems {
    /// Automatically scrubs all remaining `VaultRecord`s when `ScannedItems` is dropped.
    ///
    /// # Arguments
    /// * `self` - Mutable `ScannedItems` container leaving scope.
    ///
    /// # Returns
    /// `()` after invoking [`Zeroize::zeroize`].
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Per-row outcome produced by parallel worker threads during `scan_items_matching_inner`.
pub(super) struct DecryptedFilteredRow {
    pub(super) is_chaff: bool,
    pub(super) file_blocks: Vec<Uuid>,
    pub(super) retained: Option<(Uuid, VaultRecord)>,
}

/// Decrypts and wire-validates a single raw `(id, nonce, ciphertext)` row using `scratch`,
/// extracting live file block IDs when `verify_blocks` is `true` and retaining `(id, record)`
/// strictly when `predicate` matches (dropping and zeroizing unmatched `VaultRecord`s immediately).
///
/// # Arguments
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `row` - Borrowed `(Uuid, [u8; 24], Vec<u8>)` SQLite cursor row.
/// * `verify_blocks` - Whether live `RecordKind::File` block IDs should be extracted for pool verification.
/// * `predicate` - Filter deciding whether to retain a validated non-chaff `(id, VaultRecord)`.
/// * `scratch` - Per-worker reusable `Zeroizing<Vec<u8>>` decryption buffer.
///
/// # Returns
/// `DecryptedFilteredRow` for batch folding, or [`VaultError::AuthenticationFailed`] on tampering.
pub(super) fn decrypt_filtered_scan_row<F>(
    record_key: &LockedKey,
    row: &RawScanRow,
    verify_blocks: bool,
    predicate: &F,
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<DecryptedFilteredRow, VaultError>
where
    F: Fn(&Uuid, &VaultRecord) -> bool + Sync,
{
    let (id, nonce, ciphertext) = row;
    let record = decrypt_record_with_scratch(record_key, id, nonce, ciphertext, scratch)?;
    if record.kind == RecordKind::Chaff {
        return Ok(DecryptedFilteredRow {
            is_chaff: true,
            file_blocks: Vec::new(),
            retained: None,
        });
    }
    validate_wire_record(id, &record)?;
    let mut file_blocks = Vec::new();
    if verify_blocks && record.kind == RecordKind::File {
        let mut local_set = std::collections::BTreeSet::new();
        collect_and_verify_live_file_blocks(&record, &mut local_set)?;
        file_blocks.extend(local_set);
    }
    let retained = predicate(id, &record).then_some((*id, record));
    Ok(DecryptedFilteredRow {
        is_chaff: false,
        file_blocks,
        retained,
    })
}

/// Decrypts a `<= 4,096`-row SQLite batch across `1..=8` scoped worker threads using per-worker
/// reusable `Zeroizing<Vec<u8>>` scratch buffers and stack AAD.
///
/// # Arguments
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `batch` - Slice of raw `(id, nonce, ciphertext)` rows read from `vault_items`.
/// * `verify_blocks` - Whether to collect `RecordKind::File` block IDs for partition verification.
/// * `predicate` - Filter selecting which validated non-chaff records are retained in `ScannedItems`.
/// * `scratch` - Reusable `Zeroizing<Vec<u8>>` buffer used on single-threaded small batches.
///
/// # Returns
/// Ordered `Vec<DecryptedFilteredRow>` matching `batch`, or [`VaultError::AuthenticationFailed`].
pub(super) fn decrypt_filtered_scan_batch<F>(
    record_key: &LockedKey,
    batch: &[RawScanRow],
    verify_blocks: bool,
    predicate: &F,
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<Vec<DecryptedFilteredRow>, VaultError>
where
    F: Fn(&Uuid, &VaultRecord) -> bool + Sync,
{
    let workers = if batch.len() >= PARALLEL_SCAN_MIN_ROWS {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .clamp(1, PARALLEL_SCAN_MAX_WORKERS)
    } else {
        1
    };
    if workers <= 1 {
        let mut out = Vec::with_capacity(batch.len());
        for row in batch {
            out.push(decrypt_filtered_scan_row(
                record_key,
                row,
                verify_blocks,
                predicate,
                scratch,
            )?);
        }
        return Ok(out);
    }
    let chunk_len = batch.len().div_ceil(workers).max(1);
    std::thread::scope(|scope| -> Result<Vec<DecryptedFilteredRow>, VaultError> {
        let mut handles = Vec::with_capacity(workers);
        for slice in batch.chunks(chunk_len) {
            handles.push(
                scope.spawn(move || -> Result<Vec<DecryptedFilteredRow>, VaultError> {
                    let mut worker_scratch = Zeroizing::new(Vec::with_capacity(2048));
                    let mut out = Vec::with_capacity(slice.len());
                    for row in slice {
                        out.push(decrypt_filtered_scan_row(
                            record_key,
                            row,
                            verify_blocks,
                            predicate,
                            &mut worker_scratch,
                        )?);
                    }
                    Ok(out)
                }),
            );
        }
        let mut combined = Vec::with_capacity(batch.len());
        for handle in handles {
            let chunk = handle
                .join()
                .map_err(|_| VaultError::AuthenticationFailed)??;
            combined.extend(chunk);
        }
        Ok(combined)
    })
}

/// Streams `vault_items ORDER BY id` in `4,096`-row batches decrypted across multi-core worker
/// threads, verifies `64`-row bucket quantization, `MIN_CHAFF_RESERVE`, wire validity, and optional
/// `BlocksManifest` partition integrity, and retains only non-chaff records matching `predicate`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `keys` - Borrowed `VaultKeyRing` providing `DEK` and `record_key`.
/// * `verify_blocks` - When `true`, verifies `BlocksManifest` against all discovered file block IDs.
/// * `predicate` - Thread-safe filter retaining only matching `(id, VaultRecord)` pairs.
///
/// # Returns
/// `ScannedItems` containing all authenticated non-chaff records matching `predicate`, or
/// [`VaultError::AuthenticationFailed`] on AEAD, schema, chaff-count, or block-pool tampering.
pub(super) fn scan_items_matching_inner<F>(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    verify_blocks: bool,
    predicate: F,
) -> Result<ScannedItems, VaultError>
where
    F: Fn(&Uuid, &VaultRecord) -> bool + Sync,
{
    let mut statement =
        conn.prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
    let mut rows = statement.query([])?;
    let mut chaff_count = 0usize;
    let mut non_chaff_count = 0usize;
    let mut records = Vec::new();
    let mut ids = std::collections::HashSet::with_capacity(CHAFF_BUCKET_QUANTUM);
    let mut live_file_blocks = std::collections::BTreeSet::new();
    let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
    let mut batch: Vec<RawScanRow> = Vec::with_capacity(PARALLEL_SCAN_BATCH_ROWS);

    let mut fold_batch = |decoded: Vec<DecryptedFilteredRow>| -> Result<(), VaultError> {
        for item in decoded {
            if item.is_chaff {
                chaff_count = chaff_count.saturating_add(1);
                continue;
            }
            non_chaff_count = non_chaff_count.saturating_add(1);
            if verify_blocks {
                for block_id in item.file_blocks {
                    if !live_file_blocks.insert(block_id) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                }
            }
            if let Some(pair) = item.retained {
                records.push(pair);
            }
        }
        Ok(())
    };

    while let Some(row) = rows.next()? {
        let raw_id = row
            .get_ref(0)?
            .as_str()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let nonce_slice = row
            .get_ref(1)?
            .as_bytes()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let ciphertext_slice = row
            .get_ref(2)?
            .as_bytes()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let id = parse_record_row_id(raw_id)?;
        if !ids.insert(id) {
            return Err(VaultError::AuthenticationFailed);
        }
        let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(nonce_slice)?;
        batch.push((id, nonce, ciphertext_slice.to_vec()));
        if batch.len() >= PARALLEL_SCAN_BATCH_ROWS {
            crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
            let decoded = decrypt_filtered_scan_batch(
                keys.record(),
                &batch,
                verify_blocks,
                &predicate,
                &mut scratch,
            )?;
            batch.clear();
            fold_batch(decoded)?;
        }
    }
    if !batch.is_empty() {
        crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
        let decoded = decrypt_filtered_scan_batch(
            keys.record(),
            &batch,
            verify_blocks,
            &predicate,
            &mut scratch,
        )?;
        batch.clear();
        fold_batch(decoded)?;
    }

    let total = non_chaff_count.saturating_add(chaff_count);
    if total == 0 || !total.is_multiple_of(CHAFF_BUCKET_QUANTUM) || chaff_count < MIN_CHAFF_RESERVE
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if verify_blocks {
        verify_block_pool_partition(conn, keys.dek, &live_file_blocks)?;
    }
    Ok(ScannedItems { records })
}

/// Decrypts all rows in `vault_items ORDER BY id` across multi-core `4,096`-row batches, filters
/// out `RecordKind::Chaff` decoys while verifying `64`-row bucket quantization and
/// `MIN_CHAFF_RESERVE`, validates non-chaff wire records, and optionally verifies `vault_blocks`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `keys` - Borrowed `VaultKeyRing` providing `DEK` and `record_key`.
/// * `verify_blocks` - When `true`, verifies `BlocksManifest` against all discovered file block IDs.
///
/// # Returns
/// `ScannedItems` containing all authenticated non-chaff `(Uuid, VaultRecord)` pairs, or
/// [`VaultError::AuthenticationFailed`] on AEAD, schema, chaff-count, or block-pool tampering.
pub(super) fn scan_items_filtered_inner(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    verify_blocks: bool,
) -> Result<ScannedItems, VaultError> {
    scan_items_matching_inner(conn, keys, verify_blocks, |_, _| true)
}

/// Performs a primary-key SQLite point lookup in `vault_items` for `id` and decrypts its
/// `XChaCha20-Poly1305` envelope under row-bound AAD if present.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `id` - Logical record UUID (mapped via `canonical_record_row_id`).
///
/// # Returns
/// `Ok(Some(VaultRecord))` when present and authentic, `Ok(None)` when absent, or
/// [`VaultError::AuthenticationFailed`] if AEAD tag verification or unpadding fails.
pub(super) fn read_record_optional(
    conn: &Connection,
    record_key: &LockedKey,
    id: &Uuid,
) -> Result<Option<VaultRecord>, VaultError> {
    let row_key = canonical_record_row_id(id);
    let row = conn
        .query_row(
            "SELECT nonce, ciphertext FROM vault_items WHERE id = ?1",
            params![row_key.as_ref()],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    let Some((nonce, ciphertext)) = row else {
        return Ok(None);
    };
    let envelope = XChaChaEnvelope {
        nonce: bytes_to_array(&nonce)?,
        ciphertext,
    };
    crate::failpoints::record_db_decrypt_evaluations(conn.path(), 1);
    Ok(Some(decrypt_record(record_key, id, &envelope)?))
}

/// Reads and decrypts a required `vault_items` row by primary-key `id`, returning
/// [`VaultError::ItemNotFound`] when no row exists for `id`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `id` - Primary-key UUID of the required `vault_items` row.
///
/// # Returns
/// Decrypted [`VaultRecord`], or [`VaultError::ItemNotFound`] if absent, or
/// [`VaultError::AuthenticationFailed`] on AEAD failure.
pub(super) fn read_record_row(
    conn: &Connection,
    record_key: &LockedKey,
    id: &Uuid,
) -> Result<VaultRecord, VaultError> {
    read_record_optional(conn, record_key, id)?.ok_or(VaultError::ItemNotFound(*id))
}

/// Validates a remote/merged non-chaff `VaultRecord` against strict wire invariants (collapsing
/// validation errors to [`VaultError::AuthenticationFailed`]) before encrypting and writing it to
/// `vault_items`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `id` - Target primary-key UUID.
/// * `record` - Merged or remote `VaultRecord` to validate and encrypt.
/// * `update` - `true` to execute `UPDATE ... WHERE id = ?1`; `false` to execute `INSERT`.
///
/// # Returns
/// `Ok(())` once the row is encrypted and written, or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::ItemNotFound`] on validation or SQLite row-count failure.
pub(super) fn insert_or_update_remote_record_row(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    id: &Uuid,
    record: &VaultRecord,
    update: bool,
) -> Result<(), VaultError> {
    if record.kind != RecordKind::Chaff {
        validate_wire_record(id, record)?;
    }
    write_record_row(conn, keys, id, record, update)
}

/// Validates (for non-chaff records), 512-byte-pads, encrypts under a fresh 24-byte `XNonce` and
/// row-ID-bound AAD, and inserts or updates a single `vault_items` row using cached prepared statements.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `id` - Primary-key UUID of the `vault_items` row.
/// * `record` - `VaultRecord` (real, folder, file, tombstone, settings, or chaff) to seal.
/// * `update` - `true` to `UPDATE` an existing row; `false` to `INSERT` a new row.
///
/// # Returns
/// `Ok(())` when exactly `1` row is written, or [`VaultError::Crypto`] /
/// [`VaultError::ItemNotFound`] / [`VaultError::Storage`] on failure.
pub(super) fn write_record_row(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    id: &Uuid,
    record: &VaultRecord,
    update: bool,
) -> Result<(), VaultError> {
    if record.kind != RecordKind::Chaff {
        validate_wire_record(id, record)
            .map_err(|_| VaultError::Crypto("invalid vault record payload"))?;
    }
    let envelope = encrypt_record(keys.record(), id, record)?;
    let row_key = canonical_record_row_id(id);
    let changed = if update {
        let mut stmt = conn
            .prepare_cached("UPDATE vault_items SET nonce = ?2, ciphertext = ?3 WHERE id = ?1")?;
        stmt.execute(params![
            row_key.as_ref(),
            envelope.nonce.as_slice(),
            envelope.ciphertext
        ])?
    } else {
        let mut stmt = conn.prepare_cached(
            "INSERT INTO vault_items (id, nonce, ciphertext) VALUES (?1, ?2, ?3)",
        )?;
        stmt.execute(params![
            row_key.as_ref(),
            envelope.nonce.as_slice(),
            envelope.ciphertext
        ])?
    };
    if changed != 1 {
        return Err(VaultError::ItemNotFound(*id));
    }
    Ok(())
}

/// Physically deletes a single row from `vault_items` by primary-key `id` (under
/// `PRAGMA secure_delete = ON`), requiring exactly `1` row to be removed.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `id` - Primary-key UUID of the `vault_items` row to remove (chaff or compacted tombstone).
///
/// # Returns
/// `Ok(())` when the row is deleted, or [`VaultError::ItemNotFound`] if `id` was absent.
pub(super) fn delete_row(conn: &Connection, id: &Uuid) -> Result<(), VaultError> {
    let row_key = canonical_record_row_id(id);
    let deleted = conn.execute(
        "DELETE FROM vault_items WHERE id = ?1",
        params![row_key.as_ref()],
    )?;
    if deleted != 1 {
        return Err(VaultError::ItemNotFound(*id));
    }
    Ok(())
}

/// Samples a uniform unbiased random index in `0..len` from the OS CSPRNG using rejection sampling
/// to eliminate modulo bias.
///
/// # Arguments
/// * `len` - Exclusive upper bound of the index range (must be `>= 1`).
///
/// # Returns
/// Uniformly distributed `usize` index `< len`, or [`VaultError::AuthenticationFailed`] if
/// `len == 0`, or [`VaultError::Rng`] on OS CSPRNG failure.
pub(super) fn pick_random_index(len: usize) -> Result<usize, VaultError> {
    if len == 0 {
        return Err(VaultError::AuthenticationFailed);
    }
    let len_u64 = u64::try_from(len).map_err(|_| VaultError::AuthenticationFailed)?;
    let acceptance_limit = u64::MAX - (u64::MAX % len_u64);
    loop {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| VaultError::Rng)?;
        let candidate = u64::from_le_bytes(random);
        if candidate < acceptance_limit {
            return usize::try_from(candidate % len_u64)
                .map_err(|_| VaultError::AuthenticationFailed);
        }
    }
}

/// Selects `count` uniform random decoy entries from `entries`, removes them from the in-memory
/// chaff vector, and deletes their rows from `vault_items`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `entries` - Mutable `(Uuid, revision)` chaff tracking list from `InMemoryRuntimeIndex`.
/// * `count` - Number of random chaff rows to delete.
///
/// # Returns
/// `Ok(())` after removing `count` chaff rows, or [`VaultError::AuthenticationFailed`] if fewer
/// than `count` chaff entries exist or an indexed chaff row is missing in SQLite.
pub(super) fn remove_random_chaff(
    conn: &Connection,
    entries: &mut Vec<(Uuid, u64)>,
    count: usize,
) -> Result<(), VaultError> {
    if entries.len() < count {
        return Err(VaultError::AuthenticationFailed);
    }
    for _ in 0..count {
        let index = pick_random_index(entries.len())?;
        let (id, _) = entries.swap_remove(index);
        delete_row(conn, &id).map_err(|error| match error {
            VaultError::ItemNotFound(_) => VaultError::AuthenticationFailed,
            other => other,
        })?;
    }
    Ok(())
}

/// Generates and inserts `count` fresh `RecordKind::Chaff` decoy rows with random UUIDs and random
/// multi-block padded payloads at `revision = 1`, appending them to `entries`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `entries` - Mutable `(Uuid, revision)` chaff tracking list to append new decoys to.
/// * `count` - Number of fresh decoy rows to insert into `vault_items`.
///
/// # Returns
/// `Ok(())` once all `count` decoy rows are inserted and tracked, or [`VaultError`] on RNG or SQLite error.
pub(super) fn insert_fresh_chaff(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    entries: &mut Vec<(Uuid, u64)>,
    count: usize,
) -> Result<(), VaultError> {
    for _ in 0..count {
        let id = generate_uuid()?;
        let record = generate_chaff_record()?;
        write_record_row(conn, keys, &id, &record, false)?;
        entries.push((id, 1));
    }
    Ok(())
}

/// Re-encrypts `count` distinct randomly chosen existing chaff rows (within `0..eligible_len`) with
/// fresh random padded chaff payloads, incremented revisions, and fresh 24-byte `XNonce` values to
/// mask in-place item updates.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `entries` - Mutable slice of `(Uuid, revision)` chaff entries.
/// * `eligible_len` - Prefix length of pre-existing chaff entries eligible for in-place churn.
/// * `count` - Number of distinct existing chaff rows to re-encrypt.
///
/// # Returns
/// `Ok(())` once `count` chaff rows are re-encrypted and their tracked revisions incremented, or
/// [`VaultError::AuthenticationFailed`] if `eligible_len < count` or a chaff row is missing.
pub(super) fn churn_existing_chaff(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    entries: &mut [(Uuid, u64)],
    eligible_len: usize,
    count: usize,
) -> Result<(), VaultError> {
    if eligible_len < count || entries.len() < eligible_len {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut selected = Vec::with_capacity(count);
    while selected.len() < count {
        let index = pick_random_index(eligible_len)?;
        if selected.contains(&index) {
            continue;
        }
        selected.push(index);
        let (id, revision) = entries
            .get(index)
            .copied()
            .ok_or(VaultError::AuthenticationFailed)?;
        let next_revision = revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("chaff revision overflow"))?;
        let mut record = generate_chaff_record()?;
        record.revision = next_revision;
        write_record_row(conn, keys, &id, &record, true).map_err(|error| match error {
            VaultError::ItemNotFound(_) => VaultError::AuthenticationFailed,
            other => other,
        })?;
        if let Some(entry) = entries.get_mut(index) {
            entry.1 = next_revision;
        }
    }
    Ok(())
}

/// Computes the non-decreasing 64-row-quantized total `vault_items` bucket size required to hold
/// `non_chaff` real/structural rows plus at least [`MIN_CHAFF_RESERVE`] (`16`) decoys without
/// shrinking below `current_total`.
///
/// # Arguments
/// * `non_chaff` - Target count of non-chaff rows after a batch import or CRDT merge.
/// * `current_total` - Current total `vault_items` row high-water mark.
///
/// # Returns
/// Quantized total row count (a multiple of [`CHAFF_BUCKET_QUANTUM`] `>= current_total`), or
/// `Err(VaultError::Crypto)` on arithmetic overflow.
pub(super) fn quantized_total(non_chaff: usize, current_total: usize) -> Result<usize, VaultError> {
    let computed = non_chaff
        .checked_add(MIN_CHAFF_RESERVE)
        .ok_or(VaultError::Crypto("item count overflow"))?
        .div_ceil(CHAFF_BUCKET_QUANTUM)
        .checked_mul(CHAFF_BUCKET_QUANTUM)
        .ok_or(VaultError::Crypto("item count overflow"))?;
    Ok(computed.max(current_total))
}

/// Rebalances `vault_items` decoy rows so `entries.len() == target` (removing excess random chaff
/// or inserting fresh decoys) and churns `2` pre-existing chaff rows in place.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `entries` - Mutable `(Uuid, revision)` chaff inventory from `InMemoryRuntimeIndex`.
/// * `target` - Required post-transaction chaff row count (`>= MIN_CHAFF_RESERVE`).
///
/// # Returns
/// `Ok(())` once `entries.len() == target` and `2` existing chaff rows are churned, or
/// [`VaultError`] on failure.
pub(super) fn adjust_chaff_count(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    entries: &mut Vec<(Uuid, u64)>,
    target: usize,
) -> Result<(), VaultError> {
    if entries.len() > target {
        let count = entries.len() - target;
        remove_random_chaff(conn, entries, count)?;
    }
    let existing = entries.len();
    if entries.len() < target {
        insert_fresh_chaff(conn, keys, entries, target - entries.len())?;
    }
    churn_existing_chaff(conn, keys, entries, existing, 2)?;
    Ok(())
}
