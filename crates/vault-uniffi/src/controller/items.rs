// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Item/file summary cache helpers, input normalization, `VaultRecord` <-> `UniFFI` DTO
//! converters, UUID parsing, and time/filesystem utility functions.
//!
//! Keeps non-secret view mapping decoupled from FFI export signatures.

use super::*;

/// Validates a newly chosen Master Password (`1..=1024` UTF-8 bytes, non-whitespace).
///
/// # Arguments
/// * `password` - Candidate Master Password string.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError::InvalidInput)`.
pub(super) fn validate_password_input(password: &str) -> Result<(), MobileVaultError> {
    if password.trim().is_empty() {
        return Err(MobileVaultError::InvalidInput {
            reason: "Master Password cannot be empty.".to_owned(),
        });
    }
    if password.len() > MAX_MOBILE_PASSWORD_BYTES {
        return Err(MobileVaultError::InvalidInput {
            reason: "Master Password must not exceed 1,024 bytes.".to_owned(),
        });
    }
    Ok(())
}

/// Returns `true` when `path` exists as a non-symlink regular file with `len() > 0`.
///
/// # Arguments
/// * `path` - Candidate `.vault` path.
///
/// # Returns
/// * `true` if `path` is a non-empty regular file; `false` otherwise.
pub(super) fn is_nonempty_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file() && meta.len() > 0)
}

/// Hydrates or refreshes `active.summary_index` lazily against `(items_mutation_epoch, sqlite_data_version)`.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
///
/// # Returns
/// * `Ok(&mut MobileSummaryIndex)` or `Err(MobileVaultError)`.
pub(super) fn ensure_summary_index(
    active: &mut UnlockedMobileState,
) -> Result<&mut MobileSummaryIndex, MobileVaultError> {
    let needs_hydrate = match active.summary_index {
        Some(ref idx) => !idx.is_fresh(&active.vault)?,
        None => true,
    };
    if needs_hydrate {
        active.summary_index = Some(MobileSummaryIndex::hydrate(&active.vault)?);
    }
    active
        .summary_index
        .as_mut()
        .ok_or(MobileVaultError::AuthenticationFailed)
}

/// Updates or inserts a single [`ItemSummary`] inside `active.summary_index` (when already hydrated)
/// in `O(1)` SQLite point read without scanning `100k` items.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
/// * `item_id` - Updated or newly inserted item UUID.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
pub(super) fn upsert_cached_summary(
    active: &mut UnlockedMobileState,
    item_id: &Uuid,
) -> Result<(), MobileVaultError> {
    if active.summary_index.is_some() {
        let fresh = active.vault.get_item_summary(item_id)?;
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            idx.upsert(fresh, epoch, dv);
        }
    }
    Ok(())
}

/// Removes a deleted item UUID from `active.summary_index` (when already hydrated) in `O(1)`.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
/// * `item_id` - Deleted item UUID.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
pub(super) fn remove_cached_summary(
    active: &mut UnlockedMobileState,
    item_id: &Uuid,
) -> Result<(), MobileVaultError> {
    if active.summary_index.is_some() {
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            idx.remove(item_id, epoch, dv);
        }
    }
    Ok(())
}

/// Advances `(mutation_epoch, sqlite_data_version)` on an already-hydrated `summary_index` after
/// a non-item mutation (such as creating/renaming a folder or standalone file) so warm `100k`
/// item lists are never unnecessarily invalidated.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
pub(super) fn refresh_summary_stamps_only(
    active: &mut UnlockedMobileState,
) -> Result<(), MobileVaultError> {
    if active.summary_index.is_some() {
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            idx.mutation_epoch = epoch;
            idx.sqlite_data_version = dv;
        }
    }
    Ok(())
}

/// Strips bare `"https://"` and `"http://"` placeholder strings and surrounding whitespace to `None`.
///
/// # Arguments
/// * `raw` - Optional raw URL string.
///
/// # Returns
/// * Normalized `Option<String>`.
pub(super) fn normalize_optional_url(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("https://")
        || trimmed.eq_ignore_ascii_case("http://")
    {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Trims an optional single-line text field, mapping empty strings to `None`.
///
/// # Arguments
/// * `raw` - Optional raw single-line string.
///
/// # Returns
/// * Normalized `Option<String>`.
pub(super) fn normalize_optional_single_line(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Normalizes an optional multiline notes/scope field, mapping whitespace-only strings to `None`.
///
/// # Arguments
/// * `raw` - Optional raw multiline string.
///
/// # Returns
/// * Normalized `Option<String>`.
pub(super) fn normalize_optional_multiline(raw: Option<&str>) -> Option<String> {
    let s = raw?;
    (!s.trim().is_empty()).then(|| s.to_owned())
}

/// Converts core [`CustomField`] records into FFI [`MobileCustomField`] rows.
///
/// # Arguments
/// * `fields` - Slice of core [`CustomField`] records.
///
/// # Returns
/// * `Vec<MobileCustomField>`.
pub(super) fn custom_fields_to_mobile(fields: &[CustomField]) -> Vec<MobileCustomField> {
    fields
        .iter()
        .map(|cf| MobileCustomField {
            label: cf.label.clone(),
            kind: match cf.kind {
                CustomFieldKind::Text => "text".to_owned(),
                CustomFieldKind::Hidden => "hidden".to_owned(),
                CustomFieldKind::Url => "url".to_owned(),
                CustomFieldKind::ItemLink => "item_link".to_owned(),
            },
            value: cf.value.clone(),
        })
        .collect()
}

/// Parses and sanitizes FFI [`MobileCustomField`] rows into core [`CustomField`] records,
/// stripping bare `"https://"` / `"http://"` placeholder URLs on `CustomFieldKind::Url` entries.
///
/// # Arguments
/// * `fields` - Submitted [`MobileCustomField`] slice.
///
/// # Returns
/// * `Ok(Vec<CustomField>)` or `Err(MobileVaultError::InvalidInput)`.
pub(super) fn parse_mobile_custom_fields(
    fields: &[MobileCustomField],
) -> Result<Vec<CustomField>, MobileVaultError> {
    let mut out = Vec::with_capacity(fields.len());
    for cf in fields {
        let label = cf.label.trim();
        if label.is_empty() {
            continue;
        }
        let kind = match cf.kind.trim().to_ascii_lowercase().as_str() {
            "" | "text" => CustomFieldKind::Text,
            "hidden" | "secret" | "password" => CustomFieldKind::Hidden,
            "url" => CustomFieldKind::Url,
            "item_link" => CustomFieldKind::ItemLink,
            other => {
                return Err(MobileVaultError::InvalidInput {
                    reason: format!("Unsupported custom field kind '{other}'."),
                });
            }
        };
        let value = match kind {
            CustomFieldKind::Url => {
                let Some(clean_url) = normalize_optional_url(Some(&cf.value)) else {
                    continue;
                };
                clean_url
            }
            CustomFieldKind::ItemLink => parse_uuid(&cf.value)?.to_string(),
            CustomFieldKind::Text | CustomFieldKind::Hidden => cf.value.trim().to_owned(),
        };
        out.push(CustomField {
            label: label.to_owned(),
            kind,
            value,
        });
    }
    Ok(out)
}

/// Builds category-appropriate [`ItemDetails`] from a [`MobileItemInput`].
///
/// # Arguments
/// * `input` - Borrowed [`MobileItemInput`].
///
/// # Returns
/// * `Ok(Option<ItemDetails>)` or `Err(MobileVaultError::InvalidInput)`.
pub(super) fn build_item_details_from_input(
    input: &MobileItemInput,
) -> Result<Option<ItemDetails>, MobileVaultError> {
    match input.item_type {
        MobileItemType::Login | MobileItemType::SecureNote => Ok(None),
        MobileItemType::PaymentCard => {
            let c = input.card.clone().unwrap_or_default();
            if let Some(m) = c.expiry_month
                && !(1..=12).contains(&m)
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Card expiry month must be between 1 and 12.".to_owned(),
                });
            }
            if let Some(y) = c.expiry_year
                && !(2000..=2200).contains(&y)
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Card expiry year must be a 4-digit year between 2000 and 2200."
                        .to_owned(),
                });
            }
            Ok(Some(ItemDetails::PaymentCard(CardDetails {
                cardholder_name: c.cardholder_name.trim().to_owned(),
                brand: normalize_optional_single_line(c.brand.as_deref()),
                card_number: c.card_number.trim().to_owned(),
                expiry_month: c.expiry_month,
                expiry_year: c.expiry_year,
                cvv: normalize_optional_single_line(c.cvv.as_deref()),
                pin: normalize_optional_single_line(c.pin.as_deref()),
                billing_zip: normalize_optional_single_line(c.billing_zip.as_deref()),
            })))
        }
        MobileItemType::Identity => {
            let id = input.identity.clone().unwrap_or_default();
            Ok(Some(ItemDetails::Identity(IdentityDetails {
                full_name: id.full_name.trim().to_owned(),
                email: normalize_optional_single_line(id.email.as_deref()),
                phone: normalize_optional_single_line(id.phone.as_deref()),
                company: normalize_optional_single_line(id.company.as_deref()),
                address_line1: normalize_optional_single_line(id.address_line1.as_deref()),
                address_line2: normalize_optional_single_line(id.address_line2.as_deref()),
                city: normalize_optional_single_line(id.city.as_deref()),
                state_or_region: normalize_optional_single_line(id.state_or_region.as_deref()),
                postal_code: normalize_optional_single_line(id.postal_code.as_deref()),
                country: normalize_optional_single_line(id.country.as_deref()),
                id_number: normalize_optional_single_line(id.id_number.as_deref()),
            })))
        }
        MobileItemType::SshKey => {
            let ssh = input.ssh_key.clone().unwrap_or_default();
            Ok(Some(ItemDetails::SshKey(SshKeyDetails {
                public_key: ssh.public_key.trim().to_owned(),
                private_key: ssh.private_key.clone(),
                fingerprint: normalize_optional_single_line(ssh.fingerprint.as_deref()),
                key_type: normalize_optional_single_line(ssh.key_type.as_deref()),
                ssh_agent_enabled: ssh.ssh_agent_enabled,
            })))
        }
        MobileItemType::ApiCredential => {
            let api = input.api_credential.clone().unwrap_or_default();
            Ok(Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                access_key_id: api.access_key_id.trim().to_owned(),
                scope: normalize_optional_multiline(api.scope.as_deref()),
                expires_at_unix: api.expires_at_unix,
            })))
        }
    }
}

/// Projects core [`ItemDetails`] into typed FFI category option tuples (`card`, `identity`,
/// `ssh_key`, `api_credential`).
///
/// # Arguments
/// * `details` - Optional core [`ItemDetails`] payload.
///
/// # Returns
/// * Tuple `(Option<MobileCardDetails>, Option<MobileIdentityDetails>, Option<MobileSshKeyDetails>, Option<MobileApiCredentialDetails>)`.
#[allow(clippy::type_complexity)]
pub(super) fn item_details_to_mobile(
    details: Option<&ItemDetails>,
) -> (
    Option<MobileCardDetails>,
    Option<MobileIdentityDetails>,
    Option<MobileSshKeyDetails>,
    Option<MobileApiCredentialDetails>,
) {
    match details {
        Some(ItemDetails::PaymentCard(c)) => (
            Some(MobileCardDetails {
                cardholder_name: c.cardholder_name.clone(),
                brand: c.brand.clone(),
                card_number: c.card_number.clone(),
                expiry_month: c.expiry_month,
                expiry_year: c.expiry_year,
                cvv: c.cvv.clone(),
                pin: c.pin.clone(),
                billing_zip: c.billing_zip.clone(),
            }),
            None,
            None,
            None,
        ),
        Some(ItemDetails::Identity(id)) => (
            None,
            Some(MobileIdentityDetails {
                full_name: id.full_name.clone(),
                email: id.email.clone(),
                phone: id.phone.clone(),
                company: id.company.clone(),
                address_line1: id.address_line1.clone(),
                address_line2: id.address_line2.clone(),
                city: id.city.clone(),
                state_or_region: id.state_or_region.clone(),
                postal_code: id.postal_code.clone(),
                country: id.country.clone(),
                id_number: id.id_number.clone(),
            }),
            None,
            None,
        ),
        Some(ItemDetails::SshKey(s)) => (
            None,
            None,
            Some(MobileSshKeyDetails {
                public_key: s.public_key.clone(),
                private_key: s.private_key.clone(),
                fingerprint: s.fingerprint.clone(),
                key_type: s.key_type.clone(),
                ssh_agent_enabled: s.ssh_agent_enabled,
            }),
            None,
        ),
        Some(ItemDetails::ApiCredential(a)) => (
            None,
            None,
            None,
            Some(MobileApiCredentialDetails {
                access_key_id: a.access_key_id.clone(),
                scope: a.scope.clone(),
                expires_at_unix: a.expires_at_unix,
            }),
        ),
        None => (None, None, None, None),
    }
}

/// Converts a decrypted [`VaultRecord`] into [`MobileItemDetail`].
///
/// # Arguments
/// * `item_id` - Item [`Uuid`].
/// * `record` - Decrypted [`VaultRecord`].
/// * `attachment_count` - Active file attachment count.
///
/// # Returns
/// * [`MobileItemDetail`].
pub(super) fn record_to_mobile_detail(
    item_id: Uuid,
    record: &VaultRecord,
    attachment_count: u32,
) -> MobileItemDetail {
    let (card, identity, ssh_key, api_credential) = item_details_to_mobile(record.details.as_ref());

    MobileItemDetail {
        item_id: item_id.to_string(),
        revision: record.revision,
        item_type: MobileItemType::from(record.item_type),
        title: record.title.clone(),
        username: record.username.clone(),
        password: record.password.clone(),
        url: record.url.clone(),
        notes: record.notes.clone(),
        has_totp: record.totp.is_some(),
        has_passkey: record.passkey.is_some(),
        passkey_rp_id: record.passkey.as_ref().map(|pk| pk.rp_id.clone()),
        passkey_user_name: record.passkey.as_ref().map(|pk| pk.user_name.clone()),
        require_step_up: record.require_step_up,
        favorite: record.favorite,
        personal_folder_id: record.personal_folder_id.map(|u| u.to_string()),
        folder_id: record.folder_id.map(|u| u.to_string()),
        attachment_count,
        tags: record.tags.clone(),
        custom_fields: custom_fields_to_mobile(&record.custom_fields),
        card,
        identity,
        ssh_key,
        api_credential,
        updated_at_unix: record.updated_at_unix,
        trashed_at_unix: record.trashed_at_unix,
    }
}

/// Converts a core [`FileSummary`] into [`MobileFileSummary`].
///
/// # Arguments
/// * `f` - Core [`FileSummary`].
///
/// # Returns
/// * [`MobileFileSummary`].
pub(super) fn file_summary_to_mobile(f: FileSummary) -> MobileFileSummary {
    MobileFileSummary {
        file_id: f.id.to_string(),
        filename: f.filename.clone(),
        mime_type: f.mime_type.clone(),
        byte_len: f.byte_len,
        attached_to_item_id: f.parent_id.map(|u| u.to_string()),
        folder_id: f.folder_id.map(|u| u.to_string()),
        updated_at_unix: f.updated_at_unix,
        trashed_at_unix: f.trashed_at_unix,
    }
}

/// Converts a core [`ItemSummary`] into an FFI [`MobileItemSummary`].
///
/// # Arguments
/// * `s` - Borrowed [`ItemSummary`].
///
/// # Returns
/// * [`MobileItemSummary`].
pub(super) fn summary_to_mobile(s: &ItemSummary) -> MobileItemSummary {
    MobileItemSummary {
        item_id: s.id.to_string(),
        revision: s.revision,
        title: s.title.clone(),
        username: s.username.clone(),
        subtitle: s.subtitle.clone(),
        url: s.url.clone(),
        additional_urls: s.additional_urls.clone(),
        item_type: MobileItemType::from(s.item_type),
        favorite: s.favorite,
        has_password: s.has_password,
        has_totp: s.has_totp,
        has_passkey: s.has_passkey,
        passkey_rp_id: s.passkey_rp_id.clone(),
        passkey_user_name: s.passkey_user_name.clone(),
        require_step_up: s.require_step_up,
        personal_folder_id: s.personal_folder_id.map(|u| u.to_string()),
        folder_id: s.folder_id.map(|u| u.to_string()),
        attachment_count: u32::try_from(s.attachment_count).unwrap_or(u32::MAX),
        tags: s.tags.clone(),
        updated_at_unix: s.updated_at_unix,
        trashed_at_unix: s.trashed_at_unix,
    }
}

/// Projects a [`coyote_vault_core::emergency::GuardianPassMeta`] into [`MobileGuardianPassView`].
///
/// # Arguments
/// * `pass_id` - Guardian Pass UUID.
/// * `meta` - Core [`coyote_vault_core::emergency::GuardianPassMeta`].
///
/// # Returns
/// * [`MobileGuardianPassView`].
pub(super) fn guardian_pass_to_mobile(
    pass_id: Uuid,
    meta: &coyote_vault_core::emergency::GuardianPassMeta,
) -> MobileGuardianPassView {
    MobileGuardianPassView {
        pass_id: pass_id.to_string(),
        owner_display_name: meta.owner_display_name.clone(),
        guardian_index: meta.guardian_index,
        threshold: meta.threshold,
        total_guardians: meta.total_guardians,
        cooldown_hours: meta.cooldown_hours,
        verification_question: meta.verification_question.clone(),
        active_claim_unlock_at_unix: meta.active_claim.as_ref().map(|c| c.unlocks_at_unix),
        active_claim_sas_phrase: meta.active_claim.as_ref().map(|c| c.sas_words.join(" - ")),
        active_claim_requester_note: meta
            .active_claim
            .as_ref()
            .and_then(|c| c.requester_note.clone()),
    }
}

/// Selects production (`256 MiB`) or test-floor (`19 MiB`) Argon2id parameters for human slots.
///
/// # Arguments
/// * `testing` - Whether test-floor costs were requested.
///
/// # Returns
/// * `Ok(KdfParams)` or `Err(MobileVaultError)`.
pub(super) fn make_human_kdf(testing: bool) -> Result<KdfParams, MobileVaultError> {
    if testing {
        Ok(KdfParams::new_for_testing()?)
    } else {
        Ok(KdfParams::new_default()?)
    }
}

/// Sanitizes a human-readable slot/device label (`1..=64` printable chars).
///
/// # Arguments
/// * `raw` - Raw label string.
/// * `fallback` - Default label if `raw` trims to empty.
///
/// # Returns
/// * Sanitized `String`.
pub(super) fn sanitize_label(raw: &str, fallback: &str) -> String {
    let filtered: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if filtered.is_empty() {
        fallback.to_owned()
    } else {
        filtered
    }
}

/// Parses a hyphenated UUID string into [`Uuid`].
///
/// # Arguments
/// * `raw` - Candidate UUID string.
///
/// # Returns
/// * `Ok(Uuid)` or `Err(MobileVaultError::InvalidInput)`.
pub(super) fn parse_uuid(raw: &str) -> Result<Uuid, MobileVaultError> {
    Uuid::try_parse(raw.trim()).map_err(|_| MobileVaultError::InvalidInput {
        reason: "Invalid UUID identifier.".to_owned(),
    })
}

/// Parses an optional non-empty UUID string into `Option<Uuid>`.
///
/// # Arguments
/// * `raw` - Optional candidate UUID string.
///
/// # Returns
/// * `Ok(Option<Uuid>)` or `Err(MobileVaultError::InvalidInput)`.
pub(super) fn parse_optional_uuid(raw: Option<&str>) -> Result<Option<Uuid>, MobileVaultError> {
    match raw {
        Some(s) if !s.trim().is_empty() => Ok(Some(parse_uuid(s)?)),
        _ => Ok(None),
    }
}

/// Removes `.vault-wal` and `.vault-shm` sidecars after a SQLite handle has closed.
///
/// # Arguments
/// * `vault_path` - Primary `.vault` file path.
///
/// # Returns
/// * `()`.
pub(super) fn remove_sidecars_only(vault_path: &Path) {
    let mut wal = vault_path.as_os_str().to_os_string();
    wal.push("-wal");
    let _ = fs::remove_file(PathBuf::from(wal));
    let mut shm = vault_path.as_os_str().to_os_string();
    shm.push("-shm");
    let _ = fs::remove_file(PathBuf::from(shm));
}

/// Removes `.vault`, `.vault-wal`, and `.vault-shm` files when re-initializing a quiescent path.
///
/// # Arguments
/// * `vault_path` - Primary `.vault` file path.
///
/// # Returns
/// * `()`.
pub(super) fn remove_sqlite_and_sidecars(vault_path: &Path) {
    let _ = zero_wipe_and_unlink(vault_path);
    remove_sidecars_only(vault_path);
}

/// Returns current UTC Unix timestamp in seconds.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * Current Unix timestamp (`i64`).
pub(super) fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

/// Returns current UTC Unix timestamp in milliseconds.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * Current Unix timestamp in milliseconds (`i64`).
pub(super) fn current_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

impl CoyoteMobileVault {
    /// Queries paginated, non-secret item summaries from the lazy `100k`-scale `MobileSummaryIndex`
    /// using conjunctive token matching and `select_nth_unstable_by` partial sorting (`< 5 ms`,
    /// `0` heap allocations per comparison, `0` SQLite decrypts on warm hits).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `search_query` - Optional case-insensitive conjunctive search query.
    /// * `category` - Optional [`MobileItemType`] filter.
    /// * `personal_folder_id` - Optional Personal Folder UUID filter.
    /// * `folder_id` - Optional Shared Folder UUID filter.
    /// * `favorites_only` - Restrict results to favorited items.
    /// * `include_trashed` - When `true`, returns only Trash items; when `false`, active items only.
    /// * `offset` - Zero-based pagination offset.
    /// * `limit` - Maximum items returned (`1..=200`).
    ///
    /// # Returns
    /// * `Ok(Vec<MobileItemSummary>)` or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn query_items_impl(
        &self,
        search_query: Option<String>,
        category: Option<MobileItemType>,
        personal_folder_id: Option<String>,
        folder_id: Option<String>,
        favorites_only: bool,
        include_trashed: bool,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<MobileItemSummary>, MobileVaultError> {
        let target_personal = parse_optional_uuid(personal_folder_id.as_deref())?;
        let target_shared = parse_optional_uuid(folder_id.as_deref())?;
        let target_type = category.map(ItemType::from);
        let tokens: Vec<Zeroizing<String>> = search_query
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .take(16)
            .map(|tok| Zeroizing::new(tok.to_lowercase()))
            .collect();
        let capped_limit = (limit as usize).clamp(1, 200);
        let skip_n = offset as usize;

        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let was_cold = active.summary_index.is_none();
        let _ = ensure_summary_index(active)?;
        if was_cold
            && let (Some(pid), Some(active_ref)) =
                (guard.active_profile_id, guard.unlocked.as_ref())
            && !profile_passkey_rp_tags_path(&guard.state_dir, pid).is_file()
        {
            let _ = sync_passkey_rp_tag_index_from_state(
                &guard.state_dir,
                pid,
                guard.store.as_ref(),
                active_ref,
            );
        }
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let Some(ref index) = active.summary_index else {
            return Err(MobileVaultError::AuthenticationFailed);
        };

        let mut matched_indices: Vec<usize> = Vec::new();
        for (idx, entry) in index.entries.iter().enumerate() {
            let s = &entry.summary;
            if s.trashed_at_unix.is_some() != include_trashed {
                continue;
            }
            if favorites_only && !s.favorite {
                continue;
            }
            if let Some(kind) = target_type
                && s.item_type != kind
            {
                continue;
            }
            if let Some(pfid) = target_personal
                && s.personal_folder_id != Some(pfid)
            {
                continue;
            }
            if let Some(sfid) = target_shared
                && s.folder_id != Some(sfid)
            {
                continue;
            }
            if !tokens.is_empty()
                && !tokens
                    .iter()
                    .all(|tok| entry.packed_lower.contains(tok.as_str()))
            {
                continue;
            }
            matched_indices.push(idx);
        }

        let total = matched_indices.len();
        let start = skip_n.min(total);
        let end = start.saturating_add(capped_limit).min(total);
        if start >= end {
            return Ok(Vec::new());
        }

        let entries = &index.entries;
        let cmp_entries = |&ia: &usize, &ib: &usize| -> Ordering {
            match (entries.get(ia), entries.get(ib)) {
                (Some(a), Some(b)) => b
                    .summary
                    .favorite
                    .cmp(&a.summary.favorite)
                    .then_with(|| a.title_lower().cmp(b.title_lower()))
                    .then_with(|| a.summary.title.cmp(&b.summary.title))
                    .then_with(|| a.summary.id.cmp(&b.summary.id)),
                _ => ia.cmp(&ib),
            }
        };

        if matched_indices.len() > end {
            let _ = matched_indices.select_nth_unstable_by(end - 1, &cmp_entries);
        }
        if let Some(prefix) = matched_indices.get_mut(..end) {
            if start > 0 && start < prefix.len() {
                let _ = prefix.select_nth_unstable_by(start, &cmp_entries);
            }
            if let Some(window) = prefix.get_mut(start..) {
                window.sort_unstable_by(&cmp_entries);
            }
        }

        let slice = matched_indices.get(start..end).unwrap_or_default();
        let mut out = Vec::with_capacity(slice.len());
        for &idx in slice {
            if let Some(entry) = entries.get(idx) {
                out.push(summary_to_mobile(&entry.summary));
            }
        }
        Ok(out)
    }

    /// Ranks non-secret login autofill candidates (evaluating BOTH primary `url` and
    /// `ItemSummary.additional_urls`) for a validated `https://`, loopback `http://`, or signed
    /// Android APK `android://<64-hex-sha256>@<package>` origin.
    ///
    /// Serves from `MobileSummaryIndex` in `0` SQLite decrypts when already warm, or streams
    /// `vault_items` in bounded `512`-row `< 2 MB` batches via [`Vault::visit_summaries_streaming`]
    /// into a `ZeroizeOnDrop` per-origin candidate cache when `summary_index` is `None` so
    /// subsequent AutoFill live-search keystrokes run with `0` SQLite decrypts.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_origin` - Web URL/origin or `android://<cert_sha256>@<package>` identifier.
    /// * `search_query` - Optional conjunctive user filter string.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileAutofillCandidate>)` or `Err(MobileVaultError)`.
    pub(super) fn autofill_candidates_for_origin_impl(
        &self,
        request_origin: String,
        search_query: Option<String>,
    ) -> Result<Vec<MobileAutofillCandidate>, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let tokens: Vec<Zeroizing<String>> = search_query
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .take(16)
            .map(|tok| Zeroizing::new(tok.to_lowercase()))
            .collect();
        let now_unix = current_unix_secs();

        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };

        if let Some(ref idx) = active.summary_index
            && !idx.is_fresh(&active.vault)?
        {
            active.summary_index = None;
        }

        if active.summary_index.is_none() {
            let canonical_key = parsed_origin.canonical_origin();
            let cur_epoch = active.vault.items_mutation_epoch();
            let cur_dv = active.vault.current_sqlite_data_version()?;
            let origin_cache_fresh = active.autofill_origin_cache.as_ref().is_some_and(|c| {
                c.canonical_origin_key == canonical_key
                    && c.mutation_epoch == cur_epoch
                    && c.sqlite_data_version == cur_dv
            });
            if !origin_cache_fresh {
                active.autofill_origin_cache = None;
                let mut matched_entries: Vec<CachedOriginLoginEntry> = Vec::new();
                active.vault.visit_summaries_streaming(|s| {
                    if s.item_type == ItemType::Login
                        && s.trashed_at_unix.is_none()
                        && !s.expires_at_unix.is_some_and(|exp| exp <= now_unix)
                        && let Some(base_rank) = best_origin_match_rank(
                            s.url.as_deref(),
                            &s.additional_urls,
                            &parsed_origin,
                        )
                    {
                        matched_entries.push(CachedOriginLoginEntry::from_summary(&s, base_rank));
                    }
                    Ok(())
                })?;
                matched_entries.sort_unstable_by(compare_cached_origin_entries);
                active.autofill_origin_cache = Some(CachedAutofillOrigin {
                    canonical_origin_key: canonical_key,
                    mutation_epoch: cur_epoch,
                    sqlite_data_version: cur_dv,
                    entries: matched_entries,
                });
            }

            let cache = active
                .autofill_origin_cache
                .as_ref()
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            let mut out = Vec::with_capacity(cache.entries.len().min(MAX_AUTOFILL_CANDIDATES));
            for entry in &cache.entries {
                if entry.expires_at_unix.is_some_and(|exp| exp <= now_unix) {
                    continue;
                }
                if !tokens.is_empty()
                    && !tokens
                        .iter()
                        .all(|tok| entry.packed_lower.contains(tok.as_str()))
                {
                    continue;
                }
                out.push(autofill_candidate_from_cached_entry(entry));
                if out.len() >= MAX_AUTOFILL_CANDIDATES {
                    break;
                }
            }
            return Ok(out);
        }

        let index = ensure_summary_index(active)?;
        let mut ranked: Vec<(AutofillMatchRank, usize)> = Vec::new();
        for (idx, entry) in index.entries.iter().enumerate() {
            let s = &entry.summary;
            if s.item_type != ItemType::Login
                || s.trashed_at_unix.is_some()
                || s.expires_at_unix.is_some_and(|exp| exp <= now_unix)
            {
                continue;
            }
            let Some(rank) =
                best_origin_match_rank(s.url.as_deref(), &s.additional_urls, &parsed_origin)
            else {
                continue;
            };
            if !tokens.is_empty()
                && !tokens
                    .iter()
                    .all(|tok| entry.packed_lower.contains(tok.as_str()))
            {
                continue;
            }
            ranked.push((rank, idx));
        }

        let entries = &index.entries;
        let cmp_ranked = |&(ra, ia): &(AutofillMatchRank, usize),
                          &(rb, ib): &(AutofillMatchRank, usize)| {
            match (entries.get(ia), entries.get(ib)) {
                (Some(a), Some(b)) => compare_autofill_indexed(ra, a, rb, b),
                _ => ia.cmp(&ib),
            }
        };

        if ranked.len() > MAX_AUTOFILL_CANDIDATES {
            let _ = ranked.select_nth_unstable_by(MAX_AUTOFILL_CANDIDATES - 1, &cmp_ranked);
            ranked.truncate(MAX_AUTOFILL_CANDIDATES);
        }
        ranked.sort_unstable_by(&cmp_ranked);

        let mut out = Vec::with_capacity(ranked.len());
        for (rank, idx) in ranked {
            if let Some(entry) = entries.get(idx) {
                out.push(autofill_candidate_from_summary(rank, &entry.summary));
            }
        }
        Ok(out)
    }

    /// Decrypts a single login credential in `O(1)` (`1` primary-key lookup, `< 20 MB` Jetsam-safe
    /// at `100k` items) for iOS/Android OS AutoFill strictly after enforcing the cross-process
    /// `10-in-10s` Velocity Guard and re-verifying `record_matches_autofill_origin` in Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_origin` - Validated `https://`, loopback `http://`, or `android://<sha256>@<pkg>` origin.
    /// * `item_id` - Requested login item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileAutofillCredential)` or `Err(MobileVaultError)` (`HarvestLocked` on 10th burst target).
    pub(super) fn autofill_fill_credential_impl(
        &self,
        request_origin: String,
        item_id: String,
    ) -> Result<MobileAutofillCredential, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let uuid = parse_uuid(&item_id)?;
        let now_unix = current_unix_secs();

        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            let idx = ensure_summary_index(active)?;
            let Some(entry) = idx
                .index_by_id
                .get(&uuid)
                .and_then(|&pos| idx.entries.get(pos))
            else {
                return Err(MobileVaultError::NotFound);
            };
            let s = &entry.summary;
            if s.item_type != ItemType::Login
                || s.trashed_at_unix.is_some()
                || best_origin_match_rank(s.url.as_deref(), &s.additional_urls, &parsed_origin)
                    .is_none()
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            uuid,
            false,
            SecretAccessKind::AutofillFill,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        if record.item_type != ItemType::Login
            || record.trashed_at_unix.is_some()
            || record_matches_autofill_origin(&record, &parsed_origin).is_none()
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let totp_code = record
            .totp
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .and_then(|raw| TotpConfig::parse(raw).ok())
            .and_then(|cfg| cfg.generate_at(u64::try_from(now_unix).unwrap_or(0)).ok())
            .map(|snap| snap.code.as_str().to_owned());

        Ok(MobileAutofillCredential {
            item_id: uuid.to_string(),
            title: record.title.clone(),
            username: record.username.clone(),
            password: record.password.clone(),
            totp_code,
        })
    }

    /// Decrypts a single item's unified detail view (covering all 6 [`MobileItemType`] categories)
    /// under the cross-process `10-in-10s` Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileItemDetail)` or `Err(MobileVaultError)`.
    pub(super) fn get_item_detail_impl(
        &self,
        item_id: String,
    ) -> Result<MobileItemDetail, MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            uuid,
            false,
            SecretAccessKind::ItemReveal,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        if record.kind != RecordKind::Real {
            return Err(MobileVaultError::NotFound);
        }
        let attachment_count = active
            .vault
            .list_files_filtered(None, Some(uuid))
            .map(|files| {
                u32::try_from(files.iter().filter(|f| f.trashed_at_unix.is_none()).count())
                    .unwrap_or(u32::MAX)
            })
            .unwrap_or(0);
        Ok(record_to_mobile_detail(uuid, &record, attachment_count))
    }

    /// Decrypts a single item's Login detail view under the cross-process `10-in-10s` Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileLoginDetail)` or `Err(MobileVaultError)`.
    pub(super) fn get_login_detail_impl(
        &self,
        item_id: String,
    ) -> Result<MobileLoginDetail, MobileVaultError> {
        let detail = self.get_item_detail(item_id)?;
        Ok(MobileLoginDetail {
            item_id: detail.item_id.clone(),
            revision: detail.revision,
            title: detail.title.clone(),
            username: detail.username.clone(),
            password: detail.password.clone(),
            url: detail.url.clone(),
            notes: detail.notes.clone(),
            has_totp: detail.has_totp,
            require_step_up: detail.require_step_up,
            favorite: detail.favorite,
            tags: detail.tags.clone(),
            custom_fields: detail.custom_fields.clone(),
        })
    }

    /// Decrypts a single secret field for concealed/expiring clipboard copy under the `10-in-10s`
    /// Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    /// * `field` - Requested [`MobileSecretField`].
    ///
    /// # Returns
    /// * `Ok(String)` decrypted secret value, or `Err(MobileVaultError)`.
    pub(super) fn get_item_secret_impl(
        &self,
        item_id: String,
        field: MobileSecretField,
    ) -> Result<String, MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            uuid,
            false,
            SecretAccessKind::SecretCopy,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        let value = match field {
            MobileSecretField::PasswordOrPrimary => match record.item_type {
                ItemType::SecureNote => record.notes.clone().unwrap_or_default(),
                ItemType::PaymentCard => match &record.details {
                    Some(ItemDetails::PaymentCard(c)) => c.card_number.clone(),
                    _ => String::new(),
                },
                ItemType::Identity => match &record.details {
                    Some(ItemDetails::Identity(id)) => id
                        .id_number
                        .clone()
                        .unwrap_or_else(|| record.password.clone()),
                    _ => record.password.clone(),
                },
                ItemType::SshKey => match &record.details {
                    Some(ItemDetails::SshKey(s)) => s.private_key.clone(),
                    _ => String::new(),
                },
                _ => record.password.clone(),
            },
            MobileSecretField::Notes => record.notes.clone().unwrap_or_default(),
            MobileSecretField::CardCvv => match &record.details {
                Some(ItemDetails::PaymentCard(c)) => c.cvv.clone().unwrap_or_default(),
                _ => String::new(),
            },
            MobileSecretField::CardPin => match &record.details {
                Some(ItemDetails::PaymentCard(c)) => c.pin.clone().unwrap_or_default(),
                _ => String::new(),
            },
            MobileSecretField::IdentityIdNumber => match &record.details {
                Some(ItemDetails::Identity(id)) => id.id_number.clone().unwrap_or_default(),
                _ => String::new(),
            },
            MobileSecretField::CustomField { index } => record
                .custom_fields
                .get(index as usize)
                .map(|f| f.value.clone())
                .unwrap_or_default(),
        };
        if value.is_empty() {
            return Err(MobileVaultError::NotFound);
        }
        Ok(value)
    }

    /// Generates the current live TOTP verification code for `item_id` under the `10-in-10s` Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileTotpCode)` or `Err(MobileVaultError)`.
    pub(super) fn generate_totp_impl(
        &self,
        item_id: String,
    ) -> Result<MobileTotpCode, MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            uuid,
            false,
            SecretAccessKind::TotpCode,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        let raw_totp = record
            .totp
            .as_deref()
            .ok_or_else(|| MobileVaultError::InvalidInput {
                reason: "Item has no 2FA secret configured.".to_owned(),
            })?;
        let snap = TotpConfig::parse(raw_totp)?.generate_now()?;
        Ok(MobileTotpCode {
            code: snap.code.as_str().to_owned(),
            period: snap.period,
            seconds_remaining: snap.seconds_remaining,
            digits: snap.digits,
        })
    }

    /// Creates or updates any of the 6 [`MobileItemType`] categories (`Login`, `SecureNote`,
    /// `PaymentCard`, `Identity`, `SshKey`, `ApiCredential`), stripping bare `"https://"` / `"http://"`
    /// placeholder URLs, supporting explicit `clear_totp`, enforcing human Step-Up on shared-folder
    /// promotion, flushing WAL on secret rotation, and updating `MobileSummaryIndex` in `O(1)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `input` - Unified [`MobileItemInput`] payload.
    ///
    /// # Returns
    /// * `Ok(String)` committed item UUID string, or `Err(MobileVaultError)`.
    pub(super) fn save_item_impl(
        &self,
        mut input: MobileItemInput,
    ) -> Result<String, MobileVaultError> {
        let clean_title = input.title.trim().to_owned();
        if clean_title.is_empty() {
            input.zeroize();
            return Err(MobileVaultError::InvalidInput {
                reason: "Item title cannot be empty.".to_owned(),
            });
        }
        let target_id = parse_optional_uuid(input.item_id.as_deref())?;
        let target_personal = parse_optional_uuid(input.personal_folder_id.as_deref())?;
        let target_shared = parse_optional_uuid(input.folder_id.as_deref())?;

        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            input.zeroize();
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let existing_record = if let Some(existing_id) = target_id {
            let Some(ref active) = guard.unlocked else {
                input.zeroize();
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let loaded = active.vault.get_item(&existing_id)?;
            if loaded.kind != RecordKind::Real {
                input.zeroize();
                return Err(MobileVaultError::NotFound);
            }
            Some(loaded)
        } else {
            None
        };

        let existing_folder = existing_record.as_ref().and_then(|r| r.folder_id);
        if existing_folder.is_some() && target_shared != existing_folder {
            input.zeroize();
            return Err(MobileVaultError::InvalidInput {
                reason:
                    "Use unshare_item_to_personal to clone a shared item out of a Shared Folder."
                        .to_owned(),
            });
        }
        // Promoting an unshared/new item into a Shared Folder requires non-biometric human Step-Up!
        if target_shared.is_some() && existing_folder != target_shared {
            let step_pw = Zeroizing::new(input.step_up_master_password.take().unwrap_or_default());
            let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &step_pw)?;
        } else if let Some(ref existing) = existing_record
            && existing.require_step_up
            && let Some(ref mut active) = guard.unlocked
            && ensure_mobile_item_step_up_lease(active, &target_id.unwrap_or(Uuid::nil())).is_err()
        {
            if let Some(raw_pw) = input.step_up_master_password.take() {
                let step_pw = Zeroizing::new(raw_pw);
                let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &step_pw)?;
                if let Some(ref mut active2) = guard.unlocked
                    && let Some(uid) = target_id
                {
                    active2
                        .item_step_up_leases
                        .insert(uid, Instant::now() + Duration::from_secs(60));
                }
            } else {
                input.zeroize();
                return Err(MobileVaultError::StepUpRequired);
            }
        }

        let Some(ref mut active) = guard.unlocked else {
            input.zeroize();
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);

        let canonical_username = match input.item_type {
            MobileItemType::Login | MobileItemType::SshKey => input.username.trim().to_owned(),
            _ => String::new(),
        };
        let canonical_password = Zeroizing::new(match input.item_type {
            MobileItemType::Login | MobileItemType::ApiCredential => input.password.clone(),
            _ => String::new(),
        });

        let mut secret_rotated = false;
        let mut record = match existing_record {
            Some(mut existing) => {
                if existing.password != canonical_password.as_str() {
                    secret_rotated = true;
                }
                existing.item_type = ItemType::from(input.item_type);
                existing
            }
            None => VaultRecord {
                kind: RecordKind::Real,
                revision: 1,
                title: String::new(),
                username: String::new(),
                password: String::new(),
                item_type: ItemType::from(input.item_type),
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: None,
                notes: None,
                updated_at_unix: current_unix_secs(),
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                require_step_up: false,
                hlc: HlcTimestamp::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: None,
            },
        };

        record.title = clean_title;
        record.username = canonical_username;
        record.password = canonical_password.as_str().to_owned();
        let passkey_stripped = record.passkey.is_some() && record.item_type != ItemType::Login;
        if record.item_type != ItemType::Login {
            record.passkey = None;
        }
        record.require_step_up = input.require_step_up;
        record.url = normalize_optional_url(input.url.as_deref());
        record.notes = normalize_optional_multiline(input.notes.as_deref());
        record.favorite = input.favorite;
        record.folder_id = target_shared;
        record.personal_folder_id = if target_shared.is_some() {
            None
        } else {
            target_personal
        };
        record.tags = input
            .tags
            .iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();

        if input.clear_totp {
            if record.totp.is_some() {
                secret_rotated = true;
            }
            record.totp = None;
        } else if let Some(ref raw_totp) = input.totp_uri {
            let trimmed = raw_totp.trim();
            if !trimmed.is_empty() {
                let _ = TotpConfig::parse(trimmed)?;
                if record.totp.as_deref() != Some(trimmed) {
                    secret_rotated = true;
                }
                record.totp = Some(trimmed.to_owned());
            }
        }

        let preserved_links: Vec<CustomField> = record
            .custom_fields
            .iter()
            .filter(|cf| cf.kind == CustomFieldKind::ItemLink)
            .cloned()
            .collect();
        let mut parsed_fields = parse_mobile_custom_fields(&input.custom_fields)?;
        for link in preserved_links {
            if !parsed_fields
                .iter()
                .any(|cf| cf.kind == CustomFieldKind::ItemLink && cf.value == link.value)
            {
                parsed_fields.push(link);
            }
        }
        record.custom_fields = parsed_fields;

        let new_details = build_item_details_from_input(&input)?;
        if record.details != new_details {
            secret_rotated = true;
        }
        record.details = new_details;
        input.zeroize();

        let commit_res = if let Some(id) = target_id {
            active.vault.update_item(&id, &record).map(|_| id)
        } else {
            active.vault.add_item(&record)
        };
        record.zeroize();
        let committed_id = commit_res?;
        if secret_rotated {
            active.vault.flush_deferred_wal_checkpoint();
        }
        upsert_cached_summary(active, &committed_id)?;
        if passkey_stripped
            && let (Some(pid), Some(active_ref)) =
                (guard.active_profile_id, guard.unlocked.as_ref())
        {
            let _ = sync_passkey_rp_tag_index_from_state(
                &guard.state_dir,
                pid,
                guard.store.as_ref(),
                active_ref,
            );
        }
        Ok(committed_id.to_string())
    }

    /// Creates or updates a [`MobileItemType::Login`] item (`item_id = None` creates a new item;
    /// `Some(uuid)` updates an existing [`ItemType::Login`] record, rejecting non-Login item types),
    /// stripping bare `"https://"` / `"http://"` placeholder URLs and updating `MobileSummaryIndex` in `O(1)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Optional existing Login item UUID string to update.
    /// * `title` - Login title (`1..=256` chars).
    /// * `username` - Login username or email.
    /// * `password` - Login password.
    /// * `url` - Optional website URL or `android://<sha256>@<pkg>` URI.
    /// * `totp_uri` - Optional `otpauth://` or Base32 TOTP seed.
    /// * `preserve_existing_totp` - Keep existing TOTP seed when `totp_uri` is `None`.
    /// * `notes` - Optional encrypted notes.
    /// * `favorite` - Favorite flag.
    /// * `tags` - Tag list.
    ///
    /// # Returns
    /// * `Ok(String)` committed item UUID string, or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn save_login_impl(
        &self,
        item_id: Option<String>,
        title: String,
        username: String,
        password: String,
        url: Option<String>,
        totp_uri: Option<String>,
        preserve_existing_totp: bool,
        notes: Option<String>,
        favorite: bool,
        tags: Vec<String>,
    ) -> Result<String, MobileVaultError> {
        let mut existing_pfid = None;
        let mut existing_sfid = None;
        let mut existing_cfs = Vec::new();
        let mut existing_step_up = false;
        if let Some(ref raw_id) = item_id
            && !raw_id.trim().is_empty()
        {
            let uid = parse_uuid(raw_id)?;
            let mut guard = self.lock_inner()?;
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            ensure_mobile_item_step_up_lease(active, &uid)?;
            let loaded = active.vault.get_item(&uid)?;
            if loaded.kind != RecordKind::Real || loaded.item_type != ItemType::Login {
                return Err(MobileVaultError::InvalidInput {
                    reason: "save_login can only update Login items.".to_owned(),
                });
            }
            existing_pfid = loaded.personal_folder_id.map(|u| u.to_string());
            existing_sfid = loaded.folder_id.map(|u| u.to_string());
            existing_cfs = custom_fields_to_mobile(&loaded.custom_fields);
            existing_step_up = loaded.require_step_up;
        }
        let clear_totp = match totp_uri.as_deref() {
            Some(s) if s.trim().is_empty() => true,
            None => !preserve_existing_totp,
            _ => false,
        };
        self.save_item(MobileItemInput {
            item_id,
            item_type: MobileItemType::Login,
            title,
            username,
            password,
            url,
            notes,
            totp_uri,
            clear_totp,
            favorite,
            require_step_up: existing_step_up,
            personal_folder_id: existing_pfid,
            folder_id: existing_sfid,
            step_up_master_password: None,
            tags,
            custom_fields: existing_cfs,
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
    }

    /// Moves `item_id` into encrypted Trash (or restores it when `trashed == false`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Target item UUID string.
    /// * `trashed` - `true` to move to Trash; `false` to restore.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub(super) fn set_item_trashed_impl(
        &self,
        item_id: String,
        trashed: bool,
    ) -> Result<(), MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        if trashed {
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        }
        invalidate_stale_caches_pre_mutation(active);
        let (_, summary) = if trashed {
            active.vault.trash_item_with_summary(&uuid)?
        } else {
            active.vault.restore_item_with_summary(&uuid)?
        };
        let had_passkey = summary.has_passkey;
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            idx.upsert(summary, epoch, dv);
        }
        if had_passkey
            && let (Some(pid), Some(active_ref)) =
                (guard.active_profile_id, guard.unlocked.as_ref())
        {
            let _ = sync_passkey_rp_tag_index_from_state(
                &guard.state_dir,
                pid,
                guard.store.as_ref(),
                active_ref,
            );
        }
        Ok(())
    }

    /// Permanently deletes `item_id` (and any attached files) by replacing them with scrubbed CRDT
    /// tombstones and immediately flushing the SQLite WAL checkpoint.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Target item UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once scrubbed and deleted, or `Err(MobileVaultError)`.
    pub(super) fn delete_item_impl(&self, item_id: String) -> Result<(), MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        ensure_mobile_item_step_up_lease(active, &uuid)?;
        invalidate_stale_caches_pre_mutation(active);
        let deleted_had_passkey = match active.summary_index.as_ref() {
            Some(idx) => idx
                .index_by_id
                .get(&uuid)
                .and_then(|&pos| idx.entries.get(pos))
                .map_or_else(
                    || {
                        active
                            .vault
                            .get_item_summary(&uuid)
                            .map(|s| s.has_passkey)
                            .unwrap_or(true)
                    },
                    |e| e.summary.has_passkey,
                ),
            None => active
                .vault
                .get_item_summary(&uuid)
                .map(|s| s.has_passkey)
                .unwrap_or(true),
        };
        active.vault.delete_item(&uuid)?;
        active.vault.flush_deferred_wal_checkpoint();
        remove_cached_summary(active, &uuid)?;
        if deleted_had_passkey
            && let (Some(pid), Some(active_ref)) =
                (guard.active_profile_id, guard.unlocked.as_ref())
        {
            let _ = sync_passkey_rp_tag_index_from_state(
                &guard.state_dir,
                pid,
                guard.store.as_ref(),
                active_ref,
            );
        }
        Ok(())
    }

    /// Permanently purges all items and files currently inside encrypted Trash and immediately
    /// flushes the SQLite WAL checkpoint.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(u32)` count of permanently deleted Trash records, or `Err(MobileVaultError)`.
    pub(super) fn empty_trash_impl(&self) -> Result<u32, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let removed = active.vault.empty_trash_entries()?;
        active.vault.flush_deferred_wal_checkpoint();
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            for (id, _) in &removed {
                idx.remove(id, epoch, dv);
            }
        }
        Ok(u32::try_from(removed.len()).unwrap_or(u32::MAX))
    }
}
