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
    let (card, identity, ssh_key, api_credential) = match &record.details {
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
    };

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
