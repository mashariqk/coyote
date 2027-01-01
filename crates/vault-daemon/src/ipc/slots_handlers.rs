// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unlock slot enrollment, credential rotation, biometric enrollment, Master Password cadence,
//! and `DaemonRequest` / `VaultRecord` conversion helpers.
//!
//! Guarantees non-biometric human verification on security mutations and `SlotsManifest` integrity checks.

use super::*;

/// Loads the raw 512-bit Device Key bytes from `keychain_material` or disk (`current` /
/// `fallback_paths`) into a `Zeroizing<Vec<u8>>` buffer and verifies in constant time that their
/// derived factor equals `expected_factor`.
///
/// # Arguments
/// * `current` - Caller-supplied `FactorCredentials` providing explicit or default keyfile paths.
/// * `keychain_material` - Optional raw Device Key string retrieved from the OS keychain.
/// * `fallback_paths` - Active session/default `.key` paths tried when `current` omits keyfile paths.
/// * `expected_factor` - Verified `LockedKey` factor that the loaded bytes must reproduce.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the verified raw `.key` bytes, or
/// `Err(VaultError::AuthenticationFailed)` on missing/symlink/oversized files or factor mismatch.
pub(super) fn verified_device_key_bytes(
    current: &FactorCredentials,
    keychain_material: Option<&str>,
    fallback_paths: &[PathBuf],
    expected_factor: &LockedKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let bytes = if let Some(material) = keychain_material {
        Zeroizing::new(material.as_bytes().to_vec())
    } else {
        let path = current
            .keyfile_paths
            .first()
            .or(current.default_keyfile_path.as_ref())
            .or_else(|| fallback_paths.first())
            .ok_or(VaultError::AuthenticationFailed)?;
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > 4096
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        std::io::Read::take(fs::File::open(path)?, 4097)
            .read_to_end(&mut bytes)
            .map_err(VaultError::Io)?;
        bytes
    };
    let factor = derive_keyfile_slices_factor(&[bytes.as_slice()])?;
    if !bool::from(
        factor
            .expose()
            .as_slice()
            .ct_eq(expected_factor.expose().as_slice()),
    ) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(bytes)
}

/// Probes (with `background = true` so idle timers are untouched) whether the active SQLite
/// `.vault` cache's `DEK`-authenticated `SlotsManifest` is no longer valid on disk (indicating an
/// external Stage-1/Stage-2 Distress shred), immediately cold-locking `session` only when the
/// manifest probe actually executed and failed authentication, and always draining any queued
/// forced-password profile IDs.
///
/// # Arguments
/// * `session` - Held mutable [`Session`] guard for the daemon.
/// * `profile_id` - Expected active profile UUID.
/// * `unlock_epoch` - Expected active unlock epoch.
/// * `now` - Monotonic timestamp floor for session checks and cold-lock execution.
///
/// # Returns
/// Tuple `(did_cold_lock, pending_forced_password_profiles)` to persist after dropping `session`.
pub(super) fn cold_lock_if_cache_manifest_shredded(
    session: &mut Session,
    profile_id: Uuid,
    unlock_epoch: u64,
    now: Instant,
) -> (bool, Vec<Uuid>) {
    let check_now = Instant::now().max(now);
    let mut probed = false;
    let manifest_invalid = matches!(
        session.with_vault_bound(check_now, profile_id, unlock_epoch, true, |vault| {
            probed = true;
            vault.list_slots().map(|_| ())
        }),
        Err(VaultError::AuthenticationFailed)
    ) && probed;
    if manifest_invalid {
        let _ = session.lock(true, check_now);
        (true, session.take_pending_forced_password_profiles())
    } else {
        (false, session.take_pending_forced_password_profiles())
    }
}

/// Acquires `Session`, runs [`cold_lock_if_cache_manifest_shredded`] for `(profile_id, unlock_epoch)`,
/// advances `distress_wipe_epoch` and `distress_epoch` if a shredded on-disk manifest triggered a
/// cold-lock, and persists any pending forced-password profile flags outside `Session`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Expected active profile UUID.
/// * `unlock_epoch` - Expected active unlock epoch.
/// * `now` - Monotonic timestamp floor for session inspection.
///
/// # Returns
/// `()` after cold-locking `Session` if the bound cache's `SlotsManifest` was shredded.
pub(super) fn cold_lock_server_if_cache_manifest_shredded(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    unlock_epoch: u64,
    now: Instant,
) {
    let mut session = inner
        .session
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (did_lock, pending) =
        cold_lock_if_cache_manifest_shredded(&mut session, profile_id, unlock_epoch, now);
    drop(session);
    if did_lock {
        inner.bump_distress_wipe_epoch();
    }
    if !pending.is_empty() {
        persist_forced_password_profiles(inner, &pending);
    }
}

/// Acquires `Session`, snapshots any currently `Unlocked` `(profile_id, unlock_epoch)` without
/// refreshing idle timers, and runs [`cold_lock_if_cache_manifest_shredded`] (persisting any
/// queued forced-password profile IDs outside `Session`).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp floor for session inspection.
///
/// # Returns
/// `()` after cold-locking `Session` if an active cache's `SlotsManifest` was shredded.
pub(super) fn cold_lock_active_session_if_cache_manifest_shredded(
    inner: &Arc<ServerInner>,
    now: Instant,
) {
    let mut session = inner
        .session
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some((profile, unlock_epoch)) = session.unlocked_profile_with_epoch_background(now) else {
        let pending = session.take_pending_forced_password_profiles();
        drop(session);
        if !pending.is_empty() {
            persist_forced_password_profiles(inner, &pending);
        }
        return;
    };
    let (did_lock, pending) =
        cold_lock_if_cache_manifest_shredded(&mut session, profile.profile_id, unlock_epoch, now);
    drop(session);
    if did_lock {
        inner.bump_distress_wipe_epoch();
    }
    if !pending.is_empty() {
        persist_forced_password_profiles(inner, &pending);
    }
}

/// Verifies post-registration slot survival after out-of-lock credential storage and Distress
/// artifact registration, cold-locking only a shredded `(profile_id, vault_path)` session while
/// preserving unrelated profiles, reconnected cache paths, benign `RevokeSlot` revocations, and
/// `RotateMasterPassword` re-wraps (where `kdf_salt` rotates alongside `(dek_salt, dek_nonce)`,
/// unlike Stage-1 Distress which randomizes `(dek_salt, dek_nonce)` while leaving `kdf_salt` unchanged).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Bound profile UUID of the enrolling request.
/// * `vault_path` - Resolved SQLite `.vault` cache path into which `slot_id` was inserted.
/// * `initial_commitment` - Authenticated 48-byte `identity_commitment` at slot insertion.
/// * `initial_slot_stamp` - Authenticated `(kdf_salt, dek_salt, dek_nonce)` stamp at slot insertion.
/// * `slot_id` - Newly inserted unlock slot UUID.
/// * `floor_now` - Monotonic timestamp floor for bound session checks.
///
/// # Returns
/// `Ok(())` when `slot_id` remains validly enrolled in an unshredded vault, or
/// `Err(VaultError::AuthenticationFailed)` when Distress or slot revocation invalidated enrollment.
#[allow(clippy::too_many_arguments)]
pub(super) fn reconcile_post_slot_registration(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    vault_path: &Path,
    initial_commitment: &[u8; 48],
    initial_slot_stamp: &coyote_vault_core::storage::PreAuthSlotDekStamp,
    slot_id: Uuid,
    floor_now: Instant,
) -> Result<(), VaultError> {
    if Vault::inspect_preauth_identity_commitment(vault_path)
        .is_ok_and(|current| bool::from(current.ct_eq(initial_commitment)))
        && let Ok(Some((ref kdf_salt, ref dek_salt, ref dek_nonce))) =
            Vault::inspect_preauth_slot_dek_stamp(vault_path, &slot_id)
        && bool::from(kdf_salt.ct_eq(&initial_slot_stamp.0))
        && bool::from(dek_salt.ct_eq(&initial_slot_stamp.1))
        && bool::from(dek_nonce.ct_eq(&initial_slot_stamp.2))
    {
        return Ok(());
    }

    let Ok(mut session) = lock_session(inner) else {
        return Err(VaultError::AuthenticationFailed);
    };
    let commitment_survives = Vault::inspect_preauth_identity_commitment(vault_path)
        .is_ok_and(|current| bool::from(current.ct_eq(initial_commitment)));
    let current_stamp_res = Vault::inspect_preauth_slot_dek_stamp(vault_path, &slot_id);
    let unchanged_slot_signature = commitment_survives
        && matches!(
            current_stamp_res,
            Ok(Some((ref kdf_salt, ref dek_salt, ref dek_nonce)))
                if bool::from(kdf_salt.ct_eq(&initial_slot_stamp.0))
                    && bool::from(dek_salt.ct_eq(&initial_slot_stamp.1))
                    && bool::from(dek_nonce.ct_eq(&initial_slot_stamp.2))
        );
    let rotated_password_signature = commitment_survives
        && match current_stamp_res {
            Ok(Some((ref kdf_salt, ref dek_salt, ref dek_nonce)))
                if !bool::from(kdf_salt.ct_eq(&initial_slot_stamp.0)) =>
            {
                inner.rotated_slot_stamps.lock().is_ok_and(|stamps| {
                    stamps.iter().any(|(path, sid, recorded)| {
                        *sid == slot_id
                            && paths_equal(path, vault_path)
                            && bool::from(kdf_salt.ct_eq(&recorded.0))
                            && bool::from(dek_salt.ct_eq(&recorded.1))
                            && bool::from(dek_nonce.ct_eq(&recorded.2))
                    })
                })
            }
            _ => false,
        };
    let authentic_slot_signature = unchanged_slot_signature || rotated_password_signature;
    let stage1_or_stage2_shred_signature = match current_stamp_res {
        _ if !commitment_survives => true,
        Err(_) => true,
        Ok(None) => false,
        Ok(Some(_)) => !authentic_slot_signature,
    };
    let check_now = Instant::now().max(floor_now);
    let same_profile_and_cache = session.peek_resident_profile_and_keyfiles().0 == Some(profile_id)
        && session
            .current_vault_path(check_now)
            .ok()
            .and_then(|p| resolve_with_existing_ancestor(&p).ok())
            .is_some_and(|resident| paths_equal(&resident, vault_path));
    let mut did_lock = false;
    let outcome = if same_profile_and_cache && session.state() == SessionState::Unlocked {
        let mut probed = false;
        match session.with_vault_background(check_now, |vault| {
            probed = true;
            vault.list_slots()
        }) {
            Ok(slots) if slots.iter().any(|entry| entry.slot_id == slot_id) => Ok(()),
            Ok(_) => Err(VaultError::AuthenticationFailed),
            Err(VaultError::AuthenticationFailed) if probed => {
                let _ = session.lock(true, check_now);
                did_lock = true;
                Err(VaultError::AuthenticationFailed)
            }
            Err(_) => {
                if stage1_or_stage2_shred_signature && session.state() != SessionState::ColdLocked {
                    let _ = session.lock(true, check_now);
                    did_lock = true;
                }
                if authentic_slot_signature {
                    Ok(())
                } else {
                    Err(VaultError::AuthenticationFailed)
                }
            }
        }
    } else {
        if same_profile_and_cache
            && stage1_or_stage2_shred_signature
            && session.state() == SessionState::SoftLocked
        {
            let _ = session.lock(true, check_now);
            did_lock = true;
        }
        if authentic_slot_signature {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    };
    let pending = session.take_pending_forced_password_profiles();
    drop(session);
    if did_lock {
        inner.bump_distress_wipe_epoch();
    }
    if !pending.is_empty() {
        persist_forced_password_profiles(inner, &pending);
    }
    outcome
}

/// Enrolls an additional non-biometric human or YubiKey-protected unlock slot after validating
/// label rules, `.key` isolation, Distress PIN non-collision, and existing human credentials,
/// storing reused keychain material or newly generated `.key` backups and registering Distress tracking.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `label` - Human-readable label for the new slot (cannot start with `biometric:`).
/// * `current` - Verified `FactorCredentials` for an existing human slot.
/// * `new_keyfile_path` - Optional isolated `.key` path to load or newly generate.
/// * `generate_keyfile` - When `true`, writes verified backup Device Key bytes to `new_keyfile_path`.
/// * `reuse_current_keyfiles` - When `true`, reuses the verified Device Key factor (and OS keychain entry if keychain-backed).
/// * `yubikey_slot` - Optional YubiKey OTP HMAC-SHA1 slot (`1` or `2`) for the new slot.
/// * `yubikey_fido2` - When `true`, enrolls a YubiKey FIDO2 `hmac-secret` credential for the new slot.
/// * `new_yubikey_serial` - Optional YubiKey serial number binding for the new slot.
/// * `new_fido2_pin` - Optional FIDO2 PIN used when enrolling a FIDO2 credential.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::SlotAdded)` with the new `slot_id` and optional `.key` path (wiping any
/// newly written `.key` file on failure), or a `VaultError` otherwise.
#[allow(clippy::too_many_arguments)]
pub(super) fn add_unlock_slot(
    inner: &Arc<ServerInner>,
    label: &str,
    current: &FactorCredentials,
    new_keyfile_path: &Option<PathBuf>,
    generate_keyfile: bool,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    add_unlock_slot_inner(
        inner,
        label,
        current,
        new_keyfile_path,
        generate_keyfile,
        reuse_current_keyfiles,
        yubikey_slot,
        yubikey_fido2,
        new_yubikey_serial,
        new_fido2_pin,
        now,
    )
    .inspect_err(|_| {
        cold_lock_active_session_if_cache_manifest_shredded(inner, now);
    })
}

/// Inner implementation of [`add_unlock_slot`] wrapped by an active-session shredded-manifest probe.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `label` - Human-readable label for the new slot (cannot start with `biometric:`).
/// * `current` - Verified `FactorCredentials` for an existing human slot.
/// * `new_keyfile_path` - Optional isolated `.key` path to load or newly generate.
/// * `generate_keyfile` - When `true`, writes verified backup Device Key bytes to `new_keyfile_path`.
/// * `reuse_current_keyfiles` - When `true`, reuses the verified Device Key factor (and OS keychain entry if keychain-backed).
/// * `yubikey_slot` - Optional YubiKey OTP HMAC-SHA1 slot (`1` or `2`) for the new slot.
/// * `yubikey_fido2` - When `true`, enrolls a YubiKey FIDO2 `hmac-secret` credential for the new slot.
/// * `new_yubikey_serial` - Optional YubiKey serial number binding for the new slot.
/// * `new_fido2_pin` - Optional FIDO2 PIN used when enrolling a FIDO2 credential.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::SlotAdded)` with the new `slot_id` and optional `.key` path, or `Err(VaultError)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn add_unlock_slot_inner(
    inner: &Arc<ServerInner>,
    label: &str,
    current: &FactorCredentials,
    new_keyfile_path: &Option<PathBuf>,
    generate_keyfile: bool,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_slot_label(label)?;
    reject_reserved_biometric_label(label)?;
    if new_keyfile_path.is_none()
        && !reuse_current_keyfiles
        && yubikey_slot.is_none()
        && !yubikey_fido2
    {
        return Err(VaultError::Crypto(
            "a new unlock slot requires a possession factor",
        ));
    }
    if new_keyfile_path.is_some() && reuse_current_keyfiles {
        return Err(VaultError::Crypto(
            "choose either a new keyfile or the current keyfile",
        ));
    }
    if generate_keyfile && new_keyfile_path.is_none() {
        return Err(VaultError::InvalidKeyfile(
            "a generated keyfile requires an output path".into(),
        ));
    }
    let (active_profile, precheck_epoch, _vault_path, mut active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let new_keyfile_path = new_keyfile_path
        .as_ref()
        .map(|path| {
            validate_isolated_key_destination(
                inner,
                path,
                &active_profile.data_dir,
                &registry,
                &active_profile.cache_vault_path,
            )
        })
        .transpose()?;
    if generate_keyfile && let Some(path) = &new_keyfile_path {
        validate_parent_directory(path)?;
        if path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("generated keyfile path already exists"));
        }
    }
    if let Some(slot) = yubikey_slot
        && !matches!(slot, 1 | 2)
    {
        return Err(VaultError::Crypto(
            "YubiKey challenge-response slot must be 1 or 2",
        ));
    }
    let default_key = default_profile_key_path(&inner.state_dir, &active_profile.profile_id);
    if active_keyfiles.is_empty() && default_key.is_file() {
        active_keyfiles.push(default_key);
    }
    // Screen for Emergency Distress PIN and verify human Step-Up credentials BEFORE enrolling any
    // hardware FIDO2 credential so coercion never leaks Distress enrollment or stalls behind touch.
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    if verified.profile_id != active_profile.profile_id || verified.unlock_epoch != precheck_epoch {
        return Err(VaultError::AuthenticationFailed);
    }
    let new_pin = new_fido2_pin
        .as_ref()
        .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
    let hardware = hardware_config(
        inner.hardware_factory.as_ref(),
        new_yubikey_serial,
        new_pin,
        yubikey_slot,
        yubikey_fido2,
    )
    .inspect_err(|_| {
        cold_lock_server_if_cache_manifest_shredded(
            inner,
            verified.profile_id,
            verified.unlock_epoch,
            now,
        );
    })?;
    let verified_slot = verified.slot;
    let keychain_material = match verified.keyfile_source {
        VerifiedKeyfileSource::Keychain(material) => Some(material),
        _ => None,
    };
    let prepared = verified.prepared;
    let backup_bytes = if generate_keyfile {
        let factor = prepared
            .keyfile
            .as_ref()
            .or(prepared.default_keyfile.as_ref())
            .ok_or(VaultError::AuthenticationFailed)?;
        Some(
            verified_device_key_bytes(
                current,
                keychain_material.as_deref().map(String::as_str),
                &active_keyfiles,
                factor,
            )
            .inspect_err(|_| {
                cold_lock_server_if_cache_manifest_shredded(
                    inner,
                    verified.profile_id,
                    verified.unlock_epoch,
                    now,
                );
            })?,
        )
    } else {
        None
    };
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    if !session.matches_unlocked_epoch(post_now, verified.profile_id, verified.unlock_epoch) {
        return Err(VaultError::AuthenticationFailed);
    }
    let vault_path = resolve_with_existing_ancestor(&session.current_vault_path(post_now)?)?;
    let slot_password = SecretString::from(current.master_password.as_str().to_owned());
    let mut generated = false;
    let outcome = session.with_vault_mut_bound(
        post_now,
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            let created_id =
                vault.add_slot_with(prepared.factors(Some(verified_slot.slot_id))?, || {
                    let keyfile_factor = if let Some(path) = &new_keyfile_path {
                        if generate_keyfile {
                            let bytes = backup_bytes
                                .as_deref()
                                .ok_or(VaultError::AuthenticationFailed)?;
                            write_new_restricted_user_file(path, bytes)?;
                            generated = true;
                        }
                        derive_keyfiles_factor(&[path.as_path()])?
                    } else if reuse_current_keyfiles {
                        let factor = prepared
                            .keyfile
                            .as_ref()
                            .or(prepared.default_keyfile.as_ref())
                            .ok_or_else(|| {
                                VaultError::InvalidKeyfile(
                                    "the active keyfile is required to reuse it".into(),
                                )
                            })?;
                        let mut copied = Zeroizing::new(*factor.expose());
                        LockedKey::from_mut_array(&mut copied)?
                    } else {
                        return Err(VaultError::InvalidKeyfile(
                            "a 64-byte device key is required for every unlock slot".into(),
                        ));
                    };
                    Ok(OwnedSlotEnrollment {
                        label: label.to_owned(),
                        master_password: slot_password,
                        keyfile_factor,
                        yubikey: hardware
                            .as_ref()
                            .map(|(config, provider)| (config.clone(), provider.as_ref())),
                        kdf_params: fresh_kdf_params(inner)?,
                    })
                })?;
            match vault.authenticated_slot_dek_stamp(&created_id) {
                Ok((commitment, stamp)) => Ok((created_id, commitment, stamp)),
                Err(error) => {
                    if let Ok(factors) = prepared.factors(Some(verified_slot.slot_id)) {
                        let _ = vault.revoke_slot(factors, &created_id);
                    }
                    Err(error)
                }
            }
        },
    );
    let (slot_id, initial_commitment, initial_slot_stamp) = match outcome {
        Ok(created) => created,
        Err(error) => {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                verified.profile_id,
                verified.unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            if generated && let Some(path) = &new_keyfile_path {
                let _ = zero_wipe_and_remove_file(path);
            }
            return Err(error);
        }
    };
    drop(session);
    let mut stored_in_keychain = false;
    if reuse_current_keyfiles
        && new_keyfile_path.is_none()
        && let Some(material) = &keychain_material
    {
        match inner.keychain.store_slot_key(&slot_id, material.as_str()) {
            Ok(()) => {
                stored_in_keychain = true;
            }
            Err(error) => {
                let mut did_lock = false;
                let mut pending = Vec::new();
                if let Ok(mut rollback_session) = lock_session(inner) {
                    let rollback_now = Instant::now().max(post_now);
                    let _ = rollback_session.with_vault_mut_bound(
                        rollback_now,
                        verified.profile_id,
                        verified.unlock_epoch,
                        false,
                        |vault| {
                            let factors = prepared.factors(Some(verified_slot.slot_id))?;
                            vault.revoke_slot(factors, &slot_id)
                        },
                    );
                    (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                        &mut rollback_session,
                        verified.profile_id,
                        verified.unlock_epoch,
                        rollback_now,
                    );
                }
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                if generated && let Some(path) = &new_keyfile_path {
                    let _ = zero_wipe_and_remove_file(path);
                }
                return Err(error);
            }
        }
    }
    let added_paths: Vec<PathBuf> = new_keyfile_path.iter().cloned().collect();
    {
        let _artifact_guard = inner
            .distress_artifact_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Vault::inspect_preauth_identity_commitment(&vault_path)
            .is_ok_and(|current| bool::from(current.ct_eq(&initial_commitment)))
        {
            distress::register_enrolled_slot_and_paths(
                &inner.state_dir,
                inner.keychain.as_ref(),
                &vault_path,
                Some(slot_id),
                &added_paths,
            );
        }
    }
    if let Err(error) = reconcile_post_slot_registration(
        inner,
        verified.profile_id,
        &vault_path,
        &initial_commitment,
        &initial_slot_stamp,
        slot_id,
        post_now,
    ) {
        if stored_in_keychain {
            let _ = inner.keychain.delete_slot_key(&slot_id);
        }
        if generated && let Some(path) = &new_keyfile_path {
            let _ = zero_wipe_and_remove_file(path);
        }
        return Err(error);
    }
    Ok(DaemonResponse::SlotAdded {
        slot_id,
        keyfile_path: new_keyfile_path.clone(),
    })
}

/// Rotates the Master Password on the verified human unlock slot, rejects collisions with an
/// enrolled Distress PIN, clears any in-memory `SoftCapsule`, updates the periodic Master Password
/// verification schedule, and flushes the re-wrapped Setup Capsule to the Vault Data Folder
/// without invalidating the printed `CYQ1` Recovery Kit.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Existing human `FactorCredentials` verified via `verify_human_credentials_for_security_op`.
/// * `new_password` - Replacement Master Password wrapped in `SensitiveString`.
/// * `now` - Monotonic timestamp for session mutation.
///
/// # Returns
/// `Ok(DaemonResponse::PasswordRotated)` with the rotated `slot_id`, or a `VaultError` on invalid
/// password length, Distress PIN collision, or credential verification failure.
pub(super) fn rotate_master_password(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    new_password: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(new_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let vault_path = {
        let mut session = lock_session(inner)?;
        let post_now = Instant::now().max(now);
        if !session.matches_unlocked_epoch(post_now, verified.profile_id, verified.unlock_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        session.current_vault_path(post_now)?
    };
    distress::reject_distress_password(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        new_password.as_str(),
    )?;
    let prepared = verified.prepared;
    let slot = verified.slot;
    let current_keyfile = prepared
        .keyfile
        .as_ref()
        .or(prepared.default_keyfile.as_ref())
        .ok_or(VaultError::AuthenticationFailed)?;
    let resolved_rotation_vault_path =
        resolve_with_existing_ancestor(&vault_path).unwrap_or_else(|_| vault_path.clone());
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    let active_pid = verified.profile_id;
    let mut refreshed_due = None;
    let mut post_rotation_stamps = Vec::new();
    let result = session.with_vault_mut_bound(
        post_now,
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            let password = SecretString::from(new_password.as_str().to_owned());
            let rotated = vault.rotate_slot_credentials(
                UnlockFactors {
                    master_password: &prepared.password,
                    keyfile_factor: current_keyfile,
                    hardware_provider: Some(prepared.provider.as_ref()),
                    target_slot_id: Some(slot.slot_id),
                },
                NewSlotEnrollment {
                    label: slot.label.clone(),
                    master_password: &password,
                    keyfile_factor: current_keyfile,
                    yubikey: slot
                        .yubikey_config
                        .as_ref()
                        .map(|config| (config, prepared.provider.as_ref())),
                    kdf_params: fresh_kdf_params(inner)?,
                },
            )?;
            if let Ok(slots) = vault.list_slots() {
                for entry in slots {
                    if let Ok((_, stamp)) = vault.authenticated_slot_dek_stamp(&entry.slot_id) {
                        post_rotation_stamps.push((entry.slot_id, stamp));
                    }
                }
            }
            refreshed_due = vault
                .security_state()
                .ok()
                .map(|state| state.master_password_due_at_unix());
            Ok(rotated)
        },
    );
    let rotation = match result {
        Ok(rotation) => {
            session.clear_soft_capsule();
            if let Some(due_at) = refreshed_due {
                session.update_active_master_password_due_bound(
                    verified.profile_id,
                    verified.unlock_epoch,
                    due_at,
                    true,
                );
            }
            if !post_rotation_stamps.is_empty()
                && let Ok(mut stamps) = inner.rotated_slot_stamps.lock()
            {
                for (sid, stamp) in post_rotation_stamps {
                    stamps.retain(|(path, existing_sid, _)| {
                        !(*existing_sid == sid && paths_equal(path, &resolved_rotation_vault_path))
                    });
                    if stamps.len() >= 64 {
                        stamps.pop_front();
                    }
                    stamps.push_back((resolved_rotation_vault_path.clone(), sid, stamp));
                }
            }
            rotation
        }
        Err(error) => {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                verified.profile_id,
                verified.unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(error);
        }
    };
    let slot_id = rotation.slot_id;
    drop(session);
    if let Some(due_at) = refreshed_due {
        persist_master_password_schedule_bound(
            inner,
            active_pid,
            verified.unlock_epoch,
            due_at,
            true,
        );
    }
    if let Some(_sync_guard) =
        lock_sync_for_profile_timeout(inner, verified.profile_id, Duration::from_secs(1))
    {
        let binding = SyncSessionBinding {
            profile_id: verified.profile_id,
            unlock_epoch: verified.unlock_epoch,
            background: false,
        };
        if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch)
            && let Err(error) = flush_sync_capsule(inner, Instant::now().max(now), binding)
            && session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch)
            && let Ok(mut slot) = inner.last_sync_error.lock()
        {
            *slot = Some(error.to_string());
        }
    }
    Ok(DaemonResponse::PasswordRotated { slot_id })
}

/// Marks each profile in `profile_ids` as `force_master_password_unlock = true` inside
/// `profiles.json` under `profile_registry_lock` when periodic Master Password re-verification
/// expires or `LockRequireMasterPassword` runs.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state owning `profile_registry_lock` and `state_dir`.
/// * `profile_ids` - Slice of profile UUIDs requiring a human Master Password on their next unlock.
///
/// # Returns
/// `()` after best-effort persistence to `profiles.json`.
pub(super) fn persist_forced_password_profiles(inner: &ServerInner, profile_ids: &[Uuid]) {
    if profile_ids.is_empty() {
        return;
    }
    let _reg_guard = inner
        .profile_registry_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Ok(mut registry) = VaultProfileRegistry::load(&inner.state_dir) else {
        return;
    };
    let mut dirty = false;
    for pid in profile_ids {
        if let Some(existing) = registry.get(pid)
            && !existing.force_master_password_unlock
        {
            registry.set_master_password_schedule(pid, None, true);
            dirty = true;
        }
    }
    if dirty {
        let _ = registry.save(&inner.state_dir);
    }
}

/// Persists an updated `master_password_due_at_unix` timestamp to `profiles.json` under
/// `profile_registry_lock` while bound to `(profile_id, unlock_epoch)`, clearing
/// `force_master_password_unlock` strictly when `human_password_verified` is `true` and the bound
/// session has not been forced-password locked.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Expected active profile UUID.
/// * `unlock_epoch` - Expected monotonic `Session` unlock epoch.
/// * `due_at` - Next Unix timestamp (seconds) when Master Password re-verification becomes mandatory.
/// * `human_password_verified` - Whether a non-biometric human Master Password was verified on this request.
///
/// # Returns
/// `()` after best-effort serialized persistence to `profiles.json`.
pub(super) fn persist_master_password_schedule_bound(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    unlock_epoch: u64,
    due_at: i64,
    human_password_verified: bool,
) {
    let _reg_guard = inner
        .profile_registry_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (still_bound, forced_now) = {
        let mut session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bound = !inner.shutdown.load(Ordering::SeqCst)
            && session.matches_unlocked_epoch(Instant::now(), profile_id, unlock_epoch);
        let forced = session.is_profile_forced_master_password(profile_id);
        (bound, forced)
    };
    let Ok(mut reg) = VaultProfileRegistry::load(&inner.state_dir) else {
        return;
    };
    if !still_bound {
        if forced_now
            && reg
                .get(&profile_id)
                .is_some_and(|entry| !entry.force_master_password_unlock)
        {
            reg.set_master_password_schedule(&profile_id, None, true);
            let _ = reg.save(&inner.state_dir);
        }
        return;
    }
    let force_unlock = if forced_now {
        true
    } else if human_password_verified {
        false
    } else {
        reg.get(&profile_id)
            .is_some_and(|entry| entry.force_master_password_unlock)
    };
    reg.set_master_password_schedule(&profile_id, Some(due_at), force_unlock);
    let _ = reg.save(&inner.state_dir);
}

/// Re-verifies the active profile's human Master Password + Device Key (+ YubiKey) without
/// rotating keys and advances the periodic Master Password verification due timestamp in SQLite,
/// `Session`, and `profiles.json`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` to verify against a non-biometric slot.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` once the verification timestamp is recorded, or a `VaultError` if
/// human credential verification fails.
pub(super) fn reverify_master_password(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let now_unix = current_unix_seconds()?;
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    let due_at = match session.with_vault_mut_bound(
        post_now,
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| vault.record_master_password_verified(now_unix),
    ) {
        Ok(due_at) => due_at,
        Err(error) => {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                verified.profile_id,
                verified.unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(error);
        }
    };
    session.update_active_master_password_due_bound(
        verified.profile_id,
        verified.unlock_epoch,
        due_at,
        true,
    );
    drop(session);
    persist_master_password_schedule_bound(
        inner,
        verified.profile_id,
        verified.unlock_epoch,
        due_at,
        true,
    );
    Ok(DaemonResponse::Ack)
}

/// Updates the periodic Master Password re-verification cadence (`cadence_secs`), requiring fresh
/// human `FactorCredentials` whenever lengthening the interval or when the new cadence would
/// immediately expire relative to the current baseline.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `cadence_secs` - Requested Master Password verification cadence in seconds.
/// * `current` - Optional human `FactorCredentials` for step-up confirmation.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` after persisting the updated schedule in SQLite, `Session`, and
/// `profiles.json`, or `Err(RequestError)` (`StepUpRequired` or `VaultError`) on failure.
pub(super) fn set_master_password_cadence(
    inner: &Arc<ServerInner>,
    cadence_secs: u64,
    current: Option<&FactorCredentials>,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    let validated =
        coyote_vault_core::lookout::validate_master_password_cadence_secs(cadence_secs)?;
    let now_unix = current_unix_seconds()?;
    let (profile_id, unlock_epoch, existing) = {
        let mut session = lock_session(inner)?;
        let (profile, epoch) = session
            .unlocked_profile_with_epoch_background(now)
            .ok_or(VaultError::AuthenticationFailed)?;
        let sec = match session.with_vault_bound(
            now,
            profile.profile_id,
            epoch,
            true,
            Vault::security_state,
        ) {
            Ok(sec) => sec,
            Err(error) => {
                let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    profile.profile_id,
                    epoch,
                    now,
                );
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(RequestError::Vault(error));
            }
        };
        (profile.profile_id, epoch, sec)
    };
    let lengthening = validated > existing.master_password_cadence_secs;
    let projected_due = existing
        .effective_master_password_baseline_unix()
        .saturating_add(i64::try_from(validated).unwrap_or(2_592_000));
    let would_expire_now = now_unix >= projected_due;

    let verified_now = if let Some(creds) = current {
        let verified = verify_human_credentials_for_security_op(inner, creds, now)?;
        if verified.profile_id != profile_id || verified.unlock_epoch != unlock_epoch {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }
        true
    } else if lengthening || would_expire_now {
        return Err(RequestError::StepUpRequired(
            "Confirm your Master Password to update the periodic Master Password schedule.",
        ));
    } else {
        false
    };

    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    let commit_now_unix = current_unix_seconds()?;
    if !verified_now {
        let latest = match session.with_vault_bound(
            post_now,
            profile_id,
            unlock_epoch,
            true,
            Vault::security_state,
        ) {
            Ok(sec) => sec,
            Err(error) => {
                let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    profile_id,
                    unlock_epoch,
                    post_now,
                );
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(RequestError::Vault(error));
            }
        };
        let latest_projected_due = latest
            .effective_master_password_baseline_unix()
            .saturating_add(i64::try_from(validated).unwrap_or(2_592_000));
        if validated > latest.master_password_cadence_secs
            || commit_now_unix >= latest_projected_due
        {
            return Err(RequestError::StepUpRequired(
                "Confirm your Master Password to update the periodic Master Password schedule.",
            ));
        }
    }
    let due_at =
        match session.with_vault_mut_bound(post_now, profile_id, unlock_epoch, false, |vault| {
            if verified_now {
                let _ = vault.record_master_password_verified(commit_now_unix)?;
            }
            vault.set_master_password_cadence(validated)
        }) {
            Ok(due_at) => due_at,
            Err(error) => {
                let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    profile_id,
                    unlock_epoch,
                    post_now,
                );
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(RequestError::Vault(error));
            }
        };
    session.update_active_master_password_due_bound(profile_id, unlock_epoch, due_at, verified_now);
    drop(session);

    persist_master_password_schedule_bound(inner, profile_id, unlock_epoch, due_at, verified_now);
    Ok(DaemonResponse::Ack)
}

/// Revokes a human or biometric unlock slot after verifying human `FactorCredentials`, preventing
/// removal of the last remaining human slot or sole OS-Keychain-backed local human slot, clearing
/// affected `SoftCapsule` state, and deleting retired keychain or biometric split-secret artifacts.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `slot_id` - UUID of the unlock slot to revoke.
/// * `allow_active` - Whether revoking the slot that unlocked the current session is permitted.
/// * `current` - Human `FactorCredentials` authorizing the slot revocation.
/// * `now` - Monotonic timestamp for session access.
/// * `biometric_request` - When `true`, requires `slot_id` to be an enrolled biometric slot.
///
/// # Returns
/// `Ok(())` once the slot and its local credentials are revoked, or a `VaultError` on safety-rail
/// violation or failed human verification.
pub(super) fn revoke_slot(
    inner: &Arc<ServerInner>,
    slot_id: Uuid,
    allow_active: bool,
    current: &FactorCredentials,
    now: Instant,
    biometric_request: bool,
) -> Result<(), VaultError> {
    // Screen Emergency Distress PIN and verify human credentials BEFORE inspecting slot topology so
    // coercion on any slot_id triggers Distress and unauthenticated callers never probe topology or
    // reset idle timers.
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let target_has_keychain_key = inner.keychain.has_slot_key(&slot_id);
    let precheck_now = Instant::now().max(now);
    let keychain_backed_other_slots = if target_has_keychain_key {
        let other_human_ids = {
            let mut session = lock_session(inner)?;
            match session.with_vault_bound(
                precheck_now,
                verified.profile_id,
                verified.unlock_epoch,
                true,
                |vault| {
                    Ok(vault
                        .list_slots()?
                        .into_iter()
                        .filter(|slot| {
                            slot.slot_id != slot_id
                                && slot.requires_keyfile
                                && !slot.label.starts_with("biometric:")
                                && !biometric_file(&inner.state_dir, &slot.slot_id).is_file()
                        })
                        .map(|slot| slot.slot_id)
                        .collect::<Vec<_>>())
                },
            ) {
                Ok(ids) => ids,
                Err(error) => {
                    let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                        &mut session,
                        verified.profile_id,
                        verified.unlock_epoch,
                        precheck_now,
                    );
                    drop(session);
                    if did_lock {
                        inner.bump_distress_wipe_epoch();
                    }
                    if !pending.is_empty() {
                        persist_forced_password_profiles(inner, &pending);
                    }
                    return Err(error);
                }
            }
        };
        other_human_ids
            .into_iter()
            .filter(|candidate_id| inner.keychain.has_slot_key(candidate_id))
            .collect::<std::collections::BTreeSet<_>>()
    } else {
        std::collections::BTreeSet::new()
    };
    let prepared = verified.prepared;
    let human_slot_id = verified.slot.slot_id;
    let post_now = Instant::now().max(precheck_now);
    let mut session = lock_session(inner)?;
    if !session.matches_unlocked_epoch(post_now, verified.profile_id, verified.unlock_epoch) {
        return Err(VaultError::AuthenticationFailed);
    }
    let vault_path = session.current_vault_path(post_now)?;
    let resolved_vault_path =
        resolve_with_existing_ancestor(&vault_path).unwrap_or_else(|_| vault_path.clone());
    let bio_path = biometric_file(&inner.state_dir, &slot_id);
    let had_local_bio_file = bio_path.is_file();
    let result = session.with_vault_mut_bound(
        post_now,
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            let active = vault.unlocked_via_slot_id();
            let slots = vault.list_slots()?;
            let target = slots
                .iter()
                .find(|slot| slot.slot_id == slot_id)
                .ok_or(VaultError::SlotNotFound(slot_id))?;
            let is_biometric = target.label.starts_with("biometric:") || had_local_bio_file;
            if biometric_request && !is_biometric {
                return Err(VaultError::Crypto(
                    "target slot is not a biometric unlock slot",
                ));
            }
            if !is_biometric {
                let remaining_human = slots
                    .iter()
                    .filter(|slot| {
                        slot.slot_id != slot_id
                            && !slot.label.starts_with("biometric:")
                            && !biometric_file(&inner.state_dir, &slot.slot_id).is_file()
                    })
                    .collect::<Vec<_>>();
                if remaining_human.is_empty() {
                    return Err(VaultError::LastUnlockSlot);
                }
                if active == slot_id && !allow_active {
                    return Err(VaultError::Crypto(
                        "unlock with your backup method first before removing your active Master Password method",
                    ));
                }
                if target_has_keychain_key
                    && !remaining_human.iter().any(|slot| {
                        !slot.requires_keyfile || keychain_backed_other_slots.contains(&slot.slot_id)
                    })
                {
                    return Err(VaultError::Crypto(
                        "this slot holds the only OS Keychain device key usable for local Master Password unlock",
                    ));
                }
            } else if active == slot_id && !allow_active {
                return Err(VaultError::Crypto(
                    "revoking the active slot requires explicit confirmation",
                ));
            }
            let factors = prepared.factors(Some(human_slot_id))?;
            vault.revoke_slot(factors, &slot_id)?;
            Ok((is_biometric, active == slot_id && allow_active))
        },
    );
    let target_is_biometric = match result {
        Ok((target_is_biometric, targets_active_slot)) => {
            if targets_active_slot {
                session.clear_soft_capsule();
            } else if target_is_biometric {
                let _ = session.clear_soft_capsule_if_no_enrolled_biometric_bound(
                    post_now,
                    verified.profile_id,
                    verified.unlock_epoch,
                );
            }
            if let Ok(mut stamps) = inner.rotated_slot_stamps.lock() {
                stamps.retain(|(path, existing_sid, _)| {
                    !(*existing_sid == slot_id && paths_equal(path, &resolved_vault_path))
                });
            }
            target_is_biometric
        }
        Err(error) => {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                verified.profile_id,
                verified.unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(error);
        }
    };
    drop(session);
    let os_secret_removed = if target_is_biometric {
        let file_result = match zero_wipe_and_remove_file(&bio_path) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        };
        let bio_result = inner.biometric.delete_biometric_secret(&slot_id);
        let bio_removed = bio_result.is_ok();
        let cleanup_result = if had_local_bio_file {
            file_result.and(bio_result)
        } else {
            file_result
        };
        if let Err(cleanup_err) = cleanup_result {
            inner.bump_vault_generation();
            return Err(cleanup_err);
        }
        bio_removed
    } else {
        inner.keychain.delete_slot_key(&slot_id).is_ok()
    };
    if os_secret_removed {
        let _artifact_guard = inner
            .distress_artifact_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        distress::unregister_revoked_slot(
            &inner.state_dir,
            inner.keychain.as_ref(),
            &vault_path,
            &slot_id,
        );
    }
    Ok(())
}

/// Enrolls a device biometric split-secret unlock slot (optionally bound to YubiKey OTP or FIDO2
/// `hmac-secret`): verifies human `FactorCredentials`, runs the interactive OS biometric presence
/// prompt **outside** the `Session` mutex, commits the split-secret slot, refreshes `SoftCapsule`
/// eligibility, and registers the slot with Distress tracking.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `device_label` - Human-readable label for this device's biometric enrollment.
/// * `current` - Verified human `FactorCredentials` authorizing biometric enrollment.
/// * `yubikey_slot` - Optional YubiKey OTP slot (`1` or `2`) paired with the biometric slot.
/// * `yubikey_fido2` - When `true`, pairs a YubiKey FIDO2 `hmac-secret` credential with the biometric slot.
/// * `new_yubikey_serial` - Optional YubiKey serial number binding.
/// * `new_fido2_pin` - Optional FIDO2 PIN used during FIDO2 enrollment.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::BiometricEnrolled)` with the new `slot_id`, or a `VaultError` if biometrics
/// are unavailable, user presence is canceled, or human credential verification fails.
#[allow(clippy::too_many_arguments)]
pub(super) fn enroll_biometric(
    inner: &Arc<ServerInner>,
    device_label: &str,
    current: &FactorCredentials,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    enroll_biometric_inner(
        inner,
        device_label,
        current,
        yubikey_slot,
        yubikey_fido2,
        new_yubikey_serial,
        new_fido2_pin,
        now,
    )
    .inspect_err(|_| {
        cold_lock_active_session_if_cache_manifest_shredded(inner, now);
    })
}

/// Inner implementation of [`enroll_biometric`] that stages `.bio` material, performs OS secret
/// storage, and runs zero-wipe rollback strictly outside `Session`'s mutex.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `device_label` - Human-readable label for this device's biometric enrollment.
/// * `current` - Verified human `FactorCredentials` authorizing biometric enrollment.
/// * `yubikey_slot` - Optional YubiKey OTP slot (`1` or `2`) paired with the biometric slot.
/// * `yubikey_fido2` - When `true`, pairs a YubiKey FIDO2 `hmac-secret` credential with the biometric slot.
/// * `new_yubikey_serial` - Optional YubiKey serial number binding.
/// * `new_fido2_pin` - Optional FIDO2 PIN used during FIDO2 enrollment.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::BiometricEnrolled)` with the new `slot_id`, or `Err(VaultError)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn enroll_biometric_inner(
    inner: &Arc<ServerInner>,
    device_label: &str,
    current: &FactorCredentials,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if !inner.biometric.is_available() {
        return Err(VaultError::Crypto("biometric unlock is unavailable"));
    }
    validate_biometric_device_label(device_label)?;
    if let Some(slot) = yubikey_slot
        && !matches!(slot, 1 | 2)
    {
        return Err(VaultError::Crypto(
            "YubiKey challenge-response slot must be 1 or 2",
        ));
    }
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let new_pin = new_fido2_pin
        .as_ref()
        .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
    let config = hardware_config(
        inner.hardware_factory.as_ref(),
        new_yubikey_serial,
        new_pin,
        yubikey_slot,
        yubikey_fido2,
    )?;
    // Interactive biometric presence prompt and temporary `.bio` staging run OUTSIDE `Session`'s mutex.
    inner
        .biometric
        .verify_presence(enroll_biometric_presence_prompt())?;
    let staged = crate::biometrics::stage_biometric_slot_material(&inner.state_dir, device_label)?;
    let prepared = verified.prepared;
    let human_slot_id = verified.slot.slot_id;
    let human_slot_requires_yubikey = verified.slot.yubikey_config.is_some();
    let post_prompt_now = Instant::now().max(now);
    let insert_outcome = (|| -> Result<
        (
            Uuid,
            PathBuf,
            [u8; 48],
            coyote_vault_core::storage::PreAuthSlotDekStamp,
        ),
        VaultError,
    > {
        let mut session = lock_session(inner)?;
        if !session.matches_unlocked_epoch(
            post_prompt_now,
            verified.profile_id,
            verified.unlock_epoch,
        ) {
            return Err(VaultError::AuthenticationFailed);
        }
        let vpath = resolve_with_existing_ancestor(&session.current_vault_path(post_prompt_now)?)?;
        let enroll_res = session.with_vault_mut_bound(
            post_prompt_now,
            verified.profile_id,
            verified.unlock_epoch,
            false,
            |vault| {
                let factors = prepared.factors(Some(human_slot_id))?;
                let created_id = vault.add_slot(
                    factors,
                    coyote_vault_core::storage::NewSlotEnrollment {
                        label: format!("biometric:{device_label}"),
                        master_password: &staged.master_password,
                        keyfile_factor: &staged.keyfile_factor,
                        yubikey: config
                            .as_ref()
                            .map(|(cfg, provider)| (cfg, provider.as_ref())),
                        kdf_params: fresh_kdf_params(inner)?,
                    },
                )?;
                match vault.authenticated_slot_dek_stamp(&created_id) {
                    Ok((id_commit, slot_stamp)) => Ok((created_id, id_commit, slot_stamp)),
                    Err(error) => {
                        if let Ok(rollback_factors) = prepared.factors(Some(human_slot_id)) {
                            let _ = vault.revoke_slot(rollback_factors, &created_id);
                        }
                        Err(error)
                    }
                }
            },
        );
        match enroll_res {
            Ok((created, commitment, stamp)) => Ok((created, vpath, commitment, stamp)),
            Err(error) => {
                let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    verified.profile_id,
                    verified.unlock_epoch,
                    post_prompt_now,
                );
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                Err(error)
            }
        }
    })();
    let (slot_id, enrolled_vault_path, initial_commitment, initial_slot_stamp) =
        match insert_outcome {
            Ok(inserted) => inserted,
            Err(error) => {
                let _ = zero_wipe_and_remove_file(&staged.temporary_path);
                return Err(error);
            }
        };

    let final_bio_path = crate::biometrics::biometric_file(&inner.state_dir, &slot_id);
    let publish_outcome = (|| -> Result<(), VaultError> {
        if final_bio_path.symlink_metadata().is_ok() {
            return Err(VaultError::AuthenticationFailed);
        }
        crate::atomic_fs::replace_file(&staged.temporary_path, &final_bio_path)
            .map_err(VaultError::Io)?;
        inner
            .biometric
            .store_biometric_secret(&slot_id, staged.bio_secret_os.expose())
    })();
    if let Err(error) = publish_outcome {
        let mut did_lock = false;
        let mut pending = Vec::new();
        if let Ok(mut rollback_session) = lock_session(inner) {
            let rollback_now = Instant::now().max(post_prompt_now);
            let _ = rollback_session.with_vault_mut_bound(
                rollback_now,
                verified.profile_id,
                verified.unlock_epoch,
                false,
                |vault| {
                    let factors = prepared.factors(Some(human_slot_id))?;
                    vault.revoke_slot(factors, &slot_id)
                },
            );
            (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut rollback_session,
                verified.profile_id,
                verified.unlock_epoch,
                rollback_now,
            );
        }
        if did_lock {
            inner.bump_distress_wipe_epoch();
        }
        if !pending.is_empty() {
            persist_forced_password_profiles(inner, &pending);
        }
        let _ = zero_wipe_and_remove_file(&staged.temporary_path);
        let _ = zero_wipe_and_remove_file(&final_bio_path);
        return Err(error);
    }

    {
        let _artifact_guard = inner
            .distress_artifact_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Vault::inspect_preauth_identity_commitment(&enrolled_vault_path)
            .is_ok_and(|current| bool::from(current.ct_eq(&initial_commitment)))
        {
            distress::register_enrolled_slot_and_paths(
                &inner.state_dir,
                inner.keychain.as_ref(),
                &enrolled_vault_path,
                Some(slot_id),
                &[],
            );
        }
    }
    if let Err(error) = reconcile_post_slot_registration(
        inner,
        verified.profile_id,
        &enrolled_vault_path,
        &initial_commitment,
        &initial_slot_stamp,
        slot_id,
        post_prompt_now,
    ) {
        let _ = inner.biometric.delete_biometric_secret(&slot_id);
        let _ = zero_wipe_and_remove_file(&final_bio_path);
        return Err(error);
    }
    if let Ok(mut session) = lock_session(inner) {
        let refresh_now = Instant::now().max(post_prompt_now);
        let _ = session.refresh_soft_capsule_after_enrollment_bound(
            refresh_now,
            verified.profile_id,
            verified.unlock_epoch,
            human_slot_id,
            current.master_password.as_str(),
            prepared.keyfile.as_ref(),
            current
                .fido2_pin
                .as_ref()
                .map(|pin| SensitiveString::new(pin.as_str())),
            current.yubikey_serial,
            human_slot_requires_yubikey,
        );
    }
    Ok(DaemonResponse::BiometricEnrolled { slot_id })
}

/// Constructs an optional `(YubiKeyConfig, Arc<dyn HardwareKeyProvider>)` pair for slot enrollment
/// using either YubiKey OTP HMAC-SHA1 (`slot` `1` or `2`) or FIDO2 `hmac-secret` (`coyote.local`).
///
/// # Arguments
/// * `factory` - `HardwareProviderFactory` used to create providers or enroll FIDO2 credentials.
/// * `serial` - Optional YubiKey serial number filter.
/// * `pin` - Optional zeroized FIDO2 PIN for FIDO2 token operations.
/// * `yubikey_slot` - Optional OTP challenge-response slot number (`1` or `2`).
/// * `yubikey_fido2` - When `true`, enrolls a FIDO2 `hmac-secret` credential via `factory`.
///
/// # Returns
/// `Ok(Some((config, provider)))` when a hardware factor was requested, `Ok(None)` when neither
/// hardware mode is enabled, or `Err(VaultError)` on invalid slot number or token failure.
pub(super) fn hardware_config(
    factory: &dyn HardwareProviderFactory,
    serial: Option<u32>,
    pin: Option<Zeroizing<String>>,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
) -> Result<HardwareEnrollment, VaultError> {
    if let Some(slot) = yubikey_slot {
        let slot = match slot {
            1 => YubiKeyOtpSlot::Slot1,
            2 => YubiKeyOtpSlot::Slot2,
            _ => return Err(VaultError::Crypto("YubiKey OTP slot must be 1 or 2")),
        };
        let config = YubiKeyConfig::OtpHmacSha1 { slot, serial };
        return Ok(Some((config, factory.create(serial, pin))));
    }
    if yubikey_fido2 {
        let (provider, credential_id) = factory.enroll_fido2(serial, pin, FIDO2_RP_ID)?;
        let config = YubiKeyConfig::Fido2HmacSecret {
            rp_id: FIDO2_RP_ID.into(),
            credential_id,
        };
        config.validate()?;
        return Ok(Some((config, provider)));
    }
    Ok(None)
}

/// Rejects human unlock slot labels that begin with the reserved case-insensitive `"biometric:"`
/// prefix used to distinguish biometric split-secret slots.
///
/// # Arguments
/// * `label` - Candidate human slot label to check.
///
/// # Returns
/// `Ok(())` when `label` does not use the reserved prefix, or `Err(VaultError::Crypto)` otherwise.
pub(super) fn reject_reserved_biometric_label(label: &str) -> Result<(), VaultError> {
    if label
        .trim()
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("biometric:"))
    {
        return Err(VaultError::Crypto(
            "human unlock slot labels cannot start with biometric:",
        ));
    }
    Ok(())
}

/// Validates pre-KDF Master Password byte-length bounds (`1..=MAX_MASTER_PASSWORD_BYTES`, `1 MiB`)
/// so empty or oversized inputs are rejected before Argon2id hashing.
///
/// # Arguments
/// * `password` - Candidate `SensitiveString` Master Password.
///
/// # Returns
/// `Ok(())` if `password` is non-empty and within `1 MiB`, or `Err(VaultError::Crypto)` otherwise.
pub(super) fn validate_master_password(password: &SensitiveString) -> Result<(), VaultError> {
    if password.as_str().is_empty() || password.as_str().len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    Ok(())
}

/// Resolves a required secret field from an incoming IPC `SensitiveString`, falling back to
/// `existing` when `value` is `None` (concealed/unchanged UI edit) or `""` when neither exists.
///
/// # Arguments
/// * `value` - Optional replacement secret sent by the IPC client.
/// * `existing` - Optional secret currently stored on the `VaultRecord`.
///
/// # Returns
/// An owned `String` containing the updated or preserved secret value.
pub(super) fn input_secret(value: Option<&SensitiveString>, existing: Option<&String>) -> String {
    value
        .map(|value| value.as_str().to_owned())
        .or_else(|| existing.cloned())
        .unwrap_or_default()
}

/// Resolves an optional secret field from an incoming IPC `SensitiveString` or `existing`,
/// normalizing empty strings to `None`.
///
/// # Arguments
/// * `value` - Optional replacement secret sent by the IPC client.
/// * `existing` - Optional secret currently stored on the `VaultRecord`.
///
/// # Returns
/// `Some(String)` when the effective secret is non-empty, or `None` when cleared or unset.
pub(super) fn optional_input_secret(
    value: Option<&SensitiveString>,
    existing: Option<&String>,
) -> Option<String> {
    let value = input_secret(value, existing);
    (!value.is_empty()).then_some(value)
}

/// Merges incoming IPC `ItemDetailsInput` with optional `existing` `ItemDetails` so concealed UI
/// fields (`None` secret inputs) preserve stored card numbers, CVVs, PINs, ID numbers, and SSH private keys.
///
/// # Arguments
/// * `input` - Optional structured `ItemDetailsInput` from `AddItem` or `UpdateItem`.
/// * `existing` - Optional existing `ItemDetails` from the stored `VaultRecord` of matching type.
///
/// # Returns
/// `Some(ItemDetails)` for rich credential payloads, or `None` when neither `input` nor `existing` is present.
pub(super) fn details_from_input(
    input: Option<&ItemDetailsInput>,
    existing: Option<&ItemDetails>,
) -> Option<ItemDetails> {
    match input {
        Some(ItemDetailsInput::PaymentCard(card)) => {
            let existing = match existing {
                Some(ItemDetails::PaymentCard(card)) => Some(card),
                _ => None,
            };
            Some(ItemDetails::PaymentCard(CardDetails {
                cardholder_name: card.cardholder_name.clone(),
                brand: card.brand.clone(),
                card_number: input_secret(
                    card.card_number.as_ref(),
                    existing.map(|card| &card.card_number),
                ),
                expiry_month: card.expiry_month,
                expiry_year: card.expiry_year,
                cvv: optional_input_secret(
                    card.cvv.as_ref(),
                    existing.and_then(|card| card.cvv.as_ref()),
                ),
                pin: optional_input_secret(
                    card.pin.as_ref(),
                    existing.and_then(|card| card.pin.as_ref()),
                ),
                billing_zip: card.billing_zip.clone(),
            }))
        }
        Some(ItemDetailsInput::Identity(identity)) => {
            let existing = match existing {
                Some(ItemDetails::Identity(identity)) => Some(identity),
                _ => None,
            };
            Some(ItemDetails::Identity(IdentityDetails {
                full_name: identity.full_name.clone(),
                email: identity.email.clone(),
                phone: identity.phone.clone(),
                company: identity.company.clone(),
                address_line1: identity.address_line1.clone(),
                address_line2: identity.address_line2.clone(),
                city: identity.city.clone(),
                state_or_region: identity.state_or_region.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                id_number: optional_input_secret(
                    identity.id_number.as_ref(),
                    existing.and_then(|identity| identity.id_number.as_ref()),
                ),
            }))
        }
        Some(ItemDetailsInput::SshKey(ssh)) => {
            let existing = match existing {
                Some(ItemDetails::SshKey(ssh)) => Some(ssh),
                _ => None,
            };
            Some(ItemDetails::SshKey(SshKeyDetails {
                public_key: ssh.public_key.clone(),
                private_key: input_secret(
                    ssh.private_key.as_ref(),
                    existing.map(|ssh| &ssh.private_key),
                ),
                fingerprint: ssh.fingerprint.clone(),
                key_type: ssh.key_type.clone(),
                ssh_agent_enabled: ssh.ssh_agent_enabled,
            }))
        }
        Some(ItemDetailsInput::ApiCredential(api)) => {
            Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                access_key_id: api.access_key_id.clone(),
                scope: api.scope.clone(),
                expires_at_unix: api.expires_at_unix,
            }))
        }
        None => existing.cloned(),
    }
}

/// Builds a `Vec<CustomField>` from IPC `CustomFieldInput` entries, preserving existing concealed
/// `Hidden` field values via `existing_index` (or label + kind match) whenever `field.value` is `None`.
///
/// # Arguments
/// * `input` - Slice of `CustomFieldInput` records submitted by the client.
/// * `existing` - Slice of `CustomField` records currently stored on the item.
///
/// # Returns
/// A `Vec<CustomField>` ready to store inside an encrypted `VaultRecord`.
pub(super) fn custom_fields_from_input(
    input: &[crate::protocol::CustomFieldInput],
    existing: &[CustomField],
) -> Vec<CustomField> {
    input
        .iter()
        .map(|field| {
            let previous = if field.value.is_some() {
                None
            } else if let Some(index) = field.existing_index {
                existing
                    .get(index)
                    .filter(|candidate| candidate.kind == field.kind)
            } else {
                existing.iter().find(|candidate| {
                    candidate.label == field.label && candidate.kind == field.kind
                })
            };
            CustomField {
                label: field.label.clone(),
                kind: field.kind,
                value: input_secret(field.value.as_ref(), previous.map(|field| &field.value)),
            }
        })
        .collect()
}

/// Projects core `ItemDetails` into an IPC `ItemDetailsView`, redacting sensitive card numbers
/// (exposing only `card_last4` and presence booleans), CVVs, PINs, ID numbers, and SSH private
/// keys unless `reveal` is `true`.
///
/// # Arguments
/// * `details` - Optional `ItemDetails` from a decrypted `VaultRecord`.
/// * `reveal` - Whether secret fields should be populated in `SensitiveString` fields.
///
/// # Returns
/// `Some(ItemDetailsView)` when `details` is present, or `None` for `Login` and `SecureNote` items.
pub(super) fn details_view(details: Option<&ItemDetails>, reveal: bool) -> Option<ItemDetailsView> {
    match details {
        Some(ItemDetails::PaymentCard(card)) => {
            Some(ItemDetailsView::PaymentCard(CardDetailsView {
                cardholder_name: card.cardholder_name.clone(),
                brand: card.brand.clone(),
                card_last4: card_last4(&card.card_number),
                has_card_number: !card.card_number.is_empty(),
                card_number: reveal.then(|| SensitiveString::new(card.card_number.as_str())),
                expiry_month: card.expiry_month,
                expiry_year: card.expiry_year,
                has_cvv: card.cvv.as_ref().is_some_and(|value| !value.is_empty()),
                cvv: card
                    .cvv
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
                has_pin: card.pin.as_ref().is_some_and(|value| !value.is_empty()),
                pin: card
                    .pin
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
                billing_zip: card.billing_zip.clone(),
            }))
        }
        Some(ItemDetails::Identity(identity)) => {
            Some(ItemDetailsView::Identity(IdentityDetailsView {
                full_name: identity.full_name.clone(),
                email: identity.email.clone(),
                phone: identity.phone.clone(),
                company: identity.company.clone(),
                address_line1: identity.address_line1.clone(),
                address_line2: identity.address_line2.clone(),
                city: identity.city.clone(),
                state_or_region: identity.state_or_region.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                has_id_number: identity
                    .id_number
                    .as_ref()
                    .is_some_and(|value| !value.is_empty()),
                id_number: identity
                    .id_number
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
            }))
        }
        Some(ItemDetails::SshKey(ssh)) => Some(ItemDetailsView::SshKey(SshKeyDetailsView {
            public_key: ssh.public_key.clone(),
            has_private_key: !ssh.private_key.is_empty(),
            private_key: reveal.then(|| SensitiveString::new(ssh.private_key.as_str())),
            fingerprint: ssh.fingerprint.clone(),
            key_type: ssh.key_type.clone(),
            ssh_agent_enabled: ssh.ssh_agent_enabled,
        })),
        Some(ItemDetails::ApiCredential(api)) => {
            Some(ItemDetailsView::ApiCredential(ApiCredentialDetailsView {
                access_key_id: api.access_key_id.clone(),
                scope: api.scope.clone(),
                expires_at_unix: api.expires_at_unix,
            }))
        }
        None => None,
    }
}

/// Validates lengths and control/bidirectional character rules on `title`, `username`, `password`,
/// `url`, and `notes` and constructs a fresh revision-`1` `RecordKind::Real` `VaultRecord`.
///
/// # Arguments
/// * `title` - Non-empty single-line item title (`<= 4,096` chars, no control/bidi characters).
/// * `username` - Single-line item username (`<= 4,096` chars, no control/bidi characters).
/// * `password` - Primary password or secret (`<= 1 MiB`).
/// * `url` - Optional single-line URL (`<= 65,536` chars, no control/bidi characters).
/// * `notes` - Optional multiline notes (`<= 65,536` chars, `\n` and `\t` allowed, no other control/bidi).
/// * `folder_id` - Optional shared-folder UUID.
///
/// # Returns
/// `Ok(VaultRecord)` stamped with `current_unix_seconds()`, or `Err(VaultError)` if validation fails.
pub(super) fn new_record(
    title: String,
    username: String,
    password: SensitiveString,
    url: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
) -> Result<VaultRecord, VaultError> {
    if title.is_empty()
        || title.chars().count() > 4096
        || username.chars().count() > 4096
        || title
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
        || username
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    {
        return Err(VaultError::Crypto("invalid item title or username"));
    }
    if password.as_str().len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto(
            "entry password exceeds the size boundary",
        ));
    }
    if url.as_ref().is_some_and(|url| {
        url.chars().count() > 64 * 1024
            || url
                .chars()
                .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    }) {
        return Err(VaultError::Crypto("invalid item URL"));
    }
    if notes.as_ref().is_some_and(|notes| {
        notes.chars().count() > 64 * 1024
            || notes.chars().any(|character| {
                coyote_vault_core::envelope::is_bidi_control(character)
                    || (character.is_control() && character != '\n' && character != '\t')
            })
    }) {
        return Err(VaultError::Crypto("invalid item notes"));
    }
    Ok(VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title,
        username,
        password: password.as_str().to_owned(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: HlcTimestamp::default(),
        url,
        notes,
        updated_at_unix: current_unix_seconds()?,
        folder_id,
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
    })
}

/// Converts a core `FileSummary` into an IPC `FileSummaryView`.
///
/// # Arguments
/// * `file` - Core `coyote_vault_core::files::FileSummary` metadata record.
///
/// # Returns
/// A `FileSummaryView` describing the encrypted file's metadata without exposing file bytes.
pub(super) fn file_view(file: coyote_vault_core::files::FileSummary) -> FileSummaryView {
    FileSummaryView {
        id: file.id,
        revision: file.revision,
        filename: file.filename.clone(),
        mime_type: file.mime_type.clone(),
        byte_len: file.byte_len,
        notes: file.notes.clone(),
        updated_at_unix: file.updated_at_unix,
        folder_id: file.folder_id,
        parent_id: file.parent_id,
        trashed_at_unix: file.trashed_at_unix,
    }
}

/// Returns the current wall-clock timestamp in milliseconds since `UNIX_EPOCH` (or `0` on clock
/// underflow/overflow) for outbound sync debounce and auto-compaction quiet-window calculations.
///
/// # Arguments
/// * None.
///
/// # Returns
/// Unsigned 64-bit Unix epoch milliseconds.
pub(super) fn current_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

pub(super) const OUTBOUND_QUIET_DEBOUNCE_MS: u64 = 1_500;
pub(super) const OUTBOUND_MAX_COALESCE_MS: u64 = 5_000;
pub(super) const AUTO_COMPACT_IDLE_QUIET_MS: u64 = 30_000;
pub(super) const AUTO_COMPACT_HARD_CEILING_DELTAS: u32 = 2_048;

/// Computes how many milliseconds remain before `coyoted-autosync` may flush dirty local mutations,
/// enforcing a `1,500 ms` quiet window capped by a `5,000 ms` maximum batch-coalescing ceiling
/// since `first_dirty_mutation_ms`.
///
/// # Arguments
/// * `inner` - `ServerInner` holding `last_local_mutation_ms` and `first_dirty_mutation_ms`.
///
/// # Returns
/// Remaining debounce delay in milliseconds (`0` when ready to flush immediately).
pub(super) fn outbound_debounce_remaining_ms(inner: &ServerInner) -> u64 {
    let now_ms = current_millis();
    let quiet_elapsed = now_ms.saturating_sub(inner.last_local_mutation_ms.load(Ordering::SeqCst));
    if quiet_elapsed >= OUTBOUND_QUIET_DEBOUNCE_MS {
        return 0;
    }
    let first_ms = inner.first_dirty_mutation_ms.load(Ordering::SeqCst);
    if first_ms > 0 {
        let batch_age = now_ms.saturating_sub(first_ms);
        if batch_age >= OUTBOUND_MAX_COALESCE_MS {
            return 0;
        }
        return (OUTBOUND_QUIET_DEBOUNCE_MS - quiet_elapsed)
            .min(OUTBOUND_MAX_COALESCE_MS - batch_age);
    }
    OUTBOUND_QUIET_DEBOUNCE_MS - quiet_elapsed
}

/// Draws a CSPRNG-jittered delta threshold in `512..=639` so peers sharing a Vault Data Folder do
/// not trigger background blind-pool auto-compaction at identical deterministic delta counts.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(u32)` with the randomized auto-compaction delta threshold, or `Err(VaultError::Rng)` on CSPRNG failure.
pub(super) fn random_auto_compact_threshold() -> Result<u32, VaultError> {
    let mut byte = [0u8; 1];
    getrandom::fill(&mut byte).map_err(|_| VaultError::Rng)?;
    let sample = byte.first().copied().unwrap_or(0);
    Ok(512 + u32::from(sample) / 2)
}

/// Reports whether executing `request` modifies persistent vault state and therefore requires
/// incrementing `vault_generation` and scheduling outbound blind-pool synchronization.
///
/// # Arguments
/// * `request` - Incoming `DaemonRequest` to classify (`dry_run: true` imports return `false`).
///
/// # Returns
/// `true` if `request` mutates vault records, files, folders, slots, or settings; `false` otherwise.
pub(super) fn request_mutates_vault(request: &DaemonRequest) -> bool {
    if let DaemonRequest::Import1PuxFromPath { dry_run, .. }
    | DaemonRequest::ImportKdbxFromPath { dry_run, .. }
    | DaemonRequest::ImportCxfFromPath { dry_run, .. } = request
    {
        return !*dry_run;
    }
    matches!(
        request,
        DaemonRequest::CreateVault { .. }
            | DaemonRequest::RotateRecoveryKit { .. }
            | DaemonRequest::AddItem { .. }
            | DaemonRequest::UpdateItem { .. }
            | DaemonRequest::DeleteItem { .. }
            | DaemonRequest::ClearPasswordHistory { .. }
            | DaemonRequest::TrashItem { .. }
            | DaemonRequest::RestoreItem { .. }
            | DaemonRequest::TrashFile { .. }
            | DaemonRequest::RestoreFile { .. }
            | DaemonRequest::EmptyTrash
            | DaemonRequest::SetItemFavorite { .. }
            | DaemonRequest::AddFileFromPath { .. }
            | DaemonRequest::DeleteFile { .. }
            | DaemonRequest::UpdateFileMetadata { .. }
            | DaemonRequest::ReplaceFileFromPath { .. }
            | DaemonRequest::CreatePersonalFolder { .. }
            | DaemonRequest::RenamePersonalFolder { .. }
            | DaemonRequest::DeletePersonalFolder { .. }
            | DaemonRequest::CreateSharedFolder { .. }
            | DaemonRequest::UnshareFolderItem { .. }
            | DaemonRequest::UnshareFolderFile { .. }
            | DaemonRequest::InviteFolderMemberToPath { .. }
            | DaemonRequest::RevokeFolderMemberToPath { .. }
            | DaemonRequest::AcceptFolderInviteFromPath { .. }
            | DaemonRequest::AddUnlockSlot { .. }
            | DaemonRequest::RotateMasterPassword { .. }
            | DaemonRequest::RevokeSlot { .. }
            | DaemonRequest::EnrollBiometricSlot { .. }
            | DaemonRequest::RevokeBiometricSlot { .. }
            | DaemonRequest::CompactTombstones { .. }
            | DaemonRequest::UpdateIntegrationSettings { .. }
            | DaemonRequest::ConfigureEmergencyRecovery { .. }
            | DaemonRequest::DisableEmergencyRecovery { .. }
            | DaemonRequest::AcceptGuardianInvite { .. }
            | DaemonRequest::AcceptGuardianInviteFromPath { .. }
            | DaemonRequest::DeleteGuardianPass { .. }
            | DaemonRequest::StartGuardianRecoveryClaim { .. }
            | DaemonRequest::ExportGuardianLocatorToken { .. }
            | DaemonRequest::ApproveGuardianRecoveryShare { .. }
            | DaemonRequest::CancelGuardianRecoveryClaim { .. }
            | DaemonRequest::BrowserSaveLogin { .. }
    )
}

/// Outbound push strategy used by `sync_shared_pool` for a single shared-folder sync pass.
pub(super) enum SharedPushMode {
    None,
    Delta(BTreeSet<Uuid>),
    FullCheckpoint,
}

/// Advances `vault_generation` (waking subscribed `WatchVaultActivity` listeners) and arms the
/// outbound blind-pool sync debounce timers on `inner` (shared-folder dirty sets are persisted
/// atomically inside `DEK`-encrypted `CloudSyncState`).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state to update after a committed local mutation or unlock.
/// * `response` - Committed `DaemonResponse` distinguishing session unlocks from content mutations.
///
/// # Returns
/// `()` after updating atomic generation counters and debounce timestamps.
pub(super) fn note_local_mutation(inner: &Arc<ServerInner>, response: &DaemonResponse) {
    inner.bump_vault_generation();
    if !matches!(
        response,
        DaemonResponse::VaultCreated { .. }
            | DaemonResponse::VaultConnected { .. }
            | DaemonResponse::EmergencyRecoveryCompleted { .. }
            | DaemonResponse::Unlocked { .. }
            | DaemonResponse::BrowserBridgeState { .. }
            | DaemonResponse::RecoveryKitRotated { .. }
    ) && !inner.is_watcher_paused()
    {
        let now_ms = current_millis();
        inner.last_local_mutation_ms.store(now_ms, Ordering::SeqCst);
        let _ = inner.first_dirty_mutation_ms.compare_exchange(
            0,
            now_ms,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        inner.outbound_dirty.store(true, Ordering::SeqCst);
    }
}

/// Advances `vault_generation` and marks `outbound_dirty` whenever a foreground `SyncReportView`
/// inserted or merged at least one peer record.
///
/// # Arguments
/// * `inner` - `ServerInner` state tracking generation and dirty flags.
/// * `report` - Completed `SyncReportView` from `SyncDataDirectory`.
///
/// # Returns
/// `()` after conditionally bumping `vault_generation` and `outbound_dirty`.
pub(super) fn note_sync_report(inner: &ServerInner, report: &SyncReportView) {
    if report.inserted > 0 || report.merged > 0 {
        inner.bump_vault_generation();
        if !inner.is_watcher_paused() {
            inner.outbound_dirty.store(true, Ordering::SeqCst);
        }
    }
}

/// Selects `BootstrapKdfProfile::Testing` when `inner.kdf_params` uses `MIN_TEST_M_COST_KIB` and
/// `BootstrapKdfProfile::Production` otherwise for Setup Capsule sealing and bootstrap operations.
///
/// # Arguments
/// * `inner` - `ServerInner` holding configured `kdf_params`.
///
/// # Returns
/// The matching `BootstrapKdfProfile` variant.
pub(super) fn sync_bootstrap_profile(inner: &ServerInner) -> BootstrapKdfProfile {
    if inner.kdf_params.m_cost_kib == coyote_vault_core::crypto::MIN_TEST_M_COST_KIB {
        BootstrapKdfProfile::Testing
    } else {
        BootstrapKdfProfile::Production
    }
}

pub(super) const MAX_DISTRESS_VERIFY_ATTEMPTS_PER_WINDOW: usize = 5;
pub(super) const DISTRESS_VERIFY_WINDOW: Duration = Duration::from_secs(60);
