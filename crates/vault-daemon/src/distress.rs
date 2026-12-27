// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Emergency Distress PIN (duress local Device Key & unconditional SQLite header wipe).
//!
//! Because local SQLite caches hold zero password-only recovery wrappers and every human/YubiKey
//! slot permanently requires the 512-bit `.key` Device Key, wiping OS Keychain slot keys,
//! biometric split-secrets, local `.key` files, and local SQLite unlock headers mathematically
//! bricks every unlock slot on a seized machine — while leaving `<data_dir>/<blind_channel_id>/*.bin`
//! completely untouched so the owner can recover 100% of their vault on a clean device with
//! `CYQ1` + Master Password.
//!
//! Stealth invariants:
//! - Enrollments are indexed by `HMAC-SHA384("coyote:v1:cnsa2:distress-locator", identity_commitment)[..16]`
//!   at `state_dir/distress/<locator_id>.bin` (`0600`) encrypted under a 32-byte `distress_pepper`
//!   stored in the OS Keychain (falling back to `state_dir/keychain/` only when `is_available() == false`).
//! - Trigger execution runs **before** normal slot authentication, wipes all local device keys,
//!   biometric secrets, relay tokens, local SQLite unlock headers, and its own distress verifier,
//!   pauses background watching, and returns standard [`VaultError::AuthenticationFailed`].

use std::{
    collections::BTreeSet,
    fs,
    io::{Seek, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use coyote_vault_core::{
    VaultError,
    crypto::{KdfParams, MAX_MASTER_PASSWORD_BYTES, aead_open_with_subkey, aead_seal_with_subkey},
    memory::LockedKey,
    storage::Vault,
};

use crate::{
    biometrics::{BiometricProvider, biometric_file, create_private_directory},
    keychain::{KeychainProvider, provider_distress},
    profiles::{
        VaultProfileRegistry, default_profile_key_path, is_path_inside_any_data_dir, keys_directory,
    },
    session::Session,
    sync_transport::clear_relay_token,
};

const DISTRESS_DIRECTORY: &str = "distress";
const MAX_ENROLLMENT_BYTES: u64 = 65_536;
const ENROLLMENT_SUBKEY: &[u8] = b"coyote:v1:cnsa2:distress-enrollment-subkey";
const ENROLLMENT_AAD: &[u8] = b"coyote:v1:cnsa2:distress-enrollment-aad:";
const VERIFIER_INFO: &[u8] = b"coyote:v1:cnsa2:distress-pin-verifier:";
const LOCATOR_DOMAIN: &[u8] = b"coyote:v1:cnsa2:distress-locator";

/// Minimum number of Unicode scalar characters required for an Emergency Distress PIN.
pub const MIN_DISTRESS_PIN_CHARS: usize = 8;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct DistressEnrollment {
    version: u32,
    #[zeroize(skip)]
    #[serde(with = "coyote_vault_core::files::sha384_base64")]
    identity_commitment: [u8; 48],
    #[zeroize(skip)]
    kdf_params: KdfParams,
    #[serde(with = "coyote_vault_core::files::sha384_base64")]
    verifier_hash: [u8; 48],
    distress_pin: Zeroizing<String>,
    #[zeroize(skip)]
    known_slot_ids: Vec<Uuid>,
    #[zeroize(skip)]
    known_keyfile_paths: Vec<PathBuf>,
}

/// Runtime handles supplied to [`check_and_execute_distress`] during pre-unlock checks.
pub struct DistressRuntime<'a> {
    pub state_dir: &'a Path,
    pub keychain: &'a dyn KeychainProvider,
    pub biometric: &'a dyn BiometricProvider,
    pub watcher_paused: Option<&'a AtomicBool>,
    pub external_runtime_dir: Option<&'a Path>,
}

/// Computes `hex(HMAC-SHA384("coyote:v1:cnsa2:distress-locator", identity_commitment)[..16])`.
pub fn distress_locator_id(identity_commitment: &[u8; 48]) -> Result<String, VaultError> {
    let mut mac = <hmac::Hmac<Sha384> as KeyInit>::new_from_slice(LOCATOR_DOMAIN)
        .map_err(|_| VaultError::Crypto("distress locator configuration failed"))?;
    mac.update(identity_commitment);
    let output = mac.finalize().into_bytes();
    let prefix = output
        .get(..16)
        .ok_or(VaultError::Crypto("invalid distress locator length"))?;
    Ok(coyote_vault_core::sync::hex_lower(prefix))
}

fn enrollment_path(state_dir: &Path, locator_id: &str) -> Result<PathBuf, VaultError> {
    if locator_id.len() != 32
        || locator_id
            .bytes()
            .any(|byte| !byte.is_ascii_lowercase() && !byte.is_ascii_digit())
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(state_dir
        .join(DISTRESS_DIRECTORY)
        .join(format!("{locator_id}.bin")))
}

pub(crate) fn validate_pin(pin: &str) -> Result<(), VaultError> {
    if pin.is_empty()
        || pin.len() > MAX_MASTER_PASSWORD_BYTES
        || pin.chars().count() < MIN_DISTRESS_PIN_CHARS
        || pin.chars().any(|character| {
            character.is_control() || coyote_vault_core::envelope::is_bidi_control(character)
        })
    {
        return Err(VaultError::Crypto("invalid distress PIN"));
    }
    Ok(())
}

fn store_pepper(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    locator_id: &str,
    pepper: &[u8; 32],
) -> Result<(), VaultError> {
    if keychain.is_available() {
        keychain.store_distress_pepper(locator_id, pepper)
    } else {
        provider_distress::fallback_store(state_dir, locator_id, pepper)
    }
}

fn load_pepper(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    locator_id: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if keychain.is_available() {
        keychain
            .load_distress_pepper(locator_id)
            .or_else(|_| provider_distress::fallback_load(state_dir, locator_id))
    } else {
        provider_distress::fallback_load(state_dir, locator_id)
            .or_else(|_| keychain.load_distress_pepper(locator_id))
    }
}

fn delete_pepper(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    locator_id: &str,
) -> Result<(), VaultError> {
    let keychain_res = if keychain.is_available() {
        keychain.delete_distress_pepper(locator_id)
    } else {
        Ok(())
    };
    let fallback_res = provider_distress::fallback_delete(state_dir, locator_id);
    keychain_res.and(fallback_res)
}

fn derive_verifier(
    pin: &str,
    pepper: &LockedKey,
    params: &KdfParams,
    identity_commitment: &[u8; 48],
) -> Result<Zeroizing<[u8; 48]>, VaultError> {
    params.validate()?;
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(48))
        .map_err(|_| VaultError::Crypto("invalid distress Argon2id parameters"))?;
    let argon2 = Argon2::new_with_secret(
        pepper.expose(),
        Algorithm::Argon2id,
        Version::V0x13,
        argon_params,
    )
    .map_err(|_| VaultError::Crypto("invalid distress Argon2id secret"))?;
    let mut blocks = Zeroizing::new(vec![
        argon2::Block::default();
        argon2.params().block_count()
    ]);
    let mut muk = Zeroizing::new([0u8; 48]);
    argon2
        .hash_password_into_with_memory(
            pin.as_bytes(),
            &params.salt,
            muk.as_mut_slice(),
            blocks.as_mut_slice(),
        )
        .map_err(|_| VaultError::Crypto("distress Argon2id derivation failed"))?;
    coyote_vault_core::failpoints::record_argon2_evaluation();
    let hkdf = Hkdf::<Sha384>::new(Some(&params.salt), muk.as_slice());
    let mut info = Vec::with_capacity(VERIFIER_INFO.len() + identity_commitment.len());
    info.extend_from_slice(VERIFIER_INFO);
    info.extend_from_slice(identity_commitment);
    let mut verifier = Zeroizing::new([0u8; 48]);
    hkdf.expand(&info, verifier.as_mut_slice())
        .map_err(|_| VaultError::Crypto("distress verifier expansion failed"))?;
    Ok(verifier)
}

fn enrollment_aad(locator_id: &str, identity_commitment: &[u8; 48]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(ENROLLMENT_AAD.len() + 32 + 48);
    aad.extend_from_slice(ENROLLMENT_AAD);
    aad.extend_from_slice(locator_id.as_bytes());
    aad.extend_from_slice(identity_commitment);
    aad
}

fn stage_enrollment_temp_file(
    state_dir: &Path,
    locator_id: &str,
    pepper: &LockedKey,
    enrollment: &DistressEnrollment,
) -> Result<(PathBuf, PathBuf), VaultError> {
    let destination = enrollment_path(state_dir, locator_id)?;
    let directory = destination
        .parent()
        .ok_or(VaultError::Crypto("invalid distress enrollment path"))?;
    create_private_directory(directory)?;
    if destination
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(VaultError::Crypto("invalid distress enrollment target"));
    }
    let serialized =
        Zeroizing::new(serde_json::to_vec(enrollment).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        pepper.expose(),
        ENROLLMENT_SUBKEY,
        &serialized,
        &enrollment_aad(locator_id, &enrollment.identity_commitment),
    )?;
    let bytes =
        Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| VaultError::Serialization)?);
    let temporary = directory.join(format!(".{locator_id}.{}.tmp", Uuid::new_v4()));
    if let Err(error) = crate::ipc::write_new_private_file(&temporary, &bytes) {
        let _ = remove_secret_file(&temporary);
        return Err(error);
    }
    Ok((temporary, destination))
}

fn commit_staged_enrollment(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    locator_id: &str,
    identity_commitment: &[u8; 48],
    new_pepper: &[u8; 32],
    temporary: &Path,
    destination: &Path,
) -> Result<(), VaultError> {
    let previous_file = match fs::symlink_metadata(destination) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            Some(Zeroizing::new(fs::read(destination)?))
        }
        Ok(_) => {
            let _ = remove_secret_file(temporary);
            return Err(VaultError::Crypto("invalid distress enrollment target"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            let _ = remove_secret_file(temporary);
            return Err(VaultError::Io(error));
        }
    };
    let previous_pepper = if previous_file.is_some() {
        load_pepper(state_dir, keychain, locator_id).ok()
    } else {
        None
    };

    if let Err(error) = store_pepper(state_dir, keychain, locator_id, new_pepper) {
        let _ = remove_secret_file(temporary);
        return Err(error);
    }

    let restore_previous = || {
        if let Some(prev_pepper) = &previous_pepper {
            let _ = store_pepper(state_dir, keychain, locator_id, prev_pepper);
            if let Some(prev_bytes) = &previous_file
                && let Some(dir) = destination.parent()
            {
                let rollback_tmp = dir.join(format!(".{locator_id}.{}.rollback", Uuid::new_v4()));
                if crate::ipc::write_new_private_file(&rollback_tmp, prev_bytes).is_ok()
                    && crate::atomic_fs::replace_file(&rollback_tmp, destination).is_err()
                {
                    let _ = remove_secret_file(&rollback_tmp);
                }
            }
        } else if previous_file.is_none() {
            let _ = delete_pepper(state_dir, keychain, locator_id);
        }
    };

    if let Err(error) = crate::atomic_fs::replace_file(temporary, destination) {
        let _ = remove_secret_file(temporary);
        restore_previous();
        return Err(VaultError::Io(error));
    }

    match read_enrollment(state_dir, keychain, identity_commitment) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => {
            restore_previous();
            Err(VaultError::Crypto(
                "distress enrollment verification failed",
            ))
        }
        Err(error) => {
            restore_previous();
            Err(error)
        }
    }
}

fn read_enrollment(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    identity_commitment: &[u8; 48],
) -> Result<Option<(String, DistressEnrollment, LockedKey)>, VaultError> {
    let locator_id = distress_locator_id(identity_commitment)?;
    let path = enrollment_path(state_dir, &locator_id)?;
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(VaultError::Io(error)),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_ENROLLMENT_BYTES
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let bytes = Zeroizing::new(fs::read(&path)?);
    let envelope = serde_json::from_slice(&bytes).map_err(|_| VaultError::AuthenticationFailed)?;
    let mut pepper = load_pepper(state_dir, keychain, &locator_id)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let pepper = LockedKey::from_mut_array(&mut pepper)?;
    let serialized = aead_open_with_subkey(
        pepper.expose(),
        ENROLLMENT_SUBKEY,
        &envelope,
        &enrollment_aad(&locator_id, identity_commitment),
    )?;
    let enrollment: DistressEnrollment =
        serde_json::from_slice(&serialized).map_err(|_| VaultError::AuthenticationFailed)?;
    enrollment
        .kdf_params
        .validate()
        .map_err(|_| VaultError::AuthenticationFailed)?;
    validate_pin(&enrollment.distress_pin).map_err(|_| VaultError::AuthenticationFailed)?;
    if enrollment.version != 1
        || !bool::from(enrollment.identity_commitment.ct_eq(identity_commitment))
        || enrollment.known_slot_ids.is_empty()
        || enrollment.known_slot_ids.len() > coyote_vault_core::storage::MAX_UNLOCK_SLOTS
        || enrollment.known_keyfile_paths.len() > 128
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(Some((locator_id, enrollment, pepper)))
}

/// Evaluates a dummy keyed Argon2id KDF at `params` cost to equalize failed-unlock KDF counts
/// across unenrolled vaults, Distress-enrolled vaults, Distress PIN triggers, and shredded caches.
pub fn run_dummy_argon2_equalizer(candidate: &str, params: &KdfParams) -> Result<(), VaultError> {
    params.validate()?;
    let mut salt = Zeroizing::new([0u8; 32]);
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(salt.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    getrandom::fill(secret.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(48))
        .map_err(|_| VaultError::Crypto("invalid equalizer Argon2id parameters"))?;
    let argon2 = Argon2::new_with_secret(
        secret.as_slice(),
        Algorithm::Argon2id,
        Version::V0x13,
        argon_params,
    )
    .map_err(|_| VaultError::Crypto("invalid equalizer Argon2id secret"))?;
    let mut blocks = Zeroizing::new(vec![
        argon2::Block::default();
        argon2.params().block_count()
    ]);
    let mut output = Zeroizing::new([0u8; 48]);
    argon2
        .hash_password_into_with_memory(
            candidate.as_bytes(),
            salt.as_slice(),
            output.as_mut_slice(),
            blocks.as_mut_slice(),
        )
        .map_err(|_| VaultError::Crypto("equalizer Argon2id derivation failed"))?;
    coyote_vault_core::failpoints::record_argon2_evaluation();
    std::hint::black_box(&output);
    Ok(())
}

const MIN_DISTRESS_PASSWORD_EDIT_DISTANCE: usize = 4;

fn contains_char_subslice(haystack: &[char], needle: &[char]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Returns `true` when the Unicode scalar Levenshtein edit distance between `left` and `right`
/// is strictly less than `threshold` (`O(N * threshold)` banded DP with zeroizing row buffers).
fn edit_distance_below(left: &[char], right: &[char], threshold: usize) -> bool {
    if threshold == 0 {
        return false;
    }
    let max_dist = threshold - 1;
    if left.len().abs_diff(right.len()) > max_dist {
        return false;
    }
    let width = max_dist.saturating_mul(2).saturating_add(3);
    let sentinel = threshold;
    let mut prev = Zeroizing::new(vec![sentinel; width]);
    let mut curr = Zeroizing::new(vec![sentinel; width]);

    let band_index = |row: usize, col: usize| -> Option<usize> {
        let center = row;
        let offset = (col + max_dist + 1).checked_sub(center)?;
        (offset < width).then_some(offset)
    };

    for col in 0..=max_dist.min(right.len()) {
        if let Some(idx) = band_index(0, col)
            && let Some(cell) = prev.get_mut(idx)
        {
            *cell = col;
        }
    }

    for (row_minus_one, &left_ch) in left.iter().enumerate() {
        let row = row_minus_one + 1;
        curr.fill(sentinel);
        let col_start = row.saturating_sub(max_dist);
        let col_end = row.saturating_add(max_dist).min(right.len());
        let mut row_min = sentinel;
        for col in col_start..=col_end {
            let mut best = sentinel;
            // Deletion from `left` (`(row - 1, col) + 1`)
            if let Some(idx) = band_index(row - 1, col)
                && let Some(&above) = prev.get(idx)
            {
                best = best.min(above.saturating_add(1));
            }
            // Insertion into `left` (`(row, col - 1) + 1`)
            if col > 0
                && let Some(idx) = band_index(row, col - 1)
                && let Some(&left_cell) = curr.get(idx)
            {
                best = best.min(left_cell.saturating_add(1));
            }
            // Substitution / match (`(row - 1, col - 1) + cost`)
            if col > 0
                && let Some(idx) = band_index(row - 1, col - 1)
                && let Some(&diag) = prev.get(idx)
                && let Some(&right_ch) = right.get(col - 1)
            {
                let cost = usize::from(left_ch != right_ch);
                best = best.min(diag.saturating_add(cost));
            }
            if let Some(idx) = band_index(row, col)
                && let Some(cell) = curr.get_mut(idx)
            {
                *cell = best;
            }
            row_min = row_min.min(best);
        }
        if row_min >= threshold {
            return false;
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    band_index(left.len(), right.len())
        .and_then(|idx| prev.get(idx).copied())
        .is_some_and(|dist| dist < threshold)
}

fn ensure_pin_distinct_from_master_password(
    distress_pin: &str,
    current_master_password: &str,
) -> Result<(), VaultError> {
    if bool::from(
        distress_pin
            .as_bytes()
            .ct_eq(current_master_password.as_bytes()),
    ) {
        return Err(VaultError::Crypto(
            "distress PIN must differ from the Master Password",
        ));
    }
    let pin_lower: Zeroizing<Vec<char>> =
        Zeroizing::new(distress_pin.chars().flat_map(char::to_lowercase).collect());
    let pw_lower: Zeroizing<Vec<char>> = Zeroizing::new(
        current_master_password
            .chars()
            .flat_map(char::to_lowercase)
            .collect(),
    );
    if contains_char_subslice(&pw_lower, &pin_lower)
        || contains_char_subslice(&pin_lower, &pw_lower)
        || edit_distance_below(&pin_lower, &pw_lower, MIN_DISTRESS_PASSWORD_EDIT_DISTANCE)
    {
        return Err(VaultError::Crypto(
            "distress PIN is too similar to the Master Password (avoid shared prefixes/substrings and keep at least 4 edits apart)",
        ));
    }
    Ok(())
}

/// Enrolls or rotates a vault's Keychain-peppered Argon2id Distress PIN verifier.
#[allow(clippy::too_many_arguments)]
pub fn set_distress_pin(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
    current_master_password: &str,
    distress_pin: &str,
    kdf_params: KdfParams,
    known_slot_ids: Vec<Uuid>,
    known_keyfile_paths: Vec<PathBuf>,
) -> Result<(), VaultError> {
    validate_pin(distress_pin)?;
    ensure_pin_distinct_from_master_password(distress_pin, current_master_password)?;
    let identity_commitment = Vault::inspect_preauth_identity_commitment(vault_path)?;
    let locator_id = distress_locator_id(&identity_commitment)?;
    let mut random = Zeroizing::new([0u8; 32]);
    getrandom::fill(random.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let pepper = LockedKey::from_mut_array(&mut random)?;
    let verifier = derive_verifier(distress_pin, &pepper, &kdf_params, &identity_commitment)?;
    let enrollment = DistressEnrollment {
        version: 1,
        identity_commitment,
        kdf_params,
        verifier_hash: *verifier,
        distress_pin: Zeroizing::new(distress_pin.to_owned()),
        known_slot_ids,
        known_keyfile_paths,
    };
    let (temporary, destination) =
        stage_enrollment_temp_file(state_dir, &locator_id, &pepper, &enrollment)?;
    commit_staged_enrollment(
        state_dir,
        keychain,
        &locator_id,
        &identity_commitment,
        pepper.expose(),
        &temporary,
        &destination,
    )
}

/// Non-destructively verifies whether `candidate_pin` matches the enrolled Distress PIN for
/// `vault_path` in constant time, without locking the session or wiping any credentials.
pub fn verify_remembered_distress_pin(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
    candidate_pin: &str,
) -> Result<bool, VaultError> {
    validate_pin(candidate_pin)?;
    let identity_commitment = Vault::inspect_preauth_identity_commitment(vault_path)?;
    let Some((_locator_id, enrollment, pepper)) =
        read_enrollment(state_dir, keychain, &identity_commitment).map_err(|_| {
            VaultError::Crypto("distress PIN verifier is unavailable; re-enroll your Distress PIN")
        })?
    else {
        return Err(VaultError::Crypto(
            "no distress PIN is configured for this vault",
        ));
    };
    let verifier = derive_verifier(
        candidate_pin,
        &pepper,
        &enrollment.kdf_params,
        &identity_commitment,
    )?;
    Ok(bool::from(
        verifier.as_slice().ct_eq(&enrollment.verifier_hash),
    ))
}

/// Removes any enrolled Distress PIN pepper and encrypted verifier file for `vault_path`.
pub fn clear_distress_pin(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
) -> Result<(), VaultError> {
    let identity_commitment = Vault::inspect_preauth_identity_commitment(vault_path)?;
    let locator_id = distress_locator_id(&identity_commitment)?;
    let path = enrollment_path(state_dir, &locator_id)?;
    let had_file = path.symlink_metadata().is_ok();
    let pepper_res = delete_pepper(state_dir, keychain, &locator_id);
    let file_res = remove_secret_file(&path);
    if had_file {
        file_res?;
    }
    pepper_res?;
    Ok(())
}

/// Best-effort appends newly enrolled unlock slot IDs and external `.key` file paths to an
/// existing Distress PIN enrollment so subsequent Distress executions wipe slots and keyfiles
/// added after initial Distress PIN setup.
pub fn register_enrolled_slot_and_paths(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
    new_slot_id: Option<Uuid>,
    new_keyfile_paths: &[PathBuf],
) {
    let Ok(identity_commitment) = Vault::inspect_preauth_identity_commitment(vault_path) else {
        return;
    };
    let Ok(Some((locator_id, mut enrollment, pepper))) =
        read_enrollment(state_dir, keychain, &identity_commitment)
    else {
        return;
    };
    let mut changed = false;
    if let Some(slot_id) = new_slot_id
        && !enrollment.known_slot_ids.contains(&slot_id)
    {
        enrollment.known_slot_ids.push(slot_id);
        changed = true;
    }
    for path in new_keyfile_paths {
        if !enrollment.known_keyfile_paths.contains(path) {
            enrollment.known_keyfile_paths.push(path.clone());
            changed = true;
        }
    }
    if !changed {
        return;
    }
    if let Ok((temporary, destination)) =
        stage_enrollment_temp_file(state_dir, &locator_id, &pepper, &enrollment)
        && crate::atomic_fs::replace_file(&temporary, &destination).is_err()
    {
        let _ = remove_secret_file(&temporary);
    }
}

/// Best-effort purges orphaned OS keychain slot keys, biometric secrets/files, and Distress PIN
/// verifier artifacts belonging to a superseded `.vault` cache before its file is unlinked during
/// local `ConnectVaultDataFolder` / `coyote connect` re-pairing.
pub fn cleanup_superseded_cache_artifacts(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    biometric: &dyn BiometricProvider,
    old_vault_path: &Path,
    keep_slot_id: Option<Uuid>,
) {
    if let Ok(old_slots) = Vault::inspect_preauth_slots(old_vault_path) {
        for slot in old_slots {
            if Some(slot.slot_id) == keep_slot_id {
                continue;
            }
            let _ = keychain.delete_slot_key(&slot.slot_id);
            let _ = biometric.delete_biometric_secret(&slot.slot_id);
            let _ = remove_secret_file(&biometric_file(state_dir, &slot.slot_id));
        }
    }
    let _ = clear_distress_pin(state_dir, keychain, old_vault_path);
}

/// Returns `true` when an Emergency Distress PIN is configured and readable for `vault_path`.
pub fn configuration_status(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
) -> Result<bool, VaultError> {
    let identity_commitment = Vault::inspect_preauth_identity_commitment(vault_path)?;
    Ok(read_enrollment(state_dir, keychain, &identity_commitment)
        .ok()
        .flatten()
        .is_some())
}

/// Verifies in constant time that `proposed_password` neither matches nor is too similar to an
/// active Distress PIN (`edit_distance >= 4` and no shared prefix/substring) during
/// `RotateMasterPassword` or `AddUnlockSlot`.
pub fn reject_distress_password(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
    proposed_password: &str,
) -> Result<(), VaultError> {
    if proposed_password.is_empty() || proposed_password.len() > MAX_MASTER_PASSWORD_BYTES {
        return Ok(());
    }
    let identity_commitment = Vault::inspect_preauth_identity_commitment(vault_path)?;
    let Ok(Some((_locator_id, enrollment, pepper))) =
        read_enrollment(state_dir, keychain, &identity_commitment)
    else {
        return Ok(());
    };
    let verifier = derive_verifier(
        proposed_password,
        &pepper,
        &enrollment.kdf_params,
        &identity_commitment,
    )?;
    if bool::from(verifier.as_slice().ct_eq(&enrollment.verifier_hash)) {
        return Err(VaultError::Crypto(
            "Master Password must differ from the distress PIN",
        ));
    }
    ensure_pin_distinct_from_master_password(&enrollment.distress_pin, proposed_password)?;
    Ok(())
}

fn remove_secret_file(path: &Path) -> Result<(), VaultError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(VaultError::Io(error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Ok(());
    }
    // Clear any read-only bit best-effort before overwriting/unlinking so read-only `.key` files
    // are both zero-wiped and unlinked (Windows `DeleteFileW` also rejects `FILE_ATTRIBUTE_READONLY`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let mut perms = metadata.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
    // Best-effort zero overwrite first; even if the file still cannot be opened for writing we
    // unlink it below, because removing the name is what makes the key unavailable to unlock.
    let overwrite = (|| -> Result<(), VaultError> {
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        let length = file.metadata()?.len();
        file.rewind()?;
        let zeros = Zeroizing::new([0u8; 65_536]);
        let mut remaining = length;
        while remaining > 0 {
            let count = usize::try_from(remaining.min(zeros.len() as u64)).unwrap_or(0);
            let chunk = zeros
                .get(..count)
                .ok_or(VaultError::Crypto("invalid distress wipe length"))?;
            file.write_all(chunk)?;
            remaining = remaining.saturating_sub(count as u64);
        }
        file.sync_all()?;
        Ok(())
    })();
    let removal = match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(VaultError::Io(error)),
    };
    removal.and(match overwrite {
        // The name is gone, which is what matters for unlock; a failed overwrite of a file we
        // could not open for writing is not a reason to keep the distress enrollment.
        Err(_) if fs::symlink_metadata(path).is_err() => Ok(()),
        other => other,
    })
}

/// Connects to an external live `coyoted` instance (when Distress PIN is triggered from a
/// standalone CLI command), forces `Lock { hard: true }` (dropping any open `Vault` and
/// `SoftCapsule` in daemon RAM), and confirms `DaemonStatus.state == SessionState::ColdLocked`.
///
/// Returns `true` when either no daemon endpoint exists in `runtime_dir` or `ColdLocked` is
/// confirmed; returns `false` if a daemon endpoint/auth file exists and `ColdLocked` could not be
/// verified (escalating local SQLite unlock-header shredding).
fn neutralize_external_daemon(runtime_dir: &Path) -> bool {
    let has_auth = crate::ipc::auth_file_path(runtime_dir)
        .symlink_metadata()
        .is_ok();
    #[cfg(unix)]
    let has_socket = crate::ipc::socket_path(runtime_dir)
        .symlink_metadata()
        .is_ok();
    #[cfg(not(unix))]
    let has_socket = false;
    if !has_auth && !has_socket {
        return true;
    }
    let timeout = Duration::from_secs(2);
    let Ok(client) = crate::ipc::DaemonClient::connect(runtime_dir) else {
        return false;
    };
    let Ok(mut lock_channel) = client.open_channel_with_timeout(timeout, timeout) else {
        return false;
    };
    if lock_channel
        .send_request(0, &crate::protocol::DaemonRequest::Lock { hard: true })
        .is_err()
    {
        return false;
    }
    let _ = lock_channel.read_response(0);
    drop(lock_channel);
    crate::ipc::DaemonClient::probe_status(runtime_dir, timeout)
        .is_ok_and(|(_, status)| status.state == crate::protocol::SessionState::ColdLocked)
}

/// Returns `true` unless `path` is provably absent (`ErrorKind::NotFound`), treating surviving
/// regular files, symlinks, non-regular entries, and permission-denied inspection errors as
/// potentially surviving credential material so local cache header shredding is forced.
fn secret_file_survives(path: &Path) -> bool {
    !matches!(
        fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

/// Wipes a candidate `.key` path while strictly protecting all Vault Data Folders. If `path` is a
/// symlink pointing to a regular `.key` file outside all `data_dir`s, wipes both the target and
/// the symlink; any ambiguous, unresolvable, or `data_dir`-resident target is left untouched in
/// `data_dir` while reporting `true` (credential survived) so local SQLite headers are shredded.
fn wipe_distress_keyfile_candidate(
    path: &Path,
    active_data_dir: Option<&Path>,
    registry: &VaultProfileRegistry,
) -> bool {
    if is_path_inside_any_data_dir(path, active_data_dir, registry) {
        return secret_file_survives(path);
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    if metadata.file_type().is_symlink() {
        let target_survives = match fs::canonicalize(path) {
            Ok(resolved) => {
                let is_key_ext = resolved
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("key"));
                let is_regular = fs::symlink_metadata(&resolved)
                    .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink());
                if is_key_ext
                    && is_regular
                    && !is_path_inside_any_data_dir(&resolved, active_data_dir, registry)
                {
                    let _ = remove_secret_file(&resolved);
                    secret_file_survives(&resolved)
                } else {
                    true
                }
            }
            Err(_) => true,
        };
        let _ = fs::remove_file(path);
        return target_survives || secret_file_survives(path);
    }
    if !metadata.is_file() {
        return true;
    }
    let _ = remove_secret_file(path);
    secret_file_survives(path)
}

/// Evaluates `candidate` against any enrolled Distress PIN **before** normal slot authentication.
///
/// On constant-time match, wipes local Keychain slot keys, biometric secrets/files, local `.key`
/// files (never touching `<data_dir>`), relay tokens, optional SQLite unlock headers, and its own
/// distress verifier, then returns `Err(VaultError::AuthenticationFailed)`.
///
/// # Failure handling (never "fail open")
/// Every cleanup step is attempted even if an earlier one fails, and each credential deletion is
/// **verified** afterwards (Keychain entry absent, `.bio`/`.key` file no longer present):
/// - If any device-key material survives, the local cache's unlock headers are shredded anyway,
///   even when header shredding was not selected. The cache is only a device-local copy; the
///   vault stays fully recoverable from the Vault Data Folder with the `CYQ1` kit, so bricking it
///   is the safe outcome when a credential could not be destroyed.
/// - The distress pepper and verifier are destroyed **only** once the device is provably bricked
///   (all credentials destroyed and any requested shred done, or a forced shred succeeded).
///   Otherwise they are kept so the next Distress PIN entry retries the remaining cleanup.
///
/// The caller always receives the same opaque error so an observer cannot tell what happened.
#[allow(clippy::too_many_arguments)]
pub fn check_and_execute_distress(
    runtime: &DistressRuntime<'_>,
    session: &mut Session,
    vault_path: &Path,
    active_data_dir: Option<&Path>,
    profile_id: Option<Uuid>,
    candidate: &str,
    requested_keyfile_paths: &[PathBuf],
    default_keyfile_path: Option<&Path>,
    now: Instant,
) -> Result<bool, VaultError> {
    if !(4..=MAX_MASTER_PASSWORD_BYTES).contains(&candidate.len()) {
        return Ok(false);
    }
    let Ok(identity_commitment) = Vault::inspect_preauth_identity_commitment(vault_path) else {
        return Ok(false);
    };
    // Never brick normal Master Password + Device Key authentication if an orphaned or unreadable
    // distress verifier artifact cannot authenticate its own AEAD enrollment envelope.
    let Ok(Some((locator_id, enrollment, pepper))) =
        read_enrollment(runtime.state_dir, runtime.keychain, &identity_commitment)
    else {
        return Ok(false);
    };
    let verifier = derive_verifier(
        candidate,
        &pepper,
        &enrollment.kdf_params,
        &identity_commitment,
    )
    .map_err(|_| VaultError::AuthenticationFailed)?;
    if !bool::from(verifier.as_slice().ct_eq(&enrollment.verifier_hash)) {
        return Ok(false);
    }

    // 1. Cold-lock open session and pause background directory watching in memory.
    //    When invoked from a standalone CLI process, also cold-lock any live `coyoted` instance
    //    before wiping credentials or self-destructing the distress verifier.
    let active_paths = session
        .protected_paths(now)
        .map(|(_, paths)| paths)
        .unwrap_or_default();
    let _ = session.lock(true, now);
    if let Some(paused) = runtime.watcher_paused {
        paused.store(true, Ordering::SeqCst);
    }
    let daemon_neutralized = runtime
        .external_runtime_dir
        .is_none_or(neutralize_external_daemon);

    // 2. Wipe all OS Keychain slot keys and biometric split-secrets/files.
    let mut slot_ids = enrollment
        .known_slot_ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    if let Ok(slots) = Vault::inspect_preauth_slots(vault_path) {
        slot_ids.extend(slots.into_iter().map(|slot| slot.slot_id));
    }
    for slot_id in slot_ids {
        if runtime.keychain.is_available() {
            let _ = runtime.keychain.delete_slot_key(&slot_id);
        }
        let _ = runtime.biometric.delete_biometric_secret(&slot_id);
        let bio_path = biometric_file(runtime.state_dir, &slot_id);
        let _ = remove_secret_file(&bio_path);
    }

    // 3. Zero-wipe and unlink local .key files while strictly protecting all Vault Data Folders.
    let registry = VaultProfileRegistry::load(runtime.state_dir).unwrap_or_default();
    let mut paths = enrollment.known_keyfile_paths.clone();
    paths.extend(active_paths);
    paths.extend_from_slice(requested_keyfile_paths);
    if let Some(path) = default_keyfile_path {
        paths.push(path.to_path_buf());
    }
    if let Some(id) = profile_id {
        paths.push(default_profile_key_path(runtime.state_dir, &id));
    }
    paths.push(vault_path.with_extension("key"));
    if let Some(parent) = vault_path.parent() {
        paths.push(parent.join("coyote.key"));
    }
    paths.push(runtime.state_dir.join("coyote.key"));
    if let Ok(entries) = fs::read_dir(keys_directory(runtime.state_dir)) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("key"))
            {
                paths.push(path);
            }
        }
    }
    for path in paths {
        let _ = wipe_distress_keyfile_candidate(&path, active_data_dir, &registry);
    }

    // 4. Clear local relay bearer tokens.
    let _ = clear_relay_token(runtime.keychain);

    // 5. Two-stage SQLite cache header shredding (`PRAGMA secure_delete = ON` + WAL truncation):
    //    - Stage 1 (`shred_slot_keys_and_manifests_at_path`) unconditionally destroys every
    //      `vault_key_slots.wrapped_dek` and both header manifests on disk immediately, while
    //      preserving `identity_commitment` so retry attempts can still locate `<locator_id>.bin`
    //      if an external `coyoted` instance on `external_runtime_dir` was temporarily unreachable.
    //    - Stage 2 (`shred_unlock_headers_at_path`) randomizes `dek_commitment`,
    //      `wrapped_identity_seed`, and `identity_commitment` and self-destructs `distress_pepper`
    //      + `<locator_id>.bin` strictly once `stage1_shredded && daemon_neutralized` are proven
    //      (so an undeletable MDM keychain item cannot leave forensic proof of Distress enrollment
    //      after the local SQLite cache and live daemon are provably bricked).
    let stage1_shredded = Vault::shred_slot_keys_and_manifests_at_path(vault_path).is_ok();
    let ready_to_finalize = stage1_shredded && daemon_neutralized;

    // 6. Finalize full header shred and self-destruct distress pepper + verifier only once both
    //    the local SQLite cache and any live external daemon session are provably neutralized;
    //    otherwise retain `<locator_id>.bin` + `pepper` so the next Distress PIN entry retries.
    if ready_to_finalize && Vault::shred_unlock_headers_at_path(vault_path).is_ok() {
        let _ = delete_pepper(runtime.state_dir, runtime.keychain, &locator_id);
        let _ = remove_secret_file(&enrollment_path(runtime.state_dir, &locator_id)?);
    }

    Err(VaultError::AuthenticationFailed)
}
