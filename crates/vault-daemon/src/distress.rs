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
//!   stored in the OS Keychain (macOS Keychain, Windows DPAPI, or Linux Secret Service, falling
//!   back to `state_dir/keychain/` only when `is_available() == false`).
//! - Trigger execution runs **before** normal slot authentication and human Step-Up verification,
//!   cold-locks active and external `coyoted` sessions, wipes local device keys, biometric secrets,
//!   and relay tokens without touching `data_dir`, executes unconditional two-stage SQLite unlock
//!   header shredding, self-destructs verifier artifacts only once local cache bricking and daemon
//!   neutralization are proven, and always returns opaque `VaultError::AuthenticationFailed`.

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
        VaultProfileRegistry, default_profile_key_path, is_path_inside_any_data_dir,
        keys_directory, vaults_directory,
    },
    session::Session,
    sync_transport::clear_relay_token,
};

/// Subdirectory inside `state_dir` holding AEAD-encrypted `<locator_id>.bin` Distress enrollments.
const DISTRESS_DIRECTORY: &str = "distress";
/// Maximum accepted on-disk byte size for an encrypted Distress enrollment envelope (`64 KiB`).
const MAX_ENROLLMENT_BYTES: u64 = 65_536;
/// Maximum number of unlock slot UUIDs tracked inside a Distress enrollment record.
const MAX_TRACKED_DISTRESS_SLOTS: usize = 256;
/// Maximum number of external `.key` paths tracked inside a Distress enrollment record.
const MAX_TRACKED_DISTRESS_KEYFILES: usize = 256;
/// HKDF-SHA384 `info` label deriving the single-use AES-256-GCM subkey for enrollment envelopes.
const ENROLLMENT_SUBKEY: &[u8] = b"coyote:v1:cnsa2:distress-enrollment-subkey";
/// AES-256-GCM AAD domain prefix binding enrollment ciphertexts to `locator_id` and `identity_commitment`.
const ENROLLMENT_AAD: &[u8] = b"coyote:v1:cnsa2:distress-enrollment-aad:";
/// HKDF-SHA384 `info` domain prefix expanding the keyed Argon2id output into the 48-byte verifier hash.
const VERIFIER_INFO: &[u8] = b"coyote:v1:cnsa2:distress-pin-verifier:";
/// HMAC-SHA384 key domain deriving the 16-byte enrollment locator from `identity_commitment`.
const LOCATOR_DOMAIN: &[u8] = b"coyote:v1:cnsa2:distress-locator";

/// Minimum number of Unicode scalar characters required for an Emergency Distress PIN.
pub const MIN_DISTRESS_PIN_CHARS: usize = 8;

/// AEAD-sealed on-disk Distress PIN enrollment payload persisted under
/// `state_dir/distress/<locator_id>.bin` and zeroized on drop.
///
/// Stores strictly the one-way `distress_pepper`-keyed Argon2id + `HKDF-SHA384` `verifier_hash`
/// (`[u8; 48]`)—never plaintext or reversible Distress PIN material.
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
    #[zeroize(skip)]
    known_slot_ids: Vec<Uuid>,
    #[zeroize(skip)]
    known_keyfile_paths: Vec<PathBuf>,
}

/// Verified pre-execution Distress PIN match token produced outside `Session`'s mutex so
/// production-cost Argon2id screening never blocks unrelated daemon readers, while destructive
/// session/credential wiping runs atomically once `Session` and `sync_lock` are synchronized.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VerifiedDistressMatch {
    locator_id: String,
    identity_commitment: [u8; 48],
    #[zeroize(skip)]
    known_slot_ids: Vec<Uuid>,
    #[zeroize(skip)]
    known_keyfile_paths: Vec<PathBuf>,
}

/// Runtime handles supplied to `check_and_execute_distress` during pre-unlock and Step-Up checks.
pub struct DistressRuntime<'a> {
    /// Daemon private state root directory containing `distress/`, `keychain/`, `biometrics/`, and `keys/`.
    pub state_dir: &'a Path,
    /// Platform OS keychain provider holding slot Device Keys, relay tokens, and Distress peppers.
    pub keychain: &'a dyn KeychainProvider,
    /// Platform biometric provider holding OS-half biometric slot secrets.
    pub biometric: &'a dyn BiometricProvider,
    /// Optional atomic flag pausing background `data_dir` sync watching immediately on trigger.
    pub watcher_paused: Option<&'a AtomicBool>,
    /// Optional `runtime_dir` of an external live `coyoted` instance to cold-lock from CLI flows.
    pub external_runtime_dir: Option<&'a Path>,
}

/// Computes the 32-character lowercase hex Distress enrollment locator
/// `hex(HMAC-SHA384("coyote:v1:cnsa2:distress-locator", identity_commitment)[..16])`.
///
/// # Arguments
/// * `identity_commitment` - Pre-authentication 48-byte identity commitment read from `vault_header`.
///
/// # Returns
/// `Ok(String)` containing the 32-character lowercase hexadecimal locator ID, or `VaultError::Crypto`
/// if HMAC initialization fails.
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

/// Validates `locator_id` as 32 lowercase ASCII hex characters and returns
/// `state_dir/distress/<locator_id>.bin`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
///
/// # Returns
/// `Ok(PathBuf)` pointing to the encrypted enrollment file, or `VaultError::AuthenticationFailed`
/// if `locator_id` is malformed.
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

/// Validates that a candidate Emergency Distress PIN meets length (`>= 8` Unicode scalar chars,
/// `<= MAX_MASTER_PASSWORD_BYTES`) and control/bidirectional character hygiene rules.
///
/// # Arguments
/// * `pin` - Candidate Distress PIN string slice.
///
/// # Returns
/// `Ok(())` when `pin` satisfies all length and character constraints, or `VaultError::Crypto`
/// otherwise.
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

/// Persists the 32-byte `pepper` for `locator_id` in `keychain` when available, or in the private
/// `0600` file fallback under `state_dir/keychain/` when no OS keyring is active.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` implementation.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
/// * `pepper` - Raw 256-bit (`[u8; 32]`) Distress PIN pepper bytes.
///
/// # Returns
/// `Ok(())` when `pepper` is stored and verified, or a `VaultError` on storage failure.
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

/// Loads the 32-byte `distress_pepper` for `locator_id` from `keychain` or the private `0600`
/// fallback store inside `state_dir/keychain/`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` implementation.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
///
/// # Returns
/// `Ok(Zeroizing<[u8; 32]>)` containing the 256-bit pepper, or a `VaultError` if absent or unreadable.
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

/// Deletes the Distress PIN pepper for `locator_id` from both `keychain` (when available) and any
/// private `0600` fallback file under `state_dir/keychain/`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` implementation.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
///
/// # Returns
/// `Ok(())` when both stores report removal or absence, or a `VaultError` if either deletion fails.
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

/// Derives the 48-byte Distress PIN verifier using `pepper`-keyed Argon2id v0x13 over zeroizing
/// memory blocks followed by HKDF-SHA384 domain expansion bound to `identity_commitment`.
///
/// # Arguments
/// * `pin` - Candidate or enrolled Distress PIN string slice.
/// * `pepper` - Page-locked 32-byte `LockedKey` pepper retrieved from the OS keychain.
/// * `params` - Validated Argon2id cost parameters and 32-byte random salt.
/// * `identity_commitment` - 48-byte vault identity commitment bound into HKDF `info`.
///
/// # Returns
/// `Ok(Zeroizing<[u8; 48]>)` containing the 48-byte verifier digest, or `VaultError::Crypto` if
/// `params` fail validation or Argon2id/HKDF derivation fails.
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

/// Builds the domain-separated AES-256-GCM associated data
/// (`ENROLLMENT_AAD || locator_id || identity_commitment`) binding an encrypted Distress
/// enrollment file to its vault identity.
///
/// # Arguments
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
/// * `identity_commitment` - 48-byte pre-authentication identity commitment from `vault_header`.
///
/// # Returns
/// `Vec<u8>` containing the concatenated associated data bytes.
fn enrollment_aad(locator_id: &str, identity_commitment: &[u8; 48]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(ENROLLMENT_AAD.len() + 32 + 48);
    aad.extend_from_slice(ENROLLMENT_AAD);
    aad.extend_from_slice(locator_id.as_bytes());
    aad.extend_from_slice(identity_commitment);
    aad
}

/// Enforces symmetric structural bounds across `stage_enrollment_temp_file` (`is_write == true`)
/// and `read_enrollment` (`is_write == false`) so no enrollment mutation can ever persist an
/// unreadable `DistressEnrollment` envelope.
///
/// # Arguments
/// * `enrollment` - Candidate `DistressEnrollment` payload to validate.
/// * `expected_identity_commitment` - Expected 48-byte `vault_header` identity commitment.
/// * `is_write` - `true` when validating before disk publication; `false` when authenticating on read.
///
/// # Returns
/// `Ok(())` when every structural and capacity invariant holds, or `VaultError::Crypto` /
/// `VaultError::AuthenticationFailed` otherwise.
fn validate_enrollment_bounds(
    enrollment: &DistressEnrollment,
    expected_identity_commitment: &[u8; 48],
    is_write: bool,
) -> Result<(), VaultError> {
    let err = || {
        if is_write {
            VaultError::Crypto("distress enrollment bounds exceeded")
        } else {
            VaultError::AuthenticationFailed
        }
    };
    enrollment.kdf_params.validate().map_err(|_| err())?;
    if enrollment.version != 1
        || !bool::from(
            enrollment
                .identity_commitment
                .ct_eq(expected_identity_commitment),
        )
        || enrollment.known_slot_ids.is_empty()
        || enrollment.known_slot_ids.len() > MAX_TRACKED_DISTRESS_SLOTS
        || enrollment.known_keyfile_paths.len() > MAX_TRACKED_DISTRESS_KEYFILES
    {
        return Err(err());
    }
    Ok(())
}

/// Deduplicates and caps tracked unlock slot UUIDs and `.key` paths to the most recent
/// `MAX_TRACKED_DISTRESS_SLOTS` / `MAX_TRACKED_DISTRESS_KEYFILES` entries.
///
/// # Arguments
/// * `slots` - Mutable list of tracked unlock slot UUIDs.
/// * `paths` - Mutable list of tracked external `.key` file paths.
///
/// # Returns
/// `()` after deduplicating and bounding both vectors in place.
fn normalize_tracked_distress_targets(slots: &mut Vec<Uuid>, paths: &mut Vec<PathBuf>) {
    let mut dedup_slots = Vec::with_capacity(slots.len().min(MAX_TRACKED_DISTRESS_SLOTS));
    for id in slots.drain(..) {
        if !dedup_slots.contains(&id) {
            dedup_slots.push(id);
        }
    }
    if dedup_slots.len() > MAX_TRACKED_DISTRESS_SLOTS {
        let excess = dedup_slots.len() - MAX_TRACKED_DISTRESS_SLOTS;
        dedup_slots.drain(0..excess);
    }
    *slots = dedup_slots;

    let mut dedup_paths = Vec::with_capacity(paths.len().min(MAX_TRACKED_DISTRESS_KEYFILES));
    for path in paths.drain(..) {
        if !dedup_paths.contains(&path) {
            dedup_paths.push(path);
        }
    }
    if dedup_paths.len() > MAX_TRACKED_DISTRESS_KEYFILES {
        let excess = dedup_paths.len() - MAX_TRACKED_DISTRESS_KEYFILES;
        dedup_paths.drain(0..excess);
    }
    *paths = dedup_paths;
}

/// Serializes and AEAD-seals `enrollment` under `pepper`, writing the encrypted envelope to a new
/// private `0600` temporary sibling file inside `state_dir/distress/`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
/// * `pepper` - Page-locked 32-byte `LockedKey` sealing the enrollment envelope.
/// * `enrollment` - `DistressEnrollment` record to serialize and encrypt.
///
/// # Returns
/// `Ok((temporary_path, destination_path, serialized_envelope_bytes))` ready for atomic commit, or
/// a `VaultError` if directory creation, symlink rejection, bounds validation, serialization, AEAD
/// sealing, or file creation fails.
fn stage_enrollment_temp_file(
    state_dir: &Path,
    locator_id: &str,
    pepper: &LockedKey,
    enrollment: &DistressEnrollment,
) -> Result<(PathBuf, PathBuf, Zeroizing<Vec<u8>>), VaultError> {
    validate_enrollment_bounds(enrollment, &enrollment.identity_commitment, true)?;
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
    if bytes.is_empty() || bytes.len() as u64 > MAX_ENROLLMENT_BYTES {
        return Err(VaultError::Crypto("distress enrollment exceeds size limit"));
    }
    let temporary = directory.join(format!(".{locator_id}.{}.tmp", Uuid::new_v4()));
    if let Err(error) = crate::ipc::write_new_private_file(&temporary, &bytes) {
        let _ = remove_secret_file(&temporary);
        return Err(error);
    }
    Ok((temporary, destination, bytes))
}

type PreviousDistressArtifacts = (Option<Zeroizing<Vec<u8>>>, Option<Zeroizing<[u8; 32]>>);

/// Checks whether `vault_path` still carries an unshredded `vault_header` whose pre-authentication
/// `identity_commitment` matches `expected_commitment` in constant time.
///
/// # Arguments
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `expected_commitment` - 48-byte vault identity commitment captured prior to artifact staging.
///
/// # Returns
/// `true` when `vault_path` remains intact with matching `identity_commitment`, or `false` if the
/// header was shredded or replaced.
fn vault_identity_intact(vault_path: &Path, expected_commitment: &[u8; 48]) -> bool {
    Vault::inspect_preauth_identity_commitment(vault_path)
        .is_ok_and(|current| bool::from(current.ct_eq(expected_commitment)))
}

/// Commits a staged Distress enrollment file and its new OS-keychain `new_pepper` transactionally,
/// rolling back to any previous enrollment and pepper if atomic file replacement or read-back
/// verification fails (unless `vault_path` was shredded concurrently, in which case all verifier
/// artifacts self-destruct), and returning any superseded artifacts for post-commit epoch rollback.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` storing `new_pepper`.
/// * `vault_path` - Path to the local SQLite `.vault` cache file checked for concurrent Distress shred.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
/// * `identity_commitment` - 48-byte vault identity commitment verified during read-back.
/// * `new_pepper` - Newly generated 32-byte Distress PIN pepper bytes.
/// * `temporary` - Staged `0600` temporary enrollment file path.
/// * `destination` - Final `state_dir/distress/<locator_id>.bin` destination path.
///
/// # Returns
/// `Ok((previous_file_bytes, previous_pepper))` once both `new_pepper` and `destination` are
/// committed and round-trip verified via `read_enrollment`, or a `VaultError` after restoring or
/// scrubbing enrollment state.
#[allow(clippy::too_many_arguments)]
fn commit_staged_enrollment(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
    locator_id: &str,
    identity_commitment: &[u8; 48],
    new_pepper: &[u8; 32],
    temporary: &Path,
    destination: &Path,
) -> Result<PreviousDistressArtifacts, VaultError> {
    let previous_file = match fs::symlink_metadata(destination) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            match fs::read(destination) {
                Ok(bytes) => Some(Zeroizing::new(bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    let _ = remove_secret_file(temporary);
                    return Err(VaultError::Io(error));
                }
            }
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
    if !vault_identity_intact(vault_path, identity_commitment) {
        let _ = remove_secret_file(temporary);
        return Err(VaultError::AuthenticationFailed);
    }

    if let Err(error) = store_pepper(state_dir, keychain, locator_id, new_pepper) {
        let _ = remove_secret_file(temporary);
        return Err(error);
    }

    let restore_previous = || {
        if !vault_identity_intact(vault_path, identity_commitment) {
            let _ = delete_pepper(state_dir, keychain, locator_id);
            let _ = remove_secret_file(destination);
            return;
        }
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
            if !vault_identity_intact(vault_path, identity_commitment) {
                let _ = delete_pepper(state_dir, keychain, locator_id);
                let _ = remove_secret_file(destination);
            }
        } else {
            let _ = delete_pepper(state_dir, keychain, locator_id);
            if let Some(prev_bytes) = &previous_file
                && let Some(dir) = destination.parent()
                && vault_identity_intact(vault_path, identity_commitment)
            {
                let rollback_tmp = dir.join(format!(".{locator_id}.{}.rollback", Uuid::new_v4()));
                if crate::ipc::write_new_private_file(&rollback_tmp, prev_bytes).is_ok()
                    && crate::atomic_fs::replace_file(&rollback_tmp, destination).is_err()
                {
                    let _ = remove_secret_file(&rollback_tmp);
                }
                if !vault_identity_intact(vault_path, identity_commitment) {
                    let _ = remove_secret_file(destination);
                }
            } else {
                let _ = remove_secret_file(destination);
            }
        }
    };

    if let Err(error) = crate::atomic_fs::replace_file(temporary, destination) {
        let _ = remove_secret_file(temporary);
        restore_previous();
        return Err(VaultError::Io(error));
    }

    match read_enrollment(state_dir, keychain, identity_commitment) {
        Ok(Some(_)) => {
            if !vault_identity_intact(vault_path, identity_commitment) {
                let _ = delete_pepper(state_dir, keychain, locator_id);
                let _ = remove_secret_file(destination);
                return Err(VaultError::AuthenticationFailed);
            }
            Ok((previous_file, previous_pepper))
        }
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

/// Loads, decrypts, and validates the Distress PIN enrollment for `identity_commitment` if an
/// enrollment file exists under `state_dir/distress/`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` supplying the 32-byte `distress_pepper`.
/// * `identity_commitment` - 48-byte pre-authentication identity commitment of the target vault.
///
/// # Returns
/// `Ok(Some((locator_id, enrollment, pepper)))` when a valid authenticated enrollment exists,
/// `Ok(None)` when no enrollment file is present, or `VaultError::AuthenticationFailed` /
/// `VaultError::Io` if the file or AEAD envelope is tampered, oversized, or unreadable.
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
    validate_enrollment_bounds(&enrollment, identity_commitment, false)?;
    Ok(Some((locator_id, enrollment, pepper)))
}

/// Evaluates a dummy keyed Argon2id KDF at `params` cost to equalize failed-unlock KDF counts
/// across unenrolled vaults, Distress-enrolled vaults, Distress PIN triggers, and shredded caches.
///
/// # Arguments
/// * `candidate` - Candidate unlock passphrase hashed into the throwaway zeroizing Argon2id buffer.
/// * `params` - Validated Argon2id cost parameters matching the vault's KDF work factor.
///
/// # Returns
/// `Ok(())` after completing one full keyed Argon2id evaluation over fresh random salt and secret
/// bytes, or `VaultError::Rng` / `VaultError::Crypto` if `params` are invalid or CSPRNG fails.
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

/// Minimum required Unicode scalar Levenshtein edit distance between a Distress PIN and the
/// vault's Master Password.
const MIN_DISTRESS_PASSWORD_EDIT_DISTANCE: usize = 4;

/// Checks whether `haystack` contains `needle` as a contiguous Unicode scalar subslice.
///
/// # Arguments
/// * `haystack` - Lowercased Unicode scalar slice being searched.
/// * `needle` - Lowercased Unicode scalar subslice to test for containment.
///
/// # Returns
/// `true` if `needle` is empty or occurs contiguously inside `haystack`; `false` otherwise.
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

/// Checks whether the Unicode scalar Levenshtein edit distance between `left` and `right` is
/// strictly less than `threshold` using `O(N * threshold)` banded dynamic programming with
/// zeroizing row buffers.
///
/// # Arguments
/// * `left` - First lowercased character slice.
/// * `right` - Second lowercased character slice.
/// * `threshold` - Exclusive upper bound on edit distance (returns `false` immediately when `0`).
///
/// # Returns
/// `true` when the edit distance between `left` and `right` is `< threshold`; `false` otherwise.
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

/// Enforces that `distress_pin` neither matches `current_master_password`, shares a case-insensitive
/// substring in either direction, nor lies within `MIN_DISTRESS_PASSWORD_EDIT_DISTANCE` (`4`) edits
/// so a typo during normal unlock cannot accidentally trigger Distress wiping.
///
/// # Arguments
/// * `distress_pin` - Candidate or enrolled Emergency Distress PIN.
/// * `current_master_password` - Active or proposed Master Password to compare against.
///
/// # Returns
/// `Ok(())` when the two secrets are sufficiently distinct, or `VaultError::Crypto` if they match
/// or are too similar.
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

/// Enrolls or rotates a vault's Keychain-peppered Argon2id Emergency Distress PIN verifier after
/// validating PIN rules and minimum edit-distance separation from `current_master_password`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` storing the fresh 256-bit `distress_pepper`.
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `current_master_password` - Verified current human Master Password checked for separation.
/// * `distress_pin` - New Emergency Distress PIN (`>= 8` Unicode scalar characters).
/// * `kdf_params` - Production-validated Argon2id cost parameters and salt for the verifier.
/// * `known_slot_ids` - Currently enrolled unlock slot UUIDs recorded for complete Distress cleanup.
/// * `known_keyfile_paths` - Known local `.key` paths recorded for zero-wipe removal on trigger.
///
/// # Returns
/// `Ok(())` once the new pepper and AEAD-sealed enrollment file are transactionally committed and
/// verified, or a `VaultError` if validation, KDF derivation, or storage fails.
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
    set_distress_pin_authorized(
        state_dir,
        keychain,
        vault_path,
        current_master_password,
        distress_pin,
        kdf_params,
        known_slot_ids,
        known_keyfile_paths,
        || Ok(()),
    )
}

/// Derives a one-way peppered Argon2id + `HKDF-SHA384` Emergency Distress PIN verifier and commits
/// it to `keychain` and `<state_dir>/distress/<locator_id>.bin` strictly if `authorize_commit`
/// confirms the bound `(profile_id, unlock_epoch, distress_epoch)` is still active both before and
/// after commit (rolling back all artifacts if a lock or Distress wipe raced mid-KDF).
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` receiving the fresh 256-bit `distress_pepper`.
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `current_master_password` - Verified human Master Password (enforced distinct from `distress_pin`).
/// * `distress_pin` - Candidate Emergency Distress PIN to enroll.
/// * `kdf_params` - Production Argon2id parameters used to derive the one-way verifier.
/// * `known_slot_ids` - Enrolled unlock slot UUIDs recorded for Distress cleanup.
/// * `known_keyfile_paths` - Local `.key` paths recorded for zero-wipe removal on trigger.
/// * `authorize_commit` - Closure verifying session and `distress_epoch` continuity pre- and post-commit.
///
/// # Returns
/// `Ok(())` once committed under a still-valid epoch, or `Err(VaultError)` after rolling back on race or error.
#[allow(clippy::too_many_arguments)]
pub fn set_distress_pin_authorized<F>(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
    current_master_password: &str,
    distress_pin: &str,
    kdf_params: KdfParams,
    known_slot_ids: Vec<Uuid>,
    known_keyfile_paths: Vec<PathBuf>,
    authorize_commit: F,
) -> Result<(), VaultError>
where
    F: FnMut() -> Result<(), VaultError>,
{
    let local_lock = std::sync::Mutex::new(());
    set_distress_pin_authorized_locked(
        state_dir,
        keychain,
        vault_path,
        current_master_password,
        distress_pin,
        kdf_params,
        known_slot_ids,
        known_keyfile_paths,
        &local_lock,
        authorize_commit,
    )
}

/// Derives a one-way peppered Argon2id + `HKDF-SHA384` Emergency Distress PIN verifier lock-free,
/// then acquires `artifact_lock` strictly around the sub-millisecond pre-check, atomic file/pepper
/// commit, and post-commit epoch verification so concurrent `execute_matched_distress` runs can
/// neither block on Argon2id nor race Stage-2 self-destruct against enrollment writes or rollbacks.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` receiving the fresh 256-bit `distress_pepper`.
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `current_master_password` - Verified human Master Password (enforced distinct from `distress_pin`).
/// * `distress_pin` - Candidate Emergency Distress PIN to enroll.
/// * `kdf_params` - Production Argon2id parameters used to derive the one-way verifier.
/// * `known_slot_ids` - Enrolled unlock slot UUIDs recorded for Distress cleanup.
/// * `known_keyfile_paths` - Local `.key` paths recorded for zero-wipe removal on trigger.
/// * `artifact_lock` - Daemon-wide mutex serializing sub-millisecond Distress artifact mutations against Stage-2 self-destruct.
/// * `authorize_commit` - Closure verifying session and `distress_epoch` continuity pre- and post-commit.
///
/// # Returns
/// `Ok(())` once committed under a still-valid epoch, or `Err(VaultError)` after rolling back or scrubbing on race/error.
#[allow(clippy::too_many_arguments)]
pub fn set_distress_pin_authorized_locked<F>(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
    current_master_password: &str,
    distress_pin: &str,
    kdf_params: KdfParams,
    known_slot_ids: Vec<Uuid>,
    known_keyfile_paths: Vec<PathBuf>,
    artifact_lock: &std::sync::Mutex<()>,
    mut authorize_commit: F,
) -> Result<(), VaultError>
where
    F: FnMut() -> Result<(), VaultError>,
{
    validate_pin(distress_pin)?;
    ensure_pin_distinct_from_master_password(distress_pin, current_master_password)?;
    let identity_commitment = Vault::inspect_preauth_identity_commitment(vault_path)?;
    let locator_id = distress_locator_id(&identity_commitment)?;
    let mut random = Zeroizing::new([0u8; 32]);
    getrandom::fill(random.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let pepper = LockedKey::from_mut_array(&mut random)?;
    let verifier = derive_verifier(distress_pin, &pepper, &kdf_params, &identity_commitment)?;
    let mut known_slot_ids = known_slot_ids;
    let mut known_keyfile_paths = known_keyfile_paths;
    normalize_tracked_distress_targets(&mut known_slot_ids, &mut known_keyfile_paths);
    let enrollment = DistressEnrollment {
        version: 1,
        identity_commitment,
        kdf_params,
        verifier_hash: *verifier,
        known_slot_ids,
        known_keyfile_paths,
    };
    let _artifact_guard = artifact_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    authorize_commit()?;
    if !vault_identity_intact(vault_path, &identity_commitment) {
        return Err(VaultError::AuthenticationFailed);
    }
    let (temporary, destination, staged_bytes) =
        stage_enrollment_temp_file(state_dir, &locator_id, &pepper, &enrollment)?;
    let (previous_file, previous_pepper) = commit_staged_enrollment(
        state_dir,
        keychain,
        vault_path,
        &locator_id,
        &identity_commitment,
        pepper.expose(),
        &temporary,
        &destination,
    )?;
    if let Err(err) = authorize_commit() {
        if !vault_identity_intact(vault_path, &identity_commitment) {
            let _ = delete_pepper(state_dir, keychain, &locator_id);
            let _ = remove_secret_file(&destination);
            return Err(err);
        }
        let on_disk_matches_ours = fs::symlink_metadata(&destination)
            .ok()
            .filter(|meta| meta.is_file() && !meta.file_type().is_symlink())
            .and_then(|_| fs::read(&destination).ok())
            .is_some_and(|disk_bytes| {
                bool::from(disk_bytes.as_slice().ct_eq(staged_bytes.as_slice()))
            })
            && load_pepper(state_dir, keychain, &locator_id)
                .is_ok_and(|live_pepper| bool::from(live_pepper.as_slice().ct_eq(pepper.expose())));
        if on_disk_matches_ours {
            if vault_identity_intact(vault_path, &identity_commitment)
                && let (Some(prev_bytes), Some(prev_pepper)) = (&previous_file, &previous_pepper)
            {
                let _ = store_pepper(state_dir, keychain, &locator_id, prev_pepper);
                if let Some(dir) = destination.parent() {
                    let rollback_tmp =
                        dir.join(format!(".{locator_id}.{}.rollback", Uuid::new_v4()));
                    if crate::ipc::write_new_private_file(&rollback_tmp, prev_bytes).is_ok()
                        && crate::atomic_fs::replace_file(&rollback_tmp, &destination).is_err()
                    {
                        let _ = remove_secret_file(&rollback_tmp);
                    }
                }
                if !vault_identity_intact(vault_path, &identity_commitment) {
                    let _ = delete_pepper(state_dir, keychain, &locator_id);
                    let _ = remove_secret_file(&destination);
                }
            } else {
                let _ = delete_pepper(state_dir, keychain, &locator_id);
                let _ = remove_secret_file(&destination);
            }
        }
        return Err(err);
    }
    Ok(())
}

/// Non-destructively verifies whether `candidate_pin` matches the enrolled Distress PIN for
/// `vault_path` in constant time, without locking the session or wiping any credentials.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` holding the 256-bit `distress_pepper`.
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `candidate_pin` - Single-input candidate Distress PIN entered by the user to test memory.
///
/// # Returns
/// `Ok(true)` if `candidate_pin` matches the enrolled Distress PIN, `Ok(false)` if it does not
/// match, or `VaultError::Crypto` if `candidate_pin` is malformed or no readable Distress PIN is
/// configured.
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

/// Removes any enrolled Distress PIN pepper and zero-wipes the encrypted verifier file for
/// `vault_path`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` from which the pepper is deleted.
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
///
/// # Returns
/// `Ok(())` once both the enrollment file (if present) and keychain/fallback pepper are removed,
/// or a `VaultError` if header inspection or credential deletion fails.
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
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` unlocking the existing Distress enrollment envelope.
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `new_slot_id` - Optional newly enrolled unlock slot UUID to track.
/// * `new_keyfile_paths` - Slice of newly associated `.key` file paths to track.
///
/// # Returns
/// `()` after updating the encrypted enrollment file in place when an active enrollment exists.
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
    normalize_tracked_distress_targets(
        &mut enrollment.known_slot_ids,
        &mut enrollment.known_keyfile_paths,
    );
    if let Ok((temporary, destination, _)) =
        stage_enrollment_temp_file(state_dir, &locator_id, &pepper, &enrollment)
    {
        if !vault_identity_intact(vault_path, &identity_commitment) {
            let _ = remove_secret_file(&temporary);
            return;
        }
        let previous = fs::read(&destination).ok().map(Zeroizing::new);
        if crate::atomic_fs::replace_file(&temporary, &destination).is_err() {
            let _ = remove_secret_file(&temporary);
            return;
        }
        if !vault_identity_intact(vault_path, &identity_commitment) {
            let _ = delete_pepper(state_dir, keychain, &locator_id);
            let _ = remove_secret_file(&destination);
            return;
        }
        if read_enrollment(state_dir, keychain, &identity_commitment)
            .ok()
            .flatten()
            .is_none()
            && let Some(prev_bytes) = previous
            && let Some(dir) = destination.parent()
            && vault_identity_intact(vault_path, &identity_commitment)
        {
            let rollback_tmp = dir.join(format!(".{locator_id}.{}.rollback", Uuid::new_v4()));
            if crate::ipc::write_new_private_file(&rollback_tmp, &prev_bytes).is_ok()
                && crate::atomic_fs::replace_file(&rollback_tmp, &destination).is_err()
            {
                let _ = remove_secret_file(&rollback_tmp);
            }
            if !vault_identity_intact(vault_path, &identity_commitment) {
                let _ = delete_pepper(state_dir, keychain, &locator_id);
                let _ = remove_secret_file(&destination);
            }
        }
    }
}

/// Best-effort removes a revoked unlock slot UUID from `known_slot_ids` after its OS keychain and
/// biometric artifacts have already been deleted during `RevokeSlot`, keeping historical slot
/// tracking compact across long-lived vaults.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` unlocking the existing Distress enrollment envelope.
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `revoked_slot_id` - Revoked unlock slot UUID whose credentials were already deleted.
///
/// # Returns
/// `()` after updating the encrypted enrollment file in place when an active enrollment exists.
pub fn unregister_revoked_slot(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
    revoked_slot_id: &Uuid,
) {
    let Ok(identity_commitment) = Vault::inspect_preauth_identity_commitment(vault_path) else {
        return;
    };
    let Ok(Some((locator_id, mut enrollment, pepper))) =
        read_enrollment(state_dir, keychain, &identity_commitment)
    else {
        return;
    };
    if enrollment.known_slot_ids.len() <= 1 {
        return;
    }
    let before = enrollment.known_slot_ids.len();
    enrollment
        .known_slot_ids
        .retain(|slot_id| slot_id != revoked_slot_id);
    if enrollment.known_slot_ids.is_empty() || enrollment.known_slot_ids.len() == before {
        return;
    }
    if let Ok((temporary, destination, _)) =
        stage_enrollment_temp_file(state_dir, &locator_id, &pepper, &enrollment)
    {
        if !vault_identity_intact(vault_path, &identity_commitment) {
            let _ = remove_secret_file(&temporary);
            return;
        }
        if crate::atomic_fs::replace_file(&temporary, &destination).is_err() {
            let _ = remove_secret_file(&temporary);
            return;
        }
        if !vault_identity_intact(vault_path, &identity_commitment) {
            let _ = delete_pepper(state_dir, keychain, &locator_id);
            let _ = remove_secret_file(&destination);
        }
    }
}

/// Best-effort purges orphaned OS keychain slot keys, biometric secrets/files, and Distress PIN
/// verifier artifacts belonging to a superseded `.vault` cache before its file is unlinked during
/// local `ConnectVaultDataFolder` / `coyote connect` re-pairing.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` holding slot keys and Distress peppers.
/// * `biometric` - Active `BiometricProvider` holding OS biometric slot secrets.
/// * `old_vault_path` - Path to the superseded `.vault` SQLite cache file being replaced.
/// * `keep_slot_id` - Optional slot UUID to preserve when shared across re-pairing.
///
/// # Returns
/// `()` after best-effort cleanup of superseded keychain, biometric, and Distress artifacts.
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

/// Checks whether an Emergency Distress PIN enrollment is currently configured, decryptable, and
/// valid for `vault_path`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` holding the Distress pepper.
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
///
/// # Returns
/// `Ok(true)` when a valid authenticated Distress enrollment is present for `vault_path`,
/// `Ok(false)` when unconfigured or unreadable, or a `VaultError` if `vault_path` header
/// inspection fails.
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

/// Verifies in constant time that `proposed_password` does not match an active Distress PIN's
/// one-way `verifier_hash` during `RotateMasterPassword` or `AddUnlockSlot`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `keychain` - Active `KeychainProvider` holding the Distress pepper.
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `proposed_password` - Candidate Master Password being enrolled or rotated.
///
/// # Returns
/// `Ok(())` when no active Distress PIN exists or `proposed_password` differs from the enrolled
/// Distress verifier hash, or `VaultError::Crypto` on an exact match.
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
    Ok(())
}

/// Clears read-only attributes, best-effort overwrites a regular non-symlink secret file with
/// zeros + `fsync`, and unlinks it from the filesystem, treating `NotFound` as idempotent success.
///
/// # Arguments
/// * `path` - Filesystem path to the local `.key`, `.bio`, or Distress enrollment file to destroy.
///
/// # Returns
/// `Ok(())` once `path` is unlinked (or already absent / non-regular), or `VaultError::Io` if
/// unlinking fails while the file remains on disk.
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

/// Neutralizes any live external `coyoted` daemon on `runtime_dir` over authenticated local IPC via
/// `DaemonRequest::NeutralizeExternalDistress { active }` (advancing `distress_wipe_epoch`,
/// arming/releasing the bounded external Distress lease, cold-locking `Session`, and zero-wiping
/// resident/displaced `.key` paths) and confirms `SessionState::ColdLocked`.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory containing `coyoted.auth` / IPC socket.
/// * `active` - `true` at Step 1 to arm the external Distress lease; `false` at Step 5 to finalize and clear the lease.
///
/// # Returns
/// `true` when no external daemon endpoint exists or the live daemon confirmed Distress neutralization and `ColdLocked`; `false` otherwise.
fn neutralize_external_daemon(runtime_dir: &Path, active: bool) -> bool {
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
        .send_request(
            0,
            &crate::protocol::DaemonRequest::NeutralizeExternalDistress { active },
        )
        .is_err()
    {
        return false;
    }
    let locked_ok = matches!(
        lock_channel.read_response(0),
        Ok(crate::protocol::DaemonResponse::Locked {
            state: crate::protocol::SessionState::ColdLocked,
        })
    );
    drop(lock_channel);
    locked_ok
        && crate::ipc::DaemonClient::probe_status(runtime_dir, timeout)
            .is_ok_and(|(_, status)| status.state == crate::protocol::SessionState::ColdLocked)
}

/// Checks whether `path` might still exist on disk, returning `true` unless `symlink_metadata`
/// fails specifically with `io::ErrorKind::NotFound`.
///
/// Treats surviving regular files, symlinks, non-regular entries, and permission-denied inspection
/// errors conservatively as potentially surviving credential material.
///
/// # Arguments
/// * `path` - Filesystem path to inspect after attempted deletion.
///
/// # Returns
/// `false` strictly when `path` is provably absent (`ErrorKind::NotFound`); `true` otherwise.
fn secret_file_survives(path: &Path) -> bool {
    !matches!(
        fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

/// Wipes a candidate `.key` path while strictly protecting all Vault Data Folders.
///
/// If `path` is a symlink pointing to a regular `.key` file outside every registered or active
/// `data_dir`, wipes both the target and the symlink; any ambiguous, unresolvable, or
/// `data_dir`-resident target is left untouched inside `data_dir` while reporting whether
/// credential material survived.
///
/// # Arguments
/// * `path` - Candidate local `.key` file or symlink path to destroy.
/// * `active_data_dir` - Optional active Vault Data Folder path that must never be modified.
/// * `registry` - Loaded `VaultProfileRegistry` whose `data_dir` roots are all write-protected.
///
/// # Returns
/// `false` when the candidate (and any valid external `.key` symlink target) is provably absent
/// after wiping; `true` if any file or protected target still survives.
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

/// Verifies that `candidate` is an existing regular non-symlink file whose canonical path lies
/// strictly inside `keys_directory(state_dir)` (`<state_dir>/keys/`).
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory hosting `keys/`.
/// * `candidate` - Candidate `.key` file path to validate.
///
/// # Returns
/// `true` strictly when `<state_dir>/keys` is a real directory and `candidate` is a non-symlink
/// regular file resolving inside `<state_dir>/keys`; `false` otherwise.
fn is_strict_managed_keys_file(state_dir: &Path, candidate: &Path) -> bool {
    let managed_keys_dir = keys_directory(state_dir);
    if !fs::symlink_metadata(&managed_keys_dir)
        .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
    {
        return false;
    }
    if !fs::symlink_metadata(candidate)
        .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
    {
        return false;
    }
    let Ok(canonical_keys_dir) = fs::canonicalize(&managed_keys_dir) else {
        return false;
    };
    let Ok(canonical_candidate) = fs::canonicalize(candidate) else {
        return false;
    };
    crate::profiles::path_starts_with(&canonical_candidate, &canonical_keys_dir)
        && !crate::profiles::paths_equal(&canonical_candidate, &canonical_keys_dir)
}

/// Zero-wipes and unlinks candidate local `.key` paths outside every active or registered Vault
/// Data Folder when an in-flight daemon unlock or verified external Distress neutralization
/// destroys resident/candidate `.key` files, failing closed to strictly `keys_directory(state_dir)`
/// if `profiles.json` exists on disk and [`VaultProfileRegistry::load`] fails.
///
/// # Arguments
/// * `state_dir` - Daemon private state directory containing `profiles.json` and `keys/`.
/// * `active_data_dir` - Optional active or resident Vault Data Folder protected from `.key` deletion sweeps.
/// * `paths` - Candidate local `.key` paths to zero-wipe outside Vault Data Folders.
///
/// # Returns
/// `()` after best-effort isolated wiping of eligible candidate paths outside Vault Data Folders.
pub fn wipe_external_shred_keyfile_candidates(
    state_dir: &Path,
    active_data_dir: Option<&Path>,
    paths: &[PathBuf],
) {
    if paths.is_empty() {
        return;
    }
    let profiles_path = crate::profiles::profiles_file_path(state_dir);
    let profiles_exists = !matches!(
        fs::symlink_metadata(&profiles_path),
        Err(ref error) if error.kind() == std::io::ErrorKind::NotFound
    );
    match VaultProfileRegistry::load(state_dir) {
        Ok(registry) => {
            for path in paths {
                let _ = wipe_distress_keyfile_candidate(path, active_data_dir, &registry);
            }
        }
        Err(_) if profiles_exists => {
            let empty_registry = VaultProfileRegistry::default();
            for path in paths {
                if !is_path_inside_any_data_dir(path, active_data_dir, &empty_registry)
                    && is_strict_managed_keys_file(state_dir, path)
                {
                    let _ = remove_secret_file(path);
                }
            }
        }
        Err(_) => {
            let empty_registry = VaultProfileRegistry::default();
            for path in paths {
                let _ = wipe_distress_keyfile_candidate(path, active_data_dir, &empty_registry);
            }
        }
    }
}

/// Screens `candidate` against any enrolled Distress PIN in constant time **without** holding
/// `Session`'s mutex so unauthenticated Argon2id evaluations never stall live daemon readers.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory containing `distress/<locator_id>.bin`.
/// * `keychain` - Active `KeychainProvider` supplying the 256-bit `distress_pepper`.
/// * `vault_path` - Path to the local SQLite `.vault` cache file being unlocked or verified.
/// * `candidate` - Submitted passphrase or PIN screened before normal slot authentication.
///
/// # Returns
/// `Ok(Some(VerifiedDistressMatch))` on constant-time Distress PIN match, `Ok(None)` when no
/// Distress PIN is enrolled, the enrollment artifact is unreadable, or `candidate` does not match,
/// or `Err(VaultError::AuthenticationFailed)` if verifier derivation fails.
pub fn verify_distress_candidate(
    state_dir: &Path,
    keychain: &dyn KeychainProvider,
    vault_path: &Path,
    candidate: &str,
) -> Result<Option<VerifiedDistressMatch>, VaultError> {
    if !(4..=MAX_MASTER_PASSWORD_BYTES).contains(&candidate.len()) {
        return Ok(None);
    }
    let Ok(identity_commitment) = Vault::inspect_preauth_identity_commitment(vault_path) else {
        return Ok(None);
    };
    // Never brick normal Master Password + Device Key authentication if an orphaned or unreadable
    // distress verifier artifact cannot authenticate its own AEAD enrollment envelope.
    let Ok(Some((locator_id, enrollment, pepper))) =
        read_enrollment(state_dir, keychain, &identity_commitment)
    else {
        return Ok(None);
    };
    let verifier = derive_verifier(
        candidate,
        &pepper,
        &enrollment.kdf_params,
        &identity_commitment,
    )
    .map_err(|_| VaultError::AuthenticationFailed)?;
    if !bool::from(verifier.as_slice().ct_eq(&enrollment.verifier_hash)) {
        return Ok(None);
    }
    Ok(Some(VerifiedDistressMatch {
        locator_id,
        identity_commitment,
        known_slot_ids: enrollment.known_slot_ids.clone(),
        known_keyfile_paths: enrollment.known_keyfile_paths.clone(),
    }))
}

/// Collects all local `.vault` SQLite cache paths matching `expected_commitment` in constant time
/// across `primary_vault_path`, `registry.profiles`, and `<state_dir>/vaults/` so an in-flight
/// `ConnectVaultDataFolder` staging cache and its superseded cache are both shredded before the
/// shared Distress `<locator_id>.bin` verifier self-destructs.
///
/// # Arguments
/// * `state_dir` - Private daemon state directory containing `vaults/` and `profiles.json`.
/// * `primary_vault_path` - Primary `.vault` path targeted by the Distress PIN check.
/// * `expected_commitment` - Verified 48-byte `identity_commitment` for the matched enrollment.
/// * `registry` - Loaded `VaultProfileRegistry` listing registered profile `.vault` paths.
///
/// # Returns
/// A deduplicated vector of regular non-symlink `.vault` cache paths matching
/// `expected_commitment` (always retaining `primary_vault_path` when regular or as fallback).
fn collect_matching_distress_caches(
    state_dir: &Path,
    primary_vault_path: &Path,
    expected_commitment: &[u8; 48],
    registry: &VaultProfileRegistry,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if fs::symlink_metadata(primary_vault_path)
        .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
    {
        let key = fs::canonicalize(primary_vault_path)
            .unwrap_or_else(|_| primary_vault_path.to_path_buf());
        if seen.insert(key) {
            out.push(primary_vault_path.to_path_buf());
        }
    }
    for entry in &registry.profiles {
        let candidate = &entry.cache_vault_path;
        if !fs::symlink_metadata(candidate)
            .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
        {
            continue;
        }
        let key = fs::canonicalize(candidate).unwrap_or_else(|_| candidate.clone());
        if seen.contains(&key) {
            continue;
        }
        if Vault::inspect_preauth_identity_commitment(candidate)
            .is_ok_and(|cur| bool::from(cur.ct_eq(expected_commitment)))
            && seen.insert(key)
        {
            out.push(candidate.clone());
        }
    }
    if let Ok(entries) = fs::read_dir(vaults_directory(state_dir)) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("vault"))
            {
                continue;
            }
            if !fs::symlink_metadata(&path)
                .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
            {
                continue;
            }
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.contains(&key) {
                continue;
            }
            if Vault::inspect_preauth_identity_commitment(&path)
                .is_ok_and(|cur| bool::from(cur.ct_eq(expected_commitment)))
                && seen.insert(key)
            {
                out.push(path);
            }
        }
    }
    if out.is_empty() {
        out.push(primary_vault_path.to_path_buf());
    }
    out
}

/// Checks whether a secondary `.vault` cache and all of its SQLite WAL/SHM/journal sidecars are
/// provably absent (`ErrorKind::NotFound`) after zero-wiping any orphaned sidecars when a concurrent
/// `ConnectVaultDataFolder` rollback unlinked its staging cache mid-Distress.
///
/// # Arguments
/// * `cache_path` - Local `.vault` SQLite cache path whose disappearance is being verified.
///
/// # Returns
/// `true` strictly when `cache_path` and its `-wal`, `-shm`, and `-journal` sidecars are all
/// `ErrorKind::NotFound`; `false` if any file or sidecar still exists or cannot be inspected.
fn cache_and_sidecars_absent(cache_path: &Path) -> bool {
    if secret_file_survives(cache_path) {
        return false;
    }
    let mut all_absent = true;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut raw = cache_path.as_os_str().to_os_string();
        raw.push(suffix);
        let sidecar = PathBuf::from(raw);
        let _ = remove_secret_file(&sidecar);
        if secret_file_survives(&sidecar) {
            all_absent = false;
        }
    }
    all_absent
}

/// Executes credential destruction and two-stage SQLite cache header shredding for a
/// [`VerifiedDistressMatch`] after the caller has cold-locked `Session` and synchronized any
/// background sync workers.
///
/// # Arguments
/// * `runtime` - `DistressRuntime` providing `state_dir`, OS providers, watcher pause handle, and
///   optional external `runtime_dir`.
/// * `matched` - Verified Distress enrollment token produced by [`verify_distress_candidate`].
/// * `active_paths` - Protected `.key` paths captured from `Session` when cold-locking.
/// * `vault_path` - Path to the local SQLite `.vault` cache file to shred.
/// * `active_data_dir` - Optional active Vault Data Folder protected from `.key` deletion sweeps.
/// * `profile_id` - Optional active profile UUID used to locate default managed `.key` files.
/// * `requested_keyfile_paths` - Explicit `.key` paths supplied with the unlock request.
/// * `default_keyfile_path` - Optional profile default `.key` path configured on the server.
///
/// # Returns
/// Always returns `Err(VaultError::AuthenticationFailed)` after executing credential wiping and
/// two-stage SQLite cache shredding (retaining verifier artifacts if Stage 1 shredding or external
/// daemon neutralization could not yet complete).
#[allow(clippy::too_many_arguments)]
pub fn execute_verified_distress(
    runtime: &DistressRuntime<'_>,
    matched: &VerifiedDistressMatch,
    active_paths: Vec<PathBuf>,
    vault_path: &Path,
    active_data_dir: Option<&Path>,
    profile_id: Option<Uuid>,
    requested_keyfile_paths: &[PathBuf],
    default_keyfile_path: Option<&Path>,
) -> Result<bool, VaultError> {
    if let Some(paused) = runtime.watcher_paused {
        paused.store(true, Ordering::SeqCst);
    }
    let mut daemon_neutralized = runtime
        .external_runtime_dir
        .is_none_or(|dir| neutralize_external_daemon(dir, true));
    let registry = VaultProfileRegistry::load(runtime.state_dir).unwrap_or_default();
    let mut target_caches = collect_matching_distress_caches(
        runtime.state_dir,
        vault_path,
        &matched.identity_commitment,
        &registry,
    );

    let mut slot_ids = matched
        .known_slot_ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    for cache_path in &target_caches {
        if let Ok(slots) = Vault::inspect_preauth_slots(cache_path) {
            slot_ids.extend(slots.into_iter().map(|slot| slot.slot_id));
        }
    }

    // 1b. Run Stage 1 SQLite slot-key and manifest shredding immediately after external-daemon
    //     neutralization across every matching cache (preserving `identity_commitment` for retry
    //     while immediately rotating `dek_salt`/`dek_nonce` in `vault_key_slots` so any racing
    //     out-of-lock `add_unlock_slot` or `connect_vault_data_folder` detects Stage 1 and aborts).
    let mut stage1_all_ok = !target_caches.is_empty();
    let mut stage1_any_shredded = false;
    for cache_path in &target_caches {
        if Vault::shred_slot_keys_and_manifests_at_path(cache_path).is_ok() {
            stage1_any_shredded = true;
        } else if !cache_and_sidecars_absent(cache_path) {
            stage1_all_ok = false;
        }
    }
    let mut stage1_shredded = stage1_all_ok && stage1_any_shredded;

    // Re-read `<locator_id>.bin` under `distress_artifact_lock` so any slot IDs or external `.key`
    // paths appended during lock-free Argon2id verification are included in credential destruction.
    let latest_enrollment = read_enrollment(
        runtime.state_dir,
        runtime.keychain,
        &matched.identity_commitment,
    )
    .ok()
    .flatten();

    // 2. Wipe all OS Keychain slot keys and biometric split-secrets/files.
    if let Some((_, ref enrolled, _)) = latest_enrollment {
        slot_ids.extend(enrolled.known_slot_ids.iter().copied());
    }
    for cache_path in &target_caches {
        if let Ok(slots) = Vault::inspect_preauth_slots(cache_path) {
            slot_ids.extend(slots.into_iter().map(|slot| slot.slot_id));
        }
    }
    for slot_id in &slot_ids {
        if runtime.keychain.is_available() {
            let _ = runtime.keychain.delete_slot_key(slot_id);
        }
        let _ = runtime.biometric.delete_biometric_secret(slot_id);
        let bio_path = biometric_file(runtime.state_dir, slot_id);
        let _ = remove_secret_file(&bio_path);
    }

    // 3. Zero-wipe and unlink local .key files (and `.key-*.tmp` staging files) while strictly
    //    protecting all Vault Data Folders.
    let mut paths = matched.known_keyfile_paths.clone();
    if let Some((_, ref enrolled, _)) = latest_enrollment {
        paths.extend(enrolled.known_keyfile_paths.iter().cloned());
    }
    paths.extend(active_paths);
    paths.extend_from_slice(requested_keyfile_paths);
    if let Some(path) = default_keyfile_path {
        paths.push(path.to_path_buf());
    }
    if let Some(id) = profile_id {
        paths.push(default_profile_key_path(runtime.state_dir, &id));
    }
    for cache_path in &target_caches {
        paths.push(cache_path.with_extension("key"));
        if let Some(parent) = cache_path.parent() {
            paths.push(parent.join("coyote.key"));
        }
    }
    paths.push(runtime.state_dir.join("coyote.key"));
    if let Ok(entries) = fs::read_dir(keys_directory(runtime.state_dir)) {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_key_or_staging = path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("key"))
                || path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(".key-") && name.ends_with(".tmp"));
            if is_key_or_staging {
                paths.push(path);
            }
        }
    }
    for path in paths {
        let _ = wipe_distress_keyfile_candidate(&path, active_data_dir, &registry);
    }

    // 4. Clear local relay bearer tokens, in-progress emergency recovery ceremonies, and browser pairings.
    let _ = clear_relay_token(runtime.keychain);
    wipe_emergency_ceremony_artifacts(runtime.state_dir, runtime.keychain);
    wipe_browser_pairing_artifacts(runtime.state_dir, runtime.keychain);

    // 5. Re-sweep `<state_dir>/vaults/` for any staging `.vault` cache created concurrently during
    //    cross-process CLI execution, then finalize Stage 2 header shredding (`dek_commitment`,
    //    `wrapped_identity_seed`, and `identity_commitment`) across all matched caches and
    //    self-destruct `distress_pepper` + `<locator_id>.bin` strictly once every matched cache is
    //    bricked and external daemon neutralization is proven.
    let late_registry = VaultProfileRegistry::load(runtime.state_dir).unwrap_or_default();
    for late_cache in collect_matching_distress_caches(
        runtime.state_dir,
        vault_path,
        &matched.identity_commitment,
        &late_registry,
    ) {
        let late_key = fs::canonicalize(&late_cache).unwrap_or_else(|_| late_cache.clone());
        let already_tracked = target_caches.iter().any(|existing| {
            fs::canonicalize(existing).unwrap_or_else(|_| existing.clone()) == late_key
        });
        if !already_tracked {
            if let Ok(slots) = Vault::inspect_preauth_slots(&late_cache) {
                for slot in slots {
                    if runtime.keychain.is_available() {
                        let _ = runtime.keychain.delete_slot_key(&slot.slot_id);
                    }
                    let _ = runtime.biometric.delete_biometric_secret(&slot.slot_id);
                    let _ = remove_secret_file(&biometric_file(runtime.state_dir, &slot.slot_id));
                }
            }
            if Vault::shred_slot_keys_and_manifests_at_path(&late_cache).is_ok() {
                stage1_any_shredded = true;
            } else if !cache_and_sidecars_absent(&late_cache) {
                stage1_all_ok = false;
            }
            stage1_shredded = stage1_all_ok && stage1_any_shredded;
            target_caches.push(late_cache);
        }
    }

    if let Some(dir) = runtime.external_runtime_dir {
        let post_neutralized = neutralize_external_daemon(dir, false);
        daemon_neutralized = daemon_neutralized && post_neutralized;
    }
    let ready_to_finalize = stage1_shredded && daemon_neutralized;
    if ready_to_finalize {
        let mut stage2_all_ok = !target_caches.is_empty();
        let mut stage2_any_shredded = false;
        for cache_path in &target_caches {
            if Vault::shred_unlock_headers_at_path(cache_path).is_ok() {
                stage2_any_shredded = true;
            } else if !cache_and_sidecars_absent(cache_path) {
                stage2_all_ok = false;
            }
        }
        if stage2_all_ok && stage2_any_shredded {
            let _ = delete_pepper(runtime.state_dir, runtime.keychain, &matched.locator_id);
            let _ = remove_secret_file(&enrollment_path(runtime.state_dir, &matched.locator_id)?);
        }
    }

    Err(VaultError::AuthenticationFailed)
}

/// Evaluates `candidate` against any enrolled Distress PIN **before** normal slot authentication
/// or human Step-Up verification.
///
/// On constant-time match, cold-locks the in-process and external `coyoted` sessions, pauses
/// background directory watching, wipes OS Keychain slot keys, biometric split-secrets/files,
/// local `.key` files (never touching `<data_dir>`), and relay tokens, executes unconditional
/// two-stage SQLite cache header shredding (`shred_slot_keys_and_manifests_at_path` followed by
/// `shred_unlock_headers_at_path`), self-destructs the Distress pepper and verifier strictly once
/// Stage 1 shredding and external daemon cold-lock are proven, and returns opaque
/// `Err(VaultError::AuthenticationFailed)`.
///
/// # Arguments
/// * `runtime` - `DistressRuntime` providing `state_dir`, OS providers, watcher pause handle, and
///   optional external `runtime_dir`.
/// * `session` - Mutable daemon `Session` cold-locked immediately upon Distress PIN match.
/// * `vault_path` - Path to the local SQLite `.vault` cache file being unlocked or verified.
/// * `active_data_dir` - Optional active Vault Data Folder protected from `.key` deletion sweeps.
/// * `profile_id` - Optional active profile UUID used to locate default managed `.key` files.
/// * `candidate` - Submitted passphrase or PIN screened in constant time before slot unlock.
/// * `requested_keyfile_paths` - Explicit `.key` paths supplied with the unlock request.
/// * `default_keyfile_path` - Optional profile default `.key` path configured on the server.
/// * `now` - Monotonic timestamp passed to `Session::lock` and `Session::protected_paths`.
///
/// # Returns
/// `Ok(false)` when no Distress PIN is enrolled, the enrollment artifact is unreadable, or
/// `candidate` does not match; `Err(VaultError::AuthenticationFailed)` whenever the Distress PIN
/// matches and duress execution runs (or verifier derivation fails).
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
    let Some(matched) =
        verify_distress_candidate(runtime.state_dir, runtime.keychain, vault_path, candidate)?
    else {
        return Ok(false);
    };
    let (_, active_paths) = session.peek_resident_profile_and_keyfiles();
    let _ = session.lock(true, now);
    if let Some(paused) = runtime.watcher_paused {
        paused.store(true, Ordering::SeqCst);
    }
    execute_verified_distress(
        runtime,
        &matched,
        active_paths,
        vault_path,
        active_data_dir,
        profile_id,
        requested_keyfile_paths,
        default_keyfile_path,
    )
}

/// Zero-wipes `<state_dir>/emergency-recovery/active.bin` (plus any staging `.tmp` siblings) and
/// deletes the OS keychain / headless fallback `coyote-emergency-ceremony` sealing key.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory hosting `emergency-recovery/`.
/// * `keychain` - Active [`KeychainProvider`] holding the ceremony sealing key.
///
/// # Returns
/// `()` after best-effort zero-wiping ceremony files and deleting ceremony keychain credentials.
pub fn wipe_emergency_ceremony_artifacts(state_dir: &Path, keychain: &dyn KeychainProvider) {
    let ceremony_dir = state_dir.join("emergency-recovery");
    let _ = remove_secret_file(&ceremony_dir.join("active.bin"));
    if let Ok(entries) = fs::read_dir(&ceremony_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                let _ = fs::remove_file(&path);
            } else {
                let _ = remove_secret_file(&path);
            }
        }
    }
    let _ = fs::remove_dir(&ceremony_dir);
    let _ = keychain.delete_emergency_ceremony_key();
    let _ = crate::keychain::provider_distress::ceremony_fallback_delete(state_dir);
}

/// Zero-wipes `<state_dir>/browser-pairings/registry.bin` (plus any staging `.tmp` siblings) and
/// deletes the OS keychain / headless fallback `coyote-browser-pairings` sealing key.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory hosting `browser-pairings/`.
/// * `keychain` - Active [`KeychainProvider`] holding the browser pairing registry sealing key.
///
/// # Returns
/// `()` after best-effort zero-wiping browser pairing files and deleting keychain credentials.
pub fn wipe_browser_pairing_artifacts(state_dir: &Path, keychain: &dyn KeychainProvider) {
    let pairing_dir = state_dir.join("browser-pairings");
    let _ = remove_secret_file(&pairing_dir.join("registry.bin"));
    if let Ok(entries) = fs::read_dir(&pairing_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                let _ = fs::remove_file(&path);
            } else {
                let _ = remove_secret_file(&path);
            }
        }
    }
    let _ = fs::remove_dir(&pairing_dir);
    let _ = keychain.delete_browser_pairing_key();
    let _ = crate::keychain::provider_distress::browser_pairing_fallback_delete(state_dir);
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::keychain::SimulatedKeychainProvider;
    use coyote_vault_core::{keyfile::derive_keyfile_slices_factor, storage::NewSlotEnrollment};

    #[test]
    fn set_distress_pin_authorized_preserves_prior_enrollment_on_lock_and_scrubs_fallback_on_shred()
    {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let vault_path = dir.path().join("vault.db");
        let factor = derive_keyfile_slices_factor(&[&[0x55u8; 64]]).unwrap();
        let kdf = KdfParams::new_for_testing().unwrap();
        let master_pw = secrecy::SecretString::from("PrimaryMasterPass!2026".to_owned());
        let vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: "primary".to_owned(),
                master_password: &master_pw,
                keyfile_factor: &factor,
                yubikey: None,
                kdf_params: kdf,
            },
        )
        .unwrap();
        let slot_id = vault.unlocked_via_slot_id();
        drop(vault);

        let commitment = Vault::inspect_preauth_identity_commitment(&vault_path).unwrap();
        let locator_id = distress_locator_id(&commitment).unwrap();
        let keychain = SimulatedKeychainProvider::new();
        keychain.set_available(false);

        // 1. Aborted initial enrollment on post-commit `authorize_commit` scrubs both `<locator_id>.bin`
        //    and the headless `0600` fallback pepper file.
        let mut call_count = 0u8;
        let res = set_distress_pin_authorized(
            &state_dir,
            &keychain,
            &vault_path,
            "PrimaryMasterPass!2026",
            "FirstDistressPin#9911",
            KdfParams::new_for_testing().unwrap(),
            vec![slot_id],
            Vec::new(),
            || {
                call_count += 1;
                if call_count == 1 {
                    Ok(())
                } else {
                    Err(VaultError::AuthenticationFailed)
                }
            },
        );
        assert!(matches!(res, Err(VaultError::AuthenticationFailed)));
        assert!(!enrollment_path(&state_dir, &locator_id).unwrap().exists());
        assert!(load_pepper(&state_dir, &keychain, &locator_id).is_err());

        // 2. Commit a valid initial Distress PIN, then simulate a normal lock mid-rotation
        //    (second `authorize_commit` fails while `vault_path` remains intact): the prior
        //    Distress PIN must be restored rather than leaving the vault unprotected.
        set_distress_pin(
            &state_dir,
            &keychain,
            &vault_path,
            "PrimaryMasterPass!2026",
            "FirstDistressPin#9911",
            KdfParams::new_for_testing().unwrap(),
            vec![slot_id],
            Vec::new(),
        )
        .unwrap();
        assert!(
            verify_remembered_distress_pin(
                &state_dir,
                &keychain,
                &vault_path,
                "FirstDistressPin#9911",
            )
            .unwrap()
        );

        let mut rotate_calls = 0u8;
        let rot_res = set_distress_pin_authorized(
            &state_dir,
            &keychain,
            &vault_path,
            "PrimaryMasterPass!2026",
            "RotatedDistressPin#8822",
            KdfParams::new_for_testing().unwrap(),
            vec![slot_id],
            Vec::new(),
            || {
                rotate_calls += 1;
                if rotate_calls == 1 {
                    Ok(())
                } else {
                    Err(VaultError::AuthenticationFailed)
                }
            },
        );
        assert!(matches!(rot_res, Err(VaultError::AuthenticationFailed)));
        assert!(
            verify_remembered_distress_pin(
                &state_dir,
                &keychain,
                &vault_path,
                "FirstDistressPin#9911",
            )
            .unwrap(),
            "prior Distress PIN must remain active when rotation aborts on normal session lock"
        );
        assert!(
            !verify_remembered_distress_pin(
                &state_dir,
                &keychain,
                &vault_path,
                "RotatedDistressPin#8822",
            )
            .unwrap()
        );

        // 3. If Stage-2 Distress shredded `vault_path` before post-commit `authorize_commit` runs,
        //    both `<locator_id>.bin` and the fallback pepper must be self-destructed.
        let mut shred_calls = 0u8;
        let shred_res = set_distress_pin_authorized(
            &state_dir,
            &keychain,
            &vault_path,
            "PrimaryMasterPass!2026",
            "ShredRaceDistressPin#7733",
            KdfParams::new_for_testing().unwrap(),
            vec![slot_id],
            Vec::new(),
            || {
                shred_calls += 1;
                if shred_calls == 1 {
                    Ok(())
                } else {
                    Vault::shred_unlock_headers_at_path(&vault_path).unwrap();
                    Err(VaultError::AuthenticationFailed)
                }
            },
        );
        assert!(matches!(shred_res, Err(VaultError::AuthenticationFailed)));
        assert!(!enrollment_path(&state_dir, &locator_id).unwrap().exists());
        assert!(load_pepper(&state_dir, &keychain, &locator_id).is_err());
    }
}
