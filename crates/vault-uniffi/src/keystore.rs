// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! `#![forbid(unsafe_code)]` mobile credential & Distress PIN persistence backed by
//! [`MobileSecureStore`] (iOS Keychain / Secure Enclave and Android Keystore / StrongBox) plus
//! private `0600` device-half split-secret and Velocity Guard lock files.
//!
//! Security invariants:
//! - Human Master Password slots permanently bind a 64-byte (512-bit) Device Key sealed in
//!   `MobileSecureStore` under `coyote.mobile.slot-key.v1`.
//! - Biometric AutoFill slots split unlock entropy across two independent secrets:
//!   one 256-bit secret gated by hardware biometrics in `MobileSecureStore` (`require_biometric = true`)
//!   and one 512-bit half stored in `<state_dir>/biometrics/<slot_id>.bio` (`0600`), enrolled as a
//!   genuine `vault_key_slots` entry at the `19 MiB` RFC 9106 Argon2id floor so iOS/Android AutoFill
//!   extensions unlock in `< 20 MB` RAM without storing raw `DEK`s in the OS keychain.
//! - Pre-slot Emergency Distress PIN screening uses [`verify_mobile_distress_candidate`] (bounded
//!   to `<= 1024` UTF-8 bytes pre-KDF) followed by handle quiescing (`guard.unlocked = None`) and
//!   [`execute_verified_mobile_distress`], which verifies removal of OS credentials and `.bio` files,
//!   shreds SQLite unlock headers in two stages, self-destructs verifier artifacts strictly when
//!   `device_key_verified_gone && biometrics_verified_gone && stage1_ok && stage2_ok`, and returns
//!   opaque [`MobileVaultError::AuthenticationFailed`].

use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{
    VaultError,
    crypto::{DerivedAeadEnvelope, KdfParams, aead_open_with_subkey, aead_seal_with_subkey},
    envelope::is_bidi_control,
    keyfile::{derive_keyfile_slices_factor, generate_keyfile_bytes},
    memory::LockedKey,
    storage::Vault,
    sync::hex_lower,
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::models::{MobileSecureStore, MobileVaultError};

/// OS credential service identifier for mobile 512-bit Device Key enrollments.
pub const MOBILE_SLOT_KEY_SERVICE: &str = "coyote.mobile.slot-key.v1";
/// OS credential service identifier for biometric-gated split-secret halves.
pub const MOBILE_BIOMETRIC_HALF_SERVICE: &str = "coyote.mobile.bio-half.v1";
/// OS credential service identifier for 256-bit Emergency Distress PIN peppers.
pub const MOBILE_DISTRESS_PEPPER_SERVICE: &str = "coyote.mobile.distress-pepper.v1";
/// OS credential service identifier sealing active pre-auth Trusted Contact recovery ceremonies.
pub const MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE: &str = "coyote.mobile.emergency-ceremony.v1";
/// Account name used for the primary mobile profile's 512-bit Device Key.
pub const PRIMARY_DEVICE_KEY_ACCOUNT: &str = "primary-device-key";
/// Account name used for the active mobile Trusted Contact recovery ceremony sealing key.
pub const PRIMARY_EMERGENCY_CEREMONY_ACCOUNT: &str = "active-emergency-ceremony";
/// Hard pre-KDF byte ceiling (`1,024` bytes) enforced on password and Distress PIN inputs.
pub const MAX_MOBILE_PASSWORD_BYTES: usize = 1024;
/// Minimum Unicode scalar length (`8` characters) enforced on mobile Emergency Distress PINs.
pub const MIN_MOBILE_DISTRESS_PIN_CHARS: usize = 8;
/// Minimum Unicode scalar Levenshtein edit distance (`4`) required between a Distress PIN and the Master Password.
const MIN_DISTRESS_PIN_EDIT_DISTANCE: usize = 4;
const DISTRESS_ENROLLMENT_SUBKEY_INFO: &[u8] = b"coyote:v1:cnsa2:distress-enrollment-subkey";
const DISTRESS_ENROLLMENT_AAD_PREFIX: &[u8] = b"coyote:v1:cnsa2:distress-enrollment-aad:";
/// Filename of the persistent Velocity Guard cold-lock flag inside `<state_dir>/`.
const HARVEST_LOCK_FLAG_FILE: &str = "harvest-lock.flag";

type HmacSha384 = Hmac<Sha384>;

/// AEAD-sealed outer envelope persisted at `<state_dir>/distress/<locator_id>.bin` under `distress_pepper`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedMobileDistressEnvelope {
    version: u8,
    salt_base64: String,
    nonce_base64: String,
    ciphertext_base64: String,
}

/// One-way Distress PIN verifier persisted at `<state_dir>/distress/<locator_id>.bin`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct MobileDistressEnrollment {
    #[zeroize(skip)]
    version: u8,
    #[zeroize(skip)]
    m_cost_kib: u32,
    #[zeroize(skip)]
    t_cost: u32,
    #[zeroize(skip)]
    p_cost: u32,
    salt_base64: String,
    verifier_base64: String,
}

/// Seals caller-generated 512-bit printable ASCII Device Key `material` inside `store`, verifies
/// constant-time read-back, and derives its page-locked [`LockedKey`] slot factor.
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`] (iOS Keychain or Android Keystore).
/// * `account` - Account identifier under [`MOBILE_SLOT_KEY_SERVICE`].
/// * `material` - Canonical 64-byte printable ASCII Device Key material.
///
/// # Returns
/// * `Ok(LockedKey)` derived 32-byte keyfile factor, or `Err(MobileVaultError)`.
pub fn seal_device_key_material(
    store: &dyn MobileSecureStore,
    account: &str,
    material: &str,
) -> Result<LockedKey, MobileVaultError> {
    let trimmed = Zeroizing::new(material.trim_ascii().to_owned());
    store.store_secret(
        MOBILE_SLOT_KEY_SERVICE.to_owned(),
        account.to_owned(),
        trimmed.as_str().to_owned(),
        false,
    )?;
    let loaded = store
        .load_secret(
            MOBILE_SLOT_KEY_SERVICE.to_owned(),
            account.to_owned(),
            "Access Coyote Device Key".to_owned(),
        )?
        .map(Zeroizing::new)
        .ok_or_else(|| MobileVaultError::Storage {
            reason: "OS secure store failed to read back Device Key.".to_owned(),
        })?;
    if !bool::from(loaded.trim_ascii().as_bytes().ct_eq(trimmed.as_bytes())) {
        let _ = store.delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), account.to_owned());
        return Err(MobileVaultError::Storage {
            reason: "OS secure store Device Key read-back mismatch.".to_owned(),
        });
    }
    let canonical = Zeroizing::new(format!("{}\n", trimmed.as_str()));
    Ok(derive_keyfile_slices_factor(&[canonical.as_bytes()])?)
}

/// Generates a fresh 512-bit printable ASCII Device Key, seals it inside `store`, verifies
/// constant-time read-back, and derives its page-locked [`LockedKey`] slot factor.
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`] (iOS Keychain or Android Keystore).
/// * `account` - Account identifier under [`MOBILE_SLOT_KEY_SERVICE`].
///
/// # Returns
/// * `Ok(LockedKey)` derived 32-byte keyfile factor, or `Err(MobileVaultError)`.
pub fn create_and_seal_device_key(
    store: &dyn MobileSecureStore,
    account: &str,
) -> Result<LockedKey, MobileVaultError> {
    let material = generate_keyfile_bytes()?;
    seal_device_key_material(store, account, material.as_str())
}

/// Loads the sealed 512-bit Device Key from `store` and derives its page-locked [`LockedKey`] factor.
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
/// * `account` - Account identifier under [`MOBILE_SLOT_KEY_SERVICE`].
///
/// # Returns
/// * `Ok(LockedKey)` derived factor, or `Err(MobileVaultError::AuthenticationFailed)` if missing/invalid.
pub fn load_device_key_factor(
    store: &dyn MobileSecureStore,
    account: &str,
) -> Result<LockedKey, MobileVaultError> {
    let raw = store
        .load_secret(
            MOBILE_SLOT_KEY_SERVICE.to_owned(),
            account.to_owned(),
            "Unlock Coyote Vault".to_owned(),
        )?
        .map(Zeroizing::new)
        .ok_or(MobileVaultError::AuthenticationFailed)?;
    let trimmed = raw.trim_ascii();
    if trimmed.is_empty() {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let canonical = Zeroizing::new(format!("{trimmed}\n"));
    derive_keyfile_slices_factor(&[canonical.as_bytes()])
        .map_err(|_| MobileVaultError::AuthenticationFailed)
}

/// Generates a split-secret biometric pair: stores the 256-bit OS half in `store` with
/// `require_biometric = true` and writes the 512-bit file half to `<state_dir>/biometrics/<slot_id>.bio` (`0600`).
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `slot_id` - Enrolled biometric `vault_key_slots` UUID.
/// * `os_password_half` - 43-char Base64 256-bit OS secret half enrolled as the slot password.
/// * `file_half_material` - Canonical 512-bit Device Key material written to `<slot_id>.bio`.
///
/// # Returns
/// * `Ok(())` once both halves are persisted, or `Err(MobileVaultError)`.
pub fn persist_biometric_split_halves(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    slot_id: Uuid,
    os_password_half: &str,
    file_half_material: &str,
) -> Result<(), MobileVaultError> {
    let bio_dir = state_dir.join("biometrics");
    create_private_dir(&bio_dir)?;
    let bio_path = bio_dir.join(format!("{slot_id}.bio"));
    write_private_file_atomic(&bio_path, file_half_material.as_bytes())?;
    if let Err(err) = store.store_secret(
        MOBILE_BIOMETRIC_HALF_SERVICE.to_owned(),
        slot_id.to_string(),
        os_password_half.to_owned(),
        true,
    ) {
        let _ = zero_wipe_and_unlink(&bio_path);
        return Err(err);
    }
    if let Err(err) = write_private_file_atomic(
        &bio_dir.join("active-slot.txt"),
        slot_id.to_string().as_bytes(),
    ) {
        let _ = store.delete_secret(
            MOBILE_BIOMETRIC_HALF_SERVICE.to_owned(),
            slot_id.to_string(),
        );
        let _ = zero_wipe_and_unlink(&bio_path);
        return Err(err);
    }
    Ok(())
}

/// Loads both biometric split-secret halves (`(slot_id, SecretString, LockedKey)`) after hardware
/// Face ID / Touch ID / Android `BiometricPrompt` verification inside `store.load_secret`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `prompt` - Localized biometric prompt string.
///
/// # Returns
/// * `Ok((Uuid, SecretString, LockedKey))` ready for `Vault::open_with_factors`, or
///   `Err(MobileVaultError::AuthenticationFailed)`.
pub fn load_biometric_split_halves(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    prompt: &str,
) -> Result<(Uuid, SecretString, LockedKey), MobileVaultError> {
    let active_path = state_dir.join("biometrics").join("active-slot.txt");
    let slot_text =
        fs::read_to_string(&active_path).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    let slot_id =
        Uuid::try_parse(slot_text.trim()).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    let bio_path = state_dir.join("biometrics").join(format!("{slot_id}.bio"));
    let meta =
        fs::symlink_metadata(&bio_path).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 || meta.len() > 4096 {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let file_bytes =
        Zeroizing::new(fs::read(&bio_path).map_err(|_| MobileVaultError::AuthenticationFailed)?);
    let file_factor = derive_keyfile_slices_factor(&[file_bytes.as_slice()])
        .map_err(|_| MobileVaultError::AuthenticationFailed)?;
    let os_half = store
        .load_secret(
            MOBILE_BIOMETRIC_HALF_SERVICE.to_owned(),
            slot_id.to_string(),
            prompt.to_owned(),
        )?
        .ok_or(MobileVaultError::AuthenticationFailed)?;
    Ok((slot_id, SecretString::from(os_half), file_factor))
}

/// Returns all biometric slot [`Uuid`]s currently recorded inside `<state_dir>/biometrics/` so
/// re-enrollment can revoke superseded `vault_key_slots` rows before wiping `.bio` files.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
///
/// # Returns
/// * `Vec<Uuid>` of discovered biometric slot identifiers.
pub fn enrolled_biometric_slot_ids(state_dir: &Path) -> Vec<Uuid> {
    let bio_dir = state_dir.join("biometrics");
    let mut ids = BTreeSet::new();
    if let Ok(slot_text) = fs::read_to_string(bio_dir.join("active-slot.txt"))
        && let Ok(slot_id) = Uuid::try_parse(slot_text.trim())
    {
        ids.insert(slot_id);
    }
    if let Ok(entries) = fs::read_dir(&bio_dir) {
        for entry in entries.flatten() {
            if let Some(stem) = entry.path().file_stem().and_then(|s| s.to_str())
                && let Ok(slot_id) = Uuid::try_parse(stem)
            {
                ids.insert(slot_id);
            }
        }
    }
    ids.into_iter().collect()
}

/// Checks whether a biometric split-secret slot file is currently enrolled on this mobile device.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
///
/// # Returns
/// * `true` if `active-slot.txt` and `<slot_id>.bio` exist; `false` otherwise.
pub fn has_enrolled_biometric_slot(state_dir: &Path) -> bool {
    let active_path = state_dir.join("biometrics").join("active-slot.txt");
    let Ok(slot_text) = fs::read_to_string(active_path) else {
        return false;
    };
    let Ok(slot_id) = Uuid::try_parse(slot_text.trim()) else {
        return false;
    };
    state_dir
        .join("biometrics")
        .join(format!("{slot_id}.bio"))
        .is_file()
}

/// Persists `<state_dir>/harvest-lock.flag` (`0600`) when the `10-in-10s` Velocity Guard trips so
/// process restarts and extension processes remain locked behind human Master Password unlock.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
///
/// # Returns
/// * `Ok(())` once durably written, or `Err(MobileVaultError)`.
pub fn persist_harvest_lock_flag(state_dir: &Path) -> Result<(), MobileVaultError> {
    let flag_path = state_dir.join(HARVEST_LOCK_FLAG_FILE);
    write_private_file_atomic(&flag_path, b"harvest-locked\n")
}

/// Checks whether `<state_dir>/harvest-lock.flag` is present on disk.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
///
/// # Returns
/// * `true` when `<state_dir>/harvest-lock.flag` exists; `false` otherwise.
pub fn has_harvest_lock_flag(state_dir: &Path) -> bool {
    fs::symlink_metadata(state_dir.join(HARVEST_LOCK_FLAG_FILE)).is_ok()
}

/// Clears `<state_dir>/harvest-lock.flag` after verified Master Password unlock or vault reset.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
///
/// # Returns
/// * `Ok(())` once removed or already absent, or `Err(MobileVaultError)`.
pub fn clear_harvest_lock_flag(state_dir: &Path) -> Result<(), MobileVaultError> {
    zero_wipe_and_unlink(&state_dir.join(HARVEST_LOCK_FLAG_FILE))
}

/// Wipes any persisted `<state_dir>/emergency-recovery/active.bin` ceremony state and its
/// OS-keystore-sealed 256-bit AEAD key.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `true` when both keystore key and `active.bin` are verified removed; `false` on partial error.
pub fn wipe_mobile_emergency_ceremony_artifacts(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
) -> bool {
    let key_ok = store
        .delete_secret(
            MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE.to_owned(),
            PRIMARY_EMERGENCY_CEREMONY_ACCOUNT.to_owned(),
        )
        .is_ok();
    let dir = state_dir.join("emergency-recovery");
    let active_file = dir.join("active.bin");
    let file_ok = zero_wipe_and_unlink(&active_file).is_ok();
    let _ = fs::remove_dir(&dir);
    key_ok && file_ok && !active_file.exists()
}

/// Enrolls a one-way `Argon2id` + `HKDF-SHA384` Emergency Distress PIN verifier bound to
/// `vault_path`'s pre-auth `identity_commitment` and a 256-bit `MobileSecureStore`-sealed pepper.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Path to the local `.vault` SQLite cache.
/// * `current_master_password` - Active Master Password (must differ from `distress_pin`).
/// * `distress_pin` - New Emergency Distress PIN (`>= 8` chars, `<= 1024` bytes).
/// * `kdf_params` - Validated Argon2id cost parameters.
///
/// # Returns
/// * `Ok(())` once enrolled, or `Err(MobileVaultError)`.
pub fn enroll_mobile_distress_pin(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    vault_path: &Path,
    current_master_password: &str,
    distress_pin: &str,
    kdf_params: KdfParams,
) -> Result<(), MobileVaultError> {
    let trimmed = distress_pin.trim();
    if trimmed.chars().count() < MIN_MOBILE_DISTRESS_PIN_CHARS
        || distress_pin.len() > MAX_MOBILE_PASSWORD_BYTES
        || distress_pin
            .chars()
            .any(|ch| ch.is_control() || is_bidi_control(ch))
    {
        return Err(MobileVaultError::InvalidInput {
            reason: "Distress PIN must be 8..=1,024 printable characters without control or BiDi overrides.".to_owned(),
        });
    }
    ensure_mobile_pin_distinct_from_master_password(distress_pin, current_master_password)?;

    let commitment = Vault::inspect_preauth_identity_commitment(vault_path)?;
    let locator = compute_distress_locator(&commitment)?;
    let mut pepper = Zeroizing::new([0u8; 32]);
    getrandom::fill(pepper.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let verifier = derive_distress_verifier(distress_pin, &pepper, &kdf_params)?;

    let distress_dir = state_dir.join("distress");
    create_private_dir(&distress_dir)?;
    let pepper_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(pepper.as_slice()));
    store.store_secret(
        MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(),
        locator.clone(),
        pepper_b64.as_str().to_owned(),
        false,
    )?;
    let record = MobileDistressEnrollment {
        version: 1,
        m_cost_kib: kdf_params.m_cost_kib,
        t_cost: kdf_params.t_cost,
        p_cost: kdf_params.p_cost,
        salt_base64: STANDARD_NO_PAD.encode(kdf_params.salt),
        verifier_base64: STANDARD_NO_PAD.encode(verifier.as_slice()),
    };
    let aad = build_distress_enrollment_aad(&locator, &commitment);
    let persist_res = (|| -> Result<(), MobileVaultError> {
        let encoded =
            Zeroizing::new(serde_json::to_vec(&record).map_err(|_| VaultError::Serialization)?);
        let derived =
            aead_seal_with_subkey(&pepper, DISTRESS_ENROLLMENT_SUBKEY_INFO, &encoded, &aad)?;
        let outer = SealedMobileDistressEnvelope {
            version: 1,
            salt_base64: STANDARD_NO_PAD.encode(derived.salt),
            nonce_base64: STANDARD_NO_PAD.encode(derived.nonce),
            ciphertext_base64: STANDARD_NO_PAD.encode(derived.ciphertext),
        };
        let outer_bytes = serde_json::to_vec(&outer).map_err(|_| VaultError::Serialization)?;
        write_private_file_atomic(&distress_dir.join(format!("{locator}.bin")), &outer_bytes)?;
        Ok(())
    })();
    if let Err(err) = persist_res {
        let _ = store.delete_secret(MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(), locator);
        return Err(err);
    }
    Ok(())
}

/// Builds the domain-separated AES-256-GCM AAD binding `<locator_id>.bin` to `locator` and `identity_commitment`.
///
/// # Arguments
/// * `locator` - 64-hex Distress locator ID.
/// * `identity_commitment` - 48-byte `vault_header.identity_commitment` slice.
///
/// # Returns
/// * Domain-separated AAD `Vec<u8>`.
fn build_distress_enrollment_aad(locator: &str, identity_commitment: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        DISTRESS_ENROLLMENT_AAD_PREFIX
            .len()
            .saturating_add(locator.len())
            .saturating_add(identity_commitment.len()),
    );
    aad.extend_from_slice(DISTRESS_ENROLLMENT_AAD_PREFIX);
    aad.extend_from_slice(locator.as_bytes());
    aad.extend_from_slice(identity_commitment);
    aad
}

/// Rejects Distress PIN candidates that equal, substring-overlap (case-insensitively), or sit
/// within `< 4` Unicode scalar Levenshtein edits of `current_master_password`.
///
/// # Arguments
/// * `distress_pin` - Candidate Distress PIN.
/// * `current_master_password` - Active human Master Password.
///
/// # Returns
/// * `Ok(())` when safely distinct, or `Err(MobileVaultError::InvalidInput)` if too close.
fn ensure_mobile_pin_distinct_from_master_password(
    distress_pin: &str,
    current_master_password: &str,
) -> Result<(), MobileVaultError> {
    let trimmed = distress_pin.trim();
    let cur_trimmed = current_master_password.trim();
    if bool::from(trimmed.as_bytes().ct_eq(cur_trimmed.as_bytes()))
        || bool::from(
            distress_pin
                .as_bytes()
                .ct_eq(current_master_password.as_bytes()),
        )
    {
        return Err(MobileVaultError::InvalidInput {
            reason: "Distress PIN must differ from your Master Password.".to_owned(),
        });
    }
    let lower_pin = Zeroizing::new(trimmed.to_lowercase());
    let lower_pw = Zeroizing::new(cur_trimmed.to_lowercase());
    if lower_pin.contains(lower_pw.as_str()) || lower_pw.contains(lower_pin.as_str()) {
        return Err(MobileVaultError::InvalidInput {
            reason: "Distress PIN must not contain or be a substring of your Master Password."
                .to_owned(),
        });
    }
    let pin_chars: Vec<char> = lower_pin.chars().collect();
    let pw_chars: Vec<char> = lower_pw.chars().collect();
    let dist = unicode_levenshtein_bounded(&pin_chars, &pw_chars, MIN_DISTRESS_PIN_EDIT_DISTANCE);
    if dist < MIN_DISTRESS_PIN_EDIT_DISTANCE {
        return Err(MobileVaultError::InvalidInput {
            reason: "Distress PIN must differ from your Master Password by at least 4 edits."
                .to_owned(),
        });
    }
    Ok(())
}

/// Computes the Unicode scalar Levenshtein edit distance between `left` and `right`, short-circuiting
/// once distance is proven `>= cap`.
///
/// # Arguments
/// * `left` - Lowercased first character slice.
/// * `right` - Lowercased second character slice.
/// * `cap` - Minimum required edit distance (`4`).
///
/// # Returns
/// * Exact edit distance when `< cap`, or a value `>= cap` otherwise.
fn unicode_levenshtein_bounded(left: &[char], right: &[char], cap: usize) -> usize {
    if left.len().abs_diff(right.len()) >= cap {
        return cap;
    }
    let cols = right.len().saturating_add(1);
    let mut prev: Vec<usize> = (0..cols).collect();
    let mut curr: Vec<usize> = vec![0; cols];
    for (i, &lch) in left.iter().enumerate() {
        if let Some(first) = curr.get_mut(0) {
            *first = i.saturating_add(1);
        }
        let mut row_min = i.saturating_add(1);
        for (j, &rch) in right.iter().enumerate() {
            let cost = usize::from(lch != rch);
            let del = prev
                .get(j.saturating_add(1))
                .copied()
                .unwrap_or(cap)
                .saturating_add(1);
            let ins = curr.get(j).copied().unwrap_or(cap).saturating_add(1);
            let sub = prev.get(j).copied().unwrap_or(cap).saturating_add(cost);
            let best = del.min(ins).min(sub);
            if let Some(cell) = curr.get_mut(j.saturating_add(1)) {
                *cell = best;
            }
            row_min = row_min.min(best);
        }
        if row_min >= cap {
            return cap;
        }
        core::mem::swap(&mut prev, &mut curr);
    }
    prev.get(right.len()).copied().unwrap_or(cap)
}

/// Clears any enrolled mobile Emergency Distress PIN verifier and keychain pepper for `vault_path`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Path to the local `.vault` SQLite cache.
///
/// # Returns
/// * `Ok(())` when removed or already absent, or `Err(MobileVaultError)` if deletion fails.
pub fn clear_mobile_distress_pin(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    vault_path: &Path,
) -> Result<(), MobileVaultError> {
    if let Ok(commitment) = Vault::inspect_preauth_identity_commitment(vault_path)
        && let Ok(locator) = compute_distress_locator(&commitment)
    {
        store.delete_secret(MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(), locator.clone())?;
        zero_wipe_and_unlink(&state_dir.join("distress").join(format!("{locator}.bin")))?;
    }
    Ok(())
}

/// Screens `candidate_password` against any enrolled Emergency Distress PIN **before** normal slot
/// unlock or human Step-Up verification without mutating local files, rejecting candidates exceeding
/// [`MAX_MOBILE_PASSWORD_BYTES`] (`1,024` bytes) pre-KDF.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Path to the local `.vault` SQLite cache.
/// * `candidate_password` - Submitted password/PIN candidate.
///
/// # Returns
/// * `Ok(Some(locator))` if `candidate_password` matched the enrolled Distress PIN for `locator`;
///   `Ok(None)` if no Distress PIN is enrolled, `candidate_password.len() > 1024`, or no match.
pub fn verify_mobile_distress_candidate(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    vault_path: &Path,
    candidate_password: &str,
) -> Result<Option<String>, MobileVaultError> {
    if candidate_password.is_empty() || candidate_password.len() > MAX_MOBILE_PASSWORD_BYTES {
        return Ok(None);
    }
    let Ok(commitment) = Vault::inspect_preauth_identity_commitment(vault_path) else {
        return Ok(None);
    };
    let Ok(locator) = compute_distress_locator(&commitment) else {
        return Ok(None);
    };
    let enroll_path = state_dir.join("distress").join(format!("{locator}.bin"));
    let Ok(meta) = fs::symlink_metadata(&enroll_path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 16 * 1024 {
        return Ok(None);
    }
    let Ok(raw_bytes) = fs::read(&enroll_path).map(Zeroizing::new) else {
        return Ok(None);
    };
    let Ok(outer) = serde_json::from_slice::<SealedMobileDistressEnvelope>(&raw_bytes) else {
        return Ok(None);
    };
    if outer.version != 1 {
        return Ok(None);
    }
    let Some(pepper_b64) = store
        .load_secret(
            MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(),
            locator.clone(),
            String::new(),
        )
        .ok()
        .flatten()
        .map(Zeroizing::new)
    else {
        return Ok(None);
    };
    let Ok(pepper_vec) = STANDARD_NO_PAD
        .decode(pepper_b64.trim_ascii().as_bytes())
        .map(Zeroizing::new)
    else {
        return Ok(None);
    };
    if pepper_vec.len() != 32 {
        return Ok(None);
    }
    let mut pepper = Zeroizing::new([0u8; 32]);
    pepper.copy_from_slice(pepper_vec.as_slice());
    let Ok(env_salt_vec) = STANDARD_NO_PAD.decode(outer.salt_base64.as_bytes()) else {
        return Ok(None);
    };
    let Ok(env_salt): Result<[u8; 32], _> = env_salt_vec.as_slice().try_into() else {
        return Ok(None);
    };
    let Ok(env_nonce_vec) = STANDARD_NO_PAD.decode(outer.nonce_base64.as_bytes()) else {
        return Ok(None);
    };
    let Ok(env_nonce): Result<[u8; 12], _> = env_nonce_vec.as_slice().try_into() else {
        return Ok(None);
    };
    let Ok(env_ciphertext) = STANDARD_NO_PAD.decode(outer.ciphertext_base64.as_bytes()) else {
        return Ok(None);
    };
    let aad = build_distress_enrollment_aad(&locator, &commitment);
    let Ok(decrypted) = aead_open_with_subkey(
        &pepper,
        DISTRESS_ENROLLMENT_SUBKEY_INFO,
        &DerivedAeadEnvelope {
            salt: env_salt,
            nonce: env_nonce,
            ciphertext: env_ciphertext,
        },
        &aad,
    ) else {
        return Ok(None);
    };
    let Ok(enrollment) = serde_json::from_slice::<MobileDistressEnrollment>(&decrypted) else {
        return Ok(None);
    };
    if enrollment.version != 1 {
        return Ok(None);
    }
    let Ok(salt_vec) = STANDARD_NO_PAD
        .decode(enrollment.salt_base64.as_bytes())
        .map(Zeroizing::new)
    else {
        return Ok(None);
    };
    let Ok(salt): Result<[u8; 16], _> = salt_vec.as_slice().try_into() else {
        return Ok(None);
    };
    let kdf = KdfParams {
        m_cost_kib: enrollment.m_cost_kib,
        t_cost: enrollment.t_cost,
        p_cost: enrollment.p_cost,
        salt,
    };
    if kdf.validate().is_err() {
        return Ok(None);
    }
    let Ok(expected_vec) = STANDARD_NO_PAD
        .decode(enrollment.verifier_base64.as_bytes())
        .map(Zeroizing::new)
    else {
        return Ok(None);
    };
    if expected_vec.len() != 48 {
        return Ok(None);
    }
    let mut expected_verifier = Zeroizing::new([0u8; 48]);
    expected_verifier.copy_from_slice(expected_vec.as_slice());
    let candidate_verifier = derive_distress_verifier(candidate_password, &pepper, &kdf)?;
    if !bool::from(
        candidate_verifier
            .as_slice()
            .ct_eq(expected_verifier.as_slice()),
    ) {
        return Ok(None);
    }
    Ok(Some(locator))
}

/// Executes verified local credential destruction and two-stage SQLite header shredding after the
/// caller has dropped all in-memory `Vault` SQLite handles (`guard.unlocked = None`).
///
/// Re-probes [`MobileSecureStore`] (`Ok(None)`) and `!state_dir.join("biometrics").exists()`, clears
/// `harvest-lock.flag` and recovery ceremony artifacts, runs `shred_slot_keys_and_manifests_at_path`
/// followed by `shred_unlock_headers_at_path` without touching `data_dir`, self-destructs the pepper
/// and `<locator>.bin` **strictly** when `device_key_verified_gone && biometrics_verified_gone &&
/// stage1_ok && stage2_ok`, and always returns [`MobileVaultError::AuthenticationFailed`].
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Quiesced path to the local `.vault` SQLite cache (zero open connections).
/// * `locator` - Matched 32-hex Distress locator returned by [`verify_mobile_distress_candidate`].
///
/// # Returns
/// * Always [`MobileVaultError::AuthenticationFailed`].
pub fn execute_verified_mobile_distress(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    vault_path: &Path,
    locator: &str,
) -> MobileVaultError {
    let delete_dk_ok = store
        .delete_secret(
            MOBILE_SLOT_KEY_SERVICE.to_owned(),
            PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
        )
        .is_ok();
    let probe_dk_gone = matches!(
        store.load_secret(
            MOBILE_SLOT_KEY_SERVICE.to_owned(),
            PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
            String::new(),
        ),
        Ok(None)
    );
    let device_key_verified_gone = delete_dk_ok && probe_dk_gone;
    let biometrics_verified_gone = wipe_biometric_directory_verified(state_dir, store);
    let _ = clear_harvest_lock_flag(state_dir);
    let _ = wipe_mobile_emergency_ceremony_artifacts(state_dir, store);

    let stage1_ok = Vault::shred_slot_keys_and_manifests_at_path(vault_path).is_ok();
    let stage2_ok = device_key_verified_gone
        && biometrics_verified_gone
        && stage1_ok
        && Vault::shred_unlock_headers_at_path(vault_path).is_ok();

    if device_key_verified_gone && biometrics_verified_gone && stage1_ok && stage2_ok {
        let enroll_path = state_dir.join("distress").join(format!("{locator}.bin"));
        let _ = store.delete_secret(
            MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(),
            locator.to_owned(),
        );
        let _ = zero_wipe_and_unlink(&enroll_path);
    }
    MobileVaultError::AuthenticationFailed
}

/// Wipes all enrolled biometric split-secret files and Keychain/Keystore biometric entries and
/// verifies that `<state_dir>/biometrics` no longer exists on disk.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `true` if every keystore entry deletion, file wipe, and directory removal succeeded.
pub fn wipe_biometric_directory_verified(state_dir: &Path, store: &dyn MobileSecureStore) -> bool {
    let bio_dir = state_dir.join("biometrics");
    let mut all_ok = true;
    if let Ok(active_slot) = fs::read_to_string(bio_dir.join("active-slot.txt")) {
        let trimmed = active_slot.trim();
        if !trimmed.is_empty()
            && store
                .delete_secret(MOBILE_BIOMETRIC_HALF_SERVICE.to_owned(), trimmed.to_owned())
                .is_err()
        {
            all_ok = false;
        }
    }
    match fs::read_dir(&bio_dir) {
        Ok(entries) => {
            for entry in entries {
                let Ok(entry) = entry else {
                    all_ok = false;
                    continue;
                };
                let path = entry.path();
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                    && Uuid::try_parse(stem).is_ok()
                    && store
                        .delete_secret(MOBILE_BIOMETRIC_HALF_SERVICE.to_owned(), stem.to_owned())
                        .is_err()
                {
                    all_ok = false;
                }
                if zero_wipe_and_unlink(&path).is_err() {
                    all_ok = false;
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            all_ok = false;
        }
    }
    match fs::remove_dir(&bio_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            all_ok = false;
        }
    }
    all_ok && !bio_dir.exists()
}

/// Wipes all enrolled biometric split-secret files and Keychain/Keystore biometric entries.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `()`.
pub fn wipe_biometric_directory(state_dir: &Path, store: &dyn MobileSecureStore) {
    let _ = wipe_biometric_directory_verified(state_dir, store);
}

/// Computes the 32-character lowercase hex Distress locator from `identity_commitment`.
///
/// # Arguments
/// * `identity_commitment` - 48-byte `SHA-384` vault identity commitment.
///
/// # Returns
/// * `Ok(String)` 32-character lowercase hex locator, or `Err(MobileVaultError)`.
fn compute_distress_locator(identity_commitment: &[u8; 48]) -> Result<String, MobileVaultError> {
    let mut mac = HmacSha384::new_from_slice(b"coyote:v1:cnsa2:mobile-distress-locator")
        .map_err(|_| VaultError::Crypto("invalid distress locator key"))?;
    mac.update(identity_commitment);
    let digest = mac.finalize().into_bytes();
    let prefix = digest.get(..16).ok_or(VaultError::Serialization)?;
    Ok(hex_lower(prefix))
}

/// Derives the one-way 48-byte peppered Argon2id + `HKDF-SHA384` Distress PIN verifier.
///
/// # Arguments
/// * `pin` - Candidate Distress PIN.
/// * `pepper` - 32-byte OS-keystore-sealed pepper.
/// * `kdf` - Validated [`KdfParams`].
///
/// # Returns
/// * `Ok(Zeroizing<[u8; 48]>)` derived verifier, or `Err(MobileVaultError)`.
fn derive_distress_verifier(
    pin: &str,
    pepper: &[u8; 32],
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; 48]>, MobileVaultError> {
    kdf.validate()?;
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(48))
        .map_err(|_| VaultError::Crypto("invalid Argon2id params"))?;
    let argon = Argon2::new_with_secret(pepper, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| VaultError::Crypto("invalid Argon2id secret"))?;
    let mut kdf_out = Zeroizing::new([0u8; 48]);
    argon
        .hash_password_into(pin.as_bytes(), &kdf.salt, kdf_out.as_mut_slice())
        .map_err(|_| VaultError::Crypto("Argon2id evaluation failed"))?;
    let hk = Hkdf::<Sha384>::new(Some(pepper), kdf_out.as_slice());
    let mut verifier = Zeroizing::new([0u8; 48]);
    hk.expand(
        b"coyote:v1:cnsa2:mobile-distress-verifier:v1",
        verifier.as_mut_slice(),
    )
    .map_err(|_| VaultError::Crypto("HKDF expand failed"))?;
    Ok(verifier)
}

/// Creates `dir` with `0700` permissions on Unix platforms.
///
/// # Arguments
/// * `dir` - Directory path to create.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
pub fn create_private_dir(dir: &Path) -> Result<(), MobileVaultError> {
    fs::create_dir_all(dir).map_err(|e| MobileVaultError::Storage {
        reason: e.to_string(),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            MobileVaultError::Storage {
                reason: e.to_string(),
            }
        })?;
    }
    Ok(())
}

/// Writes `bytes` to a brand-new `0600` temp file and atomically renames it onto `destination`.
///
/// # Arguments
/// * `destination` - Target file path.
/// * `bytes` - Secret or state bytes to persist.
///
/// # Returns
/// * `Ok(())` once `sync_all` and atomic rename complete, or `Err(MobileVaultError)`.
pub fn write_private_file_atomic(destination: &Path, bytes: &[u8]) -> Result<(), MobileVaultError> {
    let parent = destination
        .parent()
        .ok_or_else(|| MobileVaultError::InvalidInput {
            reason: "Invalid target file path.".to_owned(),
        })?;
    create_private_dir(parent)?;
    if destination
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(MobileVaultError::InvalidInput {
            reason: "Target file path must not be a symlink.".to_owned(),
        });
    }
    let tmp: PathBuf = parent.join(format!(".tmp-{}.part", Uuid::new_v4()));
    let res = (|| -> Result<(), std::io::Error> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, destination)?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = zero_wipe_and_unlink(&tmp);
        return Err(MobileVaultError::Storage {
            reason: err.to_string(),
        });
    }
    Ok(())
}

/// Overwrites a small regular file (`<= 1 MiB`) with zeroes, flushes it, unlinks it, and verifies
/// the path is absent afterward.
///
/// # Arguments
/// * `path` - File path to wipe and remove.
///
/// # Returns
/// * `Ok(())` when verified removed or already absent, or `Err(MobileVaultError::Storage)`.
pub fn zero_wipe_and_unlink(path: &Path) -> Result<(), MobileVaultError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            if meta.len() > 0 && meta.len() <= 1024 * 1024 {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .open(path)
                    .map_err(|err| MobileVaultError::Storage {
                        reason: err.to_string(),
                    })?;
                let zeroes = vec![0u8; usize::try_from(meta.len()).unwrap_or(0)];
                if let Err(err) = file.write_all(&zeroes).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(path);
                    return Err(MobileVaultError::Storage {
                        reason: err.to_string(),
                    });
                }
            }
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(MobileVaultError::Storage {
                        reason: err.to_string(),
                    });
                }
            }
        }
        Ok(_) => match fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(MobileVaultError::Storage {
                    reason: err.to_string(),
                });
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }
    }
    if fs::symlink_metadata(path).is_ok() {
        return Err(MobileVaultError::Storage {
            reason: "Failed to verify removal of wiped file.".to_owned(),
        });
    }
    Ok(())
}
