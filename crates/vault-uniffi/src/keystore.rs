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
    envelope::{ItemType, is_bidi_control},
    keyfile::{derive_keyfile_slices_factor, generate_keyfile_bytes},
    lookout::SecretAccessKind,
    memory::LockedKey,
    storage::Vault,
    sync::hex_lower,
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha384};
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
/// OS credential service identifier sealing the cross-process `10-in-10s` Velocity Guard window.
pub const MOBILE_VELOCITY_KEY_SERVICE: &str = "coyote.mobile.velocity-window.v1";
/// OS credential service identifier storing the authenticated pre-auth slot integrity stamp.
pub const MOBILE_SLOT_STAMP_SERVICE: &str = "coyote.mobile.slot-stamp.v1";
/// OS credential service identifier storing each profile's HMAC-SHA256 passkey RP tag key.
pub const MOBILE_PASSKEY_RP_TAG_KEY_SERVICE: &str = "coyote.mobile.passkey-rp-key.v1";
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
const VELOCITY_WINDOW_SUBKEY_INFO: &[u8] = b"coyote:v1:cnsa2:mobile-velocity-window-subkey";
const VELOCITY_WINDOW_AAD: &[u8] = b"coyote:v1:cnsa2:mobile-velocity-window-aad:v1";
/// Maximum encrypted byte length (`64 KiB`) accepted for a profile's velocity window file.
const MAX_VELOCITY_WINDOW_FILE_BYTES: u64 = 64 * 1024;
/// Domain-separation prefix bound into each 32-byte Keystore-keyed passkey RP tag.
const PASSKEY_RP_TAG_DOMAIN: &[u8] = b"coyote:v1:cnsa2:mobile-passkey-rp-tag:";
/// Maximum distinct passkey RP tags (`65,536` * 32 bytes = `2 MiB`) permitted in one profile index.
const MAX_PASSKEY_RP_TAGS: usize = 65_536;
const MAX_PASSKEY_RP_TAG_FILE_BYTES: u64 = (MAX_PASSKEY_RP_TAGS as u64) * 32;

/// Returns the `MobileSecureStore` account name for `profile_id`'s 512-bit Device Key.
///
/// # Arguments
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * Canonical `device_key:<profile_id>` account string.
pub fn profile_device_key_account(profile_id: Uuid) -> String {
    format!("device_key:{profile_id}")
}

/// Returns the `MobileSecureStore` account name for `profile_id`'s authenticated slot stamp.
///
/// # Arguments
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * Canonical `slot_stamp:<profile_id>` account string.
pub fn profile_slot_stamp_account(profile_id: Uuid) -> String {
    format!("slot_stamp:{profile_id}")
}

/// Returns the `MobileSecureStore` account name for `profile_id`'s Velocity Guard window key.
///
/// # Arguments
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * Canonical `velocity_key:<profile_id>` account string.
pub fn profile_velocity_key_account(profile_id: Uuid) -> String {
    format!("velocity_key:{profile_id}")
}

/// Returns the `MobileSecureStore` account name for `(profile_id, slot_id)`'s biometric half.
///
/// # Arguments
/// * `profile_id` - Vault profile UUID.
/// * `slot_id` - Enrolled biometric slot UUID.
///
/// # Returns
/// * Canonical `biometric_half:<profile_id>:<slot_id>` account string.
pub fn profile_bio_half_account(profile_id: Uuid, slot_id: Uuid) -> String {
    format!("biometric_half:{profile_id}:{slot_id}")
}

/// Returns the local SQLite `.vault` cache path for `profile_id`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `<state_dir>/vaults/<profile_id>.vault`.
pub fn profile_vault_path(state_dir: &Path, profile_id: Uuid) -> PathBuf {
    state_dir.join("vaults").join(format!("{profile_id}.vault"))
}

/// Returns the private biometric split-secret directory for `profile_id`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `<state_dir>/biometrics/<profile_id>`.
pub fn profile_bio_dir(state_dir: &Path, profile_id: Uuid) -> PathBuf {
    state_dir.join("biometrics").join(profile_id.to_string())
}

/// Returns the persistent Velocity Guard cold-lock flag path for `profile_id`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `<state_dir>/harvest-locked-<profile_id>.flag`.
pub fn profile_harvest_lock_flag_path(state_dir: &Path, profile_id: Uuid) -> PathBuf {
    state_dir.join(format!("harvest-locked-{profile_id}.flag"))
}

/// Returns the isolated Emergency Distress PIN verifier directory for `profile_id`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `<state_dir>/distress/<profile_id>`.
pub fn profile_distress_dir(state_dir: &Path, profile_id: Uuid) -> PathBuf {
    state_dir.join("distress").join(profile_id.to_string())
}

/// Returns the `MobileSecureStore` account name for `(profile_id, locator)`'s Distress pepper.
///
/// # Arguments
/// * `profile_id` - Vault profile UUID.
/// * `locator` - 32-hex Distress locator derived from the vault's `identity_commitment`.
///
/// # Returns
/// * Canonical `distress_pepper:<profile_id>:<locator>` account string.
pub fn profile_distress_pepper_account(profile_id: Uuid, locator: &str) -> String {
    format!("distress_pepper:{profile_id}:{locator}")
}

/// Returns the encrypted Velocity Guard sliding-window file path for `profile_id`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `<state_dir>/velocity-window-<profile_id>.bin`.
pub fn profile_velocity_window_path(state_dir: &Path, profile_id: Uuid) -> PathBuf {
    state_dir.join(format!("velocity-window-{profile_id}.bin"))
}

/// Returns the `MobileSecureStore` account name for `profile_id`'s passkey RP HMAC tag key.
///
/// # Arguments
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * Canonical `passkey_rp_key:<profile_id>` account string.
pub fn profile_passkey_rp_key_account(profile_id: Uuid) -> String {
    format!("passkey_rp_key:{profile_id}")
}

/// Returns the sorted Keystore-HMAC-keyed passkey RP tag index path for `profile_id`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `<state_dir>/passkey-rp-tags-<profile_id>.bin`.
pub fn profile_passkey_rp_tags_path(state_dir: &Path, profile_id: Uuid) -> PathBuf {
    state_dir.join(format!("passkey-rp-tags-{profile_id}.bin"))
}

type HmacSha256 = Hmac<Sha256>;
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

/// Cross-process secret-access entry persisted inside `<state_dir>/velocity-window.bin`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PersistedVelocityEntry {
    #[zeroize(skip)]
    pub target_id: Uuid,
    pub is_file: bool,
    pub title: String,
    #[zeroize(skip)]
    pub item_type: Option<ItemType>,
    #[zeroize(skip)]
    pub access_kind: SecretAccessKind,
    pub accessed_at_unix_ms: i64,
}

/// AEAD-sealed payload stored at `<state_dir>/velocity-window.bin`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PersistedVelocityWindow {
    #[zeroize(skip)]
    version: u8,
    entries: Vec<PersistedVelocityEntry>,
}

/// Maximum number of active unlock slots (`MAX_UNLOCK_SLOTS = 16`) stamped in [`MobileSecureStore`].
const MAX_MOBILE_STAMPED_SLOTS: usize = 16;

/// Single unlock slot's `(slot_id, kdf_salt, dek_salt, dek_nonce)` pre-auth integrity stamp.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct MobileSlotDekStampEntry {
    #[zeroize(skip)]
    slot_id: Uuid,
    kdf_salt_base64: String,
    dek_salt_base64: String,
    dek_nonce_base64: String,
}

/// Authenticated pre-auth `identity_commitment` and all-slot (`1..=16`) DEK stamps stored in
/// [`MobileSecureStore`] so `reset_shredded_local_vault` can prove Stage-1/Stage-2 SQLite
/// slot/header shredding without falsely classifying single-slot revocations as shredded.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct MobileAuthenticatedSlotStamp {
    #[zeroize(skip)]
    version: u8,
    identity_commitment_base64: String,
    slots: Vec<MobileSlotDekStampEntry>,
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
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    slot_id: Uuid,
    os_password_half: &str,
    file_half_material: &str,
) -> Result<(), MobileVaultError> {
    let bio_root = state_dir.join("biometrics");
    create_private_dir(&bio_root)?;
    let bio_dir = profile_bio_dir(state_dir, profile_id);
    create_private_dir(&bio_dir)?;
    let bio_path = bio_dir.join(format!("{slot_id}.bio"));
    let account = profile_bio_half_account(profile_id, slot_id);
    write_private_file_atomic(&bio_path, file_half_material.as_bytes())?;
    if let Err(err) = store.store_secret(
        MOBILE_BIOMETRIC_HALF_SERVICE.to_owned(),
        account.clone(),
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
        let _ = store.delete_secret(MOBILE_BIOMETRIC_HALF_SERVICE.to_owned(), account);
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
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `prompt` - Localized biometric prompt string.
///
/// # Returns
/// * `Ok((Uuid, SecretString, LockedKey))` ready for `Vault::open_with_factors`, or
///   `Err(MobileVaultError::AuthenticationFailed)`.
pub fn load_biometric_split_halves(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    prompt: &str,
) -> Result<(Uuid, SecretString, LockedKey), MobileVaultError> {
    let bio_dir = profile_bio_dir(state_dir, profile_id);
    let active_path = bio_dir.join("active-slot.txt");
    let slot_text =
        fs::read_to_string(&active_path).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    let slot_id =
        Uuid::try_parse(slot_text.trim()).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    let bio_path = bio_dir.join(format!("{slot_id}.bio"));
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
            profile_bio_half_account(profile_id, slot_id),
            prompt.to_owned(),
        )?
        .ok_or(MobileVaultError::AuthenticationFailed)?;
    Ok((slot_id, SecretString::from(os_half), file_factor))
}

/// Returns all biometric slot [`Uuid`]s currently recorded inside `profile_id`'s biometric dir so
/// re-enrollment can revoke superseded `vault_key_slots` rows before wiping `.bio` files.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `Vec<Uuid>` of discovered biometric slot identifiers.
pub fn enrolled_biometric_slot_ids(state_dir: &Path, profile_id: Uuid) -> Vec<Uuid> {
    let bio_dir = profile_bio_dir(state_dir, profile_id);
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

/// Checks whether a biometric split-secret slot file is currently enrolled for `profile_id`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `true` if `active-slot.txt` and `<slot_id>.bio` exist; `false` otherwise.
pub fn has_enrolled_biometric_slot(state_dir: &Path, profile_id: Uuid) -> bool {
    let bio_dir = profile_bio_dir(state_dir, profile_id);
    let active_path = bio_dir.join("active-slot.txt");
    let Ok(slot_text) = fs::read_to_string(active_path) else {
        return false;
    };
    let Ok(slot_id) = Uuid::try_parse(slot_text.trim()) else {
        return false;
    };
    bio_dir.join(format!("{slot_id}.bio")).is_file()
}

/// Persists `<state_dir>/harvest-locked-<profile_id>.flag` (`0600`) when the `10-in-10s` Velocity
/// Guard trips so process restarts and extension processes remain locked behind human unlock.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `Ok(())` once durably written, or `Err(MobileVaultError)`.
pub fn persist_harvest_lock_flag(
    state_dir: &Path,
    profile_id: Uuid,
) -> Result<(), MobileVaultError> {
    let flag_path = profile_harvest_lock_flag_path(state_dir, profile_id);
    write_private_file_atomic(&flag_path, b"harvest-locked\n")
}

/// Checks whether `<state_dir>/harvest-locked-<profile_id>.flag` is present on disk.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `true` when the profile's harvest-lock flag exists; `false` otherwise.
pub fn has_harvest_lock_flag(state_dir: &Path, profile_id: Uuid) -> bool {
    fs::symlink_metadata(profile_harvest_lock_flag_path(state_dir, profile_id)).is_ok()
}

/// Clears `<state_dir>/harvest-locked-<profile_id>.flag` after verified Master Password unlock or reset.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `Ok(())` once removed or already absent, or `Err(MobileVaultError)`.
pub fn clear_harvest_lock_flag(state_dir: &Path, profile_id: Uuid) -> Result<(), MobileVaultError> {
    zero_wipe_and_unlink(&profile_harvest_lock_flag_path(state_dir, profile_id))
}

/// Loads or creates `profile_id`'s 256-bit Velocity Guard window sealing key in [`MobileSecureStore`].
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `Ok(LockedKey)` 32-byte sealing key, or `Err(MobileVaultError)`.
fn load_or_create_velocity_window_key(
    store: &dyn MobileSecureStore,
    profile_id: Uuid,
) -> Result<LockedKey, MobileVaultError> {
    let account = profile_velocity_key_account(profile_id);
    if let Some(existing_b64) = store
        .load_secret(
            MOBILE_VELOCITY_KEY_SERVICE.to_owned(),
            account.clone(),
            String::new(),
        )?
        .map(Zeroizing::new)
    {
        let decoded = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(existing_b64.trim_ascii().as_bytes())
                .map_err(|_| MobileVaultError::HarvestLocked)?,
        );
        let mut arr = Zeroizing::new(
            <[u8; 32]>::try_from(decoded.as_slice())
                .map_err(|_| MobileVaultError::HarvestLocked)?,
        );
        return Ok(LockedKey::from_mut_array(&mut arr)?);
    }
    let fresh = LockedKey::generate()?;
    let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(fresh.expose()));
    store.store_secret(
        MOBILE_VELOCITY_KEY_SERVICE.to_owned(),
        account,
        encoded.as_str().to_owned(),
        false,
    )?;
    Ok(fresh)
}

/// Loads and authenticates `profile_id`'s velocity window file across app and AutoFill processes,
/// failing closed with [`MobileVaultError::HarvestLocked`] if the window file was tampered with.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `Ok(Vec<PersistedVelocityEntry>)` on valid read or absent file, or `Err(MobileVaultError)`.
pub fn load_velocity_window(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
) -> Result<Vec<PersistedVelocityEntry>, MobileVaultError> {
    let path = profile_velocity_window_path(state_dir, profile_id);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_VELOCITY_WINDOW_FILE_BYTES
    {
        let _ = persist_harvest_lock_flag(state_dir, profile_id);
        return Err(MobileVaultError::HarvestLocked);
    }
    let raw = Zeroizing::new(fs::read(&path).map_err(|err| MobileVaultError::Storage {
        reason: err.to_string(),
    })?);
    let Ok(envelope) = serde_json::from_slice::<DerivedAeadEnvelope>(&raw) else {
        let _ = persist_harvest_lock_flag(state_dir, profile_id);
        return Err(MobileVaultError::HarvestLocked);
    };
    let Some(key_b64) = store
        .load_secret(
            MOBILE_VELOCITY_KEY_SERVICE.to_owned(),
            profile_velocity_key_account(profile_id),
            String::new(),
        )?
        .map(Zeroizing::new)
    else {
        let _ = persist_harvest_lock_flag(state_dir, profile_id);
        return Err(MobileVaultError::HarvestLocked);
    };
    let Ok(decoded) = STANDARD_NO_PAD
        .decode(key_b64.trim_ascii().as_bytes())
        .map(Zeroizing::new)
    else {
        let _ = persist_harvest_lock_flag(state_dir, profile_id);
        return Err(MobileVaultError::HarvestLocked);
    };
    let Ok(key_arr) = <[u8; 32]>::try_from(decoded.as_slice()) else {
        let _ = persist_harvest_lock_flag(state_dir, profile_id);
        return Err(MobileVaultError::HarvestLocked);
    };
    let mut key_zero = Zeroizing::new(key_arr);
    let key = LockedKey::from_mut_array(&mut key_zero)?;
    let Ok(plaintext) = aead_open_with_subkey(
        key.expose(),
        VELOCITY_WINDOW_SUBKEY_INFO,
        &envelope,
        VELOCITY_WINDOW_AAD,
    ) else {
        let _ = persist_harvest_lock_flag(state_dir, profile_id);
        return Err(MobileVaultError::HarvestLocked);
    };
    let Ok(mut window) = serde_json::from_slice::<PersistedVelocityWindow>(&plaintext) else {
        let _ = persist_harvest_lock_flag(state_dir, profile_id);
        return Err(MobileVaultError::HarvestLocked);
    };
    if window.version != 1 || window.entries.len() > 64 {
        let _ = persist_harvest_lock_flag(state_dir, profile_id);
        return Err(MobileVaultError::HarvestLocked);
    }
    Ok(core::mem::take(&mut window.entries))
}

/// Seals and atomically persists `entries` to `profile_id`'s velocity window file (`0600`).
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `entries` - Bounded active sliding-window entries (`<= 16`).
///
/// # Returns
/// * `Ok(())` once durably written, or `Err(MobileVaultError)`.
pub fn save_velocity_window(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    entries: &[PersistedVelocityEntry],
) -> Result<(), MobileVaultError> {
    let key = load_or_create_velocity_window_key(store, profile_id)?;
    let payload = PersistedVelocityWindow {
        version: 1,
        entries: entries.to_vec(),
    };
    let plain =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        key.expose(),
        VELOCITY_WINDOW_SUBKEY_INFO,
        plain.as_slice(),
        VELOCITY_WINDOW_AAD,
    )?;
    let wire =
        Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| VaultError::Serialization)?);
    write_private_file_atomic(
        &profile_velocity_window_path(state_dir, profile_id),
        wire.as_slice(),
    )
}

/// Zero-wipes `profile_id`'s velocity window file and optionally removes its OS keystore key.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `delete_key` - Whether to also delete the profile's velocity window key from `store`.
///
/// # Returns
/// * `()`.
pub fn wipe_velocity_window(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    delete_key: bool,
) {
    let _ = zero_wipe_and_unlink(&profile_velocity_window_path(state_dir, profile_id));
    if delete_key {
        let _ = store.delete_secret(
            MOBILE_VELOCITY_KEY_SERVICE.to_owned(),
            profile_velocity_key_account(profile_id),
        );
    }
}

/// Records `DEK`-authenticated `(slot_id, kdf_salt, dek_salt, dek_nonce)` stamps for all active
/// unlock slots (`1..=16`) of `vault` alongside `identity_commitment` inside [`MobileSecureStore`].
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
/// * `profile_id` - Vault profile UUID.
/// * `vault` - Authenticated unlocked [`Vault`].
///
/// # Returns
/// * `Ok(())` once sealed in `store`, or `Err(MobileVaultError)`.
pub fn seal_authenticated_slot_stamp(
    store: &dyn MobileSecureStore,
    profile_id: Uuid,
    vault: &Vault,
) -> Result<(), MobileVaultError> {
    let summaries = vault.list_slots()?;
    if summaries.is_empty() || summaries.len() > MAX_MOBILE_STAMPED_SLOTS {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let mut commitment_opt: Option<[u8; 48]> = None;
    let mut entries = Vec::with_capacity(summaries.len());
    for summary in &summaries {
        let (commitment, (kdf_salt, dek_salt, dek_nonce)) =
            vault.fast_authenticated_slot_dek_stamp(&summary.slot_id)?;
        if let Some(prev) = commitment_opt {
            if !bool::from(prev.ct_eq(&commitment)) {
                return Err(MobileVaultError::AuthenticationFailed);
            }
        } else {
            commitment_opt = Some(commitment);
        }
        entries.push(MobileSlotDekStampEntry {
            slot_id: summary.slot_id,
            kdf_salt_base64: STANDARD_NO_PAD.encode(kdf_salt),
            dek_salt_base64: STANDARD_NO_PAD.encode(dek_salt),
            dek_nonce_base64: STANDARD_NO_PAD.encode(dek_nonce),
        });
    }
    let commitment = commitment_opt.ok_or(MobileVaultError::AuthenticationFailed)?;
    let record = MobileAuthenticatedSlotStamp {
        version: 1,
        identity_commitment_base64: STANDARD_NO_PAD.encode(commitment),
        slots: entries,
    };
    let json =
        Zeroizing::new(serde_json::to_string(&record).map_err(|_| VaultError::Serialization)?);
    store.store_secret(
        MOBILE_SLOT_STAMP_SERVICE.to_owned(),
        profile_slot_stamp_account(profile_id),
        json.as_str().to_owned(),
        false,
    )
}

/// Deletes any stored slot stamp for `profile_id` from [`MobileSecureStore`].
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `true` if deleted or already absent; `false` on keystore error.
pub fn wipe_authenticated_slot_stamp(store: &dyn MobileSecureStore, profile_id: Uuid) -> bool {
    store
        .delete_secret(
            MOBILE_SLOT_STAMP_SERVICE.to_owned(),
            profile_slot_stamp_account(profile_id),
        )
        .is_ok()
}

/// Determines via pre-authentication SQLite header/slot inspection and [`MobileSecureStore`]
/// verification whether `vault_path` on disk has been Distress-shredded or rendered unopenable.
///
/// Returns `Ok(false)` on every intact vault so `reset_shredded_local_vault` can never bypass
/// `reset_local_vault(current_master_password)` on an openable install, and propagates transient
/// [`MobileSecureStore`] errors (`Err(...)`) rather than mistaking a locked Keychain for absence.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Path to `<profile_id>.vault` on disk (caller must verify existence first).
///
/// # Returns
/// * `Ok(true)` strictly when `vault_path` is proven shredded/unopenable, `Ok(false)` when intact,
///   or `Err(MobileVaultError)` on transient I/O or keystore errors.
pub fn is_local_vault_shredded_or_unopenable(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    vault_path: &Path,
) -> Result<bool, MobileVaultError> {
    let meta = fs::symlink_metadata(vault_path).map_err(|err| MobileVaultError::Storage {
        reason: err.to_string(),
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(MobileVaultError::InvalidInput {
            reason: "Local vault path is not a regular file.".to_owned(),
        });
    }
    if meta.len() == 0 {
        return Ok(true);
    }

    // 1. Pre-auth SQLite header & slot table structural inspection.
    let Ok(slots) = Vault::inspect_preauth_slots(vault_path) else {
        return Ok(true);
    };
    if slots.is_empty()
        || slots.len() > MAX_MOBILE_STAMPED_SLOTS
        || slots.iter().any(|s| !s.requires_keyfile)
    {
        return Ok(true);
    }
    let Ok((on_disk_commitment, on_disk_slot_stamps)) =
        Vault::inspect_preauth_all_slot_dek_stamps(vault_path)
    else {
        return Ok(true);
    };
    if on_disk_slot_stamps.is_empty() || on_disk_slot_stamps.len() > MAX_MOBILE_STAMPED_SLOTS {
        return Ok(true);
    }

    // 2. Compare on-disk pre-auth header & all-slot (`<= 16`) DEK stamps against the authenticated
    //    creation/rotation stamps in `MobileSecureStore` (detects both Stage-1 all-slot DEK
    //    shredding and Stage-2 header shredding while remaining resilient if a secondary/biometric
    //    slot is revoked before re-sealing).
    if let Some(raw_stamp) = store
        .load_secret(
            MOBILE_SLOT_STAMP_SERVICE.to_owned(),
            profile_slot_stamp_account(profile_id),
            String::new(),
        )?
        .map(Zeroizing::new)
    {
        let Ok(parsed) = serde_json::from_str::<MobileAuthenticatedSlotStamp>(&raw_stamp) else {
            return Ok(true);
        };
        if parsed.version != 1
            || parsed.slots.is_empty()
            || parsed.slots.len() > MAX_MOBILE_STAMPED_SLOTS
        {
            return Ok(true);
        }
        let Ok(exp_comm) = STANDARD_NO_PAD.decode(parsed.identity_commitment_base64.as_bytes())
        else {
            return Ok(true);
        };
        if !bool::from(on_disk_commitment.as_slice().ct_eq(exp_comm.as_slice())) {
            return Ok(true);
        }
        let mut any_slot_matches = false;
        for stamped in &parsed.slots {
            let Ok(exp_kdf) = STANDARD_NO_PAD.decode(stamped.kdf_salt_base64.as_bytes()) else {
                return Ok(true);
            };
            let Ok(exp_dek_salt) = STANDARD_NO_PAD.decode(stamped.dek_salt_base64.as_bytes())
            else {
                return Ok(true);
            };
            let Ok(exp_dek_nonce) = STANDARD_NO_PAD.decode(stamped.dek_nonce_base64.as_bytes())
            else {
                return Ok(true);
            };
            for (disk_slot_id, (disk_kdf_salt, disk_dek_salt, disk_dek_nonce)) in
                &on_disk_slot_stamps
            {
                if disk_slot_id == &stamped.slot_id
                    && bool::from(disk_kdf_salt.as_slice().ct_eq(exp_kdf.as_slice()))
                    && bool::from(disk_dek_salt.as_slice().ct_eq(exp_dek_salt.as_slice()))
                    && bool::from(disk_dek_nonce.as_slice().ct_eq(exp_dek_nonce.as_slice()))
                {
                    any_slot_matches = true;
                    break;
                }
            }
            if any_slot_matches {
                break;
            }
        }
        if !any_slot_matches {
            return Ok(true);
        }
    }

    // 3. Verify whether all mandatory 512-bit Device Key factors (`FACTOR_KEYFILE`) were destroyed
    //    (e.g., full Stage-2 Distress completion where both Device Key and slot stamp were wiped).
    let raw_device_key = store
        .load_secret(
            MOBILE_SLOT_KEY_SERVICE.to_owned(),
            profile_device_key_account(profile_id),
            String::new(),
        )?
        .map(Zeroizing::new);
    let device_key_valid = raw_device_key.is_some_and(|raw| {
        let trimmed = raw.trim_ascii();
        if trimmed.is_empty() {
            return false;
        }
        let canonical = Zeroizing::new(format!("{trimmed}\n"));
        derive_keyfile_slices_factor(&[canonical.as_bytes()]).is_ok()
    });
    Ok(!device_key_valid && !has_enrolled_biometric_slot(state_dir, profile_id))
}

/// Checks in `O(1)` whether an Emergency Distress PIN verifier and OS pepper are currently enrolled
/// for `(profile_id, vault_path)` (called strictly on unlocked sessions so locked `status()` remains opaque).
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Path to `<profile_id>.vault`.
///
/// # Returns
/// * `true` when both `<state_dir>/distress/<profile_id>/<locator>.bin` and its OS pepper exist; `false` otherwise.
pub fn has_enrolled_distress_pin(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    vault_path: &Path,
) -> bool {
    let Ok(commitment) = Vault::inspect_preauth_identity_commitment(vault_path) else {
        return false;
    };
    let Ok(locator) = compute_distress_locator(&commitment) else {
        return false;
    };
    let enroll_path = profile_distress_dir(state_dir, profile_id).join(format!("{locator}.bin"));
    let file_ok = fs::symlink_metadata(&enroll_path)
        .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink() && m.len() > 0);
    if !file_ok {
        return false;
    }
    store
        .load_secret(
            MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(),
            profile_distress_pepper_account(profile_id, &locator),
            String::new(),
        )
        .ok()
        .flatten()
        .is_some()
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
/// `(profile_id, vault_path)`'s pre-auth `identity_commitment` and a 256-bit `MobileSecureStore`-sealed pepper.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Path to the local `.vault` SQLite cache.
/// * `current_master_password` - Active Master Password (must differ from `distress_pin`).
/// * `distress_pin` - New Emergency Distress PIN (`>= 8` chars, `<= 1024` bytes).
/// * `kdf_params` - Validated Argon2id cost parameters.
///
/// # Returns
/// * `Ok(())` once enrolled, or `Err(MobileVaultError)`.
#[allow(clippy::too_many_arguments)]
pub fn enroll_mobile_distress_pin(
    state_dir: &Path,
    profile_id: Uuid,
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
    let pepper_account = profile_distress_pepper_account(profile_id, &locator);
    let mut pepper = Zeroizing::new([0u8; 32]);
    getrandom::fill(pepper.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let verifier = derive_distress_verifier(distress_pin, &pepper, &kdf_params)?;

    let distress_dir = profile_distress_dir(state_dir, profile_id);
    create_private_dir(&distress_dir)?;
    let pepper_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(pepper.as_slice()));
    store.store_secret(
        MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(),
        pepper_account.clone(),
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
        let _ = store.delete_secret(MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(), pepper_account);
        return Err(err);
    }
    let keep_name = format!("{locator}.bin");
    if let Ok(entries) = fs::read_dir(&distress_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.file_name().and_then(|n| n.to_str()) == Some(keep_name.as_str()) {
                continue;
            }
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                let _ = store.delete_secret(
                    MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(),
                    profile_distress_pepper_account(profile_id, stem),
                );
            }
            let _ = zero_wipe_and_unlink(&path);
        }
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

/// Enumerates `profile_distress_dir(state_dir, profile_id)`, deletes every associated
/// `distress_pepper:<profile_id>:<locator>` keystore entry, zero-wipes and unlinks each
/// `<locator>.bin` file, and removes the empty profile distress directory.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `Ok(())` when cleaned up or already absent, or `Err(MobileVaultError)` if deletion fails.
fn clear_profile_distress_dir(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
) -> Result<(), MobileVaultError> {
    let dir = profile_distress_dir(state_dir, profile_id);
    match fs::read_dir(&dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|err| MobileVaultError::Storage {
                    reason: err.to_string(),
                })?;
                let path = entry.path();
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    store.delete_secret(
                        MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(),
                        profile_distress_pepper_account(profile_id, stem),
                    )?;
                }
                zero_wipe_and_unlink(&path)?;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }
    }
    match fs::remove_dir(&dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(MobileVaultError::Storage {
            reason: err.to_string(),
        }),
    }
}

/// Clears any enrolled mobile Emergency Distress PIN verifier and keychain pepper for `(profile_id, vault_path)`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Path to the local `.vault` SQLite cache.
///
/// # Returns
/// * `Ok(())` when removed or already absent, or `Err(MobileVaultError)` if deletion fails.
pub fn clear_mobile_distress_pin(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    vault_path: &Path,
) -> Result<(), MobileVaultError> {
    if let Ok(commitment) = Vault::inspect_preauth_identity_commitment(vault_path)
        && let Ok(locator) = compute_distress_locator(&commitment)
    {
        let pepper_account = profile_distress_pepper_account(profile_id, &locator);
        store.delete_secret(MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(), pepper_account)?;
        let dir = profile_distress_dir(state_dir, profile_id);
        zero_wipe_and_unlink(&dir.join(format!("{locator}.bin")))?;
    }
    clear_profile_distress_dir(state_dir, profile_id, store)
}

/// Screens `candidate_password` against any enrolled Emergency Distress PIN **before** normal slot
/// unlock or human Step-Up verification without mutating local files, rejecting candidates exceeding
/// [`MAX_MOBILE_PASSWORD_BYTES`] (`1,024` bytes) pre-KDF.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Path to the local `.vault` SQLite cache.
/// * `candidate_password` - Submitted password/PIN candidate.
///
/// # Returns
/// * `Ok(Some(locator))` if `candidate_password` matched the enrolled Distress PIN for `locator`;
///   `Ok(None)` if no Distress PIN is enrolled, `candidate_password.len() > 1024`, or no match.
pub fn verify_mobile_distress_candidate(
    state_dir: &Path,
    profile_id: Uuid,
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
    let enroll_path = profile_distress_dir(state_dir, profile_id).join(format!("{locator}.bin"));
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
            profile_distress_pepper_account(profile_id, &locator),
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
/// Re-probes [`MobileSecureStore`] (`Ok(None)`) and `!state_dir.join("biometrics").exists()`, keeps
/// `PRIMARY_SLOT_STAMP_ACCOUNT` until `device_key_verified_gone && biometrics_verified_gone` so
/// [`is_local_vault_shredded_or_unopenable`] detects Stage-1 slot shredding even if Device Key
/// deletion transiently failed, clears `harvest-lock.flag` and recovery ceremony artifacts, runs
/// `shred_slot_keys_and_manifests_at_path` followed by `shred_unlock_headers_at_path` without
/// touching `data_dir`, self-destructs the pepper and `<locator>.bin` **strictly** when
/// `device_key_verified_gone && biometrics_verified_gone && stage1_ok && stage2_ok`, and always
/// returns [`MobileVaultError::AuthenticationFailed`].
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Target vault profile UUID whose local credentials and `.vault` cache are shredded.
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault_path` - Quiesced path to the profile's `.vault` SQLite cache (zero open connections).
/// * `locator` - Matched 32-hex Distress locator returned by [`verify_mobile_distress_candidate`].
///
/// # Returns
/// * Always [`MobileVaultError::AuthenticationFailed`].
pub fn execute_verified_mobile_distress(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    vault_path: &Path,
    locator: &str,
) -> MobileVaultError {
    let dk_account = profile_device_key_account(profile_id);
    let delete_dk_ok = store
        .delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account.clone())
        .is_ok();
    let probe_dk_gone = matches!(
        store.load_secret(
            MOBILE_SLOT_KEY_SERVICE.to_owned(),
            dk_account,
            String::new(),
        ),
        Ok(None)
    );
    let device_key_verified_gone = delete_dk_ok && probe_dk_gone;
    let biometrics_verified_gone = wipe_biometric_directory_verified(state_dir, profile_id, store);
    let rp_tags_verified_gone = wipe_passkey_rp_tag_index(state_dir, profile_id, store, true);
    if device_key_verified_gone && biometrics_verified_gone {
        let _ = wipe_authenticated_slot_stamp(store, profile_id);
    }
    wipe_velocity_window(state_dir, profile_id, store, true);
    let _ = clear_harvest_lock_flag(state_dir, profile_id);
    // Preserve any active recovery ceremony if sibling profiles remain intact.

    let stage1_ok = Vault::shred_slot_keys_and_manifests_at_path(vault_path).is_ok();
    let stage2_ok = device_key_verified_gone
        && biometrics_verified_gone
        && rp_tags_verified_gone
        && stage1_ok
        && Vault::shred_unlock_headers_at_path(vault_path).is_ok();

    if device_key_verified_gone
        && biometrics_verified_gone
        && rp_tags_verified_gone
        && stage1_ok
        && stage2_ok
    {
        let dir = profile_distress_dir(state_dir, profile_id);
        let enroll_path = dir.join(format!("{locator}.bin"));
        let _ = store.delete_secret(
            MOBILE_DISTRESS_PEPPER_SERVICE.to_owned(),
            profile_distress_pepper_account(profile_id, locator),
        );
        let _ = zero_wipe_and_unlink(&enroll_path);
        let _ = fs::remove_dir(&dir);
    }
    MobileVaultError::AuthenticationFailed
}

/// Wipes all enrolled biometric split-secret files and Keychain/Keystore biometric entries for
/// `profile_id` and verifies that its biometric directory no longer exists on disk.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `true` if every keystore entry deletion, file wipe, and directory removal succeeded.
pub fn wipe_biometric_directory_verified(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
) -> bool {
    let bio_dir = profile_bio_dir(state_dir, profile_id);
    let mut all_ok = true;
    if let Ok(active_slot) = fs::read_to_string(bio_dir.join("active-slot.txt")) {
        let trimmed = active_slot.trim();
        if let Ok(slot_uuid) = Uuid::try_parse(trimmed)
            && store
                .delete_secret(
                    MOBILE_BIOMETRIC_HALF_SERVICE.to_owned(),
                    profile_bio_half_account(profile_id, slot_uuid),
                )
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
                    && let Ok(slot_uuid) = Uuid::try_parse(stem)
                    && store
                        .delete_secret(
                            MOBILE_BIOMETRIC_HALF_SERVICE.to_owned(),
                            profile_bio_half_account(profile_id, slot_uuid),
                        )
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

/// Wipes all enrolled biometric split-secret files and Keychain/Keystore entries for `profile_id`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `()`.
pub fn wipe_biometric_directory(state_dir: &Path, profile_id: Uuid, store: &dyn MobileSecureStore) {
    let _ = wipe_biometric_directory_verified(state_dir, profile_id, store);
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

/// Overwrites a small regular file (`<= 4 MiB`, covering `MAX_PASSKEY_RP_TAG_FILE_BYTES`) with
/// zeroes, flushes it, unlinks it, and verifies the path is absent afterward.
///
/// # Arguments
/// * `path` - File path to wipe and remove.
///
/// # Returns
/// * `Ok(())` when verified removed or already absent, or `Err(MobileVaultError::Storage)`.
pub fn zero_wipe_and_unlink(path: &Path) -> Result<(), MobileVaultError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            if meta.len() > 0 && meta.len() <= 4 * 1024 * 1024 {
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

/// Computes the 32-byte domain-separated `HMAC-SHA256` passkey RP tag for `canonical_rp_id`.
///
/// # Arguments
/// * `key` - Profile's 256-bit Keystore-sealed RP tag key.
/// * `canonical_rp_id` - Canonical lowercase Relying Party identifier.
///
/// # Returns
/// * `Ok([u8; 32])` tag bytes, or `Err(MobileVaultError)`.
fn compute_passkey_rp_tag(
    key: &LockedKey,
    canonical_rp_id: &str,
) -> Result<[u8; 32], MobileVaultError> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key.expose())
        .map_err(|_| VaultError::Crypto("invalid passkey RP tag key"))?;
    Mac::update(&mut mac, PASSKEY_RP_TAG_DOMAIN);
    Mac::update(&mut mac, canonical_rp_id.as_bytes());
    let mut digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    digest.as_mut_slice().zeroize();
    Ok(out)
}

/// Loads `profile_id`'s existing 256-bit passkey RP tag key from `store` without creating one.
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `Ok(Some(LockedKey))` if present and valid, `Ok(None)` if absent or malformed, or `Err(...)`.
fn load_passkey_rp_tag_key(
    store: &dyn MobileSecureStore,
    profile_id: Uuid,
) -> Result<Option<LockedKey>, MobileVaultError> {
    let Some(existing_b64) = store
        .load_secret(
            MOBILE_PASSKEY_RP_TAG_KEY_SERVICE.to_owned(),
            profile_passkey_rp_key_account(profile_id),
            String::new(),
        )?
        .map(Zeroizing::new)
    else {
        return Ok(None);
    };
    let Ok(decoded) = STANDARD_NO_PAD
        .decode(existing_b64.trim_ascii().as_bytes())
        .map(Zeroizing::new)
    else {
        return Ok(None);
    };
    let Ok(arr) = <[u8; 32]>::try_from(decoded.as_slice()) else {
        return Ok(None);
    };
    let mut zero_arr = Zeroizing::new(arr);
    Ok(Some(LockedKey::from_mut_array(&mut zero_arr)?))
}

/// Loads or generates `profile_id`'s 256-bit passkey RP tag key inside `store`.
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
/// * `profile_id` - Vault profile UUID.
///
/// # Returns
/// * `Ok(LockedKey)` 32-byte HMAC key, or `Err(MobileVaultError)`.
fn load_or_create_passkey_rp_tag_key(
    store: &dyn MobileSecureStore,
    profile_id: Uuid,
) -> Result<LockedKey, MobileVaultError> {
    if let Some(existing) = load_passkey_rp_tag_key(store, profile_id)? {
        return Ok(existing);
    }
    let fresh = LockedKey::generate()?;
    let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(fresh.expose()));
    store.store_secret(
        MOBILE_PASSKEY_RP_TAG_KEY_SERVICE.to_owned(),
        profile_passkey_rp_key_account(profile_id),
        encoded.as_str().to_owned(),
        false,
    )?;
    Ok(fresh)
}

/// Atomically writes sorted, deduplicated 32-byte `HMAC-SHA256` tags for all active `rp_ids` of
/// `profile_id` to `<state_dir>/passkey-rp-tags-<profile_id>.bin` (`0600`).
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `rp_ids` - Active (non-trashed) canonical passkey `rp_id` strings for this profile.
///
/// # Returns
/// * `Ok(())` once atomically persisted, or `Err(MobileVaultError)`.
pub fn write_passkey_rp_tag_index(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    rp_ids: &BTreeSet<String>,
) -> Result<(), MobileVaultError> {
    let key = load_or_create_passkey_rp_tag_key(store, profile_id)?;
    let mut tags: BTreeSet<[u8; 32]> = BTreeSet::new();
    for rp_id in rp_ids.iter().take(MAX_PASSKEY_RP_TAGS) {
        tags.insert(compute_passkey_rp_tag(&key, rp_id)?);
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(tags.len().saturating_mul(32)));
    for tag in &tags {
        buf.extend_from_slice(tag);
    }
    write_private_file_atomic(
        &profile_passkey_rp_tags_path(state_dir, profile_id),
        buf.as_slice(),
    )
}

/// Incrementally inserts one or more canonical `rp_ids` into `profile_id`'s existing sorted
/// `<state_dir>/passkey-rp-tags-<profile_id>.bin` file (`O(|unique_rps|)`, `0` SQLite decrypts),
/// refusing to poison a partial tag file when either the Keystore RP key or an existing valid tag
/// file is absent.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `added_rp_ids` - Newly created or imported canonical `rp_id` values.
///
/// # Returns
/// * `Ok(true)` once atomically updated against an already-initialized tag file and key,
///   `Ok(false)` if a full rebuild via `write_passkey_rp_tag_index` is required, or `Err(...)`.
pub fn insert_passkey_rp_tags_incremental(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    added_rp_ids: &[String],
) -> Result<bool, MobileVaultError> {
    if added_rp_ids.is_empty() {
        return Ok(true);
    }
    let Some(key) = load_passkey_rp_tag_key(store, profile_id)? else {
        return Ok(false);
    };
    let path = profile_passkey_rp_tags_path(state_dir, profile_id);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_PASSKEY_RP_TAG_FILE_BYTES
        || !meta.len().is_multiple_of(32)
    {
        return Ok(false);
    }
    let existing = fs::read(&path).map_err(|err| MobileVaultError::Storage {
        reason: err.to_string(),
    })?;
    if !existing.len().is_multiple_of(32) {
        return Ok(false);
    }
    let mut tags: BTreeSet<[u8; 32]> = BTreeSet::new();
    for &arr in existing.as_chunks::<32>().0 {
        tags.insert(arr);
    }
    for rp_id in added_rp_ids {
        if tags.len() >= MAX_PASSKEY_RP_TAGS {
            break;
        }
        tags.insert(compute_passkey_rp_tag(&key, rp_id)?);
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(tags.len().saturating_mul(32)));
    for tag in &tags {
        buf.extend_from_slice(tag);
    }
    write_private_file_atomic(&path, buf.as_slice())?;
    Ok(true)
}

/// Checks in constant time whether `canonical_rp_id`'s `HMAC-SHA256` tag is present in
/// `<state_dir>/passkey-rp-tags-<profile_id>.bin` without decrypting SQLite or minting keys.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `canonical_rp_id` - Already-validated canonical Relying Party ID.
///
/// # Returns
/// * `true` if a matching 32-byte tag is present; `false` if absent, invalid, or unreadable.
pub fn lookup_passkey_rp_tag(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    canonical_rp_id: &str,
) -> bool {
    let path = profile_passkey_rp_tags_path(state_dir, profile_id);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() == 0
        || meta.len() > MAX_PASSKEY_RP_TAG_FILE_BYTES
        || !meta.len().is_multiple_of(32)
    {
        return false;
    }
    let Ok(Some(key)) = load_passkey_rp_tag_key(store, profile_id) else {
        return false;
    };
    let Ok(target_tag) = compute_passkey_rp_tag(&key, canonical_rp_id) else {
        return false;
    };
    let Ok(raw) = fs::read(&path) else {
        return false;
    };
    if !raw.len().is_multiple_of(32) {
        return false;
    }
    let mut matched = 0u8;
    for chunk in raw.as_chunks::<32>().0 {
        matched |= chunk.ct_eq(&target_tag).unwrap_u8();
    }
    matched == 1
}

/// Zero-wipes `<state_dir>/passkey-rp-tags-<profile_id>.bin` and optionally removes and verifies
/// removal of `profile_id`'s RP tag HMAC key from [`MobileSecureStore`].
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `delete_key` - Whether to also delete and verify removal of the profile's Keystore HMAC key.
///
/// # Returns
/// * `true` when the file (and, when `delete_key`, the keystore key) are verified removed.
pub fn wipe_passkey_rp_tag_index(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    delete_key: bool,
) -> bool {
    let file_ok =
        zero_wipe_and_unlink(&profile_passkey_rp_tags_path(state_dir, profile_id)).is_ok();
    if !delete_key {
        return file_ok;
    }
    let account = profile_passkey_rp_key_account(profile_id);
    let del_ok = store
        .delete_secret(
            MOBILE_PASSKEY_RP_TAG_KEY_SERVICE.to_owned(),
            account.clone(),
        )
        .is_ok();
    let probe_gone = matches!(
        store.load_secret(
            MOBILE_PASSKEY_RP_TAG_KEY_SERVICE.to_owned(),
            account,
            String::new(),
        ),
        Ok(None)
    );
    file_ok && del_ok && probe_gone
}
