// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! `#![forbid(unsafe_code)]` `UniFFI` data transfer records, enums, error mappings, and OS
//! callback traits shared across Coyote iOS (Swift) and Coyote Android (Kotlin).
//!
//! All crypto/authentication failures collapse into opaque [`MobileVaultError::AuthenticationFailed`]
//! so tampered ciphertexts, wrong passwords, and Emergency Distress PIN executions remain
//! indistinguishable across the FFI boundary.

#![forbid(unsafe_code)]

use coyote_vault_core::{VaultError, envelope::ItemType, ssh::SshKeyAlgorithm};
use coyote_vault_integrations::RandomAliasKind;
use zeroize::Zeroize;

/// Opaque, FFI-safe error taxonomy returned by [`crate::CoyoteMobileVault`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum MobileVaultError {
    /// Credentials, slot factors, AEAD tags, origins, or session unlock checks failed.
    #[error("Authentication failed or vault is locked.")]
    AuthenticationFailed,
    /// `10` distinct secret-bearing items were accessed within `10` seconds, cold-locking the vault.
    #[error("Rapid secret access tripped Coyote's Velocity Guard and cold-locked the vault.")]
    HarvestLocked,
    /// Item requires per-item Step-Up authentication before access, mutation, or sharing.
    #[error("Step-Up authentication is required for this item.")]
    StepUpRequired,
    /// Caller supplied malformed parameters, paths, or origin strings.
    #[error("Invalid input: {reason}")]
    InvalidInput { reason: String },
    /// Requested item, guardian pass, or resource UUID does not exist.
    #[error("Requested vault record was not found.")]
    NotFound,
    /// Remote Vault Data Folder requires a newer Coyote release supporting larger blind-pool objects.
    #[error("Update Coyote Vault to open {object_bytes}-byte sync objects.")]
    UpdateRequired { object_bytes: u32 },
    /// Filesystem, SQLite, or OS Keychain/Keystore persistence error.
    #[error("Storage error: {reason}")]
    Storage { reason: String },
    /// Outbound SimpleLogin or breach-intelligence HTTPS error.
    #[error("Integration network error: {reason}")]
    Network { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for MobileVaultError {
    /// Converts unexpected Swift/Kotlin callback exceptions across `UniFFI` trait interfaces into
    /// [`MobileVaultError::Storage`] so native `panic = "abort"` builds never abort on platform I/O throws.
    ///
    /// # Arguments
    /// * `error` - Unexpected callback error bridged by `UniFFI`.
    ///
    /// # Returns
    /// * [`MobileVaultError::Storage`] carrying the sanitized callback reason.
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Storage {
            reason: error.reason,
        }
    }
}

impl From<VaultError> for MobileVaultError {
    /// Maps a core [`VaultError`] into an opaque [`MobileVaultError`] without leaking key material.
    ///
    /// # Arguments
    /// * `error` - Core [`VaultError`] value.
    ///
    /// # Returns
    /// * Sanitized [`MobileVaultError`].
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::AuthenticationFailed => Self::AuthenticationFailed,
            VaultError::ItemNotFound(_)
            | VaultError::FileNotFound(_)
            | VaultError::FolderNotFound(_) => Self::NotFound,
            VaultError::UpdateRequired {
                required_object_bytes,
            } => Self::UpdateRequired {
                object_bytes: required_object_bytes,
            },
            VaultError::InvalidKeyfile(msg) => Self::InvalidInput { reason: msg },
            VaultError::Serialization => Self::InvalidInput {
                reason: "Malformed token, origin, or payload format.".to_owned(),
            },
            VaultError::Crypto(msg) => Self::InvalidInput {
                reason: msg.to_owned(),
            },
            VaultError::Io(err) => Self::Storage {
                reason: err.to_string(),
            },
            _ => Self::Storage {
                reason: "Vault storage or cryptographic subsystem error.".to_owned(),
            },
        }
    }
}

/// Platform callback interface implemented by Swift (iOS Keychain + Secure Enclave) and Kotlin
/// (Android Keystore StrongBox + `BiometricPrompt`) to seal Device Keys, Biometric Split-Secret
/// halves, Velocity Guard window keys, Distress PIN peppers, and recovery ceremony keys in
/// hardware-backed OS storage.
#[uniffi::export(callback_interface)]
pub trait MobileSecureStore: Send + Sync {
    /// Stores an unpadded Base64 or ASCII secret under `(service, account)`, gating reads behind
    /// live biometric presence (`kSecAccessControlBiometryCurrentSet` / `BiometricPrompt`) when
    /// `require_biometric` is `true`.
    ///
    /// # Arguments
    /// * `service` - Domain-separated Coyote service identifier.
    /// * `account` - Profile or slot account identifier.
    /// * `secret_value` - Secret payload to seal in hardware-backed OS storage.
    /// * `require_biometric` - Whether hardware biometric presence is required to read back.
    ///
    /// # Returns
    /// * `Ok(())` on verified storage, or `Err(MobileVaultError)`.
    fn store_secret(
        &self,
        service: String,
        account: String,
        secret_value: String,
        require_biometric: bool,
    ) -> Result<(), MobileVaultError>;

    /// Loads a secret previously stored under `(service, account)`, presenting `prompt` if the
    /// item requires hardware biometric authentication.
    ///
    /// # Arguments
    /// * `service` - Domain-separated Coyote service identifier.
    /// * `account` - Profile or slot account identifier.
    /// * `prompt` - Human-readable localized biometric prompt message.
    ///
    /// # Returns
    /// * `Ok(Some(String))` if found, `Ok(None)` if absent, or `Err(MobileVaultError)` on cancel/error.
    fn load_secret(
        &self,
        service: String,
        account: String,
        prompt: String,
    ) -> Result<Option<String>, MobileVaultError>;

    /// Deletes any secret stored under `(service, account)`, treating absence as `Ok(())` and
    /// returning `Err(MobileVaultError::Storage)` if any underlying entry remains.
    ///
    /// # Arguments
    /// * `service` - Domain-separated Coyote service identifier.
    /// * `account` - Profile or slot account identifier.
    ///
    /// # Returns
    /// * `Ok(())` once verified removed or already absent, or `Err(MobileVaultError)` if deletion fails.
    fn delete_secret(&self, service: String, account: String) -> Result<(), MobileVaultError>;
}

/// Platform callback interface abstracting a synced Vault Data Folder (`<channel_hex>/<id>.bin`
/// `524,288`-byte objects) over iOS security-scoped iCloud Drive URLs or Android Storage Access
/// Framework (`DocumentFile` / `ContentResolver`) trees.
#[uniffi::export(callback_interface)]
pub trait MobileBlindPoolTransport: Send + Sync {
    /// Lists all 64-character lowercase hex blind channel directory names currently present inside
    /// `<data_dir>/` (returning an empty `Vec` if none exist yet).
    ///
    /// # Arguments
    /// * `&self` - Transport instance.
    ///
    /// # Returns
    /// * `Ok(Vec<String>)` of 64-hex channel directory names, or `Err(MobileVaultError)`.
    fn list_channels(&self) -> Result<Vec<String>, MobileVaultError>;

    /// Lists all 32-character lowercase hex object IDs (`<id>.bin`) of exact size `524,288` bytes
    /// currently present inside `<data_dir>/<channel_hex>/` (returning an empty `Vec` if missing).
    ///
    /// # Arguments
    /// * `channel_hex` - 64-character lowercase hex blind channel directory name.
    ///
    /// # Returns
    /// * `Ok(Vec<String>)` of 32-hex object stems, or `Err(MobileVaultError)`.
    fn list_channel_objects(&self, channel_hex: String) -> Result<Vec<String>, MobileVaultError>;

    /// Reads the exact `524,288`-byte `.bin` ciphertext object `<channel_hex>/<object_id_hex>.bin`.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-character lowercase hex blind channel directory name.
    /// * `object_id_hex` - 32-character lowercase hex object identifier.
    ///
    /// # Returns
    /// * `Ok(Vec<u8>)` raw `512 KiB` ciphertext bytes, or `Err(MobileVaultError)`.
    fn read_channel_object(
        &self,
        channel_hex: String,
        object_id_hex: String,
    ) -> Result<Vec<u8>, MobileVaultError>;

    /// Validates that `<channel_hex>/<object_id_hex>.bin` is a regular non-symlink file of exact
    /// byte length `expected_bytes` and reads strictly its first `prefix_bytes` bytes (`64` bytes
    /// for `SYNC_LOCATOR_PREFIX_BYTES`).
    ///
    /// # Arguments
    /// * `channel_hex` - 64-character lowercase hex blind channel directory name.
    /// * `object_id_hex` - 32-character lowercase hex object identifier.
    /// * `expected_bytes` - Required exact total file size in bytes (`524,288` or a probed future power-of-two size).
    /// * `prefix_bytes` - Exact prefix length to read in bytes (`64` for outer locator probes).
    ///
    /// # Returns
    /// * `Ok(Vec<u8>)` of length `prefix_bytes`, or `Err(MobileVaultError)`.
    fn read_channel_object_prefix(
        &self,
        channel_hex: String,
        object_id_hex: String,
        expected_bytes: u32,
        prefix_bytes: u32,
    ) -> Result<Vec<u8>, MobileVaultError>;

    /// Lists all 32-character lowercase hex `.bin` object stems in `<data_dir>/<channel_hex>/`
    /// whose exact regular non-symlink byte length equals `expected_bytes` (used to probe
    /// `1..8 MiB` `FUTURE_PROBE_OBJECT_BYTES` channels for `MobileVaultError::UpdateRequired`).
    ///
    /// # Arguments
    /// * `channel_hex` - 64-character lowercase hex blind channel directory name.
    /// * `expected_bytes` - Exact power-of-two object byte size to match.
    ///
    /// # Returns
    /// * `Ok(Vec<String>)` of matching 32-hex object stems, or `Err(MobileVaultError)`.
    fn probe_future_object_ids(
        &self,
        channel_hex: String,
        expected_bytes: u32,
    ) -> Result<Vec<String>, MobileVaultError>;

    /// Atomically writes a `524,288`-byte `.bin` ciphertext object to `<channel_hex>/<object_id_hex>.bin`
    /// (creating `<channel_hex>/` if needed).
    ///
    /// # Arguments
    /// * `channel_hex` - 64-character lowercase hex blind channel directory name.
    /// * `object_id_hex` - 32-character lowercase hex object identifier.
    /// * `bytes` - Exact `524,288`-byte blind-pool ciphertext frame.
    ///
    /// # Returns
    /// * `Ok(())` once durably written, or `Err(MobileVaultError)`.
    fn write_channel_object(
        &self,
        channel_hex: String,
        object_id_hex: String,
        bytes: Vec<u8>,
    ) -> Result<(), MobileVaultError>;

    /// Deletes `<channel_hex>/<object_id_hex>.bin`, treating `NotFound` as `Ok(())`.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-character lowercase hex blind channel directory name.
    /// * `object_id_hex` - 32-character lowercase hex object identifier.
    ///
    /// # Returns
    /// * `Ok(())` once unlinked or already absent, or `Err(MobileVaultError)`.
    fn delete_channel_object(
        &self,
        channel_hex: String,
        object_id_hex: String,
    ) -> Result<(), MobileVaultError>;
}

/// FFI-safe summary of a locally registered mobile vault profile (`<state_dir>/profiles.json`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MobileProfileSummary {
    /// Stable profile UUID identifying `<state_dir>/vaults/<profile_id>.vault` and keystore keys.
    pub profile_id: String,
    /// Human-readable profile label (`1..=64` characters).
    pub display_name: String,
    /// Active 64-character lowercase hex blind sync channel ID, if known.
    pub blind_channel_id: Option<String>,
    /// Unix timestamp (seconds) recording when this profile was last opened or unlocked.
    pub last_opened_unix: i64,
    /// Whether the profile's local `.vault` cache file currently exists and is non-empty.
    pub vault_exists: bool,
    /// Whether this profile is currently locked behind the Velocity Guard flag.
    pub harvest_locked: bool,
    /// Whether this profile is the currently active profile in `profiles.json`.
    pub is_active: bool,
}

/// FFI-safe vault item category enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileItemType {
    Login,
    SecureNote,
    PaymentCard,
    Identity,
    SshKey,
    ApiCredential,
}

impl From<ItemType> for MobileItemType {
    /// Converts core [`ItemType`] to [`MobileItemType`].
    ///
    /// # Arguments
    /// * `value` - Core [`ItemType`].
    ///
    /// # Returns
    /// * Corresponding [`MobileItemType`].
    fn from(value: ItemType) -> Self {
        match value {
            ItemType::Login => Self::Login,
            ItemType::SecureNote => Self::SecureNote,
            ItemType::PaymentCard => Self::PaymentCard,
            ItemType::Identity => Self::Identity,
            ItemType::SshKey => Self::SshKey,
            ItemType::ApiCredential => Self::ApiCredential,
        }
    }
}

impl From<MobileItemType> for ItemType {
    /// Converts [`MobileItemType`] to core [`ItemType`].
    ///
    /// # Arguments
    /// * `value` - [`MobileItemType`].
    ///
    /// # Returns
    /// * Corresponding core [`ItemType`].
    fn from(value: MobileItemType) -> Self {
        match value {
            MobileItemType::Login => Self::Login,
            MobileItemType::SecureNote => Self::SecureNote,
            MobileItemType::PaymentCard => Self::PaymentCard,
            MobileItemType::Identity => Self::Identity,
            MobileItemType::SshKey => Self::SshKey,
            MobileItemType::ApiCredential => Self::ApiCredential,
        }
    }
}

/// Secret field selector for monitored single-field copy operations on mobile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileSecretField {
    PasswordOrPrimary,
    Notes,
    CardCvv,
    CardPin,
    IdentityIdNumber,
    CustomField { index: u32 },
}

/// SimpleLogin random email alias generation mode (`Word` or `Uuid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileAliasKind {
    Word,
    Uuid,
}

impl From<MobileAliasKind> for RandomAliasKind {
    /// Maps [`MobileAliasKind`] into [`RandomAliasKind`].
    ///
    /// # Arguments
    /// * `value` - Mobile alias kind selector.
    ///
    /// # Returns
    /// * Integration [`RandomAliasKind`].
    fn from(value: MobileAliasKind) -> Self {
        match value {
            MobileAliasKind::Word => Self::Word,
            MobileAliasKind::Uuid => Self::Uuid,
        }
    }
}

/// OpenSSH keypair algorithm selector exposed to iOS and Android UIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileSshKeyAlgorithm {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
}

impl From<MobileSshKeyAlgorithm> for SshKeyAlgorithm {
    /// Maps [`MobileSshKeyAlgorithm`] into core [`SshKeyAlgorithm`].
    ///
    /// # Arguments
    /// * `value` - Mobile SSH algorithm selector.
    ///
    /// # Returns
    /// * Core [`SshKeyAlgorithm`].
    fn from(value: MobileSshKeyAlgorithm) -> Self {
        match value {
            MobileSshKeyAlgorithm::Ed25519 => Self::Ed25519,
            MobileSshKeyAlgorithm::EcdsaP256 => Self::EcdsaP256,
            MobileSshKeyAlgorithm::EcdsaP384 => Self::EcdsaP384,
        }
    }
}

/// Generated OpenSSH keypair returned to mobile editors.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileSshKeypair {
    pub key_type: String,
    pub public_key: String,
    pub private_key: String,
    pub fingerprint: String,
}

/// Non-secret `O(1)` vault posture summary returned to SwiftUI and Jetpack Compose state holders.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileVaultStatus {
    pub vault_exists: bool,
    pub unlocked: bool,
    pub biometric_enrolled: bool,
    pub locked_by_harvest_guard: bool,
    pub active_item_count: u32,
    pub blind_channel_id: Option<String>,
    pub public_key_fingerprint: Option<String>,
    pub simplelogin_configured: bool,
    pub emergency_recovery_active: bool,
    pub distress_configured: bool,
    pub pending_harvest_incidents: u32,
}

/// Result returned when initializing or cutting over an encrypted vault on iOS or Android.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileVaultCreated {
    pub blind_channel_id: String,
    pub recovery_compact_code: String,
    pub recovery_grouped_code: String,
    pub recovery_qr_size: u32,
    pub recovery_qr_modules: Vec<bool>,
    pub public_key_fingerprint: String,
    pub biometric_enrolled: bool,
}

/// Step-Up authenticated `CYQ1` Recovery Kit view for viewing or rotating an existing vault's kit.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileRecoveryKitView {
    pub blind_channel_id: String,
    pub recovery_compact_code: String,
    pub recovery_grouped_code: String,
    pub recovery_qr_size: u32,
    pub recovery_qr_modules: Vec<bool>,
    pub public_key_fingerprint: String,
}

/// Non-secret WebAuthn passkey candidate matched with `0` SQLite decrypts for mobile AutoFill.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobilePasskeyCandidate {
    pub item_id: String,
    pub title: String,
    pub username: String,
    pub rp_id: String,
    pub credential_id_b64url: String,
    pub user_name: String,
    pub user_handle_b64url: String,
    pub require_step_up: bool,
}

/// Output produced by [`crate::CoyoteMobileVault::create_passkey_credential`].
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileCreatedPasskey {
    pub item_id: String,
    pub credential_id_b64url: String,
    pub user_handle_b64url: String,
    pub client_data_json_b64url: String,
    pub attestation_object_b64url: String,
    pub authenticator_data_b64url: String,
    pub public_key_cose_b64url: String,
    pub algorithm: String,
}

/// Output produced by [`crate::CoyoteMobileVault::assert_passkey_credential`].
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobilePasskeyAssertion {
    pub credential_id_b64url: String,
    pub user_handle_b64url: String,
    pub authenticator_data_b64url: String,
    pub client_data_json_b64url: String,
    pub signature_b64url: String,
}

/// Non-secret item summary projected from unlocked RAM for 60fps mobile list scrolling.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileItemSummary {
    pub item_id: String,
    pub revision: u64,
    pub title: String,
    pub username: String,
    pub subtitle: String,
    pub url: Option<String>,
    pub additional_urls: Vec<String>,
    #[zeroize(skip)]
    pub item_type: MobileItemType,
    pub favorite: bool,
    pub has_password: bool,
    pub has_totp: bool,
    pub has_passkey: bool,
    pub passkey_rp_id: Option<String>,
    pub passkey_user_name: Option<String>,
    pub require_step_up: bool,
    pub personal_folder_id: Option<String>,
    pub folder_id: Option<String>,
    pub attachment_count: u32,
    pub tags: Vec<String>,
    pub updated_at_unix: i64,
    pub trashed_at_unix: Option<i64>,
}

/// Custom field key-value record (`"text"`, `"hidden"`, `"url"`, or `"item_link"`) attached to a mobile item.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileCustomField {
    pub label: String,
    pub kind: String,
    pub value: String,
}

/// Structured payment-card fields (`MobileItemType::PaymentCard`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileCardDetails {
    pub cardholder_name: String,
    pub brand: Option<String>,
    pub card_number: String,
    pub expiry_month: Option<u8>,
    pub expiry_year: Option<u16>,
    pub cvv: Option<String>,
    pub pin: Option<String>,
    pub billing_zip: Option<String>,
}

/// Structured identity and address fields (`MobileItemType::Identity`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileIdentityDetails {
    pub full_name: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub company: Option<String>,
    pub address_line1: Option<String>,
    pub address_line2: Option<String>,
    pub city: Option<String>,
    pub state_or_region: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub id_number: Option<String>,
}

/// Structured OpenSSH keypair fields (`MobileItemType::SshKey`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileSshKeyDetails {
    pub public_key: String,
    pub private_key: String,
    pub fingerprint: Option<String>,
    pub key_type: Option<String>,
    pub ssh_agent_enabled: bool,
}

/// Structured API credential fields (`MobileItemType::ApiCredential`; secret token lives in `password`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileApiCredentialDetails {
    pub access_key_id: String,
    pub scope: Option<String>,
    pub expires_at_unix: Option<i64>,
}

/// Unified decrypted single-item detail record covering all 6 [`MobileItemType`] categories
/// (subject to `10-in-10s` Velocity Guard accounting).
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileItemDetail {
    pub item_id: String,
    pub revision: u64,
    #[zeroize(skip)]
    pub item_type: MobileItemType,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub has_totp: bool,
    pub has_passkey: bool,
    pub passkey_rp_id: Option<String>,
    pub passkey_user_name: Option<String>,
    pub require_step_up: bool,
    pub favorite: bool,
    pub personal_folder_id: Option<String>,
    pub folder_id: Option<String>,
    pub attachment_count: u32,
    pub tags: Vec<String>,
    pub custom_fields: Vec<MobileCustomField>,
    pub card: Option<MobileCardDetails>,
    pub identity: Option<MobileIdentityDetails>,
    pub ssh_key: Option<MobileSshKeyDetails>,
    pub api_credential: Option<MobileApiCredentialDetails>,
    pub updated_at_unix: i64,
    pub trashed_at_unix: Option<i64>,
}

/// Unified item creation/update input covering all 6 [`MobileItemType`] categories.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileItemInput {
    pub item_id: Option<String>,
    #[zeroize(skip)]
    pub item_type: MobileItemType,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub totp_uri: Option<String>,
    pub clear_totp: bool,
    pub favorite: bool,
    pub require_step_up: bool,
    pub personal_folder_id: Option<String>,
    pub folder_id: Option<String>,
    pub step_up_master_password: Option<String>,
    pub tags: Vec<String>,
    pub custom_fields: Vec<MobileCustomField>,
    pub card: Option<MobileCardDetails>,
    pub identity: Option<MobileIdentityDetails>,
    pub ssh_key: Option<MobileSshKeyDetails>,
    pub api_credential: Option<MobileApiCredentialDetails>,
}

/// Decrypted single-login detail record preserved for Login-focused convenience callers.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileLoginDetail {
    pub item_id: String,
    pub revision: u64,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub has_totp: bool,
    pub require_step_up: bool,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub custom_fields: Vec<MobileCustomField>,
}

/// Personal organizational folder summary projected to mobile UIs.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobilePersonalFolderView {
    pub folder_id: String,
    pub name: String,
    pub revision: u64,
    pub updated_at_unix: i64,
}

/// Post-quantum Shared Folder summary projected to mobile UIs.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileSharedFolderView {
    pub folder_id: String,
    pub name: String,
    pub key_epoch: u64,
    pub member_count: u32,
    pub is_owner: bool,
}

/// Roster entry for an owner or invited member inside a post-quantum Shared Folder.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileSharedFolderMemberView {
    pub label: String,
    pub fingerprint: String,
    pub is_owner: bool,
}

/// Non-secret metadata summary for an encrypted vault file or item attachment (`<= 12 MiB`).
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileFileSummary {
    pub file_id: String,
    pub filename: String,
    pub mime_type: String,
    pub byte_len: u32,
    pub attached_to_item_id: Option<String>,
    pub folder_id: Option<String>,
    pub updated_at_unix: i64,
    pub trashed_at_unix: Option<i64>,
}

/// Per-item finding row emitted by a Step-Up authenticated local Lookout vault audit.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileLookoutFinding {
    pub item_id: String,
    pub title: String,
    #[zeroize(skip)]
    pub item_type: MobileItemType,
    pub issues: Vec<String>,
}

/// Aggregate Lookout security audit report returned to iOS and Android Lookout tabs.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileLookoutReport {
    pub health_score: u8,
    pub weak_passwords: u32,
    pub reused_passwords: u32,
    pub missing_two_factor: u32,
    pub expiring_or_expired: u32,
    pub findings: Vec<MobileLookoutFinding>,
}

/// Forensic reference to a secret-bearing item or file accessed inside a Velocity Guard burst window.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileCompromisedItemView {
    pub id: String,
    pub is_file: bool,
    pub title: String,
    #[zeroize(skip)]
    pub item_type: Option<MobileItemType>,
    pub accessed_at_unix: i64,
    pub access_kind: String,
    pub rotated_since_incident: bool,
}

/// Encrypted Anti-Harvesting Velocity Guard incident recorded in `SlotsManifest` before cold-lock.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileHarvestIncidentView {
    pub incident_id: String,
    pub detected_at_unix: i64,
    pub window_seconds: u32,
    pub blocked_target_id: String,
    pub blocked_target_title: Option<String>,
    pub exposed_items: Vec<MobileCompromisedItemView>,
    pub acknowledged_at_unix: Option<i64>,
}

/// Non-secret origin-matched login candidate for iOS `ASCredentialProviderViewController` and
/// Android `CoyoteAutofillService` (`0` SQLite decrypts when warm).
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileAutofillCandidate {
    pub item_id: String,
    pub title: String,
    pub username: String,
    pub url: Option<String>,
    pub has_totp: bool,
    pub require_step_up: bool,
    pub favorite: bool,
    pub match_rank: String,
}

/// Origin-verified single-login credential released to iOS or Android OS AutoFill frameworks.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileAutofillCredential {
    pub item_id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub totp_code: Option<String>,
}

/// Expiry lifetime options for serverless `CYDP1-` Coyote Drop shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileCoyoteDropTtl {
    OneHour,
    TwentyFourHours,
    SevenDays,
    ThirtyDays,
}

/// Sealed `CYDP1-` Coyote Drop output returned to iOS and Android callers.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileCoyoteDropCreated {
    pub token: String,
    pub passphrase: Option<String>,
    pub expires_at_unix: i64,
}

/// Decrypted `CYDP1-` Coyote Drop payload opened on iOS or Android.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileCoyoteDropOpened {
    #[zeroize(skip)]
    pub item_type: MobileItemType,
    pub title: String,
    pub username: String,
    pub password: String,
    pub totp: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub card_details: Option<MobileCardDetails>,
    pub identity_details: Option<MobileIdentityDetails>,
    pub ssh_key_details: Option<MobileSshKeyDetails>,
    pub api_credential_details: Option<MobileApiCredentialDetails>,
    pub custom_fields: Vec<MobileCustomField>,
    pub sender_note: Option<String>,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

/// Live TOTP verification code snapshot.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileTotpCode {
    pub code: String,
    pub period: u16,
    pub seconds_remaining: u16,
    pub digits: u8,
}

/// Summary of a completed `512 KiB` blind-pool sync pass on mobile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileSyncReport {
    pub channel_id: String,
    pub pulled_objects: u32,
    pub applied_items: u32,
    pub pushed_objects: u32,
    pub chaff_written: u32,
    pub chaff_removed: u32,
}

/// Enrolled trusted contact entry submitted when configuring Trusted Contact Emergency Recovery on mobile.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileGuardianInput {
    pub label: String,
    pub contact_card_json: String,
}

/// Issued `CYGI1-...` guardian invite returned after configuring Trusted Contact Emergency Recovery.
#[derive(Clone, Debug, Zeroize, uniffi::Record)]
pub struct MobileEmergencyInvite {
    pub guardian_index: u8,
    pub label: String,
    pub fingerprint: String,
    pub invite_token: String,
}

/// Non-secret owner Emergency Recovery policy status projected on mobile.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileEmergencyStatus {
    pub active: bool,
    pub policy_epoch: u64,
    pub threshold: u8,
    pub total_guardians: u8,
    pub cooldown_hours: u16,
    pub verification_question: Option<String>,
    pub guardian_labels: Vec<String>,
}

/// Contact Pass (`GuardianPass`) summary held in a trusted contact's mobile vault.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileGuardianPassView {
    pub pass_id: String,
    pub owner_display_name: String,
    pub guardian_index: u8,
    pub threshold: u8,
    pub total_guardians: u8,
    pub cooldown_hours: u16,
    pub verification_question: Option<String>,
    pub active_claim_unlock_at_unix: Option<i64>,
    pub active_claim_sas_phrase: Option<String>,
    pub active_claim_requester_note: Option<String>,
}

/// Inspected `CYER1-...` recovery request showing the 4-Word Safety Phrase for a live voice/video call.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileEmergencyRequestInspection {
    pub requester_note: Option<String>,
    pub sas_phrase: String,
    pub recovery_fingerprint: String,
}

/// Step-2 `CYEC1-...` per-contact challenge ticket extracted locally from an authenticated `0x07`
/// Emergency Capsule without exposing `sealed_bootstrap_box`.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileEmergencyChallenge {
    pub guardian_index: u8,
    pub recipient_fingerprint: String,
    pub cooldown_hours: u16,
    pub challenge_token: String,
    pub reply_received: bool,
}

/// Recovering-owner ceremony status returned across `begin_emergency_recovery`,
/// `apply_emergency_locator`, and `collect_emergency_share` on mobile.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileEmergencyCeremonyStatus {
    pub active: bool,
    pub requester_note: Option<String>,
    pub request_token: Option<String>,
    pub sas_phrase: Option<String>,
    pub recovery_fingerprint: Option<String>,
    pub locator_applied: bool,
    pub policy_epoch: u64,
    pub threshold: u8,
    pub total_guardians: u8,
    pub cooldown_hours: u16,
    pub collected_guardian_indices: Vec<u8>,
    pub ready_to_complete: bool,
}

/// Step-Up authentication proof for sensitive mobile operations such as FIDO `CXF` passkey export.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Enum)]
pub enum MobileStepUpAuth {
    MasterPassword { password: String },
    Biometric,
}

/// Serialized FIDO Alliance `CXF` v1.0 passkey export payload produced on mobile.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileFidoCxfExport {
    pub payload: Vec<u8>,
    pub encrypted: bool,
    pub suggested_filename: String,
    pub exported_items: u32,
}

/// Summary of a completed FIDO Alliance `CXF` v1.0 passkey import on mobile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, uniffi::Record)]
pub struct MobileFidoCxfImportReport {
    pub imported_items: u32,
    pub skipped_duplicates: u32,
    pub skipped_non_passkey_items: u32,
}
