// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Encrypted record schemas, ISO/IEC 7816-4 length-hiding padding, and `vault_items`
//! `XChaCha20-Poly1305` framing.
//!
//! Every row in SQLite's `vault_items` table—whether a real credential ([`RecordKind::Real`]),
//! encrypted file descriptor ([`RecordKind::File`]), personal or shared folder header, CRDT
//! tombstone ([`RecordKind::Tombstone`]), synced integration configuration
//! ([`RecordKind::IntegrationSettings`]), or multi-tier decoy chaff row ([`RecordKind::Chaff`])—is
//! serialized as a [`VaultRecord`] and padded to a `512`-byte multiple (`0x80` followed by `0x00`
//! bytes) prior to in-place `XChaCha20-Poly1305` encryption under the session's pinned
//! `coyote.v2.record-xchacha20` [`LockedKey`].
//!
//! Each row uses a fresh 24-byte CSPRNG `XNonce` and anti-swap row- and class-bound Associated Data
//! (`b"coyote.record.v2\0" || [cipher_suite, record_kind] || b"\0" || row_id`) so an attacker with
//! local SQLite write access cannot swap item rows or transplant [`INTEGRATION_SETTINGS_ROW_KEY`]
//! ciphertext into ordinary credential rows. No plaintext titles, usernames, URLs, timestamps, or
//! record kinds ever appear in SQLite columns, and [`decrypt_record_with_scratch`] enables
//! zero-heap-churn bulk viewport scans with deterministic memory scrubbing.

use std::borrow::Cow;

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{
        CIPHER_SUITE_XCHACHA20_POLY1305, POLY1305_TAG_BYTES, XCHACHA_NONCE_BYTES, XChaChaEnvelope,
        xchacha_open_in_place, xchacha_open_into_scratch, xchacha_seal_in_place,
    },
    emergency::{EmergencyPolicyRecord, GuardianPassMeta},
    files::FileMeta,
    memory::LockedKey,
    sharing::SharedFolderMeta,
    sync::{FieldClocks, HlcTimestamp},
};

/// Block quantization unit (`512` bytes) applied via ISO/IEC 7816-4 padding before encryption.
pub const PAD_BLOCK_SIZE: usize = 512;
/// Hard ceiling (`4 MiB`) on serialized record JSON prior to block padding.
pub const MAX_RECORD_PLAINTEXT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum valid `XChaCha20-Poly1305` ciphertext length accepted when unwrapping a `vault_items` row.
pub const MAX_RECORD_CIPHERTEXT_BYTES: usize =
    MAX_RECORD_PLAINTEXT_BYTES + PAD_BLOCK_SIZE + POLY1305_TAG_BYTES;
/// Hard ceiling (`96 MiB`) on serialized `SlotsManifest` JSON prior to block padding, strictly
/// bounding the worst-case composite sum of all packed subfields (`CYBC1` `<= 8 MiB` raw,
/// `chaff_entries_base64` `<= 8 MiB` raw, `pending_file_manifests` `<= 10 MiB` raw,
/// `file_cas_blobs` `<= 4 MiB` raw, `harvest_incidents`, `trashed_record_ids_base64`,
/// `personal_folder_members_base64` / `shared_folder_members_base64`, `dirty_record_ids`,
/// `dirty_shared_records`, and sync op/ignore/chaff sets `< 90 MiB` Base64 total).
pub const MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES: usize = 96 * 1024 * 1024;
/// Maximum valid AEAD ciphertext length accepted when unwrapping `vault_header.wrapped_slots_manifest`.
pub const MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES: usize =
    MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES + PAD_BLOCK_SIZE + POLY1305_TAG_BYTES;

/// Discriminator stored strictly inside the encrypted [`VaultRecord`] JSON payload.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    #[default]
    Real,
    Chaff,
    Tombstone,
    SharedFolder,
    File,
    PersonalFolder,
    IntegrationSettings,
    EmergencyPolicy,
    GuardianPass,
}

/// Fixed singleton record UUID reserved exclusively for [`RecordKind::IntegrationSettings`] in
/// sync deltas/checkpoints; stored in SQLite `vault_items.id` under [`INTEGRATION_SETTINGS_ROW_KEY`].
pub const INTEGRATION_SETTINGS_RECORD_ID: Uuid = Uuid::from_bytes([
    0x63, 0x6f, 0x79, 0x6f, 0x74, 0x65, 0x49, 0x6e, 0x87, 0x65, 0x73, 0x79, 0x73, 0x74, 0x65, 0x6d,
]);

/// Canonical SQLite primary-key string and AAD row identifier for [`RecordKind::IntegrationSettings`].
pub const INTEGRATION_SETTINGS_ROW_KEY: &str = "system:integrations:v1";

/// Fixed singleton record UUID reserved exclusively for [`RecordKind::EmergencyPolicy`] in
/// sync deltas/checkpoints; stored in SQLite `vault_items.id` under [`EMERGENCY_POLICY_ROW_KEY`].
pub const EMERGENCY_POLICY_RECORD_ID: Uuid = Uuid::from_bytes([
    0x63, 0x6f, 0x79, 0x6f, 0x74, 0x65, 0x45, 0x6d, 0x87, 0x70, 0x6f, 0x6c, 0x69, 0x63, 0x79, 0x31,
]);

/// Canonical SQLite primary-key string and AAD row identifier for [`RecordKind::EmergencyPolicy`].
pub const EMERGENCY_POLICY_ROW_KEY: &str = "system:emergency-policy:v1";

/// Returns `true` when `id` is a reserved singleton system record UUID
/// ([`INTEGRATION_SETTINGS_RECORD_ID`] or [`EMERGENCY_POLICY_RECORD_ID`]).
///
/// # Arguments
/// * `id` - Candidate logical record [`Uuid`].
///
/// # Returns
/// Returns `true` if `id` is reserved for a singleton system row, or `false` otherwise.
#[inline]
pub fn is_reserved_system_record_id(id: &Uuid) -> bool {
    *id == INTEGRATION_SETTINGS_RECORD_ID || *id == EMERGENCY_POLICY_RECORD_ID
}

/// Integration provider operating mode stored in [`IntegrationSettingsRecord`] and advertised via
/// declarative daemon capabilities.
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Zeroize,
)]
pub enum ProviderMode {
    #[default]
    Disabled,
    PublicDefault,
    LocalRawDump,
    Byok,
    ManagedRelay,
}

/// Serde default helper returning the conservative HIBP account-breach rate limit (`10` RPM).
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns `10` requests per minute.
fn default_hibp_rpm_limit() -> u16 {
    10
}

/// Serde default helper returning [`ProviderMode::PublicDefault`] for HIBP account mode.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns [`ProviderMode::PublicDefault`].
fn default_hibp_account_mode() -> ProviderMode {
    ProviderMode::PublicDefault
}

/// `DEK`-encrypted synced integration credentials stored inside the singleton
/// [`INTEGRATION_SETTINGS_RECORD_ID`] row under row-kind-bound `XChaCha20-Poly1305` AAD
/// (`coyote.record.v2\0`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct IntegrationSettingsRecord {
    #[zeroize(skip)]
    #[serde(default)]
    pub simplelogin_mode: ProviderMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simplelogin_api_key: Option<Zeroizing<String>>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simplelogin_base_url: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub simplelogin_default_mailbox_ids: Vec<u64>,
    #[zeroize(skip)]
    #[serde(default)]
    pub simplelogin_share_hostname: bool,

    #[zeroize(skip)]
    #[serde(default = "default_hibp_account_mode")]
    pub hibp_account_mode: ProviderMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hibp_api_key: Option<Zeroizing<String>>,
    #[zeroize(skip)]
    #[serde(default = "default_hibp_rpm_limit")]
    pub hibp_rpm_limit: u16,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_relay_token: Option<Zeroizing<String>>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_relay_base_url: Option<String>,
}

impl Default for IntegrationSettingsRecord {
    /// Constructs default integration settings with SimpleLogin disabled, public HIBP `k`-anonymity
    /// mode enabled (`10` RPM), and no API keys or relay tokens configured.
    ///
    /// # Arguments
    ///
    /// * None.
    ///
    /// # Returns
    ///
    /// Returns a clean default [`IntegrationSettingsRecord`].
    fn default() -> Self {
        Self {
            simplelogin_mode: ProviderMode::Disabled,
            simplelogin_api_key: None,
            simplelogin_base_url: None,
            simplelogin_default_mailbox_ids: Vec::new(),
            simplelogin_share_hostname: false,
            hibp_account_mode: ProviderMode::PublicDefault,
            hibp_api_key: None,
            hibp_rpm_limit: default_hibp_rpm_limit(),
            managed_relay_token: None,
            managed_relay_base_url: None,
        }
    }
}

impl std::fmt::Debug for IntegrationSettingsRecord {
    /// Formats [`IntegrationSettingsRecord`] with `simplelogin_api_key`, `hibp_api_key`, and
    /// `managed_relay_token` redacted as `Some("[REDACTED]")` when present.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`IntegrationSettingsRecord`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IntegrationSettingsRecord")
            .field("simplelogin_mode", &self.simplelogin_mode)
            .field(
                "simplelogin_api_key",
                &self.simplelogin_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("simplelogin_base_url", &self.simplelogin_base_url)
            .field(
                "simplelogin_default_mailbox_ids",
                &self.simplelogin_default_mailbox_ids,
            )
            .field(
                "simplelogin_share_hostname",
                &self.simplelogin_share_hostname,
            )
            .field("hibp_account_mode", &self.hibp_account_mode)
            .field(
                "hibp_api_key",
                &self.hibp_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("hibp_rpm_limit", &self.hibp_rpm_limit)
            .field(
                "managed_relay_token",
                &self.managed_relay_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("managed_relay_base_url", &self.managed_relay_base_url)
            .finish()
    }
}

impl IntegrationSettingsRecord {
    /// Validates `hibp_rpm_limit` (`1..=6000`), mailbox ID list length (`<= 64`), non-empty bounded
    /// secret tokens (`<= 4096` chars, free of control/BiDi characters), and non-empty base URLs
    /// (`<= 2048` chars).
    ///
    /// # Arguments
    ///
    /// * `&self` - [`IntegrationSettingsRecord`] to validate prior to encryption or sync apply.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` when all bounds hold, or [`VaultError::Crypto`] otherwise.
    pub fn validate(&self) -> Result<(), VaultError> {
        let valid_secret = |opt: Option<&Zeroizing<String>>| -> bool {
            opt.is_none_or(|secret| valid_text(secret.as_str(), 4096, false, false))
        };
        if !(1..=6000).contains(&self.hibp_rpm_limit)
            || self.simplelogin_default_mailbox_ids.len() > 64
            || !valid_secret(self.simplelogin_api_key.as_ref())
            || !valid_secret(self.hibp_api_key.as_ref())
            || !valid_secret(self.managed_relay_token.as_ref())
            || !valid_optional_text(self.simplelogin_base_url.as_ref(), 2048, false)
            || !valid_optional_text(self.managed_relay_base_url.as_ref(), 2048, false)
            || self
                .simplelogin_base_url
                .as_ref()
                .is_some_and(String::is_empty)
            || self
                .managed_relay_base_url
                .as_ref()
                .is_some_and(String::is_empty)
        {
            return Err(VaultError::Crypto("invalid integration settings payload"));
        }
        Ok(())
    }
}

/// Serde default helper returning initial record revision `1`.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns `1u64`.
fn default_revision() -> u64 {
    1
}

/// User-facing vault item category stored inside [`VaultRecord::item_type`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Zeroize,
)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    /// Website, application, or service login credential.
    #[default]
    Login,
    /// Free-form encrypted Markdown/plain-text secure note.
    SecureNote,
    /// Credit, debit, or virtual payment card.
    PaymentCard,
    /// Personal identity and address profile.
    Identity,
    /// OpenSSH keypair (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`).
    SshKey,
    /// Programmatic API token or cloud access key with optional scope and expiry.
    ApiCredential,
}

impl ItemType {
    /// Reports whether this [`ItemType`] is the default [`ItemType::Login`] variant (used by serde
    /// `skip_serializing_if` to keep standard login records compact).
    ///
    /// # Arguments
    ///
    /// * `&self` - [`ItemType`] variant to test.
    ///
    /// # Returns
    ///
    /// Returns `true` for [`ItemType::Login`], and `false` for all other item categories.
    pub fn is_login(&self) -> bool {
        matches!(self, Self::Login)
    }
}

/// Zeroizing payment-card attributes stored in [`ItemDetails::PaymentCard`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CardDetails {
    pub cardholder_name: String,
    pub brand: Option<String>,
    pub card_number: String,
    pub expiry_month: Option<u8>,
    pub expiry_year: Option<u16>,
    pub cvv: Option<String>,
    pub pin: Option<String>,
    pub billing_zip: Option<String>,
}

impl std::fmt::Debug for CardDetails {
    /// Formats [`CardDetails`] with all PAN, CVV, PIN, expiry, cardholder, and ZIP fields redacted
    /// as `"[REDACTED]"`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`CardDetails`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CardDetails")
            .field("cardholder_name", &"[REDACTED]")
            .field("brand", &"[REDACTED]")
            .field("card_number", &"[REDACTED]")
            .field("expiry_month", &"[REDACTED]")
            .field("expiry_year", &"[REDACTED]")
            .field("cvv", &self.cvv.as_ref().map(|_| "[REDACTED]"))
            .field("pin", &self.pin.as_ref().map(|_| "[REDACTED]"))
            .field("billing_zip", &"[REDACTED]")
            .finish()
    }
}

/// Zeroizing personal identity, contact, address, and government ID fields stored in
/// [`ItemDetails::Identity`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct IdentityDetails {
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

impl std::fmt::Debug for IdentityDetails {
    /// Formats [`IdentityDetails`] with every PII field redacted as `"[REDACTED]"`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`IdentityDetails`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityDetails")
            .field("full_name", &"[REDACTED]")
            .field("email", &self.email.as_ref().map(|_| "[REDACTED]"))
            .field("phone", &self.phone.as_ref().map(|_| "[REDACTED]"))
            .field("company", &self.company.as_ref().map(|_| "[REDACTED]"))
            .field(
                "address_line1",
                &self.address_line1.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "address_line2",
                &self.address_line2.as_ref().map(|_| "[REDACTED]"),
            )
            .field("city", &self.city.as_ref().map(|_| "[REDACTED]"))
            .field(
                "state_or_region",
                &self.state_or_region.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "postal_code",
                &self.postal_code.as_ref().map(|_| "[REDACTED]"),
            )
            .field("country", &self.country.as_ref().map(|_| "[REDACTED]"))
            .field("id_number", &self.id_number.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Zeroizing OpenSSH public/private keypair and `SHA256` fingerprint fields stored in
/// [`ItemDetails::SshKey`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SshKeyDetails {
    pub public_key: String,
    pub private_key: String,
    pub fingerprint: Option<String>,
    pub key_type: Option<String>,
    #[serde(default)]
    pub ssh_agent_enabled: bool,
}

impl std::fmt::Debug for SshKeyDetails {
    /// Formats [`SshKeyDetails`] redacting `private_key` as `"[REDACTED]"` while preserving
    /// non-secret public key, fingerprint, key-type, and agent-enabled diagnostics.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`SshKeyDetails`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SshKeyDetails")
            .field("public_key", &self.public_key)
            .field("private_key", &"[REDACTED]")
            .field("fingerprint", &self.fingerprint)
            .field("key_type", &self.key_type)
            .field("ssh_agent_enabled", &self.ssh_agent_enabled)
            .finish()
    }
}

/// Zeroizing programmatic API credential fields stored in [`ItemDetails::ApiCredential`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialDetails {
    pub access_key_id: String,
    pub scope: Option<String>,
    pub expires_at_unix: Option<i64>,
}

impl std::fmt::Debug for ApiCredentialDetails {
    /// Formats [`ApiCredentialDetails`] redacting `access_key_id` and `scope` as `"[REDACTED]"`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`ApiCredentialDetails`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApiCredentialDetails")
            .field("access_key_id", &"[REDACTED]")
            .field("scope", &self.scope.as_ref().map(|_| "[REDACTED]"))
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// Type-specific structured detail payload paired with rich [`ItemType`] variants inside
/// [`VaultRecord::details`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ItemDetails {
    PaymentCard(CardDetails),
    Identity(IdentityDetails),
    SshKey(SshKeyDetails),
    ApiCredential(ApiCredentialDetails),
}

/// Presentation and validation class for user-defined [`CustomField`] entries on a vault item.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldKind {
    /// Visible single-line text attribute.
    #[default]
    Text,
    /// Concealed secret attribute gated by Velocity Guard on reveal/copy.
    Hidden,
    /// Secondary launchable website or endpoint URL.
    Url,
    /// Canonical lowercase UUID link referencing a related item in the same vault.
    ItemLink,
}

/// User-defined labeled custom attribute (`Text`, `Hidden`, `Url`, or `ItemLink`) attached to a
/// [`VaultRecord`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CustomField {
    pub label: String,
    pub kind: CustomFieldKind,
    pub value: String,
}

impl std::fmt::Debug for CustomField {
    /// Formats [`CustomField`] redacting both `label` and `value` as `"[REDACTED]"`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`CustomField`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CustomField")
            .field("label", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Zeroizing historical password entry retained when rotating an item's primary secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub replaced_at_unix: i64,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub replaced_hlc: HlcTimestamp,
}

impl std::fmt::Debug for PasswordHistoryEntry {
    /// Formats [`PasswordHistoryEntry`] redacting `password` as `"[REDACTED]"` while displaying
    /// rotation timestamps.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`PasswordHistoryEntry`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasswordHistoryEntry")
            .field("password", &"[REDACTED]")
            .field("replaced_at_unix", &self.replaced_at_unix)
            .field("replaced_hlc", &self.replaced_hlc)
            .finish()
    }
}

/// Maximum number of user-defined [`CustomField`] entries permitted per [`VaultRecord`] (`32`).
pub const MAX_CUSTOM_FIELDS: usize = 32;
/// Maximum number of historical [`PasswordHistoryEntry`] entries retained per item (`20`).
pub const MAX_PASSWORD_HISTORY: usize = 20;

/// Unified encrypted JSON payload stored inside every `vault_items` row across real items, files,
/// personal/shared folders, tombstones, integration settings, and decoy chaff rows.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct VaultRecord {
    pub kind: RecordKind,
    #[serde(default = "default_revision")]
    pub revision: u64,
    pub title: String,
    pub username: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "ItemType::is_login")]
    pub item_type: ItemType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<ItemDetails>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_fields: Vec<CustomField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub password_history: Vec<PasswordHistoryEntry>,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub history_cleared_hlc: HlcTimestamp,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub personal_folder_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at_unix: Option<i64>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_step_up: bool,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub hlc: HlcTimestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clocks: Option<FieldClocks>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_folder: Option<SharedFolderMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_settings: Option<IntegrationSettingsRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_policy: Option<EmergencyPolicyRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_pass: Option<GuardianPassMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<crate::passkey::PasskeyCredential>,
}

impl ZeroizeOnDrop for VaultRecord {}

impl Drop for VaultRecord {
    /// Unconditionally zeroizes all secret and metadata fields of [`VaultRecord`] (passwords, TOTP
    /// seeds, notes, card PAN/CVV/PINs, SSH private keys, custom fields, password history, and
    /// integration API tokens) whenever a record leaves scope via move, filter discard, or error unwind.
    ///
    /// # Arguments
    ///
    /// * `&mut self` - The [`VaultRecord`] instance being dropped.
    ///
    /// # Returns
    ///
    /// Returns `()` after scrubbing all record buffers in place.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for VaultRecord {
    /// Formats [`VaultRecord`] redacting `title`, `username`, `password`, `totp`, `url`, `notes`,
    /// and `updated_at_unix` while delegating nested structs to their own redacted formatters.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`VaultRecord`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultRecord")
            .field("kind", &self.kind)
            .field("revision", &self.revision)
            .field("title", &"[REDACTED]")
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("item_type", &self.item_type)
            .field("totp", &self.totp.as_ref().map(|_| "[REDACTED]"))
            .field("details", &self.details)
            .field("custom_fields_count", &self.custom_fields.len())
            .field("password_history_count", &self.password_history.len())
            .field("history_cleared_hlc", &self.history_cleared_hlc)
            .field("url", &self.url.as_ref().map(|_| "[REDACTED]"))
            .field("notes", &"[REDACTED]")
            .field("updated_at_unix", &"[REDACTED]")
            .field("folder_id", &self.folder_id)
            .field("require_step_up", &self.require_step_up)
            .field("hlc", &self.hlc)
            .field("clocks", &self.clocks)
            .field("shared_folder", &self.shared_folder)
            .field("file", &self.file)
            .field("integration_settings", &self.integration_settings)
            .field("emergency_policy", &self.emergency_policy)
            .field("guardian_pass", &self.guardian_pass)
            .field("passkey", &self.passkey)
            .finish()
    }
}

/// Maximum Unicode scalar count permitted in [`VaultRecord::title`] (`4,096`).
pub const MAX_ITEM_TITLE_CHARS: usize = 4096;
/// Maximum Unicode scalar count permitted in [`VaultRecord::username`] (`4,096`).
pub const MAX_ITEM_USERNAME_CHARS: usize = 4096;
/// Maximum Unicode scalar count permitted in [`VaultRecord::url`] (`65,536`).
pub const MAX_ITEM_URL_CHARS: usize = 65_536;
/// Maximum Unicode scalar count permitted in [`VaultRecord::notes`] (`65,536`).
pub const MAX_ITEM_NOTES_CHARS: usize = 65_536;
/// Maximum UTF-8 byte length permitted in [`VaultRecord::password`] (`1 MiB`).
pub const MAX_ITEM_PASSWORD_BYTES: usize = 1024 * 1024;
/// Maximum Unicode scalar count permitted in a `RecordKind::PersonalFolder` title (`128`).
pub const MAX_PERSONAL_FOLDER_NAME_CHARS: usize = 128;
/// Maximum number of organizational tags permitted per [`VaultRecord`] (`16`).
pub const MAX_TAGS_PER_ITEM: usize = 16;

/// Serde `skip_serializing_if` predicate returning `true` when a boolean field is `false`.
///
/// # Arguments
///
/// * `value` - Borrowed boolean field value.
///
/// # Returns
///
/// Returns `true` when `*value == false`, or `false` when `*value == true`.
fn is_false(value: &bool) -> bool {
    !*value
}

/// Detects Unicode bidirectional (`BiDi`) override, embedding, mark, and isolate control characters
/// (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`) to prevent Trojan-Source UI
/// and terminal text-reordering spoofing.
///
/// # Arguments
///
/// * `character` - Unicode scalar value to test.
///
/// # Returns
///
/// Returns `true` if `character` is a Unicode BiDi control character, or `false` otherwise.
pub fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Checks whether `value` respects emptiness policy, does not exceed `maximum` Unicode scalars, and
/// contains zero BiDi overrides or disallowed control characters (permitting `'\n'` only when
/// `multiline` is `true`).
///
/// # Arguments
///
/// * `value` - Candidate text field to validate.
/// * `maximum` - Maximum allowed Unicode scalar (`char`) count.
/// * `allow_empty` - Whether an empty `""` string is accepted.
/// * `multiline` - Whether `'\n'` line-feed characters are allowed.
///
/// # Returns
///
/// Returns `true` when `value` satisfies all bounds and character hygiene checks, else `false`.
pub(crate) fn valid_text(value: &str, maximum: usize, allow_empty: bool, multiline: bool) -> bool {
    (allow_empty || !value.is_empty())
        && value.chars().count() <= maximum
        && value.chars().all(|character| {
            !is_bidi_control(character)
                && (!character.is_control() || (multiline && character == '\n'))
        })
}

/// Validates an optional free-form `notes` string up to `maximum` Unicode scalars, rejecting BiDi
/// overrides and control characters except newline (`'\n'`) and horizontal tab (`'\t'`).
///
/// # Arguments
///
/// * `value` - Optional item or file notes string reference.
/// * `maximum` - Maximum allowed Unicode scalar count ([`MAX_ITEM_NOTES_CHARS`]).
///
/// # Returns
///
/// Returns `true` if `value` is `None` or satisfies multiline notes character hygiene, else `false`.
pub(crate) fn valid_notes_text(value: Option<&String>, maximum: usize) -> bool {
    value.is_none_or(|value| {
        value.chars().count() <= maximum
            && value.chars().all(|character| {
                !is_bidi_control(character)
                    && (!character.is_control() || matches!(character, '\n' | '\t'))
            })
    })
}

/// Validates an optional text field using `valid_text` with `allow_empty = true` when `Some`.
///
/// # Arguments
///
/// * `value` - Optional `String` reference to validate.
/// * `maximum` - Maximum allowed Unicode scalar count.
/// * `multiline` - Whether `'\n'` line feeds are permitted.
///
/// # Returns
///
/// Returns `true` when `value` is `None` or passes `valid_text`, and `false` otherwise.
fn valid_optional_text(value: Option<&String>, maximum: usize, multiline: bool) -> bool {
    value.is_none_or(|value| valid_text(value, maximum, true, multiline))
}

/// Constructs the canonical [`VaultError::Crypto`] error returned when a [`VaultRecord`] violates
/// rich-item schema invariants.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns `VaultError::Crypto("invalid rich item payload")`.
fn invalid_real_payload() -> VaultError {
    VaultError::Crypto("invalid rich item payload")
}

/// Sorts password history entries newest-first (`replaced_hlc`, then `replaced_at_unix`, then
/// deterministic lexicographic tie-breaking), deduplicates `(password, replaced_hlc)` pairs using
/// zeroized comparison keys, and truncates to [`MAX_PASSWORD_HISTORY`] (`20`).
///
/// # Arguments
///
/// * `history` - Unordered or merged vector of [`PasswordHistoryEntry`] items.
///
/// # Returns
///
/// Returns the normalized, deduplicated, and length-capped `Vec<PasswordHistoryEntry>`.
pub fn normalize_password_history(
    mut history: Vec<PasswordHistoryEntry>,
) -> Vec<PasswordHistoryEntry> {
    history.sort_by(|left, right| {
        right
            .replaced_hlc
            .cmp(&left.replaced_hlc)
            .then_with(|| right.replaced_at_unix.cmp(&left.replaced_at_unix))
            .then_with(|| right.password.cmp(&left.password))
    });
    let mut seen = Vec::<(Zeroizing<String>, HlcTimestamp)>::new();
    history.retain(|entry| {
        let key = (Zeroizing::new(entry.password.clone()), entry.replaced_hlc);
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
    history.truncate(MAX_PASSWORD_HISTORY);
    history
}

/// Extracts the trailing 4 ASCII decimal digits from a formatted or unformatted payment card
/// number (`card_number`) without retaining intermediate digit buffers if fewer than 4 digits exist.
///
/// # Arguments
///
/// * `card_number` - Raw or space/hyphen-separated payment card PAN string.
///
/// # Returns
///
/// Returns `Some(String)` containing the final 4 ASCII digits when at least 4 digits are present,
/// or `None` otherwise.
pub fn card_last4(card_number: &str) -> Option<String> {
    let mut last4 = [0u8; 4];
    let mut count = 0usize;
    for digit in card_number.bytes().rev().filter(u8::is_ascii_digit) {
        if count >= 4 {
            break;
        }
        let destination = last4.get_mut(3usize.checked_sub(count)?)?;
        *destination = digit;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    std::str::from_utf8(&last4).ok().map(str::to_owned)
}

impl VaultRecord {
    /// Computes the causal high-water [`HlcTimestamp`] across `self.hlc`, per-field CRDT
    /// [`FieldClocks`], `history_cleared_hlc`, every [`PasswordHistoryEntry::replaced_hlc`], and
    /// optional [`FileMeta`] parent/content HLC clocks.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`VaultRecord`] whose causal timestamp ceiling is queried.
    ///
    /// # Returns
    ///
    /// Returns the maximum [`HlcTimestamp`] observed across all fields of this record.
    pub fn max_hlc(&self) -> HlcTimestamp {
        let mut latest = self.clocks.as_ref().map_or(self.hlc, |clocks| {
            self.hlc
                .max(clocks.title)
                .max(clocks.username)
                .max(clocks.password)
                .max(clocks.url)
                .max(clocks.notes)
                .max(clocks.folder)
                .max(clocks.organization)
                .max(clocks.totp)
                .max(clocks.details)
                .max(clocks.custom_fields)
                .max(clocks.trash)
                .max(clocks.step_up)
                .max(clocks.passkey)
        });
        latest = latest.max(self.history_cleared_hlc);
        for entry in &self.password_history {
            latest = latest.max(entry.replaced_hlc);
        }
        if let Some(file) = &self.file {
            latest = latest.max(file.parent_hlc).max(file.content_hlc);
        }
        latest
    }

    /// Derives the non-secret summary subtitle displayed in item listings (username for logins,
    /// `"Secure note"`, masked brand + last-4 digits for cards, full name or email for identities,
    /// key type or fingerprint for SSH keys, and access-key ID for API credentials).
    ///
    /// # Arguments
    ///
    /// * `&self` - Decrypted [`VaultRecord`] to summarize.
    ///
    /// # Returns
    ///
    /// Returns a display-safe `String` subtitle appropriate for `self.item_type`.
    pub fn subtitle(&self) -> String {
        match self.item_type {
            ItemType::Login => self.username.clone(),
            ItemType::SecureNote => "Secure note".to_owned(),
            ItemType::PaymentCard => match &self.details {
                Some(ItemDetails::PaymentCard(card)) => {
                    if let Some(last4) = card_last4(&card.card_number) {
                        return format!(
                            "{} •••• {last4}",
                            card.brand
                                .as_deref()
                                .filter(|brand| !brand.is_empty())
                                .unwrap_or("Card")
                        );
                    }
                    card.cardholder_name.clone()
                }
                _ => String::new(),
            },
            ItemType::Identity => match &self.details {
                Some(ItemDetails::Identity(identity)) if !identity.full_name.is_empty() => {
                    identity.full_name.clone()
                }
                Some(ItemDetails::Identity(identity)) => identity.email.clone().unwrap_or_default(),
                _ => String::new(),
            },
            ItemType::SshKey => match &self.details {
                Some(ItemDetails::SshKey(ssh)) => ssh
                    .key_type
                    .clone()
                    .or_else(|| ssh.fingerprint.clone())
                    .unwrap_or_default(),
                _ => String::new(),
            },
            ItemType::ApiCredential => match &self.details {
                Some(ItemDetails::ApiCredential(api)) => api.access_key_id.clone(),
                _ => String::new(),
            },
        }
    }

    /// Enforces cross-field schema invariants, `RecordKind` isolation, mutual exclusion between
    /// `folder_id` (shared) and `personal_folder_id`, BiDi/control hygiene, field length ceilings,
    /// TOTP URI validity, canonical `ItemLink` UUID formatting, and type-specific [`ItemDetails`]
    /// bounds.
    ///
    /// # Arguments
    ///
    /// * `&self` - Candidate [`VaultRecord`] to validate prior to storage or sync ingestion.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` when all structural and cryptographic field bounds hold, or
    /// [`VaultError::Crypto`] otherwise.
    pub fn validate_real_payload(&self) -> Result<(), VaultError> {
        if !matches!(self.kind, RecordKind::Real | RecordKind::File)
            && self.trashed_at_unix.is_some()
        {
            return Err(invalid_real_payload());
        }
        let details_match = match self.item_type {
            ItemType::Login | ItemType::SecureNote => self.details.is_none(),
            ItemType::PaymentCard => {
                matches!(self.details, Some(ItemDetails::PaymentCard(_)))
            }
            ItemType::Identity => matches!(self.details, Some(ItemDetails::Identity(_))),
            ItemType::SshKey => matches!(self.details, Some(ItemDetails::SshKey(_))),
            ItemType::ApiCredential => {
                matches!(self.details, Some(ItemDetails::ApiCredential(_)))
            }
        };
        if self.kind != RecordKind::Real {
            if !self.item_type.is_login()
                || self.totp.is_some()
                || self.details.is_some()
                || !self.custom_fields.is_empty()
                || !self.password_history.is_empty()
                || !self.history_cleared_hlc.is_zero()
                || self.favorite
                || self.require_step_up
                || self.personal_folder_id.is_some()
                || !self.tags.is_empty()
                || (self.kind != RecordKind::IntegrationSettings
                    && self.integration_settings.is_some())
                || (self.kind != RecordKind::EmergencyPolicy && self.emergency_policy.is_some())
                || (self.kind != RecordKind::GuardianPass && self.guardian_pass.is_some())
                || self.passkey.is_some()
            {
                return Err(invalid_real_payload());
            }
            if self.kind == RecordKind::IntegrationSettings {
                if self.folder_id.is_some() || self.shared_folder.is_some() || self.file.is_some() {
                    return Err(invalid_real_payload());
                }
                let settings = self
                    .integration_settings
                    .as_ref()
                    .ok_or_else(invalid_real_payload)?;
                settings.validate().map_err(|_| invalid_real_payload())?;
            } else if self.kind == RecordKind::EmergencyPolicy {
                if self.folder_id.is_some() || self.shared_folder.is_some() || self.file.is_some() {
                    return Err(invalid_real_payload());
                }
                let policy = self
                    .emergency_policy
                    .as_ref()
                    .ok_or_else(invalid_real_payload)?;
                policy.validate().map_err(|_| invalid_real_payload())?;
            } else if self.kind == RecordKind::GuardianPass {
                if self.folder_id.is_some() || self.shared_folder.is_some() || self.file.is_some() {
                    return Err(invalid_real_payload());
                }
                let pass = self
                    .guardian_pass
                    .as_ref()
                    .ok_or_else(invalid_real_payload)?;
                pass.validate().map_err(|_| invalid_real_payload())?;
            }
            return Ok(());
        }
        if !details_match
            || self.shared_folder.is_some()
            || self.file.is_some()
            || self.integration_settings.is_some()
            || self.emergency_policy.is_some()
            || self.guardian_pass.is_some()
            || !valid_text(&self.title, MAX_ITEM_TITLE_CHARS, false, false)
            || !valid_text(&self.username, MAX_ITEM_USERNAME_CHARS, true, false)
            || self.password.len() > MAX_ITEM_PASSWORD_BYTES
            || !valid_optional_text(self.url.as_ref(), MAX_ITEM_URL_CHARS, false)
            || !valid_notes_text(self.notes.as_ref(), MAX_ITEM_NOTES_CHARS)
            || self.custom_fields.len() > MAX_CUSTOM_FIELDS
            || self.password_history.len() > MAX_PASSWORD_HISTORY
            || (self.folder_id.is_some() && self.personal_folder_id.is_some())
            || self.tags.len() > MAX_TAGS_PER_ITEM
            || self
                .tags
                .iter()
                .any(|tag| !valid_text(tag, 64, false, false))
            || self
                .password_history
                .iter()
                .any(|entry| entry.password.len() > MAX_ITEM_PASSWORD_BYTES)
        {
            return Err(invalid_real_payload());
        }
        if let Some(totp) = &self.totp {
            crate::totp::TotpConfig::parse(totp)?;
        }
        if let Some(passkey) = &self.passkey {
            if self.item_type != ItemType::Login {
                return Err(invalid_real_payload());
            }
            passkey.validate().map_err(|_| invalid_real_payload())?;
        }
        for field in &self.custom_fields {
            if !valid_text(&field.label, 128, false, false)
                || !valid_text(&field.value, 16_384, true, false)
                || (field.kind == CustomFieldKind::ItemLink
                    && !Uuid::parse_str(&field.value)
                        .is_ok_and(|target| target.to_string() == field.value))
            {
                return Err(invalid_real_payload());
            }
        }
        match &self.details {
            Some(ItemDetails::PaymentCard(card)) => {
                if !valid_text(&card.cardholder_name, 256, true, false)
                    || !valid_optional_text(card.brand.as_ref(), 64, false)
                    || !valid_text(&card.card_number, 64, true, false)
                    || card
                        .expiry_month
                        .is_some_and(|month| !(1..=12).contains(&month))
                    || card
                        .expiry_year
                        .is_some_and(|year| !(2000..=2200).contains(&year))
                    || !valid_optional_text(card.cvv.as_ref(), 16, false)
                    || !valid_optional_text(card.pin.as_ref(), 32, false)
                    || !valid_optional_text(card.billing_zip.as_ref(), 32, false)
                {
                    return Err(invalid_real_payload());
                }
            }
            Some(ItemDetails::Identity(identity)) => {
                if !valid_text(&identity.full_name, 256, true, false)
                    || !valid_optional_text(identity.email.as_ref(), 320, false)
                    || !valid_optional_text(identity.phone.as_ref(), 64, false)
                    || !valid_optional_text(identity.company.as_ref(), 256, false)
                    || !valid_optional_text(identity.address_line1.as_ref(), 512, false)
                    || !valid_optional_text(identity.address_line2.as_ref(), 512, false)
                    || !valid_optional_text(identity.city.as_ref(), 128, false)
                    || !valid_optional_text(identity.state_or_region.as_ref(), 128, false)
                    || !valid_optional_text(identity.postal_code.as_ref(), 32, false)
                    || !valid_optional_text(identity.country.as_ref(), 128, false)
                    || !valid_optional_text(identity.id_number.as_ref(), 128, false)
                {
                    return Err(invalid_real_payload());
                }
            }
            Some(ItemDetails::SshKey(ssh)) => {
                if !valid_text(&ssh.public_key, 32_768, true, true)
                    || !valid_text(&ssh.private_key, 131_072, true, true)
                    || !valid_optional_text(ssh.fingerprint.as_ref(), 256, false)
                    || !valid_optional_text(ssh.key_type.as_ref(), 64, false)
                {
                    return Err(invalid_real_payload());
                }
            }
            Some(ItemDetails::ApiCredential(api))
                if !valid_text(&api.access_key_id, 512, true, false)
                    || !valid_optional_text(api.scope.as_ref(), 1024, true) =>
            {
                return Err(invalid_real_payload());
            }
            Some(ItemDetails::ApiCredential(_)) | None => {}
        }
        Ok(())
    }

    /// Produces a [`RecordKind::Tombstone`] replacement stripped of all secret credentials, titles,
    /// history, custom fields, and file/folder payloads while preserving `revision`, `folder_id`
    /// routing scope, `updated_at_unix`, and the deletion `hlc` for CRDT convergence.
    ///
    /// # Arguments
    ///
    /// * `&self` - Existing [`VaultRecord`] being permanently deleted.
    /// * `hlc` - Monotonic [`HlcTimestamp`] stamping the deletion event.
    ///
    /// # Returns
    ///
    /// Returns a zero-secret [`VaultRecord`] of kind [`RecordKind::Tombstone`].
    pub fn scrubbed_tombstone(&self, hlc: HlcTimestamp) -> Self {
        Self {
            kind: RecordKind::Tombstone,
            revision: self.revision,
            title: String::new(),
            username: String::new(),
            password: String::new(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: None,
            updated_at_unix: self.updated_at_unix,
            folder_id: self.folder_id,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc,
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        }
    }
}

/// Generates an indistinguishable [`RecordKind::Chaff`] decoy record populated with Base64-encoded
/// CSPRNG fields and a randomized multi-tier `notes` payload (`None`, `336` bytes, or `1,800`
/// bytes) so decoy rows span the same `512`-byte padded size distribution as real credentials and
/// rich notes.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns a randomized [`VaultRecord`] with `kind == RecordKind::Chaff`, or [`VaultError::Rng`] if
/// OS CSPRNG generation fails.
pub fn generate_chaff_record() -> Result<VaultRecord, VaultError> {
    let mut random = Zeroizing::new([0u8; 79]);
    getrandom::fill(random.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let tier = random.first().copied().ok_or(VaultError::Rng)?;
    let noise_len = if tier < 32 {
        Some(336)
    } else if tier < 48 {
        Some(1_800)
    } else {
        None
    };
    let notes = noise_len
        .map(|length| {
            let mut noise = Zeroizing::new(vec![0u8; length]);
            getrandom::fill(noise.as_mut_slice()).map_err(|_| VaultError::Rng)?;
            Ok::<String, VaultError>(STANDARD_NO_PAD.encode(noise.as_slice()))
        })
        .transpose()?;
    Ok(VaultRecord {
        kind: RecordKind::Chaff,
        revision: 1,
        title: STANDARD_NO_PAD.encode(random.get(1..25).ok_or(VaultError::Rng)?),
        username: STANDARD_NO_PAD.encode(random.get(25..43).ok_or(VaultError::Rng)?),
        password: STANDARD_NO_PAD.encode(random.get(43..79).ok_or(VaultError::Rng)?),
        item_type: ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: HlcTimestamp::default(),
        url: None,
        notes,
        updated_at_unix: 0,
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
    })
}

/// Applies ISO/IEC 7816-4 `512`-byte block padding (`0x80` followed by `0x00` bytes) to `plaintext`
/// with [`MAX_RECORD_PLAINTEXT_BYTES`] (`4 MiB`) as the pre-padding ceiling.
///
/// # Arguments
///
/// * `plaintext` - Unpadded record JSON bytes (`<= 4 MiB`).
///
/// # Returns
///
/// Returns a `Zeroizing<Vec<u8>>` whose length is a non-zero multiple of [`PAD_BLOCK_SIZE`], or
/// [`VaultError::Serialization`] if `plaintext.len() > MAX_RECORD_PLAINTEXT_BYTES`.
pub fn pad_payload(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    pad_payload_bounded(plaintext, MAX_RECORD_PLAINTEXT_BYTES)
}

/// Enforces `plaintext.len() <= max_plaintext_bytes` and applies unambiguous ISO/IEC 7816-4 block
/// padding (`plaintext || 0x80 || 0x00*`) up to the next multiple of [`PAD_BLOCK_SIZE`] (`512` B),
/// always adding a full `512`-byte block when `plaintext.len()` is already block-aligned.
///
/// # Arguments
///
/// * `plaintext` - Unpadded serialized payload slice.
/// * `max_plaintext_bytes` - Hard upper bound permitted for `plaintext.len()`.
///
/// # Returns
///
/// Returns the `512`-byte-aligned `Zeroizing<Vec<u8>>`, or [`VaultError::Serialization`] if
/// `plaintext` exceeds `max_plaintext_bytes` or arithmetic overflows.
pub fn pad_payload_bounded(
    plaintext: &[u8],
    max_plaintext_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if plaintext.len() > max_plaintext_bytes {
        return Err(VaultError::Serialization);
    }
    let padded_len = plaintext
        .len()
        .checked_add(1)
        .ok_or(VaultError::Serialization)?
        .div_ceil(PAD_BLOCK_SIZE)
        .checked_mul(PAD_BLOCK_SIZE)
        .ok_or(VaultError::Serialization)?;
    let mut padded = Zeroizing::new(vec![0u8; padded_len]);
    if let Some(destination) = padded.get_mut(..plaintext.len()) {
        destination.copy_from_slice(plaintext);
    }
    if let Some(marker) = padded.get_mut(plaintext.len()) {
        *marker = 0x80;
    }
    Ok(padded)
}

/// Enforces `buffer.len() <= max_plaintext_bytes` and applies unambiguous ISO/IEC 7816-4 block
/// padding (`0x80 || 0x00*`) in place up to the next multiple of [`PAD_BLOCK_SIZE`] (`512` B),
/// reserving `16` additional bytes for an in-place AEAD authentication tag without allocating a
/// duplicate multi-megabyte staging buffer.
///
/// # Arguments
///
/// * `buffer` - Mutable serialized payload `Vec<u8>` padded in place (zeroized on error).
/// * `max_plaintext_bytes` - Hard upper bound permitted for `buffer.len()` prior to padding.
///
/// # Returns
///
/// Returns `Ok(())` once `buffer` is `512`-byte aligned, or [`VaultError::Serialization`] after
/// scrubbing `buffer` if `buffer.len()` exceeds `max_plaintext_bytes` or arithmetic overflows.
pub fn pad_vec_in_place_bounded(
    buffer: &mut Vec<u8>,
    max_plaintext_bytes: usize,
) -> Result<(), VaultError> {
    if buffer.len() > max_plaintext_bytes {
        buffer.as_mut_slice().zeroize();
        buffer.clear();
        return Err(VaultError::Serialization);
    }
    let Some(padded_len) = buffer
        .len()
        .checked_add(1)
        .map(|len| len.div_ceil(PAD_BLOCK_SIZE))
        .and_then(|blocks| blocks.checked_mul(PAD_BLOCK_SIZE))
    else {
        buffer.as_mut_slice().zeroize();
        buffer.clear();
        return Err(VaultError::Serialization);
    };
    let extra_with_tag = padded_len.saturating_sub(buffer.len()).saturating_add(16);
    if buffer.try_reserve_exact(extra_with_tag).is_err() {
        buffer.as_mut_slice().zeroize();
        buffer.clear();
        return Err(VaultError::Serialization);
    }
    buffer.push(0x80);
    buffer.resize(padded_len, 0u8);
    Ok(())
}

/// Strips and validates ISO/IEC 7816-4 `512`-byte block padding (`0x80` delimiter followed by at
/// most `PAD_BLOCK_SIZE - 1` trailing `0x00` bytes), collapsing any padding anomaly into
/// [`VaultError::AuthenticationFailed`].
///
/// # Arguments
///
/// * `padded` - Decrypted block-aligned payload slice.
///
/// # Returns
///
/// Returns the unpadded borrowed `&[u8]` prefix preceding `0x80`, or
/// [`VaultError::AuthenticationFailed`] if `padded` is empty, misaligned, lacks `0x80`, or has
/// `>= PAD_BLOCK_SIZE` trailing zero bytes.
pub fn unpad_payload(padded: &[u8]) -> Result<&[u8], VaultError> {
    if padded.is_empty() || !padded.len().is_multiple_of(PAD_BLOCK_SIZE) {
        return Err(VaultError::AuthenticationFailed);
    }
    let marker_index = padded
        .iter()
        .rposition(|byte| *byte != 0)
        .ok_or(VaultError::AuthenticationFailed)?;
    if padded.get(marker_index) != Some(&0x80)
        || padded.len().saturating_sub(marker_index) > PAD_BLOCK_SIZE
    {
        return Err(VaultError::AuthenticationFailed);
    }
    padded
        .get(..marker_index)
        .ok_or(VaultError::AuthenticationFailed)
}

/// AAD record-kind discriminator for `vault_items` rows (`VaultItem = 0x01`, covering items,
/// folders, files, guardian passes, tombstones, and indistinguishable decoy chaff rows).
pub const RECORD_AAD_KIND_VAULT_ITEM: u8 = 0x01;
/// AAD record-kind discriminator reserved strictly for [`INTEGRATION_SETTINGS_ROW_KEY`] (`0x02`).
pub const RECORD_AAD_KIND_INTEGRATION_SETTINGS: u8 = 0x02;
/// AAD record-kind discriminator reserved strictly for [`EMERGENCY_POLICY_ROW_KEY`] (`0x03`).
pub const RECORD_AAD_KIND_EMERGENCY_POLICY: u8 = 0x03;

/// Returns the expected `XChaCha20-Poly1305` AAD row-class discriminator byte (`0x01`, `0x02`, or `0x03`)
/// for a logical record `id`.
///
/// # Arguments
/// * `id` - Logical record [`Uuid`].
///
/// # Returns
/// Returns [`RECORD_AAD_KIND_INTEGRATION_SETTINGS`] (`0x02`), [`RECORD_AAD_KIND_EMERGENCY_POLICY`]
/// (`0x03`), or [`RECORD_AAD_KIND_VAULT_ITEM`] (`0x01`).
#[inline]
pub fn expected_record_aad_kind(id: &Uuid) -> u8 {
    if id == &INTEGRATION_SETTINGS_RECORD_ID {
        RECORD_AAD_KIND_INTEGRATION_SETTINGS
    } else if id == &EMERGENCY_POLICY_RECORD_ID {
        RECORD_AAD_KIND_EMERGENCY_POLICY
    } else {
        RECORD_AAD_KIND_VAULT_ITEM
    }
}

/// Checks that `record.kind` strictly matches the singleton or ordinary row class dictated by `aad_kind`.
///
/// # Arguments
/// * `record_kind` - Decoded or outgoing [`RecordKind`].
/// * `aad_kind` - Expected AAD class discriminator (`0x01`, `0x02`, or `0x03`).
///
/// # Returns
/// Returns `true` when `record_kind` is permitted under `aad_kind`, or `false` on class mismatch.
#[inline]
fn record_kind_matches_aad_class(record_kind: RecordKind, aad_kind: u8) -> bool {
    match aad_kind {
        RECORD_AAD_KIND_INTEGRATION_SETTINGS => record_kind == RecordKind::IntegrationSettings,
        RECORD_AAD_KIND_EMERGENCY_POLICY => record_kind == RecordKind::EmergencyPolicy,
        RECORD_AAD_KIND_VAULT_ITEM => !matches!(
            record_kind,
            RecordKind::IntegrationSettings | RecordKind::EmergencyPolicy
        ),
        _ => false,
    }
}

/// Maps a logical record [`Uuid`] to its canonical SQLite `vault_items.id` primary-key string and
/// `XChaCha20-Poly1305` AAD `row_id` (returning [`INTEGRATION_SETTINGS_ROW_KEY`] or
/// [`EMERGENCY_POLICY_ROW_KEY`] for singleton system UUIDs and lowercase hyphenated UUID text for all other rows).
///
/// # Arguments
///
/// * `id` - Logical record [`Uuid`].
///
/// # Returns
///
/// Returns a `Cow<'static, str>` borrowing the singleton row key or owning the canonical
/// 36-character UUID string.
pub fn canonical_record_row_id(id: &Uuid) -> Cow<'static, str> {
    if id == &INTEGRATION_SETTINGS_RECORD_ID {
        Cow::Borrowed(INTEGRATION_SETTINGS_ROW_KEY)
    } else if id == &EMERGENCY_POLICY_RECORD_ID {
        Cow::Borrowed(EMERGENCY_POLICY_ROW_KEY)
    } else {
        Cow::Owned(id.to_string())
    }
}

/// Builds the mandatory v2 anti-swap record Associated Data on the heap:
/// `b"coyote.record.v2\0" || [cipher_suite_u8, record_kind_u8] || b"\0" || row_id.as_bytes()`.
///
/// # Arguments
///
/// * `cipher_suite` - Header cipher-suite identifier ([`CIPHER_SUITE_XCHACHA20_POLY1305`]).
/// * `record_kind_u8` - Row-class AAD byte ([`RECORD_AAD_KIND_VAULT_ITEM`] or
///   [`RECORD_AAD_KIND_INTEGRATION_SETTINGS`]).
/// * `row_id` - Canonical SQLite primary-key string from [`canonical_record_row_id`].
///
/// # Returns
///
/// Returns the assembled Associated Data `Vec<u8>`.
pub fn record_xchacha_aad(cipher_suite: u8, record_kind_u8: u8, row_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(17 + 2 + 1 + row_id.len());
    aad.extend_from_slice(b"coyote.record.v2\0");
    aad.push(cipher_suite);
    aad.push(record_kind_u8);
    aad.push(0);
    aad.extend_from_slice(row_id.as_bytes());
    aad
}

/// Formats the exact [`record_xchacha_aad`] layout into a fixed 64-byte stack buffer without heap
/// allocation for hot-path [`decrypt_record_with_scratch`] scans.
///
/// # Arguments
///
/// * `buf` - Caller-owned 64-byte stack buffer receiving the formatted AAD bytes.
/// * `cipher_suite` - Header cipher-suite identifier byte.
/// * `record_kind_u8` - Row-class AAD discriminator byte (`0x01` or `0x02`).
/// * `row_id` - Canonical primary-key string (`<= 44` bytes).
///
/// # Returns
///
/// Returns the populated borrowed `&[u8]` prefix of `buf`, or [`VaultError::AuthenticationFailed`]
/// if `row_id` exceeds the 64-byte stack buffer capacity.
fn build_stack_record_aad<'a>(
    buf: &'a mut [u8; 64],
    cipher_suite: u8,
    record_kind_u8: u8,
    row_id: &str,
) -> Result<&'a [u8], VaultError> {
    const PREFIX: &[u8] = b"coyote.record.v2\0";
    let header_len = PREFIX.len().saturating_add(3);
    let total_len = header_len
        .checked_add(row_id.len())
        .ok_or(VaultError::AuthenticationFailed)?;
    let out = buf
        .get_mut(..total_len)
        .ok_or(VaultError::AuthenticationFailed)?;
    let (prefix_dst, rest) = out
        .split_at_mut_checked(PREFIX.len())
        .ok_or(VaultError::AuthenticationFailed)?;
    prefix_dst.copy_from_slice(PREFIX);
    let (meta_dst, row_dst) = rest
        .split_at_mut_checked(3)
        .ok_or(VaultError::AuthenticationFailed)?;
    meta_dst.copy_from_slice(&[cipher_suite, record_kind_u8, 0]);
    row_dst.copy_from_slice(row_id.as_bytes());
    Ok(out)
}

/// Verifies non-zero revision and singleton [`INTEGRATION_SETTINGS_RECORD_ID`] class alignment,
/// serializes `record` into a zeroizing buffer, pads it to a `512`-byte multiple, and seals it
/// in-place with `XChaCha20-Poly1305` under `record_subkey` (`coyote.v2.record-xchacha20`) and
/// anti-swap row-bound AAD.
///
/// # Arguments
///
/// * `record_subkey` - Session `coyote.v2.record-xchacha20` page-pinned [`LockedKey`] (or folder
///   `FEK` record subkey).
/// * `id` - Logical record [`Uuid`] bound into `vault_items` AAD.
/// * `record` - [`VaultRecord`] to serialize, pad, and encrypt.
///
/// # Returns
///
/// Returns [`XChaChaEnvelope`] containing the 24-byte `XNonce` and block-quantized ciphertext, or
/// [`VaultError::Serialization`] / [`VaultError::Rng`] / [`VaultError::Crypto`] on failure.
pub fn encrypt_record(
    record_subkey: &LockedKey,
    id: &Uuid,
    record: &VaultRecord,
) -> Result<XChaChaEnvelope, VaultError> {
    if record.revision == 0 {
        return Err(VaultError::Serialization);
    }
    let record_kind_u8 = expected_record_aad_kind(id);
    if !record_kind_matches_aad_class(record.kind, record_kind_u8) {
        return Err(VaultError::Serialization);
    }
    let row_id = canonical_record_row_id(id);
    let approx = PAD_BLOCK_SIZE
        .saturating_add(record.title.len())
        .saturating_add(record.username.len())
        .saturating_add(record.password.len())
        .saturating_add(record.notes.as_ref().map_or(0, String::len));
    let mut serialized = Zeroizing::new(Vec::with_capacity(approx));
    serde_json::to_writer(&mut *serialized, record).map_err(|_| VaultError::Serialization)?;
    let mut padded = pad_payload(&serialized)?;
    let buffer = std::mem::take(&mut *padded);
    xchacha_seal_in_place(
        record_subkey,
        buffer,
        &record_xchacha_aad(
            CIPHER_SUITE_XCHACHA20_POLY1305,
            record_kind_u8,
            row_id.as_ref(),
        ),
    )
}

/// Decrypts and authenticates a `vault_items` row under explicit row-class AAD
/// (`expect_integration`), ensuring an attacker with SQLite write access cannot swap
/// [`RecordKind::IntegrationSettings`] ciphertext into an ordinary item row (or swap two item rows)
/// without failing `Poly1305` tag or inner `RecordKind` verification.
///
/// # Arguments
///
/// * `record_subkey` - Session `coyote.v2.record-xchacha20` page-pinned [`LockedKey`].
/// * `id` - Expected logical record [`Uuid`].
/// * `expect_integration` - `true` iff opening [`INTEGRATION_SETTINGS_RECORD_ID`], `false` for all
///   ordinary vault item/folder/file/chaff rows.
/// * `envelope` - [`XChaChaEnvelope`] loaded from `vault_items` or a sync bundle.
///
/// # Returns
///
/// Returns the authenticated [`VaultRecord`], or [`VaultError::AuthenticationFailed`] if bounds,
/// `Poly1305` tag, ISO/IEC 7816-4 padding, JSON schema, or class alignment fail.
pub fn decrypt_record_for_class(
    record_subkey: &LockedKey,
    id: &Uuid,
    expect_integration: bool,
    envelope: &XChaChaEnvelope,
) -> Result<VaultRecord, VaultError> {
    crate::failpoints::record_item_decrypt_evaluation();
    if (id == &INTEGRATION_SETTINGS_RECORD_ID) != expect_integration {
        return Err(VaultError::AuthenticationFailed);
    }
    let valid_len = envelope.ciphertext.len() <= MAX_RECORD_CIPHERTEXT_BYTES
        && envelope
            .ciphertext
            .len()
            .checked_sub(POLY1305_TAG_BYTES)
            .is_some_and(|len| len >= PAD_BLOCK_SIZE && len.is_multiple_of(PAD_BLOCK_SIZE));
    if !valid_len {
        return Err(VaultError::AuthenticationFailed);
    }
    let record_kind_u8 = expected_record_aad_kind(id);
    let row_id = canonical_record_row_id(id);
    let padded = xchacha_open_in_place(
        record_subkey,
        envelope,
        &record_xchacha_aad(
            CIPHER_SUITE_XCHACHA20_POLY1305,
            record_kind_u8,
            row_id.as_ref(),
        ),
    )?;
    let plaintext = unpad_payload(&padded)?;
    let record: VaultRecord =
        serde_json::from_slice(plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
    if record.revision == 0 || !record_kind_matches_aad_class(record.kind, record_kind_u8) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(record)
}

/// Decrypts a `vault_items` or sync [`XChaChaEnvelope`] by automatically inferring the expected
/// row class (`id == &INTEGRATION_SETTINGS_RECORD_ID`) and delegating to
/// [`decrypt_record_for_class`].
///
/// # Arguments
///
/// * `record_subkey` - Session `coyote.v2.record-xchacha20` page-pinned [`LockedKey`].
/// * `id` - Logical record [`Uuid`] bound into the envelope's AAD.
/// * `envelope` - [`XChaChaEnvelope`] containing the 24-byte `XNonce` and padded ciphertext.
///
/// # Returns
///
/// Returns the decrypted [`VaultRecord`], or [`VaultError::AuthenticationFailed`] on any length,
/// tag, padding, or JSON failure.
pub fn decrypt_record(
    record_subkey: &LockedKey,
    id: &Uuid,
    envelope: &XChaChaEnvelope,
) -> Result<VaultRecord, VaultError> {
    decrypt_record_for_class(
        record_subkey,
        id,
        id == &INTEGRATION_SETTINGS_RECORD_ID,
        envelope,
    )
}

/// Decrypts a `vault_items` row using stack-formatted anti-swap AAD (`build_stack_record_aad`) and
/// a caller-reused `Zeroizing<Vec<u8>>` `scratch` buffer, unconditionally zeroizing and clearing
/// `scratch` on both success and failure before returning.
///
/// # Arguments
///
/// * `record_subkey` - Session `coyote.v2.record-xchacha20` page-pinned [`LockedKey`].
/// * `id` - Logical record [`Uuid`] identifying the row.
/// * `nonce` - 24-byte `XNonce` read from `vault_items.nonce`.
/// * `ciphertext` - Block-quantized `XChaCha20-Poly1305` ciphertext read from
///   `vault_items.ciphertext`.
/// * `scratch` - Reusable zeroizing work buffer avoiding per-row heap allocations during scans.
///
/// # Returns
///
/// Returns the authenticated [`VaultRecord`] (with `scratch` scrubbed and cleared), or
/// [`VaultError::AuthenticationFailed`] if bounds, `Poly1305` tag, unpadding, or JSON checks fail.
pub fn decrypt_record_with_scratch(
    record_subkey: &LockedKey,
    id: &Uuid,
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    ciphertext: &[u8],
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<VaultRecord, VaultError> {
    crate::failpoints::record_item_decrypt_evaluation();
    let valid_len = ciphertext.len() <= MAX_RECORD_CIPHERTEXT_BYTES
        && ciphertext
            .len()
            .checked_sub(POLY1305_TAG_BYTES)
            .is_some_and(|len| len >= PAD_BLOCK_SIZE && len.is_multiple_of(PAD_BLOCK_SIZE));
    if !valid_len {
        scratch.as_mut_slice().zeroize();
        scratch.clear();
        return Err(VaultError::AuthenticationFailed);
    }
    let record_kind_u8 = expected_record_aad_kind(id);
    let mut uuid_buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
    let row_id = if id == &INTEGRATION_SETTINGS_RECORD_ID {
        INTEGRATION_SETTINGS_ROW_KEY
    } else if id == &EMERGENCY_POLICY_RECORD_ID {
        EMERGENCY_POLICY_ROW_KEY
    } else {
        id.hyphenated().encode_lower(&mut uuid_buf)
    };
    let mut aad_buf = [0u8; 64];
    let aad = build_stack_record_aad(
        &mut aad_buf,
        CIPHER_SUITE_XCHACHA20_POLY1305,
        record_kind_u8,
        row_id,
    )?;
    xchacha_open_into_scratch(record_subkey, nonce, ciphertext, aad, scratch)?;
    let result = (|| {
        let plaintext = unpad_payload(scratch.as_slice())?;
        let record: VaultRecord =
            serde_json::from_slice(plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if record.revision == 0 || !record_kind_matches_aad_class(record.kind, record_kind_u8) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(record)
    })();
    scratch.as_mut_slice().zeroize();
    scratch.clear();
    result
}
