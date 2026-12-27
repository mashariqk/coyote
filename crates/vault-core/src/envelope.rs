// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Encrypted record schemas, ISO/IEC 7816-4 length-hiding padding, and `vault_items`
//! `XChaCha20-Poly1305` framing.
//!
//! Every row in `vault_items`—whether a real credential, encrypted file descriptor, personal or
//! shared folder header, CRDT tombstone, synced integration settings, or decoy chaff row—uses
//! [`VaultRecord`] padded to a 512-byte multiple (`0x80` followed by `0x00` bytes) prior to
//! in-place `XChaCha20-Poly1305` encryption with a fresh 24-byte CSPRNG `XNonce` and anti-swap
//! row-bound AAD (`b"coyote.record.v2\0" || [cipher_suite, record_kind] || b"\0" || row_id`).
//! No plaintext titles, usernames, URLs, timestamps, or record kinds ever appear in SQLite columns.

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
/// Hard ceiling (`16 MiB`) on serialized `SlotsManifest` JSON prior to block padding.
pub const MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;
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
}

/// Fixed singleton record UUID reserved exclusively for [`RecordKind::IntegrationSettings`] in
/// sync deltas/checkpoints; stored in SQLite `vault_items.id` under [`INTEGRATION_SETTINGS_ROW_KEY`].
pub const INTEGRATION_SETTINGS_RECORD_ID: Uuid = Uuid::from_bytes([
    0x63, 0x6f, 0x79, 0x6f, 0x74, 0x65, 0x49, 0x6e, 0x87, 0x65, 0x73, 0x79, 0x73, 0x74, 0x65, 0x6d,
]);

/// Canonical SQLite primary-key string and AAD row identifier for [`RecordKind::IntegrationSettings`].
pub const INTEGRATION_SETTINGS_ROW_KEY: &str = "system:integrations:v1";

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

fn default_hibp_rpm_limit() -> u16 {
    10
}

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

fn default_revision() -> u64 {
    1
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Zeroize,
)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    #[default]
    Login,
    SecureNote,
    PaymentCard,
    Identity,
    SshKey,
    ApiCredential,
}

impl ItemType {
    pub fn is_login(&self) -> bool {
        matches!(self, Self::Login)
    }
}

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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SshKeyDetails {
    pub public_key: String,
    pub private_key: String,
    pub fingerprint: Option<String>,
    pub key_type: Option<String>,
}

impl std::fmt::Debug for SshKeyDetails {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SshKeyDetails")
            .field("public_key", &self.public_key)
            .field("private_key", &"[REDACTED]")
            .field("fingerprint", &self.fingerprint)
            .field("key_type", &self.key_type)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialDetails {
    pub access_key_id: String,
    pub scope: Option<String>,
    pub expires_at_unix: Option<i64>,
}

impl std::fmt::Debug for ApiCredentialDetails {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApiCredentialDetails")
            .field("access_key_id", &"[REDACTED]")
            .field("scope", &self.scope.as_ref().map(|_| "[REDACTED]"))
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ItemDetails {
    PaymentCard(CardDetails),
    Identity(IdentityDetails),
    SshKey(SshKeyDetails),
    ApiCredential(ApiCredentialDetails),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldKind {
    #[default]
    Text,
    Hidden,
    Url,
    ItemLink,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CustomField {
    pub label: String,
    pub kind: CustomFieldKind,
    pub value: String,
}

impl std::fmt::Debug for CustomField {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CustomField")
            .field("label", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub replaced_at_unix: i64,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub replaced_hlc: HlcTimestamp,
}

impl std::fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasswordHistoryEntry")
            .field("password", &"[REDACTED]")
            .field("replaced_at_unix", &self.replaced_at_unix)
            .field("replaced_hlc", &self.replaced_hlc)
            .finish()
    }
}

pub const MAX_CUSTOM_FIELDS: usize = 32;
pub const MAX_PASSWORD_HISTORY: usize = 20;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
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
}

impl std::fmt::Debug for VaultRecord {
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
            .field("hlc", &self.hlc)
            .field("clocks", &self.clocks)
            .field("shared_folder", &self.shared_folder)
            .field("file", &self.file)
            .field("integration_settings", &self.integration_settings)
            .finish()
    }
}

pub const MAX_ITEM_TITLE_CHARS: usize = 4096;
pub const MAX_ITEM_USERNAME_CHARS: usize = 4096;
pub const MAX_ITEM_URL_CHARS: usize = 65_536;
pub const MAX_ITEM_NOTES_CHARS: usize = 65_536;
pub const MAX_ITEM_PASSWORD_BYTES: usize = 1024 * 1024;
pub const MAX_PERSONAL_FOLDER_NAME_CHARS: usize = 128;
pub const MAX_TAGS_PER_ITEM: usize = 16;

fn is_false(value: &bool) -> bool {
    !*value
}

pub fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn valid_text(value: &str, maximum: usize, allow_empty: bool, multiline: bool) -> bool {
    (allow_empty || !value.is_empty())
        && value.chars().count() <= maximum
        && value.chars().all(|character| {
            !is_bidi_control(character)
                && (!character.is_control() || (multiline && character == '\n'))
        })
}

pub(crate) fn valid_notes_text(value: Option<&String>, maximum: usize) -> bool {
    value.is_none_or(|value| {
        value.chars().count() <= maximum
            && value.chars().all(|character| {
                !is_bidi_control(character)
                    && (!character.is_control() || matches!(character, '\n' | '\t'))
            })
    })
}

fn valid_optional_text(value: Option<&String>, maximum: usize, multiline: bool) -> bool {
    value.is_none_or(|value| valid_text(value, maximum, true, multiline))
}

fn invalid_real_payload() -> VaultError {
    VaultError::Crypto("invalid rich item payload")
}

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
                || self.personal_folder_id.is_some()
                || !self.tags.is_empty()
                || (self.kind != RecordKind::IntegrationSettings
                    && self.integration_settings.is_some())
            {
                return Err(invalid_real_payload());
            }
            if self.kind == RecordKind::IntegrationSettings {
                let settings = self
                    .integration_settings
                    .as_ref()
                    .ok_or_else(invalid_real_payload)?;
                settings.validate().map_err(|_| invalid_real_payload())?;
            }
            return Ok(());
        }
        if !details_match
            || self.shared_folder.is_some()
            || self.file.is_some()
            || self.integration_settings.is_some()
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
            hlc,
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
        }
    }
}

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
        hlc: HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
        integration_settings: None,
    })
}

pub fn pad_payload(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    pad_payload_bounded(plaintext, MAX_RECORD_PLAINTEXT_BYTES)
}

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
/// folders, files, tombstones, and indistinguishable decoy chaff rows).
pub const RECORD_AAD_KIND_VAULT_ITEM: u8 = 0x01;
/// AAD record-kind discriminator reserved strictly for [`INTEGRATION_SETTINGS_ROW_KEY`] (`0x02`).
pub const RECORD_AAD_KIND_INTEGRATION_SETTINGS: u8 = 0x02;

/// Maps a logical record `Uuid` to its canonical SQLite `vault_items.id` text key and AAD `row_id`.
pub fn canonical_record_row_id(id: &Uuid) -> Cow<'static, str> {
    if id == &INTEGRATION_SETTINGS_RECORD_ID {
        Cow::Borrowed(INTEGRATION_SETTINGS_ROW_KEY)
    } else {
        Cow::Owned(id.to_string())
    }
}

/// Builds the mandatory v2 anti-swap record AAD:
/// `b"coyote.record.v2\0" || [cipher_suite_u8, record_kind_u8] || b"\0" || row_id.as_bytes()`.
pub fn record_xchacha_aad(cipher_suite: u8, record_kind_u8: u8, row_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(17 + 2 + 1 + row_id.len());
    aad.extend_from_slice(b"coyote.record.v2\0");
    aad.push(cipher_suite);
    aad.push(record_kind_u8);
    aad.push(0);
    aad.extend_from_slice(row_id.as_bytes());
    aad
}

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

/// Pads `record` to a 512-byte multiple and encrypts it in-place with `XChaCha20-Poly1305` under
/// `record_subkey` (`coyote.v2.record-xchacha20`) and anti-swap row-bound AAD.
pub fn encrypt_record(
    record_subkey: &LockedKey,
    id: &Uuid,
    record: &VaultRecord,
) -> Result<XChaChaEnvelope, VaultError> {
    if record.revision == 0 {
        return Err(VaultError::Serialization);
    }
    let is_integration = record.kind == RecordKind::IntegrationSettings;
    if (id == &INTEGRATION_SETTINGS_RECORD_ID) != is_integration {
        return Err(VaultError::Serialization);
    }
    let record_kind_u8 = if is_integration {
        RECORD_AAD_KIND_INTEGRATION_SETTINGS
    } else {
        RECORD_AAD_KIND_VAULT_ITEM
    };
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

/// Decrypts a `vault_items` row under explicit row-kind AAD (`expect_integration`), ensuring an
/// attacker with SQLite write access cannot swap [`RecordKind::IntegrationSettings`] ciphertext
/// into an ordinary item row (or swap two item rows) without failing `Poly1305` tag verification.
pub fn decrypt_record_for_class(
    record_subkey: &LockedKey,
    id: &Uuid,
    expect_integration: bool,
    envelope: &XChaChaEnvelope,
) -> Result<VaultRecord, VaultError> {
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
    let record_kind_u8 = if expect_integration {
        RECORD_AAD_KIND_INTEGRATION_SETTINGS
    } else {
        RECORD_AAD_KIND_VAULT_ITEM
    };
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
    if record.revision == 0
        || (record.kind == RecordKind::IntegrationSettings) != expect_integration
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(record)
}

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

/// Decrypts a `vault_items` row using a stack-formatted anti-swap AAD buffer and caller-owned
/// [`Zeroizing`] `scratch` memory, scrubbing `scratch` unconditionally before returning.
pub fn decrypt_record_with_scratch(
    record_subkey: &LockedKey,
    id: &Uuid,
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    ciphertext: &[u8],
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<VaultRecord, VaultError> {
    let expect_integration = id == &INTEGRATION_SETTINGS_RECORD_ID;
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
    let record_kind_u8 = if expect_integration {
        RECORD_AAD_KIND_INTEGRATION_SETTINGS
    } else {
        RECORD_AAD_KIND_VAULT_ITEM
    };
    let mut uuid_buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
    let row_id = if expect_integration {
        INTEGRATION_SETTINGS_ROW_KEY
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
        if record.revision == 0
            || (record.kind == RecordKind::IntegrationSettings) != expect_integration
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(record)
    })();
    scratch.as_mut_slice().zeroize();
    scratch.clear();
    result
}
