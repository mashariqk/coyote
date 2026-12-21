// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

pub use coyote_vault_core::{
    envelope::{CustomFieldKind, ItemType},
    pqc::RecipientKeyBundle,
};
use coyote_vault_core::{
    recovery_qr::{RECOVERY_QR_CODE_CHARS, inspect_recovery_qr},
    storage::FORMAT_VERSION,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DAEMON_PROTOCOL_REVISION: u32 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    ColdLocked,
    SoftLocked,
    Unlocked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonStatus {
    pub state: SessionState,
    #[serde(default)]
    pub daemon_version: String,
    #[serde(default)]
    pub protocol_revision: u32,
    pub biometric_backend: String,
    pub biometric_available: bool,
    #[serde(default)]
    pub keychain_backend: String,
    #[serde(default)]
    pub keychain_available: bool,
    #[serde(default)]
    pub relay_helper_available: bool,
    pub unlocked_slot_id: Option<Uuid>,
    pub vault_path: Option<PathBuf>,
    pub item_count: Option<usize>,
    pub public_key_fingerprint: Option<String>,
    #[serde(default)]
    pub vault_generation: u64,
    #[serde(default)]
    pub auto_sync_enabled: bool,
    pub auto_sync_dir: Option<PathBuf>,
    pub last_synced_unix: Option<i64>,
    pub sync_initialized: bool,
    pub sync_capsule_rekey_pending: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultInspectionView {
    pub vault_path: PathBuf,
    pub vault_exists: bool,
    pub valid_vault: bool,
    pub biometric_available: bool,
    pub biometric_backend: String,
    pub keychain_available: bool,
    pub keychain_backend: String,
    pub keychain_key_enrolled: bool,
    #[serde(default)]
    pub has_human_password_slot: bool,
    pub biometric_enrolled: bool,
    pub biometric_requires_yubikey: bool,
    pub biometric_requires_fido2: bool,
    pub detected_keyfile_path: Option<PathBuf>,
    pub password_requires_keyfile: bool,
    pub password_only_yubikey: bool,
    pub has_yubikey_slot: bool,
    pub has_fido2_slot: bool,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RecoveryQrExportView {
    pub compact_code: SensitiveString,
    pub grouped_code: SensitiveString,
    pub uses_separate_passphrase: bool,
    pub can_restore_keyfile: bool,
    #[zeroize(skip)]
    pub qr_size: usize,
    pub qr_modules: Vec<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryQrInspectionView {
    pub uses_separate_passphrase: bool,
    pub can_restore_keyfile: bool,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SensitiveString(pub String);

impl SensitiveString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SensitiveString {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SensitiveString([REDACTED])")
    }
}

pub fn extract_valid_sync_recovery_key(text: &str) -> Option<SensitiveString> {
    for (start, _) in text.match_indices("CYT2") {
        let Some(end) = start.checked_add(76) else {
            continue;
        };
        let Some(candidate) = text.get(start..end) else {
            continue;
        };
        if coyote_vault_core::sync::decode_sync_recovery_key(candidate).is_ok() {
            return Some(SensitiveString::new(candidate));
        }
    }
    None
}

pub fn extract_valid_recovery_qr(text: &str) -> Option<SensitiveString> {
    if inspect_recovery_qr(text.trim()).is_ok() {
        let uppercase = Zeroizing::new(text.trim().to_ascii_uppercase());
        let without_prefix =
            if uppercase.len() > RECOVERY_QR_CODE_CHARS && uppercase.starts_with("CYQ1") {
                uppercase.get(4..).unwrap_or_default()
            } else {
                uppercase.as_str()
            };
        let normalized = Zeroizing::new(
            without_prefix
                .chars()
                .filter(|character| {
                    !character.is_ascii_whitespace() && *character != '-' && *character != ':'
                })
                .collect::<String>(),
        );
        if normalized.len() == RECOVERY_QR_CODE_CHARS {
            return Some(SensitiveString::new(normalized.as_str()));
        }
    }

    let mut tokens = Vec::<Zeroizing<String>>::new();
    let mut current = Zeroizing::new(String::new());
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            current.push(character.to_ascii_uppercase());
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(std::mem::take(&mut current));
    }
    for start in 0..tokens.len() {
        let mut buffer = Zeroizing::new(String::new());
        for token in tokens.iter().skip(start) {
            if buffer.is_empty() && token.as_str() == "CYQ1" {
                continue;
            }
            let component = if buffer.is_empty() && token.starts_with("CYQ1") && token.len() > 4 {
                token.get(4..).unwrap_or_default()
            } else {
                token.as_str()
            };
            if !component
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
            {
                break;
            }
            buffer.push_str(component);
            if buffer.len() == RECOVERY_QR_CODE_CHARS
                && inspect_recovery_qr(buffer.as_str()).is_ok()
            {
                return Some(SensitiveString::new(buffer.as_str()));
            }
            if buffer.len() >= RECOVERY_QR_CODE_CHARS {
                break;
            }
        }
    }
    None
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FactorCredentials {
    pub master_password: SensitiveString,
    #[zeroize(skip)]
    pub keyfile_paths: Vec<PathBuf>,
    #[serde(default)]
    #[zeroize(skip)]
    pub default_keyfile_path: Option<PathBuf>,
    pub use_yubikey: bool,
    #[zeroize(skip)]
    pub yubikey_serial: Option<u32>,
    pub fido2_pin: Option<SensitiveString>,
}

impl std::fmt::Debug for FactorCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FactorCredentials")
            .field("master_password", &"[REDACTED]")
            .field("keyfile_paths", &self.keyfile_paths)
            .field("default_keyfile_path", &self.default_keyfile_path)
            .field("use_yubikey", &self.use_yubikey)
            .field("yubikey_serial", &self.yubikey_serial)
            .field("fido2_pin", &self.fido2_pin.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CardDetailsInput {
    pub cardholder_name: String,
    pub brand: Option<String>,
    pub card_number: Option<SensitiveString>,
    pub expiry_month: Option<u8>,
    pub expiry_year: Option<u16>,
    pub cvv: Option<SensitiveString>,
    pub pin: Option<SensitiveString>,
    pub billing_zip: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct IdentityDetailsInput {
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
    pub id_number: Option<SensitiveString>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SshKeyDetailsInput {
    pub public_key: String,
    pub private_key: Option<SensitiveString>,
    pub fingerprint: Option<String>,
    pub key_type: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialDetailsInput {
    pub access_key_id: String,
    pub scope: Option<String>,
    pub expires_at_unix: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ItemDetailsInput {
    PaymentCard(CardDetailsInput),
    Identity(IdentityDetailsInput),
    SshKey(SshKeyDetailsInput),
    ApiCredential(ApiCredentialDetailsInput),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CustomFieldInput {
    pub label: String,
    pub kind: CustomFieldKind,
    pub value: Option<SensitiveString>,
    #[serde(default)]
    pub existing_index: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CardDetailsView {
    pub cardholder_name: String,
    pub brand: Option<String>,
    pub card_last4: Option<String>,
    pub has_card_number: bool,
    pub card_number: Option<SensitiveString>,
    pub expiry_month: Option<u8>,
    pub expiry_year: Option<u16>,
    pub has_cvv: bool,
    pub cvv: Option<SensitiveString>,
    pub has_pin: bool,
    pub pin: Option<SensitiveString>,
    pub billing_zip: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct IdentityDetailsView {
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
    pub has_id_number: bool,
    pub id_number: Option<SensitiveString>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SshKeyDetailsView {
    pub public_key: String,
    pub has_private_key: bool,
    pub private_key: Option<SensitiveString>,
    pub fingerprint: Option<String>,
    pub key_type: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialDetailsView {
    pub access_key_id: String,
    pub scope: Option<String>,
    pub expires_at_unix: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ItemDetailsView {
    PaymentCard(CardDetailsView),
    Identity(IdentityDetailsView),
    SshKey(SshKeyDetailsView),
    ApiCredential(ApiCredentialDetailsView),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CustomFieldView {
    pub label: String,
    pub kind: CustomFieldKind,
    pub has_secret: bool,
    pub value: Option<SensitiveString>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasswordHistoryEntryView {
    pub password: SensitiveString,
    pub replaced_at_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ItemSummaryView {
    #[zeroize(skip)]
    pub id: Uuid,
    pub revision: u64,
    pub title: String,
    pub username: String,
    pub item_type: ItemType,
    pub subtitle: String,
    pub has_totp: bool,
    pub has_password: bool,
    pub favorite: bool,
    #[zeroize(skip)]
    pub personal_folder_id: Option<Uuid>,
    pub tags: Vec<String>,
    pub url: Option<String>,
    pub updated_at_unix: i64,
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    pub attachment_count: usize,
    pub trashed_at_unix: Option<i64>,
    #[zeroize(skip)]
    pub linked_item_ids: Vec<Uuid>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ItemView {
    #[zeroize(skip)]
    pub id: Uuid,
    pub revision: u64,
    pub title: String,
    pub username: String,
    pub item_type: ItemType,
    pub subtitle: String,
    pub has_password: bool,
    pub password: Option<SensitiveString>,
    pub has_totp: bool,
    pub totp: Option<SensitiveString>,
    pub details: Option<ItemDetailsView>,
    pub custom_fields: Vec<CustomFieldView>,
    pub password_history_count: usize,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    pub favorite: bool,
    #[zeroize(skip)]
    pub personal_folder_id: Option<Uuid>,
    pub tags: Vec<String>,
    pub trashed_at_unix: Option<i64>,
}

impl std::fmt::Debug for ItemView {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ItemView")
            .field("id", &self.id)
            .field("revision", &self.revision)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("item_type", &self.item_type)
            .field("subtitle", &self.subtitle)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("has_totp", &self.has_totp)
            .field("totp", &self.totp.as_ref().map(|_| "[REDACTED]"))
            .field("details", &self.details)
            .field("custom_fields", &self.custom_fields)
            .field("password_history_count", &self.password_history_count)
            .field("url", &self.url)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("updated_at_unix", &self.updated_at_unix)
            .field("folder_id", &self.folder_id)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FileSummaryView {
    #[zeroize(skip)]
    pub id: Uuid,
    pub revision: u64,
    pub filename: String,
    pub mime_type: String,
    pub byte_len: u32,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    #[zeroize(skip)]
    pub parent_id: Option<Uuid>,
    pub trashed_at_unix: Option<i64>,
}

impl std::fmt::Debug for FileSummaryView {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileSummaryView")
            .field("id", &self.id)
            .field("revision", &self.revision)
            .field("filename", &self.filename)
            .field("mime_type", &self.mime_type)
            .field("byte_len", &self.byte_len)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("updated_at_unix", &self.updated_at_unix)
            .field("folder_id", &self.folder_id)
            .field("parent_id", &self.parent_id)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PersonalFolderView {
    #[zeroize(skip)]
    pub folder_id: Uuid,
    pub revision: u64,
    pub name: String,
    pub updated_at_unix: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopySecretField {
    PrimarySecret,
    CardCvv,
    CardPin,
    CustomField { index: usize },
}

pub type WatchtowerReportView = coyote_vault_core::watchtower::WatchtowerReport;
pub type OnePuxImportReportView = crate::import_1pux::OnePuxImportReport;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySlotView {
    pub slot_id: Uuid,
    pub label: String,
    pub requires_keyfile: bool,
    pub keychain_backed: bool,
    pub has_yubikey: bool,
    pub created_at_unix: i64,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedFolderView {
    pub folder_id: Uuid,
    pub name: String,
    pub key_epoch: u64,
    pub member_count: usize,
    pub is_owner: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncReportView {
    pub inserted: usize,
    pub merged: usize,
    pub unchanged: usize,
    #[serde(default)]
    pub skipped_invalid: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonErrorKind {
    Authentication,
    InvalidInput,
    Unavailable,
    Internal,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonRequest {
    Status,
    InspectVault {
        vault_path: PathBuf,
    },
    InspectRecoveryQr {
        qr_code: SensitiveString,
    },
    GenerateRecoveryQr {
        current: FactorCredentials,
        qr_passphrase: Option<SensitiveString>,
    },
    UnlockWithRecoveryQr {
        vault_path: PathBuf,
        master_password: SensitiveString,
        qr_code: SensitiveString,
        qr_passphrase: Option<SensitiveString>,
        restore_keyfile_path: Option<PathBuf>,
        #[serde(default)]
        enroll_in_keychain: bool,
        use_yubikey: bool,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
        target_slot_id: Option<Uuid>,
    },
    UnlockWithFactors {
        vault_path: PathBuf,
        credentials: FactorCredentials,
        target_slot_id: Option<Uuid>,
    },
    UnlockWithBiometric {
        vault_path: PathBuf,
        slot_id: Option<Uuid>,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
    },
    Lock {
        hard: bool,
    },
    Shutdown,
    InitVault {
        vault_path: PathBuf,
        master_password: SensitiveString,
        label: String,
        keyfile_path: Option<PathBuf>,
        generate_keyfile: bool,
        #[serde(default)]
        store_in_keychain: bool,
    },
    MigrateKeyfileToKeychain {
        current: FactorCredentials,
        shred_source_files: bool,
    },
    ListItems {
        folder_id: Option<Uuid>,
    },
    GetItem {
        id: Uuid,
        reveal: bool,
    },
    AddItem {
        title: String,
        username: String,
        password: SensitiveString,
        #[serde(default)]
        item_type: ItemType,
        #[serde(default)]
        totp: Option<SensitiveString>,
        #[serde(default)]
        details: Option<ItemDetailsInput>,
        #[serde(default)]
        custom_fields: Vec<CustomFieldInput>,
        url: Option<String>,
        notes: Option<String>,
        folder_id: Option<Uuid>,
        #[serde(default)]
        favorite: bool,
        #[serde(default)]
        personal_folder_id: Option<Uuid>,
        #[serde(default)]
        tags: Vec<String>,
    },
    UpdateItem {
        id: Uuid,
        title: String,
        username: String,
        password: Option<SensitiveString>,
        #[serde(default)]
        item_type: ItemType,
        #[serde(default)]
        totp: Option<SensitiveString>,
        #[serde(default)]
        details: Option<ItemDetailsInput>,
        #[serde(default)]
        custom_fields: Option<Vec<CustomFieldInput>>,
        url: Option<String>,
        notes: Option<String>,
        folder_id: Option<Uuid>,
        #[serde(default)]
        favorite: bool,
        #[serde(default)]
        personal_folder_id: Option<Uuid>,
        #[serde(default)]
        tags: Vec<String>,
    },
    DeleteItem {
        id: Uuid,
    },
    GenerateTotp {
        id: Uuid,
    },
    GetPasswordHistory {
        id: Uuid,
    },
    ClearPasswordHistory {
        id: Uuid,
    },
    ListFiles {
        folder_id: Option<Uuid>,
        attached_to: Option<Uuid>,
    },
    AddFileFromPath {
        input_path: PathBuf,
        filename: String,
        mime_type: String,
        notes: Option<String>,
        folder_id: Option<Uuid>,
        parent_id: Option<Uuid>,
    },
    SaveFileToPath {
        file_id: Uuid,
        dest_path: PathBuf,
    },
    GetFileBytes {
        file_id: Uuid,
    },
    UpdateFileMetadata {
        file_id: Uuid,
        filename: String,
        mime_type: String,
        notes: Option<String>,
        folder_id: Option<Uuid>,
        parent_id: Option<Uuid>,
    },
    ReplaceFileFromPath {
        file_id: Uuid,
        input_path: PathBuf,
        filename: Option<String>,
        mime_type: Option<String>,
    },
    DeleteFile {
        file_id: Uuid,
    },
    ListSlots,
    AddUnlockSlot {
        label: String,
        current: FactorCredentials,
        new_password: Option<SensitiveString>,
        new_keyfile_path: Option<PathBuf>,
        generate_keyfile: bool,
        reuse_current_keyfiles: bool,
        yubikey_slot: Option<u8>,
        yubikey_fido2: bool,
        new_yubikey_serial: Option<u32>,
        new_fido2_pin: Option<SensitiveString>,
    },
    RotateMasterPassword {
        current: FactorCredentials,
        new_password: SensitiveString,
    },
    RevokeSlot {
        slot_id: Uuid,
        allow_active: bool,
        current: FactorCredentials,
    },
    EnrollBiometricSlot {
        device_label: String,
        current: FactorCredentials,
        yubikey_slot: Option<u8>,
        yubikey_fido2: bool,
        new_yubikey_serial: Option<u32>,
        new_fido2_pin: Option<SensitiveString>,
    },
    RevokeBiometricSlot {
        slot_id: Uuid,
        allow_active: bool,
        current: FactorCredentials,
    },
    ExportPubkey,
    ListSharedFolders,
    CreateSharedFolder {
        name: String,
    },
    InviteFolderMemberToPath {
        folder_id: Uuid,
        member_label: String,
        recipient: RecipientKeyBundle,
        out_path: PathBuf,
    },
    AcceptFolderInviteFromPath {
        input_path: PathBuf,
    },
    RevokeFolderMemberToPath {
        folder_id: Uuid,
        member_fingerprint: String,
        out_path: PathBuf,
    },
    SyncOutFolderToPath {
        folder_id: Uuid,
        out_path: PathBuf,
    },
    SyncInFolderFromPath {
        input_path: PathBuf,
    },
    SyncExportToPath {
        out_path: PathBuf,
    },
    SyncMergeFromPath {
        input_path: PathBuf,
    },
    SyncDirectory {
        sync_dir: PathBuf,
        folder_id: Option<Uuid>,
    },
    RelaySync {
        folder_id: Option<Uuid>,
    },
    SetRelayToken {
        token: SensitiveString,
    },
    ClearRelayToken,
    ListPersonalFolders,
    CreatePersonalFolder {
        name: String,
    },
    RenamePersonalFolder {
        folder_id: Uuid,
        name: String,
    },
    DeletePersonalFolder {
        folder_id: Uuid,
    },
    GenerateSshKey {
        comment: Option<String>,
    },
    InspectSshKey {
        public_key: Option<String>,
        private_key: Option<SensitiveString>,
    },
    AuditWatchtower,
    CopyItemSecret {
        id: Uuid,
        field: CopySecretField,
    },
    RevealItemSecret {
        id: Uuid,
        field: CopySecretField,
    },
    TrashItem {
        id: Uuid,
    },
    RestoreItem {
        id: Uuid,
    },
    TrashFile {
        file_id: Uuid,
    },
    RestoreFile {
        file_id: Uuid,
    },
    EmptyTrash,
    SetItemFavorite {
        id: Uuid,
        favorite: bool,
    },
    Import1PuxFromPath {
        input_path: PathBuf,
        include_archived: bool,
        include_trashed: bool,
        create_vault_folders: bool,
        dry_run: bool,
    },
    ConfigureAutoSync {
        sync_dir: Option<PathBuf>,
        enabled: bool,
    },
    GetAutoSyncStatus,
    InitSyncV2 {
        sync_dir: PathBuf,
        master_password: SensitiveString,
        enable_auto_sync: bool,
    },
    BootstrapVaultFromSyncDir {
        sync_dir: PathBuf,
        target_vault_path: PathBuf,
        sync_recovery_key: SensitiveString,
        master_password: SensitiveString,
        remember_in_keychain: bool,
        enroll_biometric: bool,
        enable_auto_sync: bool,
    },
    ExportSyncRecoveryKit {
        master_password: SensitiveString,
    },
    RotateSyncChannel {
        sync_dir: PathBuf,
        master_password: SensitiveString,
        purge_old_channel: bool,
    },
    CompactSyncDirectory {
        sync_dir: Option<PathBuf>,
    },
    CompactTombstones {
        max_age_ms: u64,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonResponse {
    Status {
        status: DaemonStatus,
    },
    VaultInspection {
        inspection: VaultInspectionView,
    },
    RecoveryQrInspection {
        inspection: RecoveryQrInspectionView,
    },
    RecoveryQrGenerated {
        qr: RecoveryQrExportView,
    },
    UnlockedWithRecoveryQr {
        slot_id: Uuid,
        item_count: usize,
        state: SessionState,
        restored_keyfile_path: Option<PathBuf>,
        stored_in_keychain: bool,
    },
    Unlocked {
        slot_id: Uuid,
        item_count: usize,
        state: SessionState,
        #[serde(default)]
        used_keychain: bool,
    },
    Locked {
        state: SessionState,
    },
    Initialized {
        slot_id: Uuid,
        keyfile_path: Option<PathBuf>,
        stored_in_keychain: bool,
        public_key: RecipientKeyBundle,
    },
    KeyfileMigrated {
        slot_id: Uuid,
        shredded_paths: Vec<PathBuf>,
    },
    Items {
        items: Vec<ItemSummaryView>,
    },
    Item {
        item: Box<ItemView>,
    },
    ItemAdded {
        id: Uuid,
    },
    ItemUpdated {
        revision: u64,
    },
    TotpCode {
        code: SensitiveString,
        period: u16,
        seconds_remaining: u16,
        digits: u8,
        algorithm: String,
        issuer: Option<String>,
    },
    PasswordHistory {
        entries: Vec<PasswordHistoryEntryView>,
    },
    Files {
        files: Vec<FileSummaryView>,
    },
    FileAdded {
        id: Uuid,
    },
    FileBytes {
        summary: FileSummaryView,
        data_base64: SensitiveString,
    },
    FileUpdated {
        revision: u64,
    },
    Slots {
        slots: Vec<KeySlotView>,
    },
    SlotAdded {
        slot_id: Uuid,
        keyfile_path: Option<PathBuf>,
    },
    PasswordRotated {
        slot_id: Uuid,
    },
    BiometricEnrolled {
        slot_id: Uuid,
    },
    PublicKey {
        public_key: RecipientKeyBundle,
    },
    Folders {
        folders: Vec<SharedFolderView>,
    },
    FolderCreated {
        folder_id: Uuid,
    },
    FolderAccepted {
        folder_id: Uuid,
    },
    SyncReport {
        report: SyncReportView,
    },
    Compacted {
        count: usize,
    },
    PathWritten {
        path: PathBuf,
    },
    PersonalFolders {
        folders: Vec<PersonalFolderView>,
    },
    PersonalFolderCreated {
        folder_id: Uuid,
    },
    PersonalFolderUpdated {
        revision: u64,
    },
    SshKeyGenerated {
        key_type: String,
        public_key: String,
        private_key: SensitiveString,
        fingerprint: String,
    },
    SshKeyInspected {
        key_type: String,
        public_key: String,
        fingerprint: String,
    },
    Watchtower {
        report: WatchtowerReportView,
    },
    SecretValue {
        value: SensitiveString,
    },
    TrashEmptied {
        purged: usize,
    },
    OnePuxImported {
        report: OnePuxImportReportView,
    },
    AutoSyncConfigured {
        enabled: bool,
        sync_dir: Option<PathBuf>,
        last_synced_unix: Option<i64>,
        last_error: Option<String>,
    },
    SyncV2Initialized {
        sync_dir: PathBuf,
        blind_channel_id: String,
        sync_recovery_key: SensitiveString,
        qr_modules: Vec<bool>,
        qr_size: u16,
    },
    VaultBootstrappedFromSync {
        vault_path: PathBuf,
        imported_items: usize,
        imported_files: usize,
        used_keychain: bool,
        biometric_enrolled: bool,
    },
    SyncRecoveryKitExported {
        sync_recovery_key: SensitiveString,
        qr_modules: Vec<bool>,
        qr_size: u16,
        sync_epoch: u64,
    },
    SyncDirectoryCompacted {
        compacted_ops: usize,
        reclaimed_blobs: usize,
    },
    Ack,
    Shutdown,
    Error {
        kind: DaemonErrorKind,
        message: String,
    },
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct AuthBootstrapFile {
    #[zeroize(skip)]
    pub version: u32,
    #[zeroize(skip)]
    pub pid: u32,
    pub endpoint: String,
    pub ipc_key_base64: String,
}

impl AuthBootstrapFile {
    pub fn validate(
        &self,
        runtime_dir: &std::path::Path,
    ) -> Result<(), coyote_vault_core::VaultError> {
        if self.version != FORMAT_VERSION {
            return Err(coyote_vault_core::VaultError::AuthenticationFailed);
        }
        #[cfg(unix)]
        if self.endpoint != crate::ipc::endpoint_string(runtime_dir) {
            return Err(coyote_vault_core::VaultError::AuthenticationFailed);
        }
        #[cfg(windows)]
        {
            let _ = runtime_dir;
            let address: std::net::SocketAddr = self
                .endpoint
                .parse()
                .map_err(|_| coyote_vault_core::VaultError::AuthenticationFailed)?;
            if !address.ip().is_loopback() {
                return Err(coyote_vault_core::VaultError::AuthenticationFailed);
            }
        }
        Ok(())
    }
}

fn zeroize_recipient(recipient: &mut RecipientKeyBundle) {
    recipient.suite.zeroize();
    recipient.x25519_public_key.zeroize();
    recipient.mlkem1024_public_key.zeroize();
}

impl Drop for DaemonRequest {
    fn drop(&mut self) {
        match self {
            Self::UnlockWithFactors { credentials, .. } => credentials.zeroize(),
            Self::InspectRecoveryQr { qr_code } => qr_code.zeroize(),
            Self::GenerateRecoveryQr {
                current,
                qr_passphrase,
            } => {
                current.zeroize();
                qr_passphrase.zeroize();
            }
            Self::MigrateKeyfileToKeychain { current, .. } => current.zeroize(),
            Self::UnlockWithRecoveryQr {
                master_password,
                qr_code,
                qr_passphrase,
                fido2_pin,
                ..
            } => {
                master_password.zeroize();
                qr_code.zeroize();
                qr_passphrase.zeroize();
                fido2_pin.zeroize();
            }
            Self::UnlockWithBiometric { fido2_pin, .. } => fido2_pin.zeroize(),
            Self::InitVault {
                master_password,
                label,
                ..
            } => {
                master_password.zeroize();
                label.zeroize();
            }
            Self::AddItem {
                title,
                username,
                password,
                url,
                notes,
                item_type,
                totp,
                details,
                custom_fields,
                favorite,
                tags,
                ..
            } => {
                title.zeroize();
                username.zeroize();
                password.zeroize();
                item_type.zeroize();
                totp.zeroize();
                details.zeroize();
                custom_fields.zeroize();
                favorite.zeroize();
                tags.zeroize();
                url.zeroize();
                notes.zeroize();
            }
            Self::UpdateItem {
                title,
                username,
                password,
                url,
                notes,
                item_type,
                totp,
                details,
                custom_fields,
                favorite,
                tags,
                ..
            } => {
                title.zeroize();
                username.zeroize();
                password.zeroize();
                item_type.zeroize();
                totp.zeroize();
                details.zeroize();
                custom_fields.zeroize();
                favorite.zeroize();
                tags.zeroize();
                url.zeroize();
                notes.zeroize();
            }
            Self::AddFileFromPath {
                filename,
                mime_type,
                notes,
                ..
            } => {
                filename.zeroize();
                mime_type.zeroize();
                notes.zeroize();
            }
            Self::UpdateFileMetadata {
                filename,
                mime_type,
                notes,
                ..
            } => {
                filename.zeroize();
                mime_type.zeroize();
                notes.zeroize();
            }
            Self::ReplaceFileFromPath {
                filename,
                mime_type,
                ..
            } => {
                filename.zeroize();
                mime_type.zeroize();
            }
            Self::AddUnlockSlot {
                label,
                current,
                new_password,
                new_fido2_pin,
                ..
            } => {
                label.zeroize();
                current.zeroize();
                new_password.zeroize();
                new_fido2_pin.zeroize();
            }
            Self::RotateMasterPassword {
                current,
                new_password,
            } => {
                current.zeroize();
                new_password.zeroize();
            }
            Self::RevokeSlot { current, .. } | Self::RevokeBiometricSlot { current, .. } => {
                current.zeroize();
            }
            Self::EnrollBiometricSlot {
                device_label,
                current,
                new_fido2_pin,
                ..
            } => {
                device_label.zeroize();
                current.zeroize();
                new_fido2_pin.zeroize();
            }
            Self::SetRelayToken { token } => token.zeroize(),
            Self::InitSyncV2 {
                master_password, ..
            }
            | Self::RotateSyncChannel {
                master_password, ..
            }
            | Self::ExportSyncRecoveryKit { master_password } => master_password.zeroize(),
            Self::BootstrapVaultFromSyncDir {
                sync_recovery_key,
                master_password,
                ..
            } => {
                sync_recovery_key.zeroize();
                master_password.zeroize();
            }
            Self::CreatePersonalFolder { name } | Self::RenamePersonalFolder { name, .. } => {
                name.zeroize();
            }
            Self::GenerateSshKey { comment } => comment.zeroize(),
            Self::InspectSshKey {
                public_key,
                private_key,
            } => {
                public_key.zeroize();
                private_key.zeroize();
            }
            Self::CreateSharedFolder { name } => name.zeroize(),
            Self::InviteFolderMemberToPath {
                member_label,
                recipient,
                ..
            } => {
                member_label.zeroize();
                zeroize_recipient(recipient);
            }
            Self::RevokeFolderMemberToPath {
                member_fingerprint, ..
            } => member_fingerprint.zeroize(),
            Self::Status
            | Self::InspectVault { .. }
            | Self::Lock { .. }
            | Self::Shutdown
            | Self::ListItems { .. }
            | Self::GetItem { .. }
            | Self::DeleteItem { .. }
            | Self::GenerateTotp { .. }
            | Self::GetPasswordHistory { .. }
            | Self::ClearPasswordHistory { .. }
            | Self::ListFiles { .. }
            | Self::SaveFileToPath { .. }
            | Self::GetFileBytes { .. }
            | Self::DeleteFile { .. }
            | Self::ListSlots
            | Self::ExportPubkey
            | Self::ListSharedFolders
            | Self::AcceptFolderInviteFromPath { .. }
            | Self::SyncOutFolderToPath { .. }
            | Self::SyncInFolderFromPath { .. }
            | Self::SyncExportToPath { .. }
            | Self::SyncMergeFromPath { .. }
            | Self::SyncDirectory { .. }
            | Self::RelaySync { .. }
            | Self::ClearRelayToken
            | Self::ListPersonalFolders
            | Self::DeletePersonalFolder { .. }
            | Self::AuditWatchtower
            | Self::CopyItemSecret { .. }
            | Self::RevealItemSecret { .. }
            | Self::TrashItem { .. }
            | Self::RestoreItem { .. }
            | Self::TrashFile { .. }
            | Self::RestoreFile { .. }
            | Self::EmptyTrash
            | Self::SetItemFavorite { .. }
            | Self::Import1PuxFromPath { .. }
            | Self::ConfigureAutoSync { .. }
            | Self::GetAutoSyncStatus
            | Self::CompactSyncDirectory { .. }
            | Self::CompactTombstones { .. } => {}
        }
    }
}

impl Drop for DaemonResponse {
    fn drop(&mut self) {
        match self {
            Self::Status { status } => {
                status.daemon_version.zeroize();
                status.biometric_backend.zeroize();
                status.keychain_backend.zeroize();
                status.public_key_fingerprint.zeroize();
            }
            Self::VaultInspection { inspection } => {
                inspection.biometric_backend.zeroize();
                inspection.keychain_backend.zeroize();
            }
            Self::RecoveryQrGenerated { qr } => qr.zeroize(),
            Self::Initialized { public_key, .. } | Self::PublicKey { public_key } => {
                zeroize_recipient(public_key);
            }
            Self::Items { items } => items.zeroize(),
            Self::Item { item } => item.zeroize(),
            Self::Files { files } => files.zeroize(),
            Self::FileBytes {
                summary,
                data_base64,
            } => {
                summary.zeroize();
                data_base64.zeroize();
            }
            Self::Slots { slots } => {
                for slot in slots {
                    slot.label.zeroize();
                }
            }
            Self::Folders { folders } => {
                for folder in folders {
                    folder.name.zeroize();
                }
            }
            Self::TotpCode {
                code,
                algorithm,
                issuer,
                ..
            } => {
                code.zeroize();
                algorithm.zeroize();
                issuer.zeroize();
            }
            Self::PasswordHistory { entries } => entries.zeroize(),
            Self::PersonalFolders { folders } => folders.zeroize(),
            Self::SshKeyGenerated {
                key_type,
                public_key,
                private_key,
                fingerprint,
            } => {
                key_type.zeroize();
                public_key.zeroize();
                private_key.zeroize();
                fingerprint.zeroize();
            }
            Self::SshKeyInspected {
                key_type,
                public_key,
                fingerprint,
            } => {
                key_type.zeroize();
                public_key.zeroize();
                fingerprint.zeroize();
            }
            Self::Watchtower { report } => report.zeroize(),
            Self::SecretValue { value } => value.zeroize(),
            Self::AutoSyncConfigured { last_error, .. } => last_error.zeroize(),
            Self::SyncV2Initialized {
                sync_recovery_key,
                blind_channel_id,
                ..
            } => {
                sync_recovery_key.zeroize();
                blind_channel_id.zeroize();
            }
            Self::SyncRecoveryKitExported {
                sync_recovery_key, ..
            } => sync_recovery_key.zeroize(),
            Self::Error { message, .. } => message.zeroize(),
            Self::Unlocked { .. }
            | Self::RecoveryQrInspection { .. }
            | Self::UnlockedWithRecoveryQr { .. }
            | Self::Locked { .. }
            | Self::ItemAdded { .. }
            | Self::ItemUpdated { .. }
            | Self::FileAdded { .. }
            | Self::FileUpdated { .. }
            | Self::SlotAdded { .. }
            | Self::PasswordRotated { .. }
            | Self::BiometricEnrolled { .. }
            | Self::KeyfileMigrated { .. }
            | Self::FolderCreated { .. }
            | Self::FolderAccepted { .. }
            | Self::SyncReport { .. }
            | Self::Compacted { .. }
            | Self::PathWritten { .. }
            | Self::PersonalFolderCreated { .. }
            | Self::PersonalFolderUpdated { .. }
            | Self::TrashEmptied { .. }
            | Self::OnePuxImported { .. }
            | Self::VaultBootstrappedFromSync { .. }
            | Self::SyncDirectoryCompacted { .. }
            | Self::Ack
            | Self::Shutdown => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::{
        crypto::KdfParams,
        recovery_qr::{RecoveryPassphraseMode, seal_keyfile_bytes_to_recovery_qr},
    };
    use secrecy::SecretString;

    use super::extract_valid_recovery_qr;

    #[test]
    fn recovery_qr_extraction_is_crc_verified_and_ignores_unrelated_text() {
        let passphrase = SecretString::from("recovery parser test passphrase");
        let bundle = seal_keyfile_bytes_to_recovery_qr(
            &[&[0x42; 64]],
            &passphrase,
            RecoveryPassphraseMode::MasterPassword,
            &KdfParams::new_for_testing().unwrap(),
        )
        .unwrap();
        let expected = bundle.compact_code.as_str();
        for input in [
            bundle.grouped_code.clone(),
            format!(
                "Coyote Password-Encrypted Recovery QR (CYQ1)\n{}",
                bundle.grouped_code
            ),
            format!("CYQ1:{}", bundle.grouped_code),
            format!("BACKUP CODE {}", bundle.grouped_code),
        ] {
            let extracted = extract_valid_recovery_qr(&input).unwrap();
            assert_eq!(extracted.as_str(), expected);
        }
        let key_base64 = STANDARD_NO_PAD.encode([0x24; 64]);
        for invalid in [
            "ordinary text",
            "coyoted.auth",
            "{\"token\":\"not-recovery\"}",
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP",
            key_base64.as_str(),
        ] {
            assert!(extract_valid_recovery_qr(invalid).is_none());
        }
    }
}
