// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Typed IPC request/response wire protocol between `coyoted` and thin clients (`coyote`, desktop).
//!
//! Architectural purpose & security invariants:
//! - Defines the complete JSON-serializable command and response contract exchanged over `coyoted`'s
//!   authenticated local IPC channel (Unix domain socket on macOS/Linux, authenticated loopback TCP
//!   on Windows bootstrapped through [`AuthBootstrapFile`]).
//! - Enforces strict schema validation via `#[serde(deny_unknown_fields)]` across wire payloads so
//!   malformed or unexpected fields fail closed before dispatch.
//! - Wraps passwords, PINs, TOTP seeds, private keys, card secrets, API keys, and `CYQ1` recovery
//!   codes in [`SensitiveString`], redacting secrets in `Debug` output and scrubbing sensitive
//!   request and response fields via explicit [`Zeroize`] / [`Drop`] implementations.

use std::path::PathBuf;

pub use coyote_vault_core::{
    drop_share::{CoyoteDropPayload, CoyoteDropTtl},
    envelope::{CustomFieldKind, ItemType, ProviderMode},
    lookout::{CompromisedItemRef, HarvestIncident, HarvestTriggerReason, SecretAccessKind},
    pqc::RecipientKeyBundle,
    ssh::SshKeyAlgorithm,
};
use coyote_vault_core::{
    recovery_qr::{RECOVERY_QR_CODE_CHARS, inspect_recovery_qr},
    storage::FORMAT_VERSION,
};
pub use coyote_vault_integrations::{
    AliasMailboxOption, AliasOptions, AliasRecommendation, AliasSuffixOption, CreatedAlias,
    IntegrationCapabilities, RandomAliasKind,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Wire protocol revision shared by `coyoted`, `coyote`, and `coyote-desktop`.
pub const DAEMON_PROTOCOL_REVISION: u32 = 1;
/// Maximum long-poll wait duration accepted by `WatchVaultActivity` (`25` seconds).
pub const MAX_ACTIVITY_WATCH_TIMEOUT_MS: u64 = 25_000;

/// Non-secret vault activity counter snapshot driving the `2s` system-tray amber ring sweep
/// and `7/10` rapid-access slowdown warnings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivitySnapshotView {
    pub unlocked: bool,
    pub seq: u64,
    #[serde(default)]
    pub vault_generation: u64,
    pub locked_by_harvest_guard: bool,
    #[serde(default)]
    pub recent_secret_targets_in_window: u8,
}

/// High-level unlock posture of the active `coyoted` session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// No open vault or sealed soft-lock capsule resides in daemon memory.
    ColdLocked,
    /// Open `Vault` and DEK are dropped, while a page-locked `SoftCapsule` awaits biometric presence.
    SoftLocked,
    /// Active profile's SQLite `.vault` cache is open in daemon memory.
    Unlocked,
}

/// Summary of a locally registered Vault Profile (`display_name` + `data_dir`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultProfileView {
    pub profile_id: Uuid,
    pub display_name: String,
    pub data_dir: PathBuf,
    pub blind_channel_id: String,
    pub last_opened_unix: i64,
    pub active: bool,
}

/// Serde default helper returning `true` for opt-out boolean fields.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `true`.
const fn default_true() -> bool {
    true
}

/// Non-sensitive reason explaining why the session most recently transitioned to `ColdLocked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LockReasonView {
    HarvestGuard { detected_at_unix: i64 },
    MasterPasswordRequired,
    MasterPasswordPeriodic,
}

/// Live daemon session, hardware capability, sync, security posture, and unlocked-only Distress PIN status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonStatus {
    pub state: SessionState,
    pub daemon_version: String,
    pub protocol_revision: u32,
    pub biometric_backend: String,
    pub biometric_available: bool,
    pub keychain_backend: String,
    pub keychain_available: bool,
    pub relay_helper_available: bool,
    pub active_profile_id: Option<Uuid>,
    pub active_profile_name: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub unlocked_slot_id: Option<Uuid>,
    pub item_count: Option<usize>,
    pub public_key_fingerprint: Option<String>,
    pub vault_generation: u64,
    pub last_synced_unix: Option<i64>,
    pub last_sync_error: Option<String>,
    pub update_required_bytes: Option<u32>,
    pub sync_capsule_rekey_pending: bool,
    /// Populated when the vault was automatically cold-locked by a defensive guard; cleared on next unlock.
    pub last_lock_reason: Option<LockReasonView>,
    /// Unlocked-only timestamp of the last user-authorized full Lookout scan (`None` when locked).
    pub last_lookout_at_unix: Option<i64>,
    /// Unlocked-only health score (`0..=100`) from the last full Lookout scan (`None` when locked).
    pub last_lookout_health_score: Option<u8>,
    /// Unlocked-only count of items flagged during the last full Lookout scan (`None` when locked).
    pub last_lookout_issue_count: Option<usize>,
    /// Unlocked-only nudge flag (`true` when active items exist and `>= 180` days elapsed without a scan).
    pub lookout_scan_overdue: bool,
    /// Unlocked-only unacknowledged anti-harvesting incidents (`Vec::new()` when locked).
    pub unacknowledged_harvest_incidents: Vec<HarvestIncident>,
    /// Exposed strictly as `false` when locked so pre-auth observers cannot detect enrollment.
    pub distress_pin_configured: bool,
    /// Active inactivity auto-lock threshold in seconds (`0` = manual lock only).
    #[serde(default)]
    pub idle_timeout_secs: u64,
    /// Optional fixed wall-clock session ceiling in seconds (`0` = disabled, stay unlocked while active).
    #[serde(default)]
    pub max_lifetime_secs: u64,
    /// Whether locking the OS screen or putting the machine to sleep automatically locks the vault.
    #[serde(default = "default_true")]
    pub lock_on_screen_lock: bool,
    /// Unlocked-only periodic Master Password cadence (`7` days or `30` days; `None` when locked).
    #[serde(default)]
    pub master_password_cadence_secs: Option<u64>,
    /// Unlocked-only Unix timestamp when Master Password re-authentication is next required.
    #[serde(default)]
    pub master_password_due_at_unix: Option<i64>,
    /// Unlocked-only flag (`true` when `<= 2` days remain before Master Password re-authentication).
    #[serde(default)]
    pub master_password_warning_due: bool,
    /// Unlocked-only count (`0..=9`) of distinct secret-bearing targets accessed in the current
    /// anti-harvesting window (`0` when locked).
    #[serde(default)]
    pub recent_secret_targets_in_window: u8,
    /// Unlocked-only flag indicating a rotated CYQ1 Recovery Kit is awaiting confirmation and
    /// superseded-channel cleanup (`false` when locked).
    #[serde(default)]
    pub pending_recovery_kit_rotation: bool,
}

/// Pre-authentication unlock capability inspection for a registered Vault Profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultInspectionView {
    pub profile_id: Option<Uuid>,
    pub display_name: Option<String>,
    pub data_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub data_dir_accessible: bool,
    pub vault_exists: bool,
    pub valid_vault: bool,
    pub biometric_available: bool,
    pub biometric_backend: String,
    pub keychain_available: bool,
    pub keychain_backend: String,
    pub keychain_key_enrolled: bool,
    pub has_human_password_slot: bool,
    pub biometric_enrolled: bool,
    pub biometric_requires_yubikey: bool,
    pub biometric_requires_fido2: bool,
    pub detected_keyfile_path: Option<PathBuf>,
    pub password_requires_keyfile: bool,
    pub password_only_yubikey: bool,
    pub has_yubikey_slot: bool,
    pub has_fido2_slot: bool,
    #[serde(default)]
    pub master_password_required: bool,
}

/// Rendered `CYQ1` Recovery Kit payload containing compact/grouped Base32 codes and QR matrix modules.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RecoveryQrExportView {
    pub compact_code: SensitiveString,
    pub grouped_code: SensitiveString,
    #[zeroize(skip)]
    pub qr_size: usize,
    pub qr_modules: Vec<bool>,
}

/// Non-secret CRC-verified format metadata extracted from a scanned or pasted `CYQ1` code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryQrInspectionView {
    pub version: u8,
}

/// Non-secret summary of an approved browser WebExtension Native Messaging pairing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BrowserPairingView {
    #[zeroize(skip)]
    pub pairing_id: Uuid,
    #[zeroize(skip)]
    pub profile_id: Uuid,
    pub label: String,
    pub browser_family: String,
    pub extension_origin: String,
    #[zeroize(skip)]
    pub created_at_unix: i64,
    #[zeroize(skip)]
    pub last_used_at_unix: Option<i64>,
}

/// Per-request replay-protected WebCrypto `HMAC-SHA256` authentication header submitted by a
/// paired Chrome or Firefox extension via `coyote-nm-host`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BrowserRequestAuth {
    #[zeroize(skip)]
    pub pairing_id: Uuid,
    pub extension_origin: String,
    #[zeroize(skip)]
    pub seq: u64,
    #[zeroize(skip)]
    pub timestamp_ms: i64,
    pub nonce_hex: String,
    pub signature_base64: SensitiveString,
}

/// Non-secret autofill candidate login summary matched against a validated HTTPS or loopback origin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BrowserAutofillCandidateView {
    #[zeroize(skip)]
    pub item_id: Uuid,
    pub title: String,
    pub username: String,
    pub subtitle: String,
    pub url: Option<String>,
    #[zeroize(skip)]
    pub has_password: bool,
    #[zeroize(skip)]
    pub has_totp: bool,
    #[serde(default)]
    #[zeroize(skip)]
    pub require_step_up: bool,
    #[zeroize(skip)]
    pub favorite: bool,
    pub match_rank: String,
}

/// Secret generator variant requested by a paired browser extension (`Password` or `Passphrase`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserSecretGeneratorKind {
    /// Unbiased CSPRNG random character password (`12..=128` characters).
    Password {
        length: u8,
        #[serde(default = "default_true")]
        uppercase: bool,
        #[serde(default = "default_true")]
        lowercase: bool,
        #[serde(default = "default_true")]
        digits: bool,
        #[serde(default = "default_true")]
        symbols: bool,
    },
    /// Unbiased CSPRNG EFF short-wordlist passphrase (`4..=12` words).
    Passphrase {
        word_count: u8,
        #[serde(default = "default_true")]
        capitalize: bool,
        #[serde(default = "default_true")]
        include_digit: bool,
    },
}

/// Secret field selector requested by a paired browser extension for daemon-managed concealed clipboard copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserCopyField {
    /// Copy the origin-matched login item's primary password (`operation = "copy_password"`).
    Password,
    /// Generate and copy the origin-matched login item's current TOTP code (`operation = "copy_totp"`).
    Totp,
}

/// Non-secret WebAuthn passkey metadata exposed on `ItemView` (never contains private key seeds).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasskeySummaryView {
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub algorithm: String,
    #[zeroize(skip)]
    pub created_at_unix: i64,
}

/// Non-secret WebAuthn passkey assertion candidate matched with `0` SQLite decrypts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BrowserPasskeyCandidateView {
    #[zeroize(skip)]
    pub item_id: Uuid,
    pub title: String,
    pub username: String,
    pub rp_id: String,
    pub credential_id_b64url: String,
    pub user_name: String,
    #[zeroize(skip)]
    pub require_step_up: bool,
}

/// Enrolled trusted contact entry submitted when configuring `ADR-036` Emergency Recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardianEnrollmentInput {
    pub label: String,
    pub public_key: RecipientKeyBundle,
}

impl Zeroize for GuardianEnrollmentInput {
    /// Zeroizes `label` and `public_key` buffers in place.
    ///
    /// # Arguments
    /// * `&mut self` - Mutable [`GuardianEnrollmentInput`].
    ///
    /// # Returns
    /// * `()`.
    fn zeroize(&mut self) {
        self.label.zeroize();
        zeroize_recipient(&mut self.public_key);
    }
}

impl Drop for GuardianEnrollmentInput {
    /// Zeroizes [`GuardianEnrollmentInput`] when dropped.
    ///
    /// # Arguments
    /// * `&mut self` - Dropping [`GuardianEnrollmentInput`].
    ///
    /// # Returns
    /// * `()`.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for GuardianEnrollmentInput {}

/// Enrolled trusted contact metadata displayed in the owner's Emergency Recovery policy view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledGuardianView {
    pub guardian_index: u8,
    pub label: String,
    pub fingerprint: String,
    pub public_key: RecipientKeyBundle,
}

impl Zeroize for EnrolledGuardianView {
    /// Zeroizes `label`, `fingerprint`, and `public_key` buffers in place.
    ///
    /// # Arguments
    /// * `&mut self` - Mutable [`EnrolledGuardianView`].
    ///
    /// # Returns
    /// * `()`.
    fn zeroize(&mut self) {
        self.guardian_index = 0;
        self.label.zeroize();
        self.fingerprint.zeroize();
        zeroize_recipient(&mut self.public_key);
    }
}

impl Drop for EnrolledGuardianView {
    /// Zeroizes [`EnrolledGuardianView`] when dropped.
    ///
    /// # Arguments
    /// * `&mut self` - Dropping [`EnrolledGuardianView`].
    ///
    /// # Returns
    /// * `()`.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EnrolledGuardianView {}

/// Owner's active or inactive Trusted Contact Emergency Recovery policy posture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct EmergencyRecoveryStatusView {
    #[zeroize(skip)]
    pub active: bool,
    #[zeroize(skip)]
    pub relationship_id: Option<Uuid>,
    pub owner_display_name: Option<String>,
    #[zeroize(skip)]
    pub policy_epoch: u64,
    #[zeroize(skip)]
    pub threshold: u8,
    #[zeroize(skip)]
    pub total_guardians: u8,
    #[zeroize(skip)]
    pub cooldown_hours: u16,
    pub verification_question: Option<String>,
    pub guardians: Vec<EnrolledGuardianView>,
}

/// Newly sealed `CYGI1-...` Guardian Invite token (and optional written `.coyote-guardian` path)
/// returned per contact after configuring Emergency Recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct IssuedGuardianInviteView {
    #[zeroize(skip)]
    pub guardian_index: u8,
    pub label: String,
    pub fingerprint: String,
    pub invite_token: SensitiveString,
    #[zeroize(skip)]
    pub saved_path: Option<PathBuf>,
}

/// Active waiting-timer recovery claim tracked on a contact's `GuardianPass`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PendingGuardianClaimView {
    pub request_id_hex: String,
    pub recovery_fingerprint: String,
    pub sas_words: [String; 4],
    pub requester_note: Option<String>,
    #[zeroize(skip)]
    pub started_at_unix: i64,
    #[zeroize(skip)]
    pub unlocks_at_unix: i64,
    #[zeroize(skip)]
    pub remaining_seconds: u64,
    #[zeroize(skip)]
    pub ready: bool,
}

/// Trusted Contact Pass held in a guardian's vault (`RecordKind::GuardianPass`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GuardianPassView {
    #[zeroize(skip)]
    pub pass_id: Uuid,
    #[zeroize(skip)]
    pub relationship_id: Uuid,
    pub owner_display_name: String,
    #[zeroize(skip)]
    pub guardian_index: u8,
    pub guardian_fingerprint: String,
    #[zeroize(skip)]
    pub threshold: u8,
    #[zeroize(skip)]
    pub total_guardians: u8,
    #[zeroize(skip)]
    pub cooldown_hours: u16,
    pub verification_question: Option<String>,
    #[zeroize(skip)]
    pub accepted_at_unix: i64,
    pub active_claim: Option<PendingGuardianClaimView>,
}

/// Pre-approval inspection summary for a pasted `CYER1-...` recovery request on a contact's device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct EmergencyRequestInspectionView {
    #[zeroize(skip)]
    pub pass_id: Option<Uuid>,
    #[zeroize(skip)]
    pub relationship_id: Option<Uuid>,
    pub owner_display_name: Option<String>,
    #[zeroize(skip)]
    pub guardian_index: Option<u8>,
    #[zeroize(skip)]
    pub threshold: Option<u8>,
    #[zeroize(skip)]
    pub total_guardians: Option<u8>,
    #[zeroize(skip)]
    pub cooldown_hours: Option<u16>,
    pub verification_question: Option<String>,
    pub request_id_hex: String,
    pub recovery_fingerprint: String,
    pub sas_words: [String; 4],
    pub requester_note: Option<String>,
    pub active_claim: Option<PendingGuardianClaimView>,
    #[zeroize(skip)]
    pub matches_active_claim: bool,
}

/// Per-contact Step-2 `CYEC1-...` challenge ticket extracted locally from `<0x07>.bin` on the
/// recovering device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GuardianChallengeView {
    #[zeroize(skip)]
    pub guardian_index: u8,
    pub recipient_fingerprint: String,
    #[zeroize(skip)]
    pub policy_cooldown_hours: u16,
    pub challenge_token: SensitiveString,
    #[zeroize(skip)]
    pub reply_received: bool,
}

/// Resumable pre-auth emergency recovery ceremony posture persisted in
/// `<state_dir>/emergency-recovery/active.bin` on the recovering device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct EmergencyCeremonyView {
    #[zeroize(skip)]
    pub active: bool,
    #[zeroize(skip)]
    pub data_dir: Option<PathBuf>,
    pub requester_note: Option<String>,
    pub request_token: Option<SensitiveString>,
    pub recovery_fingerprint: Option<String>,
    pub sas_words: Option<[String; 4]>,
    #[zeroize(skip)]
    pub created_at_unix: Option<i64>,
    #[zeroize(skip)]
    pub expires_at_unix: Option<i64>,
    #[zeroize(skip)]
    pub locator_applied: bool,
    #[zeroize(skip)]
    pub relationship_id: Option<Uuid>,
    #[zeroize(skip)]
    pub policy_epoch: Option<u64>,
    #[zeroize(skip)]
    pub threshold: Option<u8>,
    #[zeroize(skip)]
    pub total_guardians: Option<u8>,
    #[zeroize(skip)]
    pub cooldown_hours: Option<u16>,
    pub challenges: Vec<GuardianChallengeView>,
    pub collected_guardian_indices: Vec<u8>,
    #[zeroize(skip)]
    pub ready_to_complete: bool,
}

/// Heap-allocated string wrapper that redacts `Debug` output and zeroizes its UTF-8 buffer on drop.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SensitiveString(pub String);

impl SensitiveString {
    /// Wraps `value` inside a [`SensitiveString`] that zeroizes on drop.
    ///
    /// # Arguments
    /// * `value` - Owned or borrowed UTF-8 string convertible into `String`.
    ///
    /// # Returns
    /// * New [`SensitiveString`] owning the secret text.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Borrows the underlying UTF-8 string slice without cloning.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Shared `&str` slice referencing the wrapped secret text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SensitiveString {
    /// Formats [`SensitiveString`] with a fixed redacted placeholder so secrets never leak to logs.
    ///
    /// # Arguments
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// * [`std::fmt::Result`] after writing `"SensitiveString([REDACTED])"`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SensitiveString([REDACTED])")
    }
}

/// Prepends the canonical `"CYQ1"` prefix to a normalized Base32 recovery payload inside a zeroizing buffer.
///
/// # Arguments
/// * `encoded` - Uppercase Base32 body (`RECOVERY_QR_CODE_CHARS` characters without prefix or separators).
///
/// # Returns
/// * Canonical `CYQ1`-prefixed [`SensitiveString`].
fn canonical_recovery_code(encoded: &str) -> SensitiveString {
    let mut canonical = Zeroizing::new(String::with_capacity(encoded.len() + 4));
    canonical.push_str("CYQ1");
    canonical.push_str(encoded);
    SensitiveString::new(std::mem::take(&mut *canonical))
}

/// Scans arbitrary pasted or OCR-extracted text for a CRC32-valid `CYQ1` recovery code and returns
/// its canonical compact representation.
///
/// # Arguments
/// * `text` - Raw user input, printed kit text, or QR scanner payload.
///
/// # Returns
/// * `Some(SensitiveString)` containing the canonical `CYQ1...` code when a valid CRC-checked payload is found, or `None`.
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
            return Some(canonical_recovery_code(normalized.as_str()));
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
            if buffer.len() == RECOVERY_QR_CODE_CHARS {
                let canonical = canonical_recovery_code(buffer.as_str());
                if inspect_recovery_qr(canonical.as_str()).is_ok() {
                    return Some(canonical);
                }
            }
            if buffer.len() >= RECOVERY_QR_CODE_CHARS {
                break;
            }
        }
    }
    None
}

/// Multi-factor human unlock and step-up verification credentials (`Master Password` + `.key` paths + optional YubiKey/FIDO2).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FactorCredentials {
    pub master_password: SensitiveString,
    #[zeroize(skip)]
    pub keyfile_paths: Vec<PathBuf>,
    #[zeroize(skip)]
    pub default_keyfile_path: Option<PathBuf>,
    pub use_yubikey: bool,
    #[zeroize(skip)]
    pub yubikey_serial: Option<u32>,
    pub fido2_pin: Option<SensitiveString>,
}

impl std::fmt::Debug for FactorCredentials {
    /// Formats [`FactorCredentials`] while redacting `master_password` and `fido2_pin`.
    ///
    /// # Arguments
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// * [`std::fmt::Result`] after writing the redacted debug representation.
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

/// Write-side payment card fields supplied to `AddItem` or `UpdateItem`.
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

/// Write-side personal identity fields supplied to `AddItem` or `UpdateItem`.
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

/// Write-side OpenSSH keypair fields supplied to `AddItem` or `UpdateItem`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SshKeyDetailsInput {
    pub public_key: String,
    pub private_key: Option<SensitiveString>,
    pub fingerprint: Option<String>,
    pub key_type: Option<String>,
    #[serde(default)]
    pub ssh_agent_enabled: bool,
}

/// Write-side API token/credential metadata supplied to `AddItem` or `UpdateItem`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialDetailsInput {
    pub access_key_id: String,
    pub scope: Option<String>,
    pub expires_at_unix: Option<i64>,
}

/// Tagged union of category-specific write-side item detail payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ItemDetailsInput {
    PaymentCard(CardDetailsInput),
    Identity(IdentityDetailsInput),
    SshKey(SshKeyDetailsInput),
    ApiCredential(ApiCredentialDetailsInput),
}

/// Write-side custom field entry (`Text`, `Hidden`, `Url`, or `ItemLink`), supporting in-place secret preservation via `existing_index`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CustomFieldInput {
    pub label: String,
    pub kind: CustomFieldKind,
    pub value: Option<SensitiveString>,
    pub existing_index: Option<usize>,
}

/// Read-side payment card projection concealing `card_number`, `cvv`, and `pin` unless `reveal: true`.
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

/// Read-side identity projection concealing `id_number` unless `reveal: true`.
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

/// Read-side SSH keypair projection concealing `private_key` unless `reveal: true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SshKeyDetailsView {
    pub public_key: String,
    pub has_private_key: bool,
    pub private_key: Option<SensitiveString>,
    pub fingerprint: Option<String>,
    pub key_type: Option<String>,
    #[serde(default)]
    pub ssh_agent_enabled: bool,
}

/// Read-side API credential metadata projection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialDetailsView {
    pub access_key_id: String,
    pub scope: Option<String>,
    pub expires_at_unix: Option<i64>,
}

/// Tagged union of category-specific read-side item detail projections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ItemDetailsView {
    PaymentCard(CardDetailsView),
    Identity(IdentityDetailsView),
    SshKey(SshKeyDetailsView),
    ApiCredential(ApiCredentialDetailsView),
}

/// Read-side custom field projection concealing `Hidden` values when `reveal == false`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CustomFieldView {
    pub label: String,
    pub kind: CustomFieldKind,
    pub has_secret: bool,
    pub value: Option<SensitiveString>,
}

/// Historical password entry returned by `GetPasswordHistory`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasswordHistoryEntryView {
    pub password: SensitiveString,
    pub replaced_at_unix: i64,
}

/// Non-secret item summary row used in virtualized list views, search results, and link edges.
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
    #[serde(default)]
    pub require_step_up: bool,
    pub has_password: bool,
    pub favorite: bool,
    #[zeroize(skip)]
    pub personal_folder_id: Option<Uuid>,
    pub tags: Vec<String>,
    pub url: Option<String>,
    #[serde(default)]
    pub additional_urls: Vec<String>,
    pub updated_at_unix: i64,
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    pub attachment_count: usize,
    #[serde(default)]
    pub attachment_bytes: u64,
    #[serde(default)]
    pub total_size_bytes: u64,
    #[serde(default)]
    pub expires_at_unix: Option<i64>,
    #[serde(default)]
    pub custom_field_labels: Vec<String>,
    pub trashed_at_unix: Option<i64>,
    #[zeroize(skip)]
    pub linked_item_ids: Vec<Uuid>,
    #[serde(default)]
    pub ssh_public_key_blob_base64: Option<String>,
    #[serde(default)]
    pub ssh_fingerprint: Option<String>,
    #[serde(default)]
    pub ssh_agent_enabled: bool,
    #[serde(default)]
    pub has_passkey: bool,
    #[serde(default)]
    pub passkey_rp_id: Option<String>,
    #[serde(default)]
    pub passkey_credential_id_b64url: Option<String>,
    #[serde(default)]
    pub passkey_user_name: Option<String>,
}

/// Scope discriminator for paged [`DaemonRequest::QueryItems`] requests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ItemQueryScope {
    #[default]
    All,
    Favorites,
    Trash,
    Category {
        #[zeroize(skip)]
        item_type: ItemType,
    },
    Personal {
        #[zeroize(skip)]
        folder_id: Uuid,
    },
    Shared {
        #[zeroize(skip)]
        folder_id: Uuid,
    },
    Tag {
        tag: String,
    },
}

pub use crate::summary_index::MAX_QUERY_ITEMS_LIMIT;

/// Parameters for a paged, pre-indexed search/filter/sort query executed inside `coyoted`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ItemQueryParams {
    #[serde(default)]
    pub scope: ItemQueryScope,
    #[serde(default)]
    pub search_query: String,
    #[serde(default)]
    pub sort_by: String,
    #[serde(default)]
    pub require_favorites: bool,
    #[serde(default)]
    pub require_totp: bool,
    #[serde(default)]
    pub require_files: bool,
    #[serde(default)]
    pub exclude_expired: bool,
    #[serde(default)]
    pub now_unix: i64,
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub limit: usize,
    #[zeroize(skip)]
    #[serde(default)]
    pub selected_id: Option<Uuid>,
    #[serde(default)]
    pub include_sidebar_metrics: bool,
}

/// Active item count for a single [`ItemType`] category in the sidebar navigation pane.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CategoryCountView {
    #[zeroize(skip)]
    pub item_type: ItemType,
    pub count: usize,
}

/// Active item count filed inside a single Personal Folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PersonalFolderCountView {
    #[zeroize(skip)]
    pub folder_id: Uuid,
    pub count: usize,
}

/// Active item count carrying a specific tag label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct TagCountView {
    pub tag: String,
    pub count: usize,
}

/// Pre-aggregated active/favorite/trash, category, personal-folder, and sorted-tag counts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SidebarMetricsView {
    pub active_count: usize,
    pub favorite_count: usize,
    pub trash_count: usize,
    pub by_category: Vec<CategoryCountView>,
    pub by_personal_folder: Vec<PersonalFolderCountView>,
    pub sorted_tags: Vec<TagCountView>,
}

/// Paged viewport response from [`DaemonRequest::QueryItems`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ItemQueryPageView {
    pub items: Vec<ItemSummaryView>,
    pub offset: usize,
    pub total_matched: usize,
    pub scope_total: usize,
    pub total_items: usize,
    #[zeroize(skip)]
    pub selected_index: Option<usize>,
    #[zeroize(skip)]
    pub prev_item_id: Option<Uuid>,
    #[zeroize(skip)]
    pub next_item_id: Option<Uuid>,
    #[zeroize(skip)]
    pub first_active_item_id: Option<Uuid>,
    pub sidebar_metrics: Option<SidebarMetricsView>,
}

/// Resolved outgoing or incoming `CustomFieldKind::ItemLink` edge for the Detail Inspector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct LinkedItemEdgeView {
    pub label: String,
    pub incoming: bool,
    pub item: ItemSummaryView,
}

/// Full single-item detail projection returned by `GetItem`, concealing secrets unless `reveal: true`.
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
    #[serde(default)]
    pub require_step_up: bool,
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
    #[serde(default)]
    pub passkey: Option<PasskeySummaryView>,
}

impl std::fmt::Debug for ItemView {
    /// Formats [`ItemView`] while redacting `password`, `totp`, and `notes`.
    ///
    /// # Arguments
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// * [`std::fmt::Result`] after writing the redacted debug struct.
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

/// Encrypted file or attachment metadata summary returned by `ListFiles` and `GetFileBytes`.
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
    /// Formats [`FileSummaryView`] while redacting any optional `notes` text.
    ///
    /// # Arguments
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// * [`std::fmt::Result`] after writing the redacted debug struct.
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

/// Non-secret metadata for a user-created Personal Folder inside the vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PersonalFolderView {
    #[zeroize(skip)]
    pub folder_id: Uuid,
    pub revision: u64,
    pub name: String,
    pub updated_at_unix: i64,
}

/// Selector identifying which concealed secret field `CopyItemSecret` or `RevealItemSecret` reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopySecretField {
    PrimarySecret,
    CardCvv,
    CardPin,
    CustomField { index: usize },
}

/// Explicit user presence / credential re-verification required before running full-vault scans
/// (`AuditLookout`) or full-vault exports (`ExportVaultToPath`).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum StepUpAuth {
    Biometric {
        #[zeroize(skip)]
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
    },
    HumanCredentials {
        credentials: FactorCredentials,
    },
}

impl std::fmt::Debug for StepUpAuth {
    /// Formats [`StepUpAuth`] while redacting `fido2_pin` and embedded [`FactorCredentials`].
    ///
    /// # Arguments
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// * [`std::fmt::Result`] after writing the redacted debug variant.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Biometric {
                yubikey_serial,
                fido2_pin,
            } => formatter
                .debug_struct("StepUpAuth::Biometric")
                .field("yubikey_serial", yubikey_serial)
                .field("fido2_pin", &fido2_pin.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::HumanCredentials { credentials } => formatter
                .debug_struct("StepUpAuth::HumanCredentials")
                .field("credentials", credentials)
                .finish(),
        }
    }
}

/// Supported archive formats for authorized full-vault exports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    OnePux,
    Kdbx,
    Csv,
    CxfEncrypted,
    CxfJson,
}

impl ExportFormat {
    /// Returns the canonical lowercase file extension without a leading dot (`"1pux"`, `"kdbx"`,
    /// `"csv"`, `"coyote-cxf"`, or `"cxf"`).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Static lowercase file extension slice `&'static str`.
    pub fn extension(self) -> &'static str {
        match self {
            Self::OnePux => "1pux",
            Self::Kdbx => "kdbx",
            Self::Csv => "csv",
            Self::CxfEncrypted => "coyote-cxf",
            Self::CxfJson => "cxf",
        }
    }

    /// Indicates whether the exported archive is encrypted at rest (`true` for `KDBX 4.0` and
    /// encrypted FIDO `CXF` containers).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` for [`Self::Kdbx`] and [`Self::CxfEncrypted`]; `false` for unencrypted `.1pux`,
    ///   `.csv`, or `.cxf` exports.
    pub fn is_encrypted(self) -> bool {
        matches!(self, Self::Kdbx | Self::CxfEncrypted)
    }
}

/// Summary of a completed full-vault export operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportVaultReportView {
    pub path: PathBuf,
    pub format: ExportFormat,
    pub exported_items: usize,
    pub exported_files: usize,
    pub exported_folders: usize,
    pub encrypted: bool,
    /// Encrypted files/attachments that the chosen format cannot carry (CSV only).
    #[serde(default)]
    pub omitted_files: usize,
    /// Password-history entries that the chosen format cannot carry (CSV only).
    #[serde(default)]
    pub omitted_password_history_entries: usize,
    /// Descriptive CSV cells starting with `=`, `+`, `-`, `@`, tab, or carriage return that were
    /// prefixed with `'` so spreadsheet apps display them as text instead of running a formula.
    /// Password and TOTP cells are never modified.
    #[serde(default)]
    pub spreadsheet_neutralized_cells: usize,
    /// Password or TOTP cells that begin with a formula character and were kept byte-exact;
    /// the UI warns that this file must not be opened in a spreadsheet app.
    #[serde(default)]
    pub formula_like_secret_cells: usize,
}

/// Wire-protocol alias for [`coyote_vault_core::lookout::LookoutReport`].
pub type LookoutReportView = coyote_vault_core::lookout::LookoutReport;
/// Wire-protocol alias for [`crate::import_1pux::OnePuxImportReport`].
pub type OnePuxImportReportView = crate::import_1pux::OnePuxImportReport;
/// Wire-protocol alias for [`crate::import_kdbx::KdbxImportReport`].
pub type KdbxImportReportView = crate::import_kdbx::KdbxImportReport;

/// Summary of a completed FIDO Credential Exchange Format (`CXF`) passkey import.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CxfImportReportView {
    pub imported_items: usize,
    pub skipped_duplicates: usize,
    pub skipped_non_passkey_items: usize,
}

/// Progress phase of an opt-in Lookout data-breach check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum BreachAuditPhase {
    Idle,
    CheckingPasswords,
    CheckingSiteCatalog,
    CheckingAccounts,
    Completed,
    Cancelled,
    Failed,
}

/// Non-secret breach intelligence findings projected for a single active vault item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ItemBreachFindingView {
    #[zeroize(skip)]
    pub item_id: Uuid,
    pub pwned_password_count: u64,
    pub site_breach_names: Vec<String>,
    pub account_breach_names: Vec<String>,
    pub checked_at_unix: i64,
}

/// Live progress and cached results of Lookout's opt-in data-breach check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BreachAuditStatusView {
    pub running: bool,
    #[zeroize(skip)]
    pub phase: BreachAuditPhase,
    pub completed_steps: usize,
    pub total_steps: usize,
    pub checked_at_unix: Option<i64>,
    pub compromised_passwords: usize,
    pub breached_sites: usize,
    pub breached_accounts: usize,
    pub error_message: Option<String>,
    pub findings: Vec<ItemBreachFindingView>,
}

/// Unlocked-only metadata summary of an enrolled vault unlock slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySlotView {
    pub slot_id: Uuid,
    pub label: String,
    pub requires_keyfile: bool,
    pub keychain_backed: bool,
    pub has_yubikey: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yubikey_factor_label: Option<String>,
    pub created_at_unix: i64,
    pub active: bool,
}

/// Unlocked-only summary of a post-quantum shared folder and its membership epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedFolderView {
    pub folder_id: Uuid,
    pub name: String,
    pub key_epoch: u64,
    pub member_count: usize,
    pub is_owner: bool,
}

/// Unlocked-only non-secret roster entry for a post-quantum shared folder member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SharedFolderMemberView {
    pub label: String,
    pub fingerprint: String,
    #[zeroize(skip)]
    pub is_owner: bool,
}

/// Non-secret counters summarizing a foreground `SyncDataDirectory` merge pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncReportView {
    pub inserted: usize,
    pub merged: usize,
    pub unchanged: usize,
    pub skipped_invalid: usize,
}

/// Structured IPC error category enabling thin clients to distinguish authentication, input,
/// availability, update-required, anti-harvest cold-lock, and step-up prompts cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonErrorKind {
    Authentication,
    InvalidInput,
    Unavailable,
    Internal,
    UpdateRequired,
    HarvestLocked,
    StepUpRequired,
}

/// Tagged IPC command envelope sent from thin clients (`coyote` CLI, `coyote-desktop`) to `coyoted`.
///
/// Encompasses profile discovery, vault creation and `CYQ1` data-folder connection, multi-factor
/// and biometric unlock/lock lifecycle, Distress PIN enrollment and verification, paged item/file
/// CRUD, TOTP and SSH key utilities, Personal and post-quantum Shared Folders, `.1pux` / `.kdbx`
/// imports and authorized exports, blind-pool sync/compaction, activity long-polling, and
/// SimpleLogin / Lookout data-breach integrations. Zeroizes all secret-bearing variants on drop.
#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonRequest {
    Ping,
    Status,
    ListProfiles,
    InspectProfile {
        profile_id: Option<Uuid>,
    },
    InspectRecoveryQr {
        qr_code: SensitiveString,
    },
    GenerateRecoveryQr {
        current: FactorCredentials,
    },
    CreateVault {
        display_name: String,
        data_dir: PathBuf,
        master_password: SensitiveString,
        label: String,
        keyfile_path: Option<PathBuf>,
        remember_in_keychain: bool,
        enroll_biometric: bool,
    },
    ConnectVaultDataFolder {
        display_name: Option<String>,
        data_dir: PathBuf,
        recovery_qr_code: SensitiveString,
        master_password: SensitiveString,
        remember_in_keychain: bool,
        keyfile_path: Option<PathBuf>,
        enroll_biometric: bool,
    },
    UnlockWithFactors {
        profile_id: Option<Uuid>,
        credentials: FactorCredentials,
        target_slot_id: Option<Uuid>,
    },
    UnlockWithBiometric {
        profile_id: Option<Uuid>,
        slot_id: Option<Uuid>,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
    },
    Lock {
        hard: bool,
    },
    LockRequireMasterPassword,
    ReverifyMasterPassword {
        current: FactorCredentials,
    },
    SetMasterPasswordCadence {
        cadence_secs: u64,
        #[serde(default)]
        current: Option<FactorCredentials>,
    },
    SetSoftLockPolicy {
        allow_soft_lock: bool,
    },
    SetSessionTimeouts {
        idle_timeout_secs: u64,
        #[serde(default)]
        max_lifetime_secs: u64,
        #[serde(default = "default_true")]
        lock_on_screen_lock: bool,
    },
    SetDistressPin {
        current: FactorCredentials,
        distress_pin: SensitiveString,
    },
    GetDistressStatus,
    VerifyDistressPin {
        candidate_pin: SensitiveString,
    },
    ClearDistressPin {
        current: FactorCredentials,
    },
    NeutralizeExternalDistress {
        active: bool,
    },
    ExportDeviceKeyBackup {
        current: FactorCredentials,
        out_path: PathBuf,
    },
    Shutdown,
    ListItems {
        folder_id: Option<Uuid>,
    },
    QueryItems {
        query: Box<ItemQueryParams>,
    },
    GetItemSummaries {
        ids: Vec<Uuid>,
    },
    GetLinkedItems {
        id: Uuid,
    },
    GetItemSummary {
        id: Uuid,
    },
    GetItem {
        id: Uuid,
        reveal: bool,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    AuthorizeItemStepUp {
        item_id: Uuid,
        step_up_auth: StepUpAuth,
    },
    GetSshAgentStatus,
    SetSshAgentConfig {
        enabled: bool,
        confirm_every_sign: bool,
    },
    AuthorizeSshAgentKey {
        item_id: Uuid,
        step_up_auth: StepUpAuth,
    },
    AddItem {
        title: String,
        username: String,
        password: SensitiveString,
        item_type: ItemType,
        totp: Option<SensitiveString>,
        details: Option<ItemDetailsInput>,
        custom_fields: Vec<CustomFieldInput>,
        url: Option<String>,
        notes: Option<String>,
        folder_id: Option<Uuid>,
        favorite: bool,
        personal_folder_id: Option<Uuid>,
        tags: Vec<String>,
        #[serde(default)]
        require_step_up: bool,
    },
    UpdateItem {
        id: Uuid,
        title: String,
        username: String,
        password: Option<SensitiveString>,
        item_type: ItemType,
        totp: Option<SensitiveString>,
        details: Option<ItemDetailsInput>,
        custom_fields: Option<Vec<CustomFieldInput>>,
        url: Option<String>,
        notes: Option<String>,
        #[serde(default)]
        keep_existing_notes: bool,
        folder_id: Option<Uuid>,
        favorite: bool,
        personal_folder_id: Option<Uuid>,
        tags: Vec<String>,
        #[serde(default)]
        require_step_up: Option<bool>,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    DeleteItem {
        id: Uuid,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    GenerateTotp {
        id: Uuid,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    GetPasswordHistory {
        id: Uuid,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    ClearPasswordHistory {
        id: Uuid,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    ListFiles {
        folder_id: Option<Uuid>,
        attached_to: Option<Uuid>,
    },
    GetFileInfo {
        file_id: Uuid,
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
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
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
    ListFolderMembers {
        folder_id: Uuid,
    },
    UnshareFolderItem {
        id: Uuid,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    UnshareFolderFile {
        file_id: Uuid,
    },
    CreateCoyoteDrop {
        item_id: Uuid,
        recipient_contact_path: Option<PathBuf>,
        #[serde(default)]
        use_passphrase: bool,
        ttl: coyote_vault_core::drop_share::CoyoteDropTtl,
        #[serde(default)]
        sender_note: Option<String>,
        #[serde(default)]
        output_path: Option<PathBuf>,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    OpenCoyoteDrop {
        token_or_path: SensitiveString,
        #[serde(default)]
        passphrase: Option<SensitiveString>,
    },
    CreateSharedFolder {
        name: String,
    },
    InviteFolderMemberToPath {
        folder_id: Uuid,
        member_label: String,
        recipient: RecipientKeyBundle,
        out_path: PathBuf,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    AcceptFolderInviteFromPath {
        input_path: PathBuf,
    },
    RevokeFolderMemberToPath {
        folder_id: Uuid,
        member_fingerprint: String,
        out_path: PathBuf,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    SyncDataDirectory {
        folder_id: Option<Uuid>,
        #[serde(default)]
        shared_dir: Option<PathBuf>,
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
        #[serde(default)]
        algorithm: coyote_vault_core::ssh::SshKeyAlgorithm,
        comment: Option<String>,
    },
    InspectSshKey {
        public_key: Option<String>,
        private_key: Option<SensitiveString>,
    },
    AuditLookout {
        auth: StepUpAuth,
    },
    SnoozeLookoutNudge,
    AcknowledgeHarvestIncident {
        incident_id: Uuid,
        auth: StepUpAuth,
    },
    ExportVaultToPath {
        auth: StepUpAuth,
        format: ExportFormat,
        out_path: PathBuf,
        kdbx_password: Option<SensitiveString>,
        include_trashed: bool,
    },
    CopyItemSecret {
        id: Uuid,
        field: CopySecretField,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    RevealItemSecret {
        id: Uuid,
        field: CopySecretField,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
    },
    TrashItem {
        id: Uuid,
        #[serde(default)]
        step_up_auth: Option<StepUpAuth>,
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
    ImportKdbxFromPath {
        input_path: PathBuf,
        #[serde(default)]
        kdbx_password: Option<SensitiveString>,
        #[serde(default)]
        keyfile_path: Option<PathBuf>,
        include_recycle_bin: bool,
        create_group_folders: bool,
        dry_run: bool,
    },
    ImportCxfFromPath {
        input_path: PathBuf,
        #[serde(default)]
        passphrase: Option<SensitiveString>,
        dry_run: bool,
    },
    RotateRecoveryKit {
        current: FactorCredentials,
    },
    RetrievePendingRecoveryKit {
        current: FactorCredentials,
    },
    FinalizeRecoveryKitRotation,
    CompactDataDirectory,
    CompactTombstones {
        max_age_ms: u64,
    },
    WatchVaultActivity {
        since_seq: u64,
        #[serde(default)]
        since_vault_generation: Option<u64>,
        known_unlocked: bool,
        timeout_ms: u64,
    },
    GetIntegrationCapabilities,
    UpdateIntegrationSettings {
        simplelogin_mode: ProviderMode,
        simplelogin_api_key: Option<SensitiveString>,
        #[serde(default)]
        clear_simplelogin_key: bool,
        simplelogin_base_url: Option<String>,
        #[serde(default)]
        simplelogin_default_mailbox_ids: Vec<u64>,
        simplelogin_share_hostname: bool,
        hibp_account_mode: ProviderMode,
        hibp_api_key: Option<SensitiveString>,
        #[serde(default)]
        clear_hibp_key: bool,
        hibp_rpm_limit: u16,
        #[serde(default)]
        hibp_raw_dump_path: Option<PathBuf>,
        #[serde(default)]
        clear_hibp_raw_dump_path: bool,
    },
    FetchAliasOptions {
        url_or_host: Option<String>,
        title: Option<String>,
    },
    CreateRandomAlias {
        kind: RandomAliasKind,
        note: Option<String>,
    },
    CreateCustomAlias {
        alias_prefix: String,
        signed_suffix: String,
        #[serde(default)]
        mailbox_ids: Vec<u64>,
        note: Option<String>,
        #[serde(default)]
        name: Option<String>,
    },
    StartBreachAudit {
        #[serde(default)]
        auth: Option<StepUpAuth>,
        #[serde(default)]
        force_refresh: bool,
    },
    GetBreachAuditStatus,
    CancelBreachAudit,
    GetEmergencyRecoveryStatus,
    ExportContactCardToPath {
        out_path: PathBuf,
    },
    LoadContactCardFromPath {
        input_path: PathBuf,
    },
    ConfigureEmergencyRecovery {
        #[serde(default)]
        owner_display_name: Option<String>,
        threshold: u8,
        cooldown_hours: u16,
        #[serde(default)]
        verification_question: Option<String>,
        guardians: Vec<GuardianEnrollmentInput>,
        #[serde(default)]
        invite_out_dir: Option<PathBuf>,
        current: FactorCredentials,
    },
    SaveGuardianInviteToPath {
        invite_token: SensitiveString,
        out_path: PathBuf,
    },
    DisableEmergencyRecovery {
        current: FactorCredentials,
    },
    AcceptGuardianInvite {
        invite_token: SensitiveString,
    },
    AcceptGuardianInviteFromPath {
        input_path: PathBuf,
    },
    ListGuardianPasses,
    DeleteGuardianPass {
        pass_id: Uuid,
    },
    InspectEmergencyRecoveryRequest {
        #[serde(default)]
        pass_id: Option<Uuid>,
        request_token: SensitiveString,
    },
    StartGuardianRecoveryClaim {
        pass_id: Uuid,
        request_token: SensitiveString,
        current: FactorCredentials,
    },
    ExportGuardianLocatorToken {
        pass_id: Uuid,
        request_token: SensitiveString,
        current: FactorCredentials,
    },
    ApproveGuardianRecoveryShare {
        pass_id: Uuid,
        challenge_token: SensitiveString,
        current: FactorCredentials,
    },
    CancelGuardianRecoveryClaim {
        pass_id: Uuid,
    },
    BeginEmergencyRecoveryCeremony {
        data_dir: PathBuf,
        #[serde(default)]
        requester_note: Option<String>,
    },
    ResumeEmergencyRecoveryCeremony,
    ApplyEmergencyLocatorToken {
        locator_token: SensitiveString,
    },
    SubmitEmergencyShareReply {
        reply_token: SensitiveString,
    },
    CompleteEmergencyRecovery {
        #[serde(default)]
        display_name: Option<String>,
        new_master_password: SensitiveString,
        remember_in_keychain: bool,
        #[serde(default)]
        keyfile_path: Option<PathBuf>,
        #[serde(default)]
        enroll_biometric: bool,
    },
    CancelEmergencyRecoveryCeremony,
    BeginBrowserPairing {
        label: String,
    },
    ListBrowserPairings,
    RevokeBrowserPairing {
        pairing_id: Uuid,
    },
    InstallBrowserNativeHost {
        #[serde(default)]
        chrome_extension_ids: Vec<String>,
        #[serde(default)]
        firefox_extension_ids: Vec<String>,
    },
    BrowserBridgeStatus {
        extension_origin: String,
        #[serde(default)]
        auth: Option<BrowserRequestAuth>,
    },
    CompleteBrowserPairing {
        extension_origin: String,
        pairing_code: SensitiveString,
        #[serde(default)]
        browser_label: Option<String>,
    },
    BrowserUnlockWithBiometric {
        extension_origin: String,
        auth: BrowserRequestAuth,
    },
    BrowserListAutofillCandidates {
        extension_origin: String,
        auth: BrowserRequestAuth,
        tab_origin: String,
        #[serde(default)]
        search_query: Option<String>,
    },
    BrowserFillAutofillCredential {
        extension_origin: String,
        auth: BrowserRequestAuth,
        tab_origin: String,
        item_id: Uuid,
    },
    BrowserCopyAutofillSecret {
        extension_origin: String,
        auth: BrowserRequestAuth,
        tab_origin: String,
        item_id: Uuid,
        copy_field: BrowserCopyField,
    },
    BrowserLockVault {
        extension_origin: String,
        auth: BrowserRequestAuth,
    },
    BrowserRevokeSelf {
        extension_origin: String,
        auth: BrowserRequestAuth,
    },
    BrowserGenerateSecret {
        extension_origin: String,
        auth: BrowserRequestAuth,
        kind: BrowserSecretGeneratorKind,
    },
    BrowserCreateEmailAlias {
        extension_origin: String,
        auth: BrowserRequestAuth,
        tab_origin: String,
        kind: RandomAliasKind,
    },
    BrowserSaveLogin {
        extension_origin: String,
        auth: BrowserRequestAuth,
        tab_origin: String,
        title: String,
        username: String,
        password: SensitiveString,
    },
    BrowserListPasskeyCandidates {
        extension_origin: String,
        auth: BrowserRequestAuth,
        tab_origin: String,
        #[serde(default)]
        rp_id: Option<String>,
        #[serde(default)]
        allow_credential_ids: Vec<String>,
    },
    BrowserCreatePasskey {
        extension_origin: String,
        auth: BrowserRequestAuth,
        tab_origin: String,
        rp_id: String,
        rp_name: String,
        user_handle_b64url: String,
        user_name: String,
        user_display_name: String,
        challenge_b64url: String,
        algorithm: coyote_vault_core::passkey::PasskeyAlgorithm,
        #[serde(default)]
        exclude_credential_ids: Vec<String>,
    },
    BrowserGetPasskeyAssertion {
        extension_origin: String,
        auth: BrowserRequestAuth,
        tab_origin: String,
        item_id: Uuid,
        rp_id: String,
        challenge_b64url: String,
    },
}

/// Tagged IPC response envelope returned by `coyoted` for a completed [`DaemonRequest`].
///
/// Pairs structured views (`Status`, `QueriedItems`, `Item`, `TotpCode`, `SecretValue`, `Lookout`,
/// import/export/sync reports, and `Error { kind, message }`) with deterministic [`Drop`]
/// zeroization so decrypted records, TOTP codes, SSH keys, and `CYQ1` codes scrub immediately after
/// frame serialization or client receipt.
#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonResponse {
    Pong {
        daemon_version: String,
        protocol_revision: u32,
    },
    Status {
        status: DaemonStatus,
    },
    Profiles {
        profiles: Vec<VaultProfileView>,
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
    VaultCreated {
        profile: VaultProfileView,
        slot_id: Uuid,
        recovery_qr: RecoveryQrExportView,
        public_key: RecipientKeyBundle,
        stored_in_keychain: bool,
        keyfile_path: Option<PathBuf>,
        biometric_enrolled: bool,
    },
    VaultConnected {
        profile: VaultProfileView,
        slot_id: Uuid,
        imported_items: usize,
        imported_files: usize,
        used_keychain: bool,
        keyfile_path: Option<PathBuf>,
        biometric_enrolled: bool,
    },
    Unlocked {
        profile: VaultProfileView,
        slot_id: Uuid,
        item_count: usize,
        state: SessionState,
        used_keychain: bool,
    },
    Locked {
        state: SessionState,
    },
    Items {
        items: Vec<ItemSummaryView>,
    },
    QueriedItems {
        page: Box<ItemQueryPageView>,
    },
    LinkedItems {
        links: Vec<LinkedItemEdgeView>,
    },
    ItemSummary {
        item: Box<ItemSummaryView>,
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
    FileInfo {
        file: FileSummaryView,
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
    FolderMembers {
        folder_id: Uuid,
        name: String,
        key_epoch: u64,
        members: Vec<SharedFolderMemberView>,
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
    Lookout {
        report: LookoutReportView,
    },
    SecretValue {
        value: SensitiveString,
    },
    SecretCopied,
    TrashEmptied {
        purged: usize,
    },
    OnePuxImported {
        report: OnePuxImportReportView,
    },
    KdbxImported {
        report: KdbxImportReportView,
    },
    CxfImported {
        report: CxfImportReportView,
    },
    VaultExported {
        report: ExportVaultReportView,
    },
    RecoveryKitRotated {
        profile: VaultProfileView,
        qr: RecoveryQrExportView,
    },
    DataDirectoryCompacted {
        compacted_groups: usize,
        reclaimed_blobs: usize,
    },
    DistressStatus {
        configured: bool,
    },
    DistressPinVerified {
        matches: bool,
    },
    VaultActivity {
        activity: ActivitySnapshotView,
    },
    IntegrationCapabilities {
        capabilities: IntegrationCapabilities,
    },
    AliasOptions {
        options: AliasOptions,
    },
    AliasCreated {
        created: CreatedAlias,
    },
    BreachAuditStatus {
        status: BreachAuditStatusView,
    },
    EmergencyRecoveryStatus {
        status: EmergencyRecoveryStatusView,
    },
    ContactCardLoaded {
        label_hint: Option<String>,
        fingerprint: String,
        public_key: RecipientKeyBundle,
    },
    EmergencyRecoveryConfigured {
        status: EmergencyRecoveryStatusView,
        invites: Vec<IssuedGuardianInviteView>,
    },
    GuardianPassAccepted {
        pass: GuardianPassView,
    },
    GuardianPasses {
        passes: Vec<GuardianPassView>,
    },
    GuardianPassUpdated {
        pass: GuardianPassView,
    },
    EmergencyRecoveryRequestInspected {
        inspection: EmergencyRequestInspectionView,
    },
    EmergencyTokenIssued {
        token: SensitiveString,
    },
    EmergencyRecoveryCeremonyStatus {
        ceremony: Box<EmergencyCeremonyView>,
    },
    EmergencyRecoveryCompleted {
        profile: VaultProfileView,
        slot_id: Uuid,
        recovery_qr: RecoveryQrExportView,
        imported_items: usize,
        imported_files: usize,
        used_keychain: bool,
        keyfile_path: Option<PathBuf>,
        biometric_enrolled: bool,
    },
    BrowserPairingTicketIssued {
        pairing_code: SensitiveString,
        expires_at_unix: i64,
        label: String,
    },
    BrowserPairings {
        pairings: Vec<BrowserPairingView>,
    },
    BrowserNativeHostInstalled {
        host_binary_path: PathBuf,
        written_manifests: Vec<PathBuf>,
    },
    BrowserBridgeState {
        state: SessionState,
        paired: bool,
        #[serde(default)]
        pairing_revoked: bool,
        pairing_label: Option<String>,
        biometric_unlock_available: bool,
        active_profile_name: Option<String>,
        simplelogin_configured: bool,
    },
    BrowserPairingCompleted {
        profile_id: Uuid,
        pairing: BrowserPairingView,
        pairing_secret_base64: SensitiveString,
    },
    BrowserPairingRevoked,
    BrowserAutofillCandidates {
        origin: String,
        candidates: Vec<BrowserAutofillCandidateView>,
    },
    BrowserAutofillPayload {
        item_id: Uuid,
        title: String,
        username: String,
        password: SensitiveString,
        totp_code: Option<SensitiveString>,
    },
    FileUnshared {
        file_id: Uuid,
    },
    CoyoteDropCreated {
        token: SensitiveString,
        passphrase: Option<SensitiveString>,
        expires_at_unix: i64,
        output_path: Option<PathBuf>,
    },
    CoyoteDropOpened {
        payload: Box<coyote_vault_core::drop_share::CoyoteDropPayload>,
    },
    SshAgentStatus {
        enabled: bool,
        listening: bool,
        confirm_every_sign: bool,
        socket_path: String,
    },
    BrowserPasskeyCandidates {
        origin: String,
        rp_id: String,
        candidates: Vec<BrowserPasskeyCandidateView>,
    },
    BrowserPasskeyCreated {
        item_id: Uuid,
        credential_id_b64url: String,
        user_handle_b64url: String,
        client_data_json_b64url: String,
        attestation_object_b64url: String,
        authenticator_data_b64url: String,
        public_key_cose_b64url: String,
        algorithm: String,
    },
    BrowserPasskeyAssertion {
        credential_id_b64url: String,
        user_handle_b64url: String,
        authenticator_data_b64url: String,
        client_data_json_b64url: String,
        signature_b64url: String,
    },
    Ack,
    Shutdown,
    Error {
        kind: DaemonErrorKind,
        message: String,
    },
}

/// Private `0600` IPC bootstrap metadata file (`coyoted.auth`) pairing the daemon's active socket
/// or loopback TCP endpoint with its per-instance Base64 IPC session key.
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
    /// Verifies that `version` matches `FORMAT_VERSION` and that `endpoint` resolves to the
    /// expected Unix domain socket in `runtime_dir` (Unix) or a strict loopback IP socket (Windows).
    ///
    /// # Arguments
    /// * `runtime_dir` - Expected private daemon runtime directory hosting the Unix socket.
    ///
    /// # Returns
    /// * `Ok(())` when the bootstrap metadata is authentic and local, or `Err(VaultError::AuthenticationFailed)` on mismatch.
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

/// Scrubs the suite string and encoded X25519 / ML-KEM-1024 public-key strings inside a [`RecipientKeyBundle`].
///
/// # Arguments
/// * `recipient` - Mutable [`RecipientKeyBundle`] to zeroize in place.
///
/// # Returns
/// * `()` after zeroizing all heap strings in `recipient`.
fn zeroize_recipient(recipient: &mut RecipientKeyBundle) {
    recipient.suite.zeroize();
    recipient.x25519_public_key.zeroize();
    recipient.mlkem1024_public_key.zeroize();
}

impl Drop for DaemonRequest {
    /// Zeroizes all secret credentials, recovery codes, item fields, API keys, and query strings
    /// carried by [`DaemonRequest`] variants when dropped.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after scrubbing sensitive in-memory buffers.
    fn drop(&mut self) {
        match self {
            Self::UnlockWithFactors { credentials, .. } => credentials.zeroize(),
            Self::InspectRecoveryQr { qr_code } => qr_code.zeroize(),
            Self::GenerateRecoveryQr { current } => current.zeroize(),
            Self::ExportDeviceKeyBackup { current, .. } => current.zeroize(),
            Self::UnlockWithBiometric { fido2_pin, .. } => fido2_pin.zeroize(),
            Self::CreateVault {
                display_name,
                master_password,
                label,
                ..
            } => {
                display_name.zeroize();
                master_password.zeroize();
                label.zeroize();
            }
            Self::ConnectVaultDataFolder {
                display_name,
                recovery_qr_code,
                master_password,
                ..
            } => {
                display_name.zeroize();
                recovery_qr_code.zeroize();
                master_password.zeroize();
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
                step_up_auth,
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
                step_up_auth.zeroize();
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
                step_up_auth,
                ..
            } => {
                filename.zeroize();
                mime_type.zeroize();
                notes.zeroize();
                step_up_auth.zeroize();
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
                new_fido2_pin,
                ..
            } => {
                label.zeroize();
                current.zeroize();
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
            Self::SetDistressPin {
                current,
                distress_pin,
            } => {
                current.zeroize();
                distress_pin.zeroize();
            }
            Self::VerifyDistressPin { candidate_pin } => {
                candidate_pin.zeroize();
            }
            Self::ClearDistressPin { current }
            | Self::RotateRecoveryKit { current }
            | Self::RetrievePendingRecoveryKit { current }
            | Self::ReverifyMasterPassword { current } => current.zeroize(),
            Self::SetMasterPasswordCadence { current, .. } => {
                current.zeroize();
            }
            Self::CreatePersonalFolder { name } | Self::RenamePersonalFolder { name, .. } => {
                name.zeroize();
            }
            Self::GenerateSshKey { comment, .. } => comment.zeroize(),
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
                step_up_auth,
                ..
            } => {
                member_label.zeroize();
                zeroize_recipient(recipient);
                step_up_auth.zeroize();
            }
            Self::RevokeFolderMemberToPath {
                member_fingerprint,
                step_up_auth,
                ..
            } => {
                member_fingerprint.zeroize();
                step_up_auth.zeroize();
            }
            Self::AuditLookout { auth } => auth.zeroize(),
            Self::AcknowledgeHarvestIncident { auth, .. } => auth.zeroize(),
            Self::ExportVaultToPath {
                auth,
                kdbx_password,
                ..
            } => {
                auth.zeroize();
                kdbx_password.zeroize();
            }
            Self::UpdateIntegrationSettings {
                simplelogin_api_key,
                simplelogin_base_url,
                hibp_api_key,
                ..
            } => {
                simplelogin_api_key.zeroize();
                simplelogin_base_url.zeroize();
                hibp_api_key.zeroize();
            }
            Self::FetchAliasOptions { url_or_host, title } => {
                url_or_host.zeroize();
                title.zeroize();
            }
            Self::CreateRandomAlias { note, .. } => {
                note.zeroize();
            }
            Self::CreateCustomAlias {
                alias_prefix,
                signed_suffix,
                note,
                name,
                ..
            } => {
                alias_prefix.zeroize();
                signed_suffix.zeroize();
                note.zeroize();
                name.zeroize();
            }
            Self::StartBreachAudit { auth, .. } => {
                auth.zeroize();
            }
            Self::ImportKdbxFromPath { kdbx_password, .. } => {
                kdbx_password.zeroize();
            }
            Self::ImportCxfFromPath { passphrase, .. } => {
                passphrase.zeroize();
            }
            Self::QueryItems { query } => {
                query.zeroize();
            }
            Self::ConfigureEmergencyRecovery {
                owner_display_name,
                verification_question,
                guardians,
                current,
                ..
            } => {
                owner_display_name.zeroize();
                verification_question.zeroize();
                guardians.zeroize();
                current.zeroize();
            }
            Self::SaveGuardianInviteToPath { invite_token, .. }
            | Self::AcceptGuardianInvite { invite_token } => {
                invite_token.zeroize();
            }
            Self::DisableEmergencyRecovery { current } => {
                current.zeroize();
            }
            Self::InspectEmergencyRecoveryRequest { request_token, .. } => {
                request_token.zeroize();
            }
            Self::StartGuardianRecoveryClaim {
                request_token,
                current,
                ..
            }
            | Self::ExportGuardianLocatorToken {
                request_token,
                current,
                ..
            } => {
                request_token.zeroize();
                current.zeroize();
            }
            Self::ApproveGuardianRecoveryShare {
                challenge_token,
                current,
                ..
            } => {
                challenge_token.zeroize();
                current.zeroize();
            }
            Self::BeginEmergencyRecoveryCeremony { requester_note, .. } => {
                requester_note.zeroize();
            }
            Self::ApplyEmergencyLocatorToken { locator_token } => {
                locator_token.zeroize();
            }
            Self::SubmitEmergencyShareReply { reply_token } => {
                reply_token.zeroize();
            }
            Self::CompleteEmergencyRecovery {
                display_name,
                new_master_password,
                ..
            } => {
                display_name.zeroize();
                new_master_password.zeroize();
            }
            Self::BeginBrowserPairing { label } => {
                label.zeroize();
            }
            Self::InstallBrowserNativeHost {
                chrome_extension_ids,
                firefox_extension_ids,
                ..
            } => {
                chrome_extension_ids.zeroize();
                firefox_extension_ids.zeroize();
            }
            Self::BrowserBridgeStatus {
                extension_origin,
                auth,
            } => {
                extension_origin.zeroize();
                auth.zeroize();
            }
            Self::CompleteBrowserPairing {
                extension_origin,
                pairing_code,
                browser_label,
            } => {
                extension_origin.zeroize();
                pairing_code.zeroize();
                browser_label.zeroize();
            }
            Self::BrowserUnlockWithBiometric {
                extension_origin,
                auth,
            }
            | Self::BrowserLockVault {
                extension_origin,
                auth,
            }
            | Self::BrowserRevokeSelf {
                extension_origin,
                auth,
            } => {
                extension_origin.zeroize();
                auth.zeroize();
            }
            Self::BrowserCopyAutofillSecret {
                extension_origin,
                auth,
                tab_origin,
                copy_field,
                ..
            } => {
                extension_origin.zeroize();
                auth.zeroize();
                tab_origin.zeroize();
                copy_field.zeroize();
            }
            Self::BrowserListAutofillCandidates {
                extension_origin,
                auth,
                tab_origin,
                search_query,
            } => {
                extension_origin.zeroize();
                auth.zeroize();
                tab_origin.zeroize();
                search_query.zeroize();
            }
            Self::BrowserFillAutofillCredential {
                extension_origin,
                auth,
                tab_origin,
                ..
            }
            | Self::BrowserCreateEmailAlias {
                extension_origin,
                auth,
                tab_origin,
                ..
            } => {
                extension_origin.zeroize();
                auth.zeroize();
                tab_origin.zeroize();
            }
            Self::BrowserGenerateSecret {
                extension_origin,
                auth,
                kind,
            } => {
                extension_origin.zeroize();
                auth.zeroize();
                kind.zeroize();
            }
            Self::BrowserSaveLogin {
                extension_origin,
                auth,
                tab_origin,
                title,
                username,
                password,
            } => {
                extension_origin.zeroize();
                auth.zeroize();
                tab_origin.zeroize();
                title.zeroize();
                username.zeroize();
                password.zeroize();
            }
            Self::BrowserListPasskeyCandidates {
                extension_origin,
                auth,
                tab_origin,
                rp_id,
                allow_credential_ids,
            } => {
                extension_origin.zeroize();
                auth.zeroize();
                tab_origin.zeroize();
                rp_id.zeroize();
                allow_credential_ids.zeroize();
            }
            Self::BrowserCreatePasskey {
                extension_origin,
                auth,
                tab_origin,
                rp_id,
                rp_name,
                user_handle_b64url,
                user_name,
                user_display_name,
                challenge_b64url,
                exclude_credential_ids,
                ..
            } => {
                extension_origin.zeroize();
                auth.zeroize();
                tab_origin.zeroize();
                rp_id.zeroize();
                rp_name.zeroize();
                user_handle_b64url.zeroize();
                user_name.zeroize();
                user_display_name.zeroize();
                challenge_b64url.zeroize();
                exclude_credential_ids.zeroize();
            }
            Self::BrowserGetPasskeyAssertion {
                extension_origin,
                auth,
                tab_origin,
                rp_id,
                challenge_b64url,
                ..
            } => {
                extension_origin.zeroize();
                auth.zeroize();
                tab_origin.zeroize();
                rp_id.zeroize();
                challenge_b64url.zeroize();
            }
            Self::GetItem { step_up_auth, .. }
            | Self::DeleteItem { step_up_auth, .. }
            | Self::GenerateTotp { step_up_auth, .. }
            | Self::GetPasswordHistory { step_up_auth, .. }
            | Self::ClearPasswordHistory { step_up_auth, .. }
            | Self::UnshareFolderItem { step_up_auth, .. }
            | Self::CopyItemSecret { step_up_auth, .. }
            | Self::RevealItemSecret { step_up_auth, .. }
            | Self::TrashItem { step_up_auth, .. } => {
                step_up_auth.zeroize();
            }
            Self::AuthorizeItemStepUp { step_up_auth, .. }
            | Self::AuthorizeSshAgentKey { step_up_auth, .. } => {
                step_up_auth.zeroize();
            }
            Self::GetSshAgentStatus | Self::SetSshAgentConfig { .. } => {}
            Self::CreateCoyoteDrop {
                sender_note,
                step_up_auth,
                ..
            } => {
                sender_note.zeroize();
                step_up_auth.zeroize();
            }
            Self::OpenCoyoteDrop {
                token_or_path,
                passphrase,
            } => {
                token_or_path.zeroize();
                passphrase.zeroize();
            }
            Self::Ping
            | Self::Status
            | Self::ListProfiles
            | Self::InspectProfile { .. }
            | Self::Lock { .. }
            | Self::LockRequireMasterPassword
            | Self::NeutralizeExternalDistress { .. }
            | Self::SetSoftLockPolicy { .. }
            | Self::SetSessionTimeouts { .. }
            | Self::Shutdown
            | Self::ListItems { .. }
            | Self::GetItemSummaries { .. }
            | Self::GetLinkedItems { .. }
            | Self::GetItemSummary { .. }
            | Self::GetDistressStatus
            | Self::ListFiles { .. }
            | Self::GetFileInfo { .. }
            | Self::SaveFileToPath { .. }
            | Self::GetFileBytes { .. }
            | Self::DeleteFile { .. }
            | Self::ListSlots
            | Self::ExportPubkey
            | Self::ListSharedFolders
            | Self::ListFolderMembers { .. }
            | Self::UnshareFolderFile { .. }
            | Self::AcceptFolderInviteFromPath { .. }
            | Self::SyncDataDirectory { .. }
            | Self::ClearRelayToken
            | Self::ListPersonalFolders
            | Self::DeletePersonalFolder { .. }
            | Self::SnoozeLookoutNudge
            | Self::RestoreItem { .. }
            | Self::TrashFile { .. }
            | Self::RestoreFile { .. }
            | Self::EmptyTrash
            | Self::SetItemFavorite { .. }
            | Self::Import1PuxFromPath { .. }
            | Self::FinalizeRecoveryKitRotation
            | Self::CompactDataDirectory
            | Self::CompactTombstones { .. }
            | Self::WatchVaultActivity { .. }
            | Self::GetIntegrationCapabilities
            | Self::GetBreachAuditStatus
            | Self::CancelBreachAudit
            | Self::GetEmergencyRecoveryStatus
            | Self::ExportContactCardToPath { .. }
            | Self::LoadContactCardFromPath { .. }
            | Self::AcceptGuardianInviteFromPath { .. }
            | Self::ListGuardianPasses
            | Self::DeleteGuardianPass { .. }
            | Self::CancelGuardianRecoveryClaim { .. }
            | Self::ResumeEmergencyRecoveryCeremony
            | Self::CancelEmergencyRecoveryCeremony
            | Self::ListBrowserPairings
            | Self::RevokeBrowserPairing { .. } => {}
        }
    }
}

impl Drop for DaemonResponse {
    /// Zeroizes decrypted item records, TOTP codes, file payloads, SSH keys, `CYQ1` recovery codes,
    /// and user metadata carried by [`DaemonResponse`] variants on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after scrubbing sensitive response buffers.
    fn drop(&mut self) {
        match self {
            Self::Pong { daemon_version, .. } => {
                daemon_version.zeroize();
            }
            Self::Status { status } => {
                status.daemon_version.zeroize();
                status.biometric_backend.zeroize();
                status.keychain_backend.zeroize();
                status.active_profile_name.zeroize();
                status.public_key_fingerprint.zeroize();
                status.last_sync_error.zeroize();
                status.unacknowledged_harvest_incidents.zeroize();
            }
            Self::Profiles { profiles } => {
                for profile in profiles {
                    profile.display_name.zeroize();
                    profile.blind_channel_id.zeroize();
                }
            }
            Self::VaultInspection { inspection } => {
                inspection.display_name.zeroize();
                inspection.biometric_backend.zeroize();
                inspection.keychain_backend.zeroize();
            }
            Self::RecoveryQrGenerated { qr } => qr.zeroize(),
            Self::VaultCreated {
                profile,
                recovery_qr,
                public_key,
                ..
            } => {
                profile.display_name.zeroize();
                profile.blind_channel_id.zeroize();
                recovery_qr.zeroize();
                zeroize_recipient(public_key);
            }
            Self::VaultConnected { profile, .. } | Self::Unlocked { profile, .. } => {
                profile.display_name.zeroize();
                profile.blind_channel_id.zeroize();
            }
            Self::PublicKey { public_key } => {
                zeroize_recipient(public_key);
            }
            Self::Items { items } => items.zeroize(),
            Self::QueriedItems { page } => page.zeroize(),
            Self::LinkedItems { links } => links.zeroize(),
            Self::ItemSummary { item } => item.zeroize(),
            Self::Item { item } => item.zeroize(),
            Self::Files { files } => files.zeroize(),
            Self::FileInfo { file } => file.zeroize(),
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
                    slot.yubikey_factor_label.zeroize();
                }
            }
            Self::Folders { folders } => {
                for folder in folders {
                    folder.name.zeroize();
                }
            }
            Self::FolderMembers { name, members, .. } => {
                name.zeroize();
                members.zeroize();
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
            Self::Lookout { report } => report.zeroize(),
            Self::AliasOptions { options } => options.zeroize(),
            Self::AliasCreated { created } => created.zeroize(),
            Self::BreachAuditStatus { status } => status.zeroize(),
            Self::SecretValue { value } => value.zeroize(),
            Self::RecoveryKitRotated { profile, qr } => {
                profile.display_name.zeroize();
                profile.blind_channel_id.zeroize();
                qr.zeroize();
            }
            Self::EmergencyRecoveryStatus { status } => {
                status.zeroize();
            }
            Self::ContactCardLoaded {
                label_hint,
                fingerprint,
                public_key,
            } => {
                label_hint.zeroize();
                fingerprint.zeroize();
                zeroize_recipient(public_key);
            }
            Self::EmergencyRecoveryConfigured { status, invites } => {
                status.zeroize();
                invites.zeroize();
            }
            Self::GuardianPassAccepted { pass } | Self::GuardianPassUpdated { pass } => {
                pass.zeroize();
            }
            Self::GuardianPasses { passes } => {
                passes.zeroize();
            }
            Self::EmergencyRecoveryRequestInspected { inspection } => {
                inspection.zeroize();
            }
            Self::EmergencyTokenIssued { token } => {
                token.zeroize();
            }
            Self::EmergencyRecoveryCeremonyStatus { ceremony } => {
                ceremony.zeroize();
            }
            Self::EmergencyRecoveryCompleted {
                profile,
                recovery_qr,
                ..
            } => {
                profile.display_name.zeroize();
                profile.blind_channel_id.zeroize();
                recovery_qr.zeroize();
            }
            Self::BrowserPairingTicketIssued {
                pairing_code,
                label,
                ..
            } => {
                pairing_code.zeroize();
                label.zeroize();
            }
            Self::BrowserPairings { pairings } => {
                pairings.zeroize();
            }
            Self::BrowserBridgeState {
                pairing_label,
                active_profile_name,
                ..
            } => {
                pairing_label.zeroize();
                active_profile_name.zeroize();
            }
            Self::BrowserPairingCompleted {
                pairing,
                pairing_secret_base64,
                ..
            } => {
                pairing.zeroize();
                pairing_secret_base64.zeroize();
            }
            Self::BrowserAutofillCandidates { origin, candidates } => {
                origin.zeroize();
                candidates.zeroize();
            }
            Self::BrowserPasskeyCandidates {
                origin,
                rp_id,
                candidates,
            } => {
                origin.zeroize();
                rp_id.zeroize();
                candidates.zeroize();
            }
            Self::BrowserPasskeyCreated {
                credential_id_b64url,
                user_handle_b64url,
                client_data_json_b64url,
                attestation_object_b64url,
                authenticator_data_b64url,
                public_key_cose_b64url,
                algorithm,
                ..
            } => {
                credential_id_b64url.zeroize();
                user_handle_b64url.zeroize();
                client_data_json_b64url.zeroize();
                attestation_object_b64url.zeroize();
                authenticator_data_b64url.zeroize();
                public_key_cose_b64url.zeroize();
                algorithm.zeroize();
            }
            Self::BrowserPasskeyAssertion {
                credential_id_b64url,
                user_handle_b64url,
                authenticator_data_b64url,
                client_data_json_b64url,
                signature_b64url,
            } => {
                credential_id_b64url.zeroize();
                user_handle_b64url.zeroize();
                authenticator_data_b64url.zeroize();
                client_data_json_b64url.zeroize();
                signature_b64url.zeroize();
            }
            Self::BrowserAutofillPayload {
                title,
                username,
                password,
                totp_code,
                ..
            } => {
                title.zeroize();
                username.zeroize();
                password.zeroize();
                totp_code.zeroize();
            }
            Self::CoyoteDropCreated {
                token, passphrase, ..
            } => {
                token.zeroize();
                passphrase.zeroize();
            }
            Self::CoyoteDropOpened { payload } => {
                payload.zeroize();
            }
            Self::Error { message, .. } => message.zeroize(),
            Self::PasswordRotated { .. }
            | Self::RecoveryQrInspection { .. }
            | Self::Locked { .. }
            | Self::ItemAdded { .. }
            | Self::ItemUpdated { .. }
            | Self::FileAdded { .. }
            | Self::FileUpdated { .. }
            | Self::FileUnshared { .. }
            | Self::SlotAdded { .. }
            | Self::BiometricEnrolled { .. }
            | Self::FolderCreated { .. }
            | Self::FolderAccepted { .. }
            | Self::SyncReport { .. }
            | Self::Compacted { .. }
            | Self::PathWritten { .. }
            | Self::PersonalFolderCreated { .. }
            | Self::PersonalFolderUpdated { .. }
            | Self::TrashEmptied { .. }
            | Self::OnePuxImported { .. }
            | Self::KdbxImported { .. }
            | Self::CxfImported { .. }
            | Self::VaultExported { .. }
            | Self::DataDirectoryCompacted { .. }
            | Self::DistressStatus { .. }
            | Self::DistressPinVerified { .. }
            | Self::VaultActivity { .. }
            | Self::IntegrationCapabilities { .. }
            | Self::BrowserNativeHostInstalled { .. }
            | Self::BrowserPairingRevoked
            | Self::SshAgentStatus { .. }
            | Self::SecretCopied
            | Self::Ack
            | Self::Shutdown => {}
        }
    }
}

/// Validates that a canonical single-line armored emergency token (`CYGI1-`, `CYER1-`, `CYEL1-`,
/// `CYEC1-`, or `CYRS1-`) decodes cleanly and satisfies all v1 structural, ciphertext-length,
/// X25519, and FIPS 203 `ML-KEM-1024` bounds without touching any vault keys.
///
/// # Arguments
/// * `canonical_token` - Trimmed ASCII armored emergency token string.
///
/// # Returns
/// `true` when `canonical_token` decodes and validates as a genuine v1 emergency token; `false` otherwise.
pub fn is_structurally_valid_emergency_token(canonical_token: &str) -> bool {
    if canonical_token.starts_with("CYGI1-") {
        coyote_vault_core::emergency::GuardianInvitePayload::decode_token(canonical_token).is_ok()
    } else if canonical_token.starts_with("CYER1-") {
        coyote_vault_core::emergency::EmergencyRecoveryRequest::decode_token(canonical_token)
            .is_ok()
    } else if canonical_token.starts_with("CYEL1-") {
        coyote_vault_core::emergency::EmergencyLocatorReply::decode_token(canonical_token).is_ok()
    } else if canonical_token.starts_with("CYEC1-") {
        coyote_vault_core::emergency::EmergencyShareChallenge::decode_token(canonical_token).is_ok()
    } else if canonical_token.starts_with("CYRS1-") {
        coyote_vault_core::emergency::EmergencyShareReply::decode_token(canonical_token).is_ok()
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::{memory::LockedKey, recovery_qr::seal_recovery_seed};

    use super::extract_valid_recovery_qr;

    #[test]
    fn recovery_qr_extraction_is_crc_verified_and_ignores_unrelated_text() {
        let seed = LockedKey::generate().unwrap();
        let bundle = seal_recovery_seed(&seed).unwrap();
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
