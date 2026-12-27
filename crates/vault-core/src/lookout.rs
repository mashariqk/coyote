// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Zero-knowledge local security audit (`Lookout`), breach-cache tags, Master Password cadence,
//! and Anti-Harvesting Velocity Guard incident forensics.
//!
//! Defines the local credential-health report types ([`LookoutReport`], [`LookoutItem`],
//! [`LookoutIssue`]) summarizing reused passwords (keyed under the session's
//! `coyote.v2.watchtower-hmac` subkey), weak entropy, missing TOTP two-factor authentication, and
//! expired or expiring items, alongside zeroizing in-memory breach-check projections
//! ([`BreachAuditCandidate`]) and keyed-digest breach cache entries ([`PersistedBreachEntry`]) that
//! prevent raw plaintext passwords from crossing crate boundaries into `vault-daemon`.
//!
//! Also models rapid secret-extraction forensics ([`HarvestIncident`], [`CompromisedItemRef`],
//! [`SecretAccessKind`], [`HarvestTriggerReason`]) and mandatory periodic human Master Password
//! re-authentication cadences (`7` days or `30` days, never disabled) inside
//! [`VaultSecurityState`], which is serialized exclusively within the 512-byte-padded,
//! `DEK`-encrypted [`crate::crypto::SlotsManifest`] so zero plaintext posture metadata touches
//! SQLite columns on disk.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{VaultError, envelope::ItemType};

/// Six-month (`180`-day) cadence after which Coyote gently nudges the user to run a full scan.
pub const LOOKOUT_RECOMMENDED_INTERVAL_SECS: i64 = 180 * 86_400;

/// Thirty-day snooze interval applied when a user dismisses the 6-month Lookout checkup nudge.
pub const LOOKOUT_SNOOZE_INTERVAL_SECS: i64 = 30 * 86_400;

/// Maximum number of anti-harvesting incidents retained in `DEK`-encrypted `VaultSecurityState`.
pub const MAX_RECORDED_HARVEST_INCIDENTS: usize = 8;

/// Maximum number of exposed item/file entries recorded inside a single [`HarvestIncident`].
pub const MAX_EXPOSED_ITEMS_PER_INCIDENT: usize = 64;

/// Maximum number of per-item breach audit cache entries stored in [`VaultSecurityState`].
pub const MAX_CACHED_BREACH_ENTRIES: usize = 4096;

/// Maximum number of breach catalog names persisted per item in [`PersistedBreachEntry`].
pub const MAX_BREACH_NAMES_PER_ITEM: usize = 64;

/// Seven-day (`1` week) periodic mandatory Master Password re-authentication cadence.
pub const MASTER_PASSWORD_CADENCE_WEEK_SECS: u64 = 7 * 86_400;

/// Thirty-day (`1` month, maximum permitted) periodic mandatory Master Password cadence.
pub const MASTER_PASSWORD_CADENCE_MONTH_SECS: u64 = 30 * 86_400;

/// Default periodic mandatory Master Password cadence (`30` days).
pub const DEFAULT_MASTER_PASSWORD_CADENCE_SECS: u64 = MASTER_PASSWORD_CADENCE_MONTH_SECS;

/// Countdown window (`2` days) before Master Password cadence expiry during which Coyote shows an
/// unlocked advisory banner offering one-step Master Password verification.
pub const MASTER_PASSWORD_WARNING_WINDOW_SECS: i64 = 2 * 86_400;

/// Serde default helper returning [`DEFAULT_MASTER_PASSWORD_CADENCE_SECS`] (`30` days) when
/// deserializing [`VaultSecurityState::master_password_cadence_secs`].
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns [`DEFAULT_MASTER_PASSWORD_CADENCE_SECS`] (`2,592,000` seconds).
const fn default_master_password_cadence_secs() -> u64 {
    DEFAULT_MASTER_PASSWORD_CADENCE_SECS
}

/// Validates that a requested periodic Master Password re-authentication cadence is strictly one of
/// the two supported policies: [`MASTER_PASSWORD_CADENCE_WEEK_SECS`] (`7` days) or
/// [`MASTER_PASSWORD_CADENCE_MONTH_SECS`] (`30` days), rejecting zero/disabled or >1-month values.
///
/// # Arguments
///
/// * `cadence_secs` - Candidate Master Password cadence interval in seconds.
///
/// # Returns
///
/// Returns `Ok(cadence_secs)` when `cadence_secs` equals `7` days or `30` days, or
/// [`VaultError::Crypto`] otherwise.
pub fn validate_master_password_cadence_secs(cadence_secs: u64) -> Result<u64, VaultError> {
    match cadence_secs {
        MASTER_PASSWORD_CADENCE_WEEK_SECS | MASTER_PASSWORD_CADENCE_MONTH_SECS => Ok(cadence_secs),
        _ => Err(VaultError::Crypto(
            "master password requirement interval must be 7 days or 30 days",
        )),
    }
}

/// Serde adapter encoding and strict-length-decoding fixed 32-byte `[u8; 32]` tags or commitments
/// as 43-character unpadded Base64 strings.
pub mod bytes32_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    /// Encodes a 32-byte array as a 43-character unpadded standard Base64 string.
    ///
    /// # Arguments
    ///
    /// * `bytes` - Reference to the 32-byte `[u8; 32]` value to serialize.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(S::Ok)` on successful serialization, or `S::Error` on serializer failure.
    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

    /// Deserializes a 43-character unpadded Base64 string into a fixed `[u8; 32]` array.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok([u8; 32])` when the input is valid 43-character unpadded Base64 decoding to 32
    /// bytes, or `D::Error` otherwise.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() != 43 {
            return Err(D::Error::custom("invalid 32-byte base64 length"));
        }
        let decoded = STANDARD_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|_| D::Error::custom("invalid 32-byte base64"))?;
        <[u8; 32]>::try_from(decoded.as_slice())
            .map_err(|_| D::Error::custom("invalid 32-byte payload"))
    }
}

/// Serde adapter encoding and strict-length-decoding `Option<[u8; 32]>` keyed digest tags as
/// optional 43-character unpadded Base64 strings.
pub mod opt_bytes32_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    /// Serializes `Some([u8; 32])` as a 43-character unpadded Base64 string or `None` as null.
    ///
    /// # Arguments
    ///
    /// * `bytes` - Optional 32-byte tag to encode.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(S::Ok)` on successful serialization, or `S::Error` on serializer failure.
    pub fn serialize<S: Serializer>(
        bytes: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(value) => serializer.serialize_some(&STANDARD_NO_PAD.encode(value)),
            None => serializer.serialize_none(),
        }
    }

    /// Deserializes an optional 43-character unpadded Base64 string into `Option<[u8; 32]>`.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(None)` when absent/null, `Ok(Some([u8; 32]))` when valid 43-character unpadded
    /// Base64, or `D::Error` if the encoded string length or Base64 alphabet is invalid.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let Some(encoded) = Option::<String>::deserialize(deserializer)? else {
            return Ok(None);
        };
        if encoded.len() != 43 {
            return Err(D::Error::custom("invalid optional 32-byte base64 length"));
        }
        let decoded = STANDARD_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|_| D::Error::custom("invalid optional 32-byte base64"))?;
        <[u8; 32]>::try_from(decoded.as_slice())
            .map(Some)
            .map_err(|_| D::Error::custom("invalid optional 32-byte payload"))
    }
}

/// Non-secret `DEK`-encrypted cached breach audit result for one active vault item.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PersistedBreachEntry {
    #[zeroize(skip)]
    pub item_id: Uuid,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_bytes32_base64"
    )]
    pub password_hmac_tag: Option<[u8; 32]>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_bytes32_base64"
    )]
    pub email_hmac_tag: Option<[u8; 32]>,
    pub checked_at_unix: i64,
    pub pwned_count: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub site_breach_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub account_breach_names: Vec<String>,
}

impl std::fmt::Debug for PersistedBreachEntry {
    /// Formats [`PersistedBreachEntry`] omitting keyed HMAC tags and raw breach name lists while
    /// reporting item ID, timestamp, pwned count, and aggregate breach counts.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`PersistedBreachEntry`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PersistedBreachEntry")
            .field("item_id", &self.item_id)
            .field("checked_at_unix", &self.checked_at_unix)
            .field("pwned_count", &self.pwned_count)
            .field("site_breach_count", &self.site_breach_names.len())
            .field("account_breach_count", &self.account_breach_names.len())
            .finish()
    }
}

/// Zeroizing in-memory projection of an active vault item prepared inside `vault-core` for
/// daemon-side Lookout breach checking without exposing raw plaintext passwords across crates.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BreachAuditCandidate {
    #[zeroize(skip)]
    pub item_id: Uuid,
    pub title: String,
    #[zeroize(skip)]
    pub item_type: ItemType,
    pub password_updated_at_unix: i64,
    pub url: Option<String>,
    pub email: Option<zeroize::Zeroizing<String>>,
    pub password_sha1: Option<zeroize::Zeroizing<[u8; 20]>>,
    pub password_hmac_tag: Option<[u8; 32]>,
    pub email_hmac_tag: Option<[u8; 32]>,
}

/// Credential hygiene issue category flagged on an active vault item during a local Lookout scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum LookoutIssue {
    /// Two or more active items share the same non-empty password digest.
    ReusedPassword,
    /// Password entropy or length falls below Coyote's local strength threshold.
    WeakPassword,
    /// Login credential has no configured TOTP two-factor authenticator secret.
    MissingTwoFactor,
    /// Payment card or API credential expiration date has already passed.
    Expired,
    /// Payment card or API credential expires within the upcoming warning horizon.
    ExpiringSoon,
}

/// Per-item finding entry included inside a [`LookoutReport`] when one or more [`LookoutIssue`]s
/// are detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct LookoutItem {
    #[zeroize(skip)]
    pub item_id: Uuid,
    pub title: String,
    #[zeroize(skip)]
    pub item_type: ItemType,
    pub issues: Vec<LookoutIssue>,
}

/// Aggregate zeroizing health summary produced by an on-demand local Lookout vault audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct LookoutReport {
    pub health_score: u8,
    pub reused_passwords: usize,
    pub weak_passwords: usize,
    pub missing_two_factor: usize,
    pub expiring_or_expired: usize,
    pub items: Vec<LookoutItem>,
}

impl Default for LookoutReport {
    /// Constructs a clean baseline [`LookoutReport`] with a perfect `100` health score and zero
    /// flagged issues.
    ///
    /// # Arguments
    ///
    /// * None.
    ///
    /// # Returns
    ///
    /// Returns an empty [`LookoutReport`] with `health_score: 100`.
    fn default() -> Self {
        Self {
            health_score: 100,
            reused_passwords: 0,
            weak_passwords: 0,
            missing_two_factor: 0,
            expiring_or_expired: 0,
            items: Vec::new(),
        }
    }
}

/// Classification of the on-the-fly decryption request recorded by the anti-harvesting guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum SecretAccessKind {
    ItemReveal,
    SecretCopy,
    SecretFieldReveal,
    TotpCode,
    PasswordHistory,
    FileRead,
}

/// Velocity threshold that tripped an immediate anti-harvesting cold lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum HarvestTriggerReason {
    /// Rapid secret extraction across distinct items within the short burst window (e.g. `10s`).
    SecretBurst,
}

/// Encrypted forensic record of a vault item or file decrypted inside the window preceding an
/// anti-harvesting cold lock.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CompromisedItemRef {
    #[zeroize(skip)]
    pub id: Uuid,
    pub is_file: bool,
    pub title: String,
    #[zeroize(skip)]
    pub item_type: Option<ItemType>,
    pub accessed_at_unix: i64,
    #[zeroize(skip)]
    pub access_kind: SecretAccessKind,
    pub rotated_since_incident: bool,
}

impl std::fmt::Debug for CompromisedItemRef {
    /// Formats [`CompromisedItemRef`] with `title` redacted as `"[REDACTED]"` so item titles
    /// involved in an anti-harvesting incident never leak into logs.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`CompromisedItemRef`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CompromisedItemRef")
            .field("id", &self.id)
            .field("is_file", &self.is_file)
            .field("title", &"[REDACTED]")
            .field("access_kind", &self.access_kind)
            .field("rotated_since_incident", &self.rotated_since_incident)
            .finish()
    }
}

/// `DEK`-encrypted forensic record persisted immediately before an anti-harvesting cold lock.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct HarvestIncident {
    #[zeroize(skip)]
    pub incident_id: Uuid,
    pub detected_at_unix: i64,
    #[zeroize(skip)]
    pub reason: HarvestTriggerReason,
    pub window_seconds: u32,
    #[zeroize(skip)]
    pub blocked_target_id: Uuid,
    pub blocked_target_title: Option<String>,
    pub exposed_items: Vec<CompromisedItemRef>,
    pub acknowledged_at_unix: Option<i64>,
}

impl std::fmt::Debug for HarvestIncident {
    /// Formats [`HarvestIncident`] showing only non-sensitive incident identifiers, trigger reason,
    /// exposed count, and acknowledgment boolean without printing item titles.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`HarvestIncident`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HarvestIncident")
            .field("incident_id", &self.incident_id)
            .field("detected_at_unix", &self.detected_at_unix)
            .field("reason", &self.reason)
            .field("exposed_count", &self.exposed_items.len())
            .field("acknowledged", &self.acknowledged_at_unix.is_some())
            .finish()
    }
}

/// Persistent `DEK`-encrypted security posture, scan timestamps, and anti-harvesting incident log
/// stored inside [`crate::crypto::SlotsManifest`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultSecurityState {
    pub created_at_unix: i64,
    pub last_lookout_at_unix: Option<i64>,
    pub last_lookout_health_score: Option<u8>,
    pub last_lookout_issue_count: Option<usize>,
    pub lookout_nudge_snoozed_until_unix: Option<i64>,
    pub last_export_at_unix: Option<i64>,
    pub harvest_incidents: Vec<HarvestIncident>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_breach_audit_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub breach_cache: Vec<PersistedBreachEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_master_password_auth_unix: Option<i64>,
    #[serde(default = "default_master_password_cadence_secs")]
    pub master_password_cadence_secs: u64,
}

impl Default for VaultSecurityState {
    /// Constructs a zero-timestamped [`VaultSecurityState`] initialized to the default 30-day
    /// Master Password cadence with empty incident and breach-cache logs.
    ///
    /// # Arguments
    ///
    /// * None.
    ///
    /// # Returns
    ///
    /// Returns a default [`VaultSecurityState`].
    fn default() -> Self {
        Self {
            created_at_unix: 0,
            last_lookout_at_unix: None,
            last_lookout_health_score: None,
            last_lookout_issue_count: None,
            lookout_nudge_snoozed_until_unix: None,
            last_export_at_unix: None,
            harvest_incidents: Vec::new(),
            last_breach_audit_at_unix: None,
            breach_cache: Vec::new(),
            last_master_password_auth_unix: None,
            master_password_cadence_secs: DEFAULT_MASTER_PASSWORD_CADENCE_SECS,
        }
    }
}

impl std::fmt::Debug for VaultSecurityState {
    /// Formats [`VaultSecurityState`] displaying only high-level scan presence, incident count, and
    /// Master Password cadence seconds without exposing exact timestamps or breach cache entries.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`VaultSecurityState`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultSecurityState")
            .field("has_lookout_scan", &self.last_lookout_at_unix.is_some())
            .field("incident_count", &self.harvest_incidents.len())
            .field(
                "master_password_cadence_secs",
                &self.master_password_cadence_secs,
            )
            .finish()
    }
}

impl VaultSecurityState {
    /// Initializes fresh encrypted security state stamped with the vault's creation timestamp as
    /// both `created_at_unix` and the initial human Master Password verification baseline.
    ///
    /// # Arguments
    ///
    /// * `created_at_unix` - Unix epoch timestamp (seconds) when the vault was initialized.
    ///
    /// # Returns
    ///
    /// Returns a newly initialized [`VaultSecurityState`] using
    /// [`DEFAULT_MASTER_PASSWORD_CADENCE_SECS`].
    pub fn new(created_at_unix: i64) -> Self {
        Self {
            created_at_unix,
            last_lookout_at_unix: None,
            last_lookout_health_score: None,
            last_lookout_issue_count: None,
            lookout_nudge_snoozed_until_unix: None,
            last_export_at_unix: None,
            harvest_incidents: Vec::new(),
            last_breach_audit_at_unix: None,
            breach_cache: Vec::new(),
            last_master_password_auth_unix: Some(created_at_unix),
            master_password_cadence_secs: DEFAULT_MASTER_PASSWORD_CADENCE_SECS,
        }
    }

    /// Enforces Master Password cadence policy (`7` or `30` days) and bounded collection sizes on
    /// `harvest_incidents`, `breach_cache`, breach catalog names, and incident item titles before
    /// accepting deserialized [`crate::crypto::SlotsManifest`] state.
    ///
    /// # Arguments
    ///
    /// * `&self` - Deserialized [`VaultSecurityState`] to verify.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` when all collection and string bounds hold, or
    /// [`VaultError::AuthenticationFailed`] if any field violates manifest limits.
    pub fn validate(&self) -> Result<(), VaultError> {
        validate_master_password_cadence_secs(self.master_password_cadence_secs)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if self.harvest_incidents.len() > MAX_RECORDED_HARVEST_INCIDENTS
            || self.breach_cache.len() > MAX_CACHED_BREACH_ENTRIES
        {
            return Err(VaultError::AuthenticationFailed);
        }
        for entry in &self.breach_cache {
            if entry.site_breach_names.len() > MAX_BREACH_NAMES_PER_ITEM
                || entry.account_breach_names.len() > MAX_BREACH_NAMES_PER_ITEM
                || entry
                    .site_breach_names
                    .iter()
                    .chain(&entry.account_breach_names)
                    .any(|name| name.is_empty() || name.len() > 256)
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        for incident in &self.harvest_incidents {
            if incident.window_seconds == 0
                || incident.exposed_items.len() > MAX_EXPOSED_ITEMS_PER_INCIDENT
                || incident
                    .blocked_target_title
                    .as_ref()
                    .is_some_and(|title| title.len() > 16_384)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            for item in &incident.exposed_items {
                if item.title.len() > 16_384 {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
        }
        Ok(())
    }

    /// Returns the baseline Unix timestamp of the most recent verified human Master Password
    /// authentication, falling back to `created_at_unix` when no subsequent verification timestamp
    /// is recorded.
    ///
    /// # Arguments
    ///
    /// * `&self` - Encrypted [`VaultSecurityState`] to inspect.
    ///
    /// # Returns
    ///
    /// Returns the baseline Unix timestamp (`i64`) in seconds.
    pub fn effective_master_password_baseline_unix(&self) -> i64 {
        self.last_master_password_auth_unix
            .unwrap_or(self.created_at_unix)
    }

    /// Computes the saturating Unix timestamp at which biometric-only unlock expires and a human
    /// Master Password verification becomes mandatory.
    ///
    /// # Arguments
    ///
    /// * `&self` - Encrypted [`VaultSecurityState`] supplying baseline and cadence seconds.
    ///
    /// # Returns
    ///
    /// Returns the deadline Unix timestamp (`i64`) in seconds.
    pub fn master_password_due_at_unix(&self) -> i64 {
        let cadence = i64::try_from(self.master_password_cadence_secs)
            .unwrap_or(i64::try_from(DEFAULT_MASTER_PASSWORD_CADENCE_SECS).unwrap_or(2_592_000));
        self.effective_master_password_baseline_unix()
            .saturating_add(cadence)
    }

    /// Determines whether the periodic human Master Password deadline has arrived or passed at
    /// `now_unix`.
    ///
    /// # Arguments
    ///
    /// * `&self` - Encrypted [`VaultSecurityState`] to evaluate.
    /// * `now_unix` - Current wall-clock Unix timestamp (seconds).
    ///
    /// # Returns
    ///
    /// Returns `true` when `now_unix >= self.master_password_due_at_unix()`, or `false` otherwise.
    pub fn is_master_password_overdue(&self, now_unix: i64) -> bool {
        now_unix >= self.master_password_due_at_unix()
    }

    /// Determines whether `<= 2` days ([`MASTER_PASSWORD_WARNING_WINDOW_SECS`]) remain before human
    /// Master Password re-authentication is required so clients can surface a gentle early-verify
    /// banner.
    ///
    /// # Arguments
    ///
    /// * `&self` - Encrypted [`VaultSecurityState`] to evaluate.
    /// * `now_unix` - Current wall-clock Unix timestamp (seconds).
    ///
    /// # Returns
    ///
    /// Returns `true` when remaining time until [`Self::master_password_due_at_unix`] is at most
    /// [`MASTER_PASSWORD_WARNING_WINDOW_SECS`], or `false` otherwise.
    pub fn is_master_password_warning_due(&self, now_unix: i64) -> bool {
        let remaining = self.master_password_due_at_unix().saturating_sub(now_unix);
        remaining <= MASTER_PASSWORD_WARNING_WINDOW_SECS
    }

    /// Determines whether to surface the 6-month (`180`-day) Lookout checkup nudge by checking that
    /// the vault holds at least one active item, no snooze window is active at `now_unix`, and at
    /// least [`LOOKOUT_RECOMMENDED_INTERVAL_SECS`] have elapsed since the last full scan (or vault
    /// creation).
    ///
    /// # Arguments
    ///
    /// * `&self` - Encrypted [`VaultSecurityState`] holding scan and snooze timestamps.
    /// * `now_unix` - Current wall-clock Unix timestamp (seconds).
    /// * `active_item_count` - Number of non-trashed real items currently stored in the vault.
    ///
    /// # Returns
    ///
    /// Returns `true` if a Lookout full-scan reminder is due, or `false` if the vault is empty,
    /// snoozed, or recently scanned.
    pub fn is_lookout_overdue(&self, now_unix: i64, active_item_count: usize) -> bool {
        if active_item_count == 0 {
            return false;
        }
        if self
            .lookout_nudge_snoozed_until_unix
            .is_some_and(|until| now_unix < until)
        {
            return false;
        }
        let baseline = self.last_lookout_at_unix.unwrap_or(self.created_at_unix);
        now_unix.saturating_sub(baseline) >= LOOKOUT_RECOMMENDED_INTERVAL_SECS
    }
}
