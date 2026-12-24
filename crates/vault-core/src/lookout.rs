// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Zero-knowledge local security audit (`Lookout`) and anti-harvesting incident types.
//!
//! Summarizes reused passwords, weak entropy, missing TOTP two-factor authentication, expired or
//! expiring credentials, 6-month full-scan posture timestamps, and `DEK`-encrypted rapid-access
//! (anti-harvesting) incident forensics — stored exclusively inside the 512-byte-padded
//! [`crate::crypto::SlotsManifest`] with zero plaintext metadata on disk.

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

pub mod bytes32_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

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

pub mod opt_bytes32_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(
        bytes: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(value) => serializer.serialize_some(&STANDARD_NO_PAD.encode(value)),
            None => serializer.serialize_none(),
        }
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum LookoutIssue {
    ReusedPassword,
    WeakPassword,
    MissingTwoFactor,
    Expired,
    ExpiringSoon,
}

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
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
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
}

impl std::fmt::Debug for VaultSecurityState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultSecurityState")
            .field("has_lookout_scan", &self.last_lookout_at_unix.is_some())
            .field("incident_count", &self.harvest_incidents.len())
            .finish()
    }
}

impl VaultSecurityState {
    /// Initializes fresh encrypted security state stamped with the vault's creation time.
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
        }
    }

    /// Validates bounded lengths before accepting deserialized manifest state.
    pub fn validate(&self) -> Result<(), VaultError> {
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

    /// Returns `true` when the vault holds at least one active item, 6 months (`180` days) have
    /// elapsed since the last full Lookout scan (or since vault creation if never scanned), and
    /// any user snooze window has expired.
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
