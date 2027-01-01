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

/// Maximum number of per-item breach audit cache entries stored in [`VaultSecurityState`] (`262,144`).
pub const MAX_CACHED_BREACH_ENTRIES: usize = crate::sync::MAX_CHECKPOINT_RECORDS;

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
        let mut decoded = zeroize::Zeroizing::new(Vec::with_capacity(32));
        STANDARD_NO_PAD
            .decode_vec(encoded.as_bytes(), &mut decoded)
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
        let mut decoded = zeroize::Zeroizing::new(Vec::with_capacity(32));
        STANDARD_NO_PAD
            .decode_vec(encoded.as_bytes(), &mut decoded)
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

impl PersistedBreachEntry {
    /// Reports whether this cache entry records at least one compromised password, breached site, or
    /// breached email account finding (so positive findings can be prioritized ahead of `0`-hit rows).
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`PersistedBreachEntry`] to inspect.
    ///
    /// # Returns
    ///
    /// Returns `true` when `pwned_count > 0`, `site_breach_names` is non-empty, or
    /// `account_breach_names` is non-empty; otherwise `false`.
    pub fn has_positive_finding(&self) -> bool {
        self.pwned_count > 0
            || !self.site_breach_names.is_empty()
            || !self.account_breach_names.is_empty()
    }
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
    AutofillFill,
    DropShare,
    SshSign,
    PasskeySign,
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

/// Serde adapter packing `Vec<PersistedBreachEntry>` into a single canonical binary-Base64 buffer
/// (`b"CYBC1\0"`) inside [`VaultSecurityState`] so `100,000+` cached breach entries serialize in
/// milliseconds without per-item JSON key overhead while zeroizing transient tag buffers.
pub mod compact_breach_cache {
    use std::collections::{HashMap, HashSet};

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{
        Deserialize, Deserializer, Serializer, de::Error as DeError, ser::Error as SerError,
    };
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use crate::envelope::is_reserved_system_record_id;

    use super::{MAX_BREACH_NAMES_PER_ITEM, MAX_CACHED_BREACH_ENTRIES, PersistedBreachEntry};

    const MAGIC: &[u8; 6] = b"CYBC1\0";
    const FLAG_HAS_PASSWORD_TAG: u8 = 0x01;
    const FLAG_HAS_EMAIL_TAG: u8 = 0x02;
    const FLAG_HAS_PWNED_COUNT: u8 = 0x04;
    const FLAG_HAS_SITE_BREACHES: u8 = 0x08;
    const FLAG_HAS_ACCOUNT_BREACHES: u8 = 0x10;
    const FLAG_CUSTOM_TIMESTAMP: u8 = 0x20;
    const KNOWN_FLAGS_MASK: u8 = 0x3f;
    /// Maximum packed binary `CYBC1` byte budget (`8 MiB` raw = `~10.67 MiB` Base64, strictly
    /// bounded within `MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES = 96 MiB` alongside runtime and sync maps).
    pub const MAX_PACKED_RAW_BYTES: usize = 8 * 1024 * 1024;
    /// Maximum number of deduplicated breach catalog titles permitted in the `CYBC1` string table.
    pub const MAX_UNIQUE_BREACH_TITLES: usize = 8_192;

    /// Computes the canonical unsigned LEB128 byte length (`1..=10`) of `value`.
    ///
    /// # Arguments
    ///
    /// * `value` - Unsigned 64-bit integer to measure.
    ///
    /// # Returns
    ///
    /// Exact byte count (`1..=10`) emitted by [`write_uleb128`].
    pub(super) fn uleb128_len(mut value: u64) -> usize {
        let mut len = 1usize;
        while value >= 0x80 {
            value >>= 7;
            len = len.saturating_add(1);
        }
        len
    }

    /// Appends `value` in canonical unsigned LEB128 form onto `out`.
    ///
    /// # Arguments
    ///
    /// * `out` - Destination binary buffer.
    /// * `value` - Unsigned 64-bit integer to encode.
    ///
    /// # Returns
    ///
    /// `()` after appending `1..=10` canonical LEB128 bytes.
    fn write_uleb128(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let low = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(low);
                break;
            }
            out.push(low | 0x80);
        }
    }

    /// Reads a canonical minimal unsigned LEB128 `u64` from `cursor`, rejecting overlong encodings
    /// or `u64` overflow.
    ///
    /// # Arguments
    ///
    /// * `cursor` - Mutable remaining byte slice being parsed.
    ///
    /// # Returns
    ///
    /// `Ok(u64)` when canonical LEB128 decoding succeeds, or `Err(&'static str)` on truncation,
    /// overflow, or non-minimal trailing zero bytes.
    fn read_canonical_uleb128(cursor: &mut &[u8]) -> Result<u64, &'static str> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = *take_bytes(cursor, 1)?
                .first()
                .ok_or("truncated LEB128 varint")?;
            if shift == 63 && (byte & 0xfe) != 0 {
                return Err("LEB128 u64 overflow");
            }
            let low = u64::from(byte & 0x7f);
            result |= low << shift;
            if (byte & 0x80) == 0 {
                if shift > 0 && low == 0 {
                    return Err("non-canonical overlong LEB128 varint");
                }
                return Ok(result);
            }
            shift = shift.saturating_add(7);
            if shift > 63 {
                return Err("LEB128 varint exceeds 10 bytes");
            }
        }
    }

    /// Encodes `ts.wrapping_sub(base)` as a bijective zigzag `u64` (`0` iff `ts == base`).
    ///
    /// # Arguments
    ///
    /// * `ts` - Entry `checked_at_unix` timestamp.
    /// * `base` - Header `base_checked_at_unix` timestamp.
    ///
    /// # Returns
    ///
    /// Zigzag-encoded `u64` delta suitable for [`write_uleb128`].
    pub(super) fn encode_timestamp_delta(ts: i64, base: i64) -> u64 {
        let diff = ts.wrapping_sub(base);
        ((diff << 1) ^ (diff >> 63)) as u64
    }

    /// Decodes a zigzag `u64` timestamp delta back into an `i64` Unix timestamp relative to `base`.
    ///
    /// # Arguments
    ///
    /// * `zz` - Zigzag-encoded `u64` delta read from `CYBC1`.
    /// * `base` - Header `base_checked_at_unix` timestamp.
    ///
    /// # Returns
    ///
    /// Reconstructed `i64` `checked_at_unix` timestamp.
    fn decode_timestamp_delta(zz: u64, base: i64) -> i64 {
        let low_bit = (zz & 1) as i64;
        let diff = ((zz >> 1) as i64) ^ (-low_bit);
        base.wrapping_add(diff)
    }

    /// Appends a bounded list of string-table `u16` indices (`(count_u16, [title_idx_u16; count])`)
    /// for `names` onto `out`.
    ///
    /// # Arguments
    ///
    /// * `out` - Destination binary buffer receiving the indexed list.
    /// * `names` - Non-empty slice of breach catalog names (`1..=MAX_BREACH_NAMES_PER_ITEM`).
    /// * `interned` - Lookup map from breach title string to `u16` string-table index.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` when every name resolves cleanly, or `Err(&'static str)` if bounds fail.
    fn write_breach_name_indices(
        out: &mut Vec<u8>,
        names: &[String],
        interned: &HashMap<&str, u16>,
    ) -> Result<(), &'static str> {
        if names.is_empty() || names.len() > MAX_BREACH_NAMES_PER_ITEM {
            return Err("invalid breach name list count");
        }
        let count = u16::try_from(names.len()).map_err(|_| "breach name count overflow")?;
        out.extend_from_slice(&count.to_le_bytes());
        for name in names {
            let idx = interned
                .get(name.as_str())
                .copied()
                .ok_or("unindexed breach catalog title")?;
            out.extend_from_slice(&idx.to_le_bytes());
        }
        Ok(())
    }

    /// Reads a fixed-size byte slice of length `len` from `cursor`, advancing `cursor` in place.
    ///
    /// # Arguments
    ///
    /// * `cursor` - Mutable remaining byte slice being parsed.
    /// * `len` - Exact number of bytes to consume.
    ///
    /// # Returns
    ///
    /// Returns `Ok(&[u8])` of length `len`, or `Err(&'static str)` if `cursor` is truncated.
    fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], &'static str> {
        let (head, tail) = cursor
            .split_at_checked(len)
            .ok_or("truncated compact breach cache payload")?;
        *cursor = tail;
        Ok(head)
    }

    /// Decodes `(count_u16, [title_idx_u16; count])` from `cursor` and resolves each `u16` index
    /// against the validated `string_table`.
    ///
    /// # Arguments
    ///
    /// * `cursor` - Mutable remaining byte slice being parsed.
    /// * `string_table` - Deduplicated breach catalog titles decoded from the `CYBC1` header.
    ///
    /// # Returns
    ///
    /// Returns `Ok(Vec<String>)` when all indices resolve in bounds, or `Err(&'static str)` on
    /// malformed count or out-of-range string-table index.
    fn read_breach_name_indices(
        cursor: &mut &[u8],
        string_table: &[String],
    ) -> Result<Vec<String>, &'static str> {
        let count_bytes: [u8; 2] = take_bytes(cursor, 2)?
            .try_into()
            .map_err(|_| "invalid breach name count header")?;
        let count = usize::from(u16::from_le_bytes(count_bytes));
        if count == 0 || count > MAX_BREACH_NAMES_PER_ITEM {
            return Err("breach name list count out of bounds");
        }
        let mut names = Vec::with_capacity(count);
        for _ in 0..count {
            let idx_bytes: [u8; 2] = take_bytes(cursor, 2)?
                .try_into()
                .map_err(|_| "invalid breach title index")?;
            let idx = usize::from(u16::from_le_bytes(idx_bytes));
            let title = string_table
                .get(idx)
                .ok_or("breach title index out of bounds")?;
            names.push(title.clone());
        }
        Ok(names)
    }

    /// Packs `entries` into a canonical string-interned `CYBC1` binary frame (`<= 8 MiB` raw) and
    /// serializes it as unpadded Base64.
    ///
    /// # Arguments
    ///
    /// * `entries` - Slice of [`PersistedBreachEntry`] records to serialize.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(S::Ok)` with the encoded Base64 string, or `S::Error` if count, string-table,
    /// duplicate/reserved ID, or `8 MiB` raw byte bounds fail.
    pub fn serialize<S: Serializer>(
        entries: &[PersistedBreachEntry],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        if entries.len() > MAX_CACHED_BREACH_ENTRIES {
            return Err(S::Error::custom("breach cache exceeds maximum entry count"));
        }
        let count = u32::try_from(entries.len())
            .map_err(|_| S::Error::custom("breach cache count overflow"))?;
        let mut unique_titles: Vec<&str> = Vec::new();
        let mut title_indices: HashMap<&str, u16> = HashMap::new();
        let mut seen_ids: HashSet<Uuid> = HashSet::with_capacity(entries.len());
        for entry in entries {
            if is_reserved_system_record_id(&entry.item_id) {
                return Err(S::Error::custom(
                    "reserved system record ID cannot appear in breach cache",
                ));
            }
            if !seen_ids.insert(entry.item_id) {
                return Err(S::Error::custom("duplicate item_id in breach cache"));
            }
            if entry.site_breach_names.len() > MAX_BREACH_NAMES_PER_ITEM
                || entry.account_breach_names.len() > MAX_BREACH_NAMES_PER_ITEM
            {
                return Err(S::Error::custom("invalid breach name list count"));
            }
            for name in entry
                .site_breach_names
                .iter()
                .chain(&entry.account_breach_names)
            {
                if name.is_empty() || name.len() > 256 {
                    return Err(S::Error::custom("invalid breach name byte length"));
                }
                if !title_indices.contains_key(name.as_str()) {
                    if unique_titles.len() >= MAX_UNIQUE_BREACH_TITLES {
                        return Err(S::Error::custom(
                            "breach cache exceeds maximum unique title count",
                        ));
                    }
                    let idx = u16::try_from(unique_titles.len())
                        .map_err(|_| S::Error::custom("breach title index overflow"))?;
                    unique_titles.push(name.as_str());
                    title_indices.insert(name.as_str(), idx);
                }
            }
        }
        let unique_count = u16::try_from(unique_titles.len())
            .map_err(|_| S::Error::custom("breach title count overflow"))?;
        let mut raw = Zeroizing::new(Vec::with_capacity(
            24usize.saturating_add(entries.len().saturating_mul(52)),
        ));
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&count.to_le_bytes());
        raw.extend_from_slice(&unique_count.to_le_bytes());
        for title in &unique_titles {
            let len = u16::try_from(title.len())
                .map_err(|_| S::Error::custom("breach name length overflow"))?;
            raw.extend_from_slice(&len.to_le_bytes());
            raw.extend_from_slice(title.as_bytes());
        }
        let base_ts = entries.first().map_or(0, |first| first.checked_at_unix);
        if !entries.is_empty() {
            raw.extend_from_slice(&base_ts.to_le_bytes());
        }
        for entry in entries {
            let ts_delta = encode_timestamp_delta(entry.checked_at_unix, base_ts);
            let mut flags = 0u8;
            if entry.password_hmac_tag.is_some() {
                flags |= FLAG_HAS_PASSWORD_TAG;
            }
            if entry.email_hmac_tag.is_some() {
                flags |= FLAG_HAS_EMAIL_TAG;
            }
            if entry.pwned_count > 0 {
                flags |= FLAG_HAS_PWNED_COUNT;
            }
            if !entry.site_breach_names.is_empty() {
                flags |= FLAG_HAS_SITE_BREACHES;
            }
            if !entry.account_breach_names.is_empty() {
                flags |= FLAG_HAS_ACCOUNT_BREACHES;
            }
            if ts_delta != 0 {
                flags |= FLAG_CUSTOM_TIMESTAMP;
            }
            raw.extend_from_slice(entry.item_id.as_bytes());
            raw.push(flags);
            if ts_delta != 0 {
                write_uleb128(&mut raw, ts_delta);
            }
            if let Some(tag) = &entry.password_hmac_tag {
                raw.extend_from_slice(tag);
            }
            if let Some(tag) = &entry.email_hmac_tag {
                raw.extend_from_slice(tag);
            }
            if entry.pwned_count > 0 {
                write_uleb128(&mut raw, entry.pwned_count);
            }
            if !entry.site_breach_names.is_empty() {
                write_breach_name_indices(&mut raw, &entry.site_breach_names, &title_indices)
                    .map_err(S::Error::custom)?;
            }
            if !entry.account_breach_names.is_empty() {
                write_breach_name_indices(&mut raw, &entry.account_breach_names, &title_indices)
                    .map_err(S::Error::custom)?;
            }
        }
        if raw.len() > MAX_PACKED_RAW_BYTES {
            return Err(S::Error::custom(
                "packed breach cache exceeds maximum raw byte budget",
            ));
        }
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(raw.as_slice()));
        serializer.serialize_str(encoded.as_str())
    }

    /// Decodes and validates a canonical string-interned `CYBC1` Base64 string back into
    /// `Vec<PersistedBreachEntry>`, rejecting duplicate or reserved `item_id`s.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(Vec<PersistedBreachEntry>)` when framing, string-table bounds, uniqueness, and
    /// entry indices validate, or `D::Error` on any oversized, duplicate, or malformed input.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<PersistedBreachEntry>, D::Error> {
        let encoded = Zeroizing::new(String::deserialize(deserializer)?);
        if encoded.is_empty() {
            return Ok(Vec::new());
        }
        let max_b64_len = MAX_PACKED_RAW_BYTES.div_ceil(3).saturating_mul(4);
        if encoded.len() > max_b64_len {
            return Err(D::Error::custom("packed breach cache exceeds maximum size"));
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(encoded.len().div_ceil(4) * 3));
        STANDARD_NO_PAD
            .decode_vec(encoded.as_bytes(), &mut raw)
            .map_err(|_| D::Error::custom("invalid compact breach cache base64"))?;
        if raw.len() > MAX_PACKED_RAW_BYTES {
            return Err(D::Error::custom(
                "decoded breach cache exceeds maximum size",
            ));
        }
        let mut cursor = raw.as_slice();
        let magic = take_bytes(&mut cursor, MAGIC.len()).map_err(D::Error::custom)?;
        if magic != MAGIC {
            return Err(D::Error::custom("invalid compact breach cache header"));
        }
        let count_bytes: [u8; 4] = take_bytes(&mut cursor, 4)
            .map_err(D::Error::custom)?
            .try_into()
            .map_err(|_| D::Error::custom("invalid compact breach cache count"))?;
        let count = usize::try_from(u32::from_le_bytes(count_bytes))
            .map_err(|_| D::Error::custom("invalid compact breach cache count"))?;
        let title_count_bytes: [u8; 2] = take_bytes(&mut cursor, 2)
            .map_err(D::Error::custom)?
            .try_into()
            .map_err(|_| D::Error::custom("invalid compact breach title count"))?;
        let unique_title_count = usize::from(u16::from_le_bytes(title_count_bytes));
        if count > MAX_CACHED_BREACH_ENTRIES || unique_title_count > MAX_UNIQUE_BREACH_TITLES {
            return Err(D::Error::custom(
                "compact breach cache header out of bounds",
            ));
        }
        if count == 0 {
            if unique_title_count != 0 || !cursor.is_empty() {
                return Err(D::Error::custom(
                    "non-canonical trailing data in empty compact breach cache",
                ));
            }
            return Ok(Vec::new());
        }
        let mut string_table = Vec::with_capacity(unique_title_count);
        let mut seen_titles = HashSet::with_capacity(unique_title_count);
        for _ in 0..unique_title_count {
            let len_bytes: [u8; 2] = take_bytes(&mut cursor, 2)
                .map_err(D::Error::custom)?
                .try_into()
                .map_err(|_| D::Error::custom("invalid breach title length"))?;
            let len = usize::from(u16::from_le_bytes(len_bytes));
            if len == 0 || len > 256 {
                return Err(D::Error::custom("breach title byte length out of bounds"));
            }
            let utf8 = std::str::from_utf8(take_bytes(&mut cursor, len).map_err(D::Error::custom)?)
                .map_err(|_| D::Error::custom("invalid UTF-8 breach title"))?;
            if !seen_titles.insert(utf8) {
                return Err(D::Error::custom("duplicate title in compact breach table"));
            }
            string_table.push(utf8.to_owned());
        }
        let base_ts_bytes: [u8; 8] = take_bytes(&mut cursor, 8)
            .map_err(D::Error::custom)?
            .try_into()
            .map_err(|_| D::Error::custom("invalid base breach timestamp"))?;
        let base_ts = i64::from_le_bytes(base_ts_bytes);
        if cursor.len() < count.saturating_mul(17) {
            return Err(D::Error::custom("compact breach cache count out of bounds"));
        }
        let mut entries = Vec::with_capacity(count.min(16_384));
        let mut seen_ids = HashSet::with_capacity(count.min(16_384));
        for _ in 0..count {
            let id_bytes: [u8; 16] = take_bytes(&mut cursor, 16)
                .map_err(D::Error::custom)?
                .try_into()
                .map_err(|_| D::Error::custom("invalid breach entry UUID"))?;
            let item_id = Uuid::from_bytes(id_bytes);
            if is_reserved_system_record_id(&item_id) || !seen_ids.insert(item_id) {
                return Err(D::Error::custom(
                    "duplicate or reserved item_id in compact breach cache",
                ));
            }
            let flags = *take_bytes(&mut cursor, 1)
                .map_err(D::Error::custom)?
                .first()
                .ok_or_else(|| D::Error::custom("missing breach entry flags"))?;
            if flags & !KNOWN_FLAGS_MASK != 0 {
                return Err(D::Error::custom("unknown compact breach entry flags"));
            }
            let checked_at_unix = if flags & FLAG_CUSTOM_TIMESTAMP != 0 {
                let zz = read_canonical_uleb128(&mut cursor).map_err(D::Error::custom)?;
                if zz == 0 {
                    return Err(D::Error::custom("non-canonical zero timestamp delta"));
                }
                decode_timestamp_delta(zz, base_ts)
            } else {
                base_ts
            };
            let password_hmac_tag = if flags & FLAG_HAS_PASSWORD_TAG != 0 {
                let tag: [u8; 32] = take_bytes(&mut cursor, 32)
                    .map_err(D::Error::custom)?
                    .try_into()
                    .map_err(|_| D::Error::custom("invalid password HMAC tag"))?;
                Some(tag)
            } else {
                None
            };
            let email_hmac_tag = if flags & FLAG_HAS_EMAIL_TAG != 0 {
                let tag: [u8; 32] = take_bytes(&mut cursor, 32)
                    .map_err(D::Error::custom)?
                    .try_into()
                    .map_err(|_| D::Error::custom("invalid email HMAC tag"))?;
                Some(tag)
            } else {
                None
            };
            let pwned_count = if flags & FLAG_HAS_PWNED_COUNT != 0 {
                let value = read_canonical_uleb128(&mut cursor).map_err(D::Error::custom)?;
                if value == 0 {
                    return Err(D::Error::custom("non-canonical zero pwned count"));
                }
                value
            } else {
                0
            };
            let site_breach_names = if flags & FLAG_HAS_SITE_BREACHES != 0 {
                read_breach_name_indices(&mut cursor, &string_table).map_err(D::Error::custom)?
            } else {
                Vec::new()
            };
            let account_breach_names = if flags & FLAG_HAS_ACCOUNT_BREACHES != 0 {
                read_breach_name_indices(&mut cursor, &string_table).map_err(D::Error::custom)?
            } else {
                Vec::new()
            };
            entries.push(PersistedBreachEntry {
                item_id,
                password_hmac_tag,
                email_hmac_tag,
                checked_at_unix,
                pwned_count,
                site_breach_names,
                account_breach_names,
            });
        }
        if !cursor.is_empty() {
            return Err(D::Error::custom("trailing bytes in compact breach cache"));
        }
        Ok(entries)
    }
}

/// Priority-sorts positive breach findings ahead of clean (`0`-hit) entries, strips reserved or
/// duplicate `item_id`s, and trims excess tail entries so the string-interned `CYBC1` payload
/// strictly fits within [`compact_breach_cache::MAX_PACKED_RAW_BYTES`] (`8 MiB`).
///
/// # Arguments
///
/// * `entries` - Mutable vector of [`PersistedBreachEntry`] items to normalize in place.
///
/// # Returns
///
/// `()` after ordering, deduplicating, and bounding `entries`.
pub fn sanitize_and_fit_breach_cache_entries(entries: &mut Vec<PersistedBreachEntry>) {
    entries.retain(|entry| !crate::envelope::is_reserved_system_record_id(&entry.item_id));
    for entry in entries.iter_mut() {
        entry
            .site_breach_names
            .retain(|name| !name.is_empty() && name.len() <= 256);
        entry.site_breach_names.truncate(MAX_BREACH_NAMES_PER_ITEM);
        entry
            .account_breach_names
            .retain(|name| !name.is_empty() && name.len() <= 256);
        entry
            .account_breach_names
            .truncate(MAX_BREACH_NAMES_PER_ITEM);
    }
    entries.sort_by_key(|entry| !entry.has_positive_finding());
    let mut seen_ids = std::collections::HashSet::with_capacity(entries.len());
    entries.retain(|entry| seen_ids.insert(entry.item_id));
    if entries.len() > MAX_CACHED_BREACH_ENTRIES {
        entries.truncate(MAX_CACHED_BREACH_ENTRIES);
    }
    let Some(base_ts) = entries.first().map(|first| first.checked_at_unix) else {
        return;
    };
    let keep_len = {
        let mut unique_titles: std::collections::HashSet<&str> = std::collections::HashSet::new();
        // Header: 6 (MAGIC) + 4 (count) + 2 (unique_title_count) + 8 (base_ts) = 20 bytes
        let mut packed_bytes = 20usize;
        let mut count_fitting = 0usize;
        for entry in entries.as_slice() {
            let mut new_title_bytes = 0usize;
            let mut new_titles: Vec<&str> = Vec::new();
            for name in entry
                .site_breach_names
                .iter()
                .chain(&entry.account_breach_names)
            {
                let name_str = name.as_str();
                if !unique_titles.contains(name_str) && !new_titles.contains(&name_str) {
                    new_titles.push(name_str);
                    new_title_bytes =
                        new_title_bytes.saturating_add(2usize.saturating_add(name_str.len()));
                }
            }
            if unique_titles.len().saturating_add(new_titles.len())
                > compact_breach_cache::MAX_UNIQUE_BREACH_TITLES
            {
                break;
            }
            let mut entry_bytes = 17usize;
            let ts_delta =
                compact_breach_cache::encode_timestamp_delta(entry.checked_at_unix, base_ts);
            if ts_delta != 0 {
                entry_bytes =
                    entry_bytes.saturating_add(compact_breach_cache::uleb128_len(ts_delta));
            }
            if entry.password_hmac_tag.is_some() {
                entry_bytes = entry_bytes.saturating_add(32);
            }
            if entry.email_hmac_tag.is_some() {
                entry_bytes = entry_bytes.saturating_add(32);
            }
            if entry.pwned_count > 0 {
                entry_bytes = entry_bytes
                    .saturating_add(compact_breach_cache::uleb128_len(entry.pwned_count));
            }
            if !entry.site_breach_names.is_empty() {
                entry_bytes = entry_bytes
                    .saturating_add(2usize.saturating_add(entry.site_breach_names.len() * 2));
            }
            if !entry.account_breach_names.is_empty() {
                entry_bytes = entry_bytes
                    .saturating_add(2usize.saturating_add(entry.account_breach_names.len() * 2));
            }
            let next_total = packed_bytes
                .saturating_add(new_title_bytes)
                .saturating_add(entry_bytes);
            if next_total > compact_breach_cache::MAX_PACKED_RAW_BYTES {
                break;
            }
            for title in new_titles {
                unique_titles.insert(title);
            }
            packed_bytes = next_total;
            count_fitting = count_fitting.saturating_add(1);
        }
        count_fitting
    };
    if keep_len < entries.len() {
        entries.truncate(keep_len);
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
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "compact_breach_cache"
    )]
    pub breach_cache: Vec<PersistedBreachEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_master_password_auth_unix: Option<i64>,
    #[serde(default = "default_master_password_cadence_secs")]
    pub master_password_cadence_secs: u64,
}

impl VaultSecurityState {
    /// Clones non-breach-cache security posture fields (`Lookout` scan scores, cadence timestamps,
    /// export timestamp, and bounded `harvest_incidents`) with an empty `breach_cache` so `O(1)`
    /// `Status` polling never duplicates up to `262,144` cached breach entries.
    ///
    /// # Arguments
    ///
    /// * `&self` - Full [`VaultSecurityState`] stored inside `SlotsManifest`.
    ///
    /// # Returns
    ///
    /// Lightweight [`VaultSecurityState`] projection omitting `breach_cache`.
    pub fn without_breach_cache(&self) -> Self {
        Self {
            created_at_unix: self.created_at_unix,
            last_lookout_at_unix: self.last_lookout_at_unix,
            last_lookout_health_score: self.last_lookout_health_score,
            last_lookout_issue_count: self.last_lookout_issue_count,
            lookout_nudge_snoozed_until_unix: self.lookout_nudge_snoozed_until_unix,
            last_export_at_unix: self.last_export_at_unix,
            harvest_incidents: self.harvest_incidents.clone(),
            last_breach_audit_at_unix: self.last_breach_audit_at_unix,
            breach_cache: Vec::new(),
            last_master_password_auth_unix: self.last_master_password_auth_unix,
            master_password_cadence_secs: self.master_password_cadence_secs,
        }
    }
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
        let mut seen_breach_ids = std::collections::HashSet::with_capacity(self.breach_cache.len());
        let mut unique_breach_titles = std::collections::HashSet::new();
        let base_ts = self
            .breach_cache
            .first()
            .map_or(0, |first| first.checked_at_unix);
        let mut packed_cybc1_bytes = if self.breach_cache.is_empty() {
            0usize
        } else {
            20usize
        };
        for entry in &self.breach_cache {
            if crate::envelope::is_reserved_system_record_id(&entry.item_id)
                || !seen_breach_ids.insert(entry.item_id)
                || entry.site_breach_names.len() > MAX_BREACH_NAMES_PER_ITEM
                || entry.account_breach_names.len() > MAX_BREACH_NAMES_PER_ITEM
            {
                return Err(VaultError::AuthenticationFailed);
            }
            for name in entry
                .site_breach_names
                .iter()
                .chain(&entry.account_breach_names)
            {
                if name.is_empty() || name.len() > 256 {
                    return Err(VaultError::AuthenticationFailed);
                }
                if unique_breach_titles.insert(name.as_str()) {
                    if unique_breach_titles.len() > compact_breach_cache::MAX_UNIQUE_BREACH_TITLES {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    packed_cybc1_bytes = packed_cybc1_bytes
                        .checked_add(2usize.saturating_add(name.len()))
                        .ok_or(VaultError::AuthenticationFailed)?;
                }
            }
            let mut entry_bytes = 17usize;
            let ts_delta =
                compact_breach_cache::encode_timestamp_delta(entry.checked_at_unix, base_ts);
            if ts_delta != 0 {
                entry_bytes =
                    entry_bytes.saturating_add(compact_breach_cache::uleb128_len(ts_delta));
            }
            if entry.password_hmac_tag.is_some() {
                entry_bytes = entry_bytes.saturating_add(32);
            }
            if entry.email_hmac_tag.is_some() {
                entry_bytes = entry_bytes.saturating_add(32);
            }
            if entry.pwned_count > 0 {
                entry_bytes = entry_bytes
                    .saturating_add(compact_breach_cache::uleb128_len(entry.pwned_count));
            }
            if !entry.site_breach_names.is_empty() {
                entry_bytes = entry_bytes
                    .saturating_add(2usize.saturating_add(entry.site_breach_names.len() * 2));
            }
            if !entry.account_breach_names.is_empty() {
                entry_bytes = entry_bytes
                    .saturating_add(2usize.saturating_add(entry.account_breach_names.len() * 2));
            }
            packed_cybc1_bytes = packed_cybc1_bytes
                .checked_add(entry_bytes)
                .ok_or(VaultError::AuthenticationFailed)?;
            if packed_cybc1_bytes > compact_breach_cache::MAX_PACKED_RAW_BYTES {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        for incident in &self.harvest_incidents {
            if incident.window_seconds == 0
                || incident.exposed_items.len() > MAX_EXPOSED_ITEMS_PER_INCIDENT
                || incident.blocked_target_title.as_ref().is_some_and(|title| {
                    !crate::envelope::valid_text(
                        title,
                        crate::envelope::MAX_ITEM_TITLE_CHARS,
                        false,
                        false,
                    )
                })
            {
                return Err(VaultError::AuthenticationFailed);
            }
            for item in &incident.exposed_items {
                if !crate::envelope::valid_text(
                    &item.title,
                    crate::envelope::MAX_ITEM_TITLE_CHARS,
                    false,
                    false,
                ) {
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
