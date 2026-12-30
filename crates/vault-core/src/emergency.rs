// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Trusted Contact Emergency Recovery (`ADR-036`): constant-time `GF(2^8)` Shamir Secret Sharing,
//! `0x07` blind-pool Emergency Capsule framing, 4-word EFF Short Authentication Strings (SAS),
//! hybrid post-quantum exchange tokens (`CYGI1`, `CYER1`, `CYEL1`, `CYEC1`, `CYRS1`), and synced
//! [`EmergencyPolicyRecord`] / [`GuardianPassMeta`] schemas.
//!
//! # Security & Cryptographic Invariants
//!
//! - **Table-Free, Constant-Time `GF(2^8)` Arithmetic:** [`gf256_mul`], [`gf256_inv`],
//!   [`shamir_split_key`], and [`shamir_combine_key`] evaluate over
//!   `F_2[x]/(x^8 + x^4 + x^3 + x + 1)` (`0x11B`) without lookup tables or
//!   secret-dependent branches, returning reconstructed keys directly in 64 KiB page-pinned
//!   [`LockedKey`] memory.
//! - **Zero-Knowledge `0x07` Separation:** Outer `524,288`-byte Emergency Capsules are keyed
//!   strictly by `locator_key` ($K_{\text{loc}}$, hybrid-KEM-sealed inside [`GuardianInvitePayload`])
//!   so cloud storage providers cannot distinguish `0x07` from decoy chaff, while guardians who
//!   receive [`EmergencyShareChallenge`] (`CYEC1`) never see `sealed_bootstrap_box` or `<data_dir>`.
//! - **Key-Committing Bootstrap Box:** [`EmergencyCapsuleBody`] binds a 32-byte `BLAKE3`
//!   `"coyote.v2.key-commit"` `kemg_commitment` and the 48-byte `SHA-384` transcript digest over
//!   all [`EmergencyGuardianGrant`] entries ([`emergency_grants_sha384`]) into `AES-256-GCM`
//!   Associated Data, verified in constant time prior to decryption.

use std::collections::BTreeSet;

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{
        DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey, bytes_to_array,
        derive_key_commitment, verify_key_commitment,
    },
    envelope::valid_text,
    memory::{LockedHybridSeed, LockedKey},
    pqc::{
        HybridPublicKey, RecipientKeyBundle, SealedShareEnvelope, decode_base64_bounded,
        open_share_payload, seal_share_payload,
    },
    sync::{
        BootstrapPayload, CloudSyncFrame, SYNC_LOCATOR_PREFIX_BYTES, SYNC_OBJECT_BYTES_V1,
        SYNC_OUTER_SALT_BYTES,
        binary::{
            BodyContext, LOCATOR_PLAINTEXT_BYTES, MAX_SEALED_CAPSULE_BOX_BYTES, append_parts,
            locator_open, locator_seal, open_body, seal_body, split_object_for_bytes,
            zeroizing_array32,
        },
        blind_channel_id, derive_sync_root_key, ensure_supported_object_bytes,
        is_valid_object_bytes_shape, parse_hex_array, sync_inner_bytes,
    },
};

/// Blind-pool object kind discriminator (`0x07`) for a `512 KiB` Trusted Contact Emergency Capsule.
pub const SYNC_KIND_EMERGENCY_CAPSULE: u8 = 0x07;
/// Hard upper bound (`8`) on enrolled trusted contacts per emergency recovery policy.
pub const MAX_EMERGENCY_GUARDIANS: usize = 8;
/// Default recovery quorum threshold (`2` contacts required in a `2-of-3` policy).
pub const DEFAULT_EMERGENCY_THRESHOLD: u8 = 2;
/// Default total enrolled trusted contacts (`3` contacts in a `2-of-3` policy).
pub const DEFAULT_EMERGENCY_TOTAL_GUARDIANS: u8 = 3;
/// Permitted guardian waiting-period tiers in hours (`0`, `24`, `48`, or `72` hours).
pub const ALLOWED_COOLDOWN_HOURS: &[u16] = &[0, 24, 48, 72];
/// Recommended default waiting period (`48` hours) before contacts can release recovery tokens.
pub const DEFAULT_COOLDOWN_HOURS: u16 = 48;
/// Maximum tolerated backward wall-clock drift (`300` seconds / `5` minutes) for NTP adjustments
/// before guardian waiting-period operations fail closed against clock-rollback attacks.
pub const GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS: i64 = 300;

/// Maximum decoded binary JSON size (`16 KiB`) accepted for any armored `CY*1-` emergency token.
pub const MAX_EMERGENCY_TOKEN_BYTES: usize = 16 * 1024;
/// Maximum raw UTF-8 text length (`24 KiB`, permitting Base64 expansion and accidental line wraps)
/// accepted before rejecting an untrusted armored token string prior to heap allocation.
const MAX_ARMORED_TOKEN_TEXT_BYTES: usize = 24 * 1024;

/// Armored token prefix identifying a Guardian Invite (`CYGI1-` / `.coyote-guardian`).
pub const TOKEN_PREFIX_GUARDIAN_INVITE: &str = "CYGI1-";
/// Armored token prefix identifying a Step-1 Emergency Recovery Request (`CYER1-`).
pub const TOKEN_PREFIX_RECOVERY_REQUEST: &str = "CYER1-";
/// Armored token prefix identifying a Step-1 Guardian Locator Reply (`CYEL1-`).
pub const TOKEN_PREFIX_LOCATOR_REPLY: &str = "CYEL1-";
/// Armored token prefix identifying a Step-2 Per-Contact Share Challenge Ticket (`CYEC1-`).
pub const TOKEN_PREFIX_SHARE_CHALLENGE: &str = "CYEC1-";
/// Armored token prefix identifying a Step-2 Guardian Share Reply (`CYRS1-`).
pub const TOKEN_PREFIX_SHARE_REPLY: &str = "CYRS1-";

/// Maximum Unicode scalar count (`64`) permitted for `owner_display_name` and guardian labels.
pub const MAX_EMERGENCY_DISPLAY_NAME_CHARS: usize = 64;
/// Maximum Unicode scalar count (`160`) permitted for an optional live-call `verification_question`.
pub const MAX_EMERGENCY_QUESTION_CHARS: usize = 160;
/// Maximum Unicode scalar count (`80`) permitted for an optional `requester_note` in `CYER1`.
pub const MAX_EMERGENCY_REQUESTER_NOTE_CHARS: usize = 80;

const EMERGENCY_LOCATOR_INFO: &[u8] = b"coyote:v1:cnsa2:sync-emergency-locator:";
const EMERGENCY_LOCATOR_AAD: &[u8] = b"coyote:v1:cnsa2:sync-emergency-locator-aad:";
const EMERGENCY_BODY_INFO: &[u8] = b"coyote:v1:cnsa2:sync-body-emergency:";
const EMERGENCY_BODY_AAD: &[u8] = b"coyote:v1:cnsa2:sync-body-emergency-aad:";
const EMERGENCY_BOOTSTRAP_SUBKEY: &[u8] = b"coyote:v1:cnsa2:emergency-bootstrap-subkey";
const EMERGENCY_BOOTSTRAP_AAD: &[u8] = b"coyote:v1:cnsa2:emergency-bootstrap-aad:";
const EMERGENCY_GRANT_AAD: &[u8] = b"coyote:v1:cnsa2:emergency-guardian-grant-aad:";
const EMERGENCY_INVITE_AAD: &[u8] = b"coyote:v1:cnsa2:emergency-guardian-invite-aad:";
const EMERGENCY_LOCATOR_REPLY_AAD: &[u8] = b"coyote:v1:cnsa2:emergency-locator-reply-aad:";
const EMERGENCY_SHARE_REPLY_AAD: &[u8] = b"coyote:v1:cnsa2:emergency-share-reply-aad:";
const EMERGENCY_SAS_DOMAIN: &[u8] = b"coyote:v1:cnsa2:emergency-sas-v1:";
const EMERGENCY_REQUEST_ID_DOMAIN: &[u8] = b"coyote:v1:cnsa2:emergency-request-id:";

pub(crate) mod array16_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    /// Serializes a 16-byte array as unpadded standard Base64 text.
    ///
    /// # Arguments
    /// * `value` - 16-byte array (`[u8; 16]`) to encode.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    /// Returns `Ok(S::Ok)` on success, or `S::Error` on serializer failure.
    pub fn serialize<S>(value: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(value))
    }

    /// Deserializes a pre-allocation-bounded Base64 string (`16` decoded bytes) into `[u8; 16]`.
    ///
    /// # Arguments
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    /// Returns `Ok([u8; 16])` when decoding yields 16 bytes, or `D::Error` otherwise.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 16], D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(deserializer, 16)?;
        let decoded = crate::pqc::decode_base64_bounded(&encoded, 16)
            .map_err(|_| serde::de::Error::custom("invalid 16-byte Base64 field"))?;
        <[u8; 16]>::try_from(decoded.as_slice()).map_err(serde::de::Error::custom)
    }
}

pub(crate) mod array32_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    /// Serializes a 32-byte array as unpadded standard Base64 text.
    ///
    /// # Arguments
    /// * `value` - 32-byte array (`[u8; 32]`) to encode.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    /// Returns `Ok(S::Ok)` on success, or `S::Error` on serializer failure.
    pub fn serialize<S>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(value))
    }

    /// Deserializes a pre-allocation-bounded Base64 string (`32` decoded bytes) into `[u8; 32]`.
    ///
    /// # Arguments
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    /// Returns `Ok([u8; 32])` when decoding yields 32 bytes, or `D::Error` otherwise.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(deserializer, 32)?;
        let decoded = crate::pqc::decode_base64_bounded(&encoded, 32)
            .map_err(|_| serde::de::Error::custom("invalid 32-byte Base64 field"))?;
        <[u8; 32]>::try_from(decoded.as_slice()).map_err(serde::de::Error::custom)
    }
}

/// Multiplies `a` and `b` in `GF(2^8) = F_2[x]/(x^8 + x^4 + x^3 + x + 1)` (`0x11B`) using
/// 8 branchless, lookup-table-free Russian-peasant bit-mask rounds.
///
/// # Arguments
/// * `a` - First `GF(2^8)` field element.
/// * `b` - Second `GF(2^8)` field element.
///
/// # Returns
/// Returns the product $a \cdot b \in GF(2^8)$.
#[inline]
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & mask;
        let hi = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1Bu8 & hi);
        b >>= 1;
    }
    acc
}

/// Computes the multiplicative inverse $a^{-1} = a^{254}$ in $GF(2^8)$ via a fixed constant-time
/// addition chain, rejecting $a = 0$ in constant time with [`VaultError::AuthenticationFailed`].
///
/// # Arguments
/// * `a` - Non-zero `GF(2^8)` field element to invert.
///
/// # Returns
/// Returns $a^{-1} \in GF(2^8)$, or [`VaultError::AuthenticationFailed`] when `a == 0`.
#[inline]
pub fn gf256_inv(a: u8) -> Result<u8, VaultError> {
    if bool::from(a.ct_eq(&0)) {
        return Err(VaultError::AuthenticationFailed);
    }
    let a2 = gf256_mul(a, a);
    let a4 = gf256_mul(a2, a2);
    let a8 = gf256_mul(a4, a4);
    let a16 = gf256_mul(a8, a8);
    let a32 = gf256_mul(a16, a16);
    let a64 = gf256_mul(a32, a32);
    let a128 = gf256_mul(a64, a64);
    let t1 = gf256_mul(a2, a4);
    let t2 = gf256_mul(a8, a16);
    let t3 = gf256_mul(a32, a64);
    let t12 = gf256_mul(t1, t2);
    let t123 = gf256_mul(t12, t3);
    Ok(gf256_mul(t123, a128))
}

/// Single Shamir share tuple `(guardian_index, Zeroizing<[u8; 32]>)`.
pub type ShamirShare = (u8, Zeroizing<[u8; 32]>);

/// Splits a 256-bit `secret` across `1..=total_guardians` using Shamir Secret Sharing over
/// $GF(2^8)$ (`0x11B`) with threshold `threshold` (`1..=total_guardians <= 8`).
///
/// When `threshold == 1` (`1-of-1` spouse/partner mode), the polynomial has degree `0` and each
/// guardian receives an independent [`Zeroizing`] copy of `secret`. When `threshold >= 2`, each of
/// the 32 byte lanes independently samples `threshold - 1` CSPRNG coefficients into a zeroizing
/// buffer and evaluates $f(x)$ at $x \in 1..=\text{total\_guardians}$ via Horner's rule.
///
/// # Arguments
/// * `secret` - 32-byte secret key (`[u8; 32]`) to split.
/// * `threshold` - Minimum shares required to reconstruct `secret` (`1..=total_guardians`).
/// * `total_guardians` - Total shares emitted (`threshold..=MAX_EMERGENCY_GUARDIANS`).
///
/// # Returns
/// Returns `Vec<ShamirShare>` for `guardian_index = 1..=total_guardians`,
/// or [`VaultError::Crypto`] / [`VaultError::Rng`] if parameters are invalid or CSPRNG fails.
pub fn shamir_split_key(
    secret: &[u8; 32],
    threshold: u8,
    total_guardians: u8,
) -> Result<Vec<ShamirShare>, VaultError> {
    if threshold == 0
        || threshold > total_guardians
        || (total_guardians as usize) > MAX_EMERGENCY_GUARDIANS
    {
        return Err(VaultError::Crypto("invalid emergency guardian threshold"));
    }
    let mut shares: Vec<ShamirShare> = (1..=total_guardians)
        .map(|x| (x, Zeroizing::new([0u8; 32])))
        .collect();
    if threshold == 1 {
        for (_, share) in &mut shares {
            share.copy_from_slice(secret);
        }
        return Ok(shares);
    }
    let degree = (threshold as usize).saturating_sub(1);
    let mut coeffs = Zeroizing::new([0u8; MAX_EMERGENCY_GUARDIANS]);
    for (lane, &secret_byte) in secret.iter().enumerate() {
        let active_coeffs = coeffs
            .get_mut(..degree)
            .ok_or(VaultError::Crypto("invalid Shamir polynomial degree"))?;
        getrandom::fill(active_coeffs).map_err(|_| VaultError::Rng)?;
        for (x, share) in &mut shares {
            let mut acc = 0u8;
            for &coeff in active_coeffs.iter().rev() {
                acc = gf256_mul(acc, *x) ^ coeff;
            }
            let y = gf256_mul(acc, *x) ^ secret_byte;
            let dst = share
                .get_mut(lane)
                .ok_or(VaultError::Crypto("Shamir lane index out of bounds"))?;
            *dst = y;
        }
    }
    Ok(shares)
}

/// Reconstructs a 256-bit key from at least `threshold` `(guardian_index, share)` pairs via
/// constant-time Lagrange interpolation at $x = 0$ over $GF(2^8)$, pinning the result directly into
/// a 64 KiB page-locked [`LockedKey`].
///
/// Rejects `threshold == 0`, `threshold > 8`, `shares.len() < threshold`, out-of-range
/// x-coordinates (`0` or `> 8`), and duplicate x-coordinates (`x_i == x_j`) before interpolation.
///
/// # Arguments
/// * `shares` - Slice of `(guardian_index, [u8; 32])` share tuples.
/// * `threshold` - Required quorum threshold (`1..=MAX_EMERGENCY_GUARDIANS`).
///
/// # Returns
/// Returns the reconstructed [`LockedKey`], or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::MemoryLock`] on invalid shares or page-lock failure.
pub fn shamir_combine_key(
    shares: &[(u8, [u8; 32])],
    threshold: u8,
) -> Result<LockedKey, VaultError> {
    let t = threshold as usize;
    if t == 0 || t > MAX_EMERGENCY_GUARDIANS || shares.len() < t {
        return Err(VaultError::AuthenticationFailed);
    }
    let selected = shares.get(..t).ok_or(VaultError::AuthenticationFailed)?;
    for (i, &(x_i, _)) in selected.iter().enumerate() {
        if bool::from(x_i.ct_eq(&0)) || (x_i as usize) > MAX_EMERGENCY_GUARDIANS {
            return Err(VaultError::AuthenticationFailed);
        }
        for &(x_j, _) in selected.get(..i).unwrap_or(&[]) {
            if bool::from(x_i.ct_eq(&x_j)) {
                return Err(VaultError::AuthenticationFailed);
            }
        }
    }
    let mut basis = Zeroizing::new([0u8; MAX_EMERGENCY_GUARDIANS]);
    for (i, &(x_i, _)) in selected.iter().enumerate() {
        let mut weight = 1u8;
        for (j, &(x_j, _)) in selected.iter().enumerate() {
            if i == j {
                continue;
            }
            let inv = gf256_inv(x_i ^ x_j)?;
            let factor = gf256_mul(x_j, inv);
            weight = gf256_mul(weight, factor);
        }
        let slot = basis.get_mut(i).ok_or(VaultError::AuthenticationFailed)?;
        *slot = weight;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (lane, out_byte) in out.iter_mut().enumerate() {
        let mut sum = 0u8;
        for (i, (_, y_i)) in selected.iter().enumerate() {
            let y_byte = *y_i.get(lane).ok_or(VaultError::AuthenticationFailed)?;
            let w_i = *basis.get(i).ok_or(VaultError::AuthenticationFailed)?;
            sum ^= gf256_mul(y_byte, w_i);
        }
        *out_byte = sum;
    }
    LockedKey::from_mut_array(&mut out)
}

/// Returns `true` when `cooldown_hours` is an allowed waiting-period tier (`0 | 24 | 48 | 72`).
///
/// # Arguments
/// * `cooldown_hours` - Candidate waiting-period duration in hours.
///
/// # Returns
/// Returns `true` if `ALLOWED_COOLDOWN_HOURS` contains `cooldown_hours`, else `false`.
pub fn is_allowed_cooldown_hours(cooldown_hours: u16) -> bool {
    ALLOWED_COOLDOWN_HOURS.contains(&cooldown_hours)
}

/// Decrypted 16-byte outer `blind_locator` descriptor (`bytes 32..64`) of a `0x07` Emergency Capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmergencyLocatorDescriptor {
    pub threshold: u8,
    pub total_guardians: u8,
    pub object_bytes: u32,
    pub policy_epoch: u64,
}

/// Per-contact hybrid-KEM-sealed Shamir share (`[guardian_index || y_i]`) stored inside
/// [`EmergencyCapsuleBody::guardian_grants`] and extracted into [`EmergencyShareChallenge`] (`CYEC1`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyGuardianGrant {
    pub guardian_index: u8,
    #[serde(with = "array16_base64")]
    pub recipient_fingerprint: [u8; 16],
    pub policy_cooldown_hours: u16,
    pub sealed_share: SealedShareEnvelope,
}

impl Zeroize for EmergencyGuardianGrant {
    /// Scrubs scalar metadata and KEM/AEAD buffers inside [`EmergencyGuardianGrant`].
    ///
    /// # Arguments
    /// * `&mut self` - Grant instance to zeroize.
    ///
    /// # Returns
    /// Returns `()`.
    fn zeroize(&mut self) {
        self.guardian_index.zeroize();
        self.recipient_fingerprint.zeroize();
        self.policy_cooldown_hours.zeroize();
        self.sealed_share.payload.salt.zeroize();
        self.sealed_share.payload.nonce.zeroize();
        self.sealed_share.payload.ciphertext.zeroize();
    }
}

impl ZeroizeOnDrop for EmergencyGuardianGrant {}

impl Drop for EmergencyGuardianGrant {
    /// Zeroizes [`EmergencyGuardianGrant`] automatically on drop.
    ///
    /// # Arguments
    /// * `&mut self` - Grant instance leaving scope.
    ///
    /// # Returns
    /// Returns `()`.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for EmergencyGuardianGrant {
    /// Formats [`EmergencyGuardianGrant`] displaying index and cooldown while redacting fingerprint and KEM ciphertext.
    ///
    /// # Arguments
    /// * `&self` - Grant instance being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// Returns [`std::fmt::Result`].
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EmergencyGuardianGrant")
            .field("guardian_index", &self.guardian_index)
            .field("recipient_fingerprint", &"[REDACTED]")
            .field("policy_cooldown_hours", &self.policy_cooldown_hours)
            .field("sealed_share", &self.sealed_share)
            .finish()
    }
}

/// Streaming serde visitor bounding `EmergencyCapsuleBody::guardian_grants` to
/// [`MAX_EMERGENCY_GUARDIANS`] (`8`) elements before heap allocation.
///
/// # Arguments
/// * `deserializer` - Active serde [`Deserializer`].
///
/// # Returns
/// Returns `Ok(Vec<EmergencyGuardianGrant>)` with `<= 8` entries, or `D::Error` if oversized.
fn deserialize_bounded_emergency_grants<'de, D>(
    deserializer: D,
) -> Result<Vec<EmergencyGuardianGrant>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Visitor;

    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<EmergencyGuardianGrant>;

        /// Formats the serde expectation message for `guardian_grants`.
        ///
        /// # Arguments
        /// * `&self` - Visitor instance.
        /// * `formatter` - Destination [`std::fmt::Formatter`].
        ///
        /// # Returns
        /// Returns [`std::fmt::Result`].
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("at most 8 emergency guardian grants")
        }

        /// Reads up to [`MAX_EMERGENCY_GUARDIANS`] grants sequentially from `seq`.
        ///
        /// # Arguments
        /// * `self` - Visitor instance.
        /// * `mut seq` - Serde sequence access cursor.
        ///
        /// # Returns
        /// Returns `Ok(Vec<EmergencyGuardianGrant>)` or `A::Error` if `> 8` items appear.
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_EMERGENCY_GUARDIANS);
            let mut grants = Vec::with_capacity(cap);
            while let Some(item) = seq.next_element()? {
                if grants.len() >= MAX_EMERGENCY_GUARDIANS {
                    return Err(serde::de::Error::custom(
                        "emergency capsule exceeds maximum guardian count",
                    ));
                }
                grants.push(item);
            }
            Ok(grants)
        }
    }

    deserializer.deserialize_seq(Visitor)
}

/// Inner JSON payload of a `0x07` blind-pool Emergency Capsule (`524,288` B outer frame).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyCapsuleBody {
    pub format_revision: u16,
    pub relationship_id: Uuid,
    pub policy_epoch: u64,
    pub threshold: u8,
    pub total_guardians: u8,
    pub cooldown_hours: u16,
    pub object_bytes: u32,
    #[serde(with = "array32_base64")]
    pub blind_channel_id: [u8; 32],
    #[serde(with = "array32_base64")]
    pub kemg_commitment: [u8; 32],
    #[serde(deserialize_with = "deserialize_bounded_emergency_grants")]
    pub guardian_grants: Vec<EmergencyGuardianGrant>,
    #[serde(with = "crate::crypto::record_envelope_serde")]
    pub sealed_bootstrap_box: DerivedAeadEnvelope,
}

impl Zeroize for EmergencyCapsuleBody {
    /// Scrubs all commitments, channel identifiers, guardian grants, and sealed bootstrap ciphertexts.
    ///
    /// # Arguments
    /// * `&mut self` - Capsule body to zeroize in place.
    ///
    /// # Returns
    /// Returns `()`.
    fn zeroize(&mut self) {
        self.format_revision.zeroize();
        self.policy_epoch.zeroize();
        self.threshold.zeroize();
        self.total_guardians.zeroize();
        self.cooldown_hours.zeroize();
        self.object_bytes.zeroize();
        self.blind_channel_id.zeroize();
        self.kemg_commitment.zeroize();
        for grant in &mut self.guardian_grants {
            grant.zeroize();
        }
        self.guardian_grants.clear();
        self.sealed_bootstrap_box.salt.zeroize();
        self.sealed_bootstrap_box.nonce.zeroize();
        self.sealed_bootstrap_box.ciphertext.zeroize();
    }
}

impl ZeroizeOnDrop for EmergencyCapsuleBody {}

impl Drop for EmergencyCapsuleBody {
    /// Automatically zeroizes [`EmergencyCapsuleBody`] on drop.
    ///
    /// # Arguments
    /// * `&mut self` - Capsule body leaving scope.
    ///
    /// # Returns
    /// Returns `()`.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for EmergencyCapsuleBody {
    /// Formats [`EmergencyCapsuleBody`] redacting channel IDs, commitments, and ciphertexts.
    ///
    /// # Arguments
    /// * `&self` - Capsule body being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// Returns [`std::fmt::Result`].
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EmergencyCapsuleBody")
            .field("format_revision", &self.format_revision)
            .field("relationship_id", &self.relationship_id)
            .field("policy_epoch", &self.policy_epoch)
            .field("threshold", &self.threshold)
            .field("total_guardians", &self.total_guardians)
            .field("cooldown_hours", &self.cooldown_hours)
            .field("object_bytes", &self.object_bytes)
            .field("blind_channel_id", &"[REDACTED]")
            .field("kemg_commitment", &"[REDACTED]")
            .field("guardian_grants_len", &self.guardian_grants.len())
            .field("sealed_bootstrap_box", &self.sealed_bootstrap_box)
            .finish()
    }
}

impl EmergencyCapsuleBody {
    /// Validates structural bounds, threshold/guardian parity, allowed cooldown hours, strictly
    /// ascending `1..=total_guardians` indices, unique non-zero recipient fingerprints, unique KEM
    /// envelopes, and supported `object_bytes`.
    ///
    /// # Arguments
    /// * `&self` - Decoded [`EmergencyCapsuleBody`] to validate.
    ///
    /// # Returns
    /// Returns `Ok(())` when valid, [`VaultError::UpdateRequired`] if `object_bytes` requires a
    /// newer Coyote release, or [`VaultError::AuthenticationFailed`] on structural invalidity.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.format_revision != 1
            || self.policy_epoch == 0
            || self.total_guardians == 0
            || (self.total_guardians as usize) > MAX_EMERGENCY_GUARDIANS
            || self.threshold == 0
            || self.threshold > self.total_guardians
            || !is_allowed_cooldown_hours(self.cooldown_hours)
            || !is_valid_object_bytes_shape(self.object_bytes)
            || bool::from(self.blind_channel_id.ct_eq(&[0u8; 32]))
            || bool::from(self.kemg_commitment.ct_eq(&[0u8; 32]))
            || self.guardian_grants.len() != self.total_guardians as usize
            || !(16..=MAX_SEALED_CAPSULE_BOX_BYTES)
                .contains(&self.sealed_bootstrap_box.ciphertext.len())
        {
            return Err(VaultError::AuthenticationFailed);
        }
        ensure_supported_object_bytes(self.object_bytes)?;
        let mut seen_fingerprints = BTreeSet::new();
        for (idx, grant) in self.guardian_grants.iter().enumerate() {
            let expected_idx = u8::try_from(idx.saturating_add(1))
                .map_err(|_| VaultError::AuthenticationFailed)?;
            if grant.guardian_index != expected_idx
                || grant.policy_cooldown_hours != self.cooldown_hours
                || bool::from(grant.recipient_fingerprint.ct_eq(&[0u8; 16]))
                || !seen_fingerprints.insert(grant.recipient_fingerprint)
                || grant.sealed_share.payload.ciphertext.len() != 33 + 16
            {
                return Err(VaultError::AuthenticationFailed);
            }
            for prior in self.guardian_grants.get(..idx).unwrap_or(&[]) {
                if prior.sealed_share.encapsulation.ephemeral_x25519_pk
                    == grant.sealed_share.encapsulation.ephemeral_x25519_pk
                    && prior.sealed_share.payload.nonce == grant.sealed_share.payload.nonce
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
        }
        Ok(())
    }
}

/// Computes the unambiguous 48-byte `SHA-384` transcript digest over every field and ciphertext byte
/// of `grants` bound into `EMERGENCY_BOOTSTRAP_AAD` so bit-flips or grant substitutions fail AEAD verification.
///
/// # Arguments
/// * `grants` - Ordered slice of [`EmergencyGuardianGrant`] entries in [`EmergencyCapsuleBody`].
///
/// # Returns
/// Returns the 48-byte `SHA-384` digest (`[u8; 48]`).
pub fn emergency_grants_sha384(grants: &[EmergencyGuardianGrant]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update((grants.len() as u64).to_le_bytes());
    for grant in grants {
        hasher.update([grant.guardian_index]);
        hasher.update(grant.recipient_fingerprint);
        hasher.update(grant.policy_cooldown_hours.to_le_bytes());
        hasher.update(grant.sealed_share.encapsulation.ephemeral_x25519_pk);
        hasher.update(
            grant
                .sealed_share
                .encapsulation
                .mlkem1024_ciphertext
                .as_slice(),
        );
        hasher.update(grant.sealed_share.payload.salt);
        hasher.update(grant.sealed_share.payload.nonce);
        hasher.update((grant.sealed_share.payload.ciphertext.len() as u64).to_le_bytes());
        hasher.update(&grant.sealed_share.payload.ciphertext);
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Policy context parameters bound into `EMERGENCY_GRANT_AAD` and `EMERGENCY_BOOTSTRAP_AAD`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EmergencyCapsuleParams {
    pub relationship_id: Uuid,
    pub policy_epoch: u64,
    pub threshold: u8,
    pub total_guardians: u8,
    pub cooldown_hours: u16,
    pub blind_channel_id: [u8; 32],
    pub object_bytes: u32,
}

/// Builds the domain-separated Associated Data (`coyote:v1:cnsa2:emergency-guardian-grant-aad:`)
/// binding a guardian's hybrid-sealed Shamir share to the exact relationship, epoch, quorum,
/// cooldown, blind channel, `object_bytes`, `guardian_index`, and `recipient_fingerprint`.
///
/// # Arguments
/// * `params` - Capsule-wide [`EmergencyCapsuleParams`] context.
/// * `guardian_index` - 1-based guardian x-coordinate (`1..=8`).
/// * `recipient_fingerprint` - 16-byte raw `SHA-384` public-key fingerprint prefix.
///
/// # Returns
/// Returns the assembled Associated Data `Vec<u8>`.
fn emergency_grant_aad(
    params: &EmergencyCapsuleParams,
    guardian_index: u8,
    recipient_fingerprint: &[u8; 16],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(EMERGENCY_GRANT_AAD.len() + 16 + 8 + 2 + 2 + 32 + 4 + 1 + 16);
    append_parts(
        &mut aad,
        &[
            EMERGENCY_GRANT_AAD,
            params.relationship_id.as_bytes(),
            &params.policy_epoch.to_le_bytes(),
            &[params.threshold, params.total_guardians],
            &params.cooldown_hours.to_le_bytes(),
            &params.blind_channel_id,
            &params.object_bytes.to_le_bytes(),
            &[guardian_index],
            recipient_fingerprint,
        ],
    );
    aad
}

/// Builds the domain-separated Associated Data (`coyote:v1:cnsa2:emergency-bootstrap-aad:`) binding
/// `sealed_bootstrap_box` to the policy header, 32-byte `BLAKE3` `kemg_commitment`, and 48-byte
/// [`emergency_grants_sha384`] transcript digest.
///
/// # Arguments
/// * `params` - Capsule-wide [`EmergencyCapsuleParams`] context.
/// * `kemg_commitment` - 32-byte `BLAKE3` `"coyote.v2.key-commit"` commitment to $K_{\text{emg}}$.
/// * `grants_digest` - 48-byte `SHA-384` digest from [`emergency_grants_sha384`].
///
/// # Returns
/// Returns the assembled Associated Data `Vec<u8>`.
fn emergency_bootstrap_aad(
    params: &EmergencyCapsuleParams,
    kemg_commitment: &[u8; 32],
    grants_digest: &[u8; 48],
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(EMERGENCY_BOOTSTRAP_AAD.len() + 16 + 8 + 2 + 2 + 32 + 4 + 32 + 48);
    append_parts(
        &mut aad,
        &[
            EMERGENCY_BOOTSTRAP_AAD,
            params.relationship_id.as_bytes(),
            &params.policy_epoch.to_le_bytes(),
            &[params.threshold, params.total_guardians],
            &params.cooldown_hours.to_le_bytes(),
            &params.blind_channel_id,
            &params.object_bytes.to_le_bytes(),
            kemg_commitment,
            grants_digest,
        ],
    );
    aad
}

/// Hybrid-KEM-encrypts `[guardian_index (1B) || share_y (32B)]` to `guardian_pk` under
/// `EMERGENCY_GRANT_AAD`.
///
/// # Arguments
/// * `params` - Capsule-wide [`EmergencyCapsuleParams`] context.
/// * `guardian_index` - 1-based guardian x-coordinate (`1..=total_guardians`).
/// * `guardian_pk` - Validated [`HybridPublicKey`] of the target trusted contact.
/// * `share_y` - 32-byte Shamir share value $y_i$ for `guardian_index`.
///
/// # Returns
/// Returns the sealed [`EmergencyGuardianGrant`], or [`VaultError`] on KEM/AEAD failure.
pub fn seal_emergency_guardian_grant(
    params: &EmergencyCapsuleParams,
    guardian_index: u8,
    guardian_pk: &HybridPublicKey,
    share_y: &[u8; 32],
) -> Result<EmergencyGuardianGrant, VaultError> {
    let recipient_fingerprint = guardian_pk.fingerprint_bytes();
    let mut plaintext = Zeroizing::new([0u8; 33]);
    if let Some(first) = plaintext.first_mut() {
        *first = guardian_index;
    }
    if let Some(body) = plaintext.get_mut(1..33) {
        body.copy_from_slice(share_y);
    }
    let aad = emergency_grant_aad(params, guardian_index, &recipient_fingerprint);
    let sealed_share = seal_share_payload(guardian_pk, plaintext.as_slice(), &aad)?;
    Ok(EmergencyGuardianGrant {
        guardian_index,
        recipient_fingerprint,
        policy_cooldown_hours: params.cooldown_hours,
        sealed_share,
    })
}

/// Decapsulates and authenticates a guardian's 32-byte Shamir share $y_i$ from `grant` using the
/// guardian's `guardian_seed` (automatically zeroizing expanded `ML-KEM-1024` private keys via
/// [`open_share_payload`]).
///
/// # Arguments
/// * `params` - Expected [`EmergencyCapsuleParams`] from the Step-2 [`EmergencyShareChallenge`].
/// * `grant` - [`EmergencyGuardianGrant`] addressed to this guardian.
/// * `guardian_seed` - Guardian's 96-byte page-locked [`LockedHybridSeed`].
/// * `guardian_pk` - Guardian's [`HybridPublicKey`].
///
/// # Returns
/// Returns `Ok(Zeroizing<[u8; 32]>)` containing $y_i$, or [`VaultError::AuthenticationFailed`] on
/// fingerprint, index, KEM, or AEAD mismatch.
pub fn open_emergency_guardian_grant(
    params: &EmergencyCapsuleParams,
    grant: &EmergencyGuardianGrant,
    guardian_seed: &LockedHybridSeed,
    guardian_pk: &HybridPublicKey,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let expected_fp = guardian_pk.fingerprint_bytes();
    if grant.guardian_index == 0
        || grant.guardian_index > params.total_guardians
        || grant.policy_cooldown_hours != params.cooldown_hours
        || grant.sealed_share.payload.ciphertext.len() != 33 + 16
        || !bool::from(expected_fp.ct_eq(&grant.recipient_fingerprint))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let aad = emergency_grant_aad(params, grant.guardian_index, &grant.recipient_fingerprint);
    let opened = open_share_payload(guardian_seed, guardian_pk, &grant.sealed_share, &aad)?;
    if opened.len() != 33 {
        return Err(VaultError::AuthenticationFailed);
    }
    let idx_byte = *opened.first().ok_or(VaultError::AuthenticationFailed)?;
    if !bool::from(idx_byte.ct_eq(&grant.guardian_index)) {
        return Err(VaultError::AuthenticationFailed);
    }
    let y_slice = opened.get(1..33).ok_or(VaultError::AuthenticationFailed)?;
    let mut share = Zeroizing::new([0u8; 32]);
    share.copy_from_slice(y_slice);
    Ok(share)
}

/// Mints a fresh 256-bit Emergency Master Key ($K_{\text{emg}}$), Shamir-splits it across
/// `guardian_public_keys`, seals each guardian's [`EmergencyGuardianGrant`], and encrypts
/// `bootstrap_payload` into a validated [`EmergencyCapsuleBody`].
///
/// # Arguments
/// * `relationship_id` - Stable [`Uuid`] identifying this owner-to-guardians recovery policy.
/// * `policy_epoch` - Monotonic policy epoch (`>= 1`).
/// * `threshold` - Required quorum (`1..=guardian_public_keys.len()`).
/// * `cooldown_hours` - Waiting-period tier (`0 | 24 | 48 | 72`).
/// * `guardian_public_keys` - Ordered slice (`1..=8`) of distinct validated guardian [`HybridPublicKey`]s.
/// * `bootstrap_payload` - Current channel [`BootstrapPayload`] to protect under $K_{\text{emg}}$.
///
/// # Returns
/// Returns the assembled [`EmergencyCapsuleBody`], or [`VaultError`] if parameters, uniqueness, or
/// channel bindings fail validation.
pub fn build_emergency_capsule_body(
    relationship_id: Uuid,
    policy_epoch: u64,
    threshold: u8,
    cooldown_hours: u16,
    guardian_public_keys: &[HybridPublicKey],
    bootstrap_payload: &BootstrapPayload,
) -> Result<EmergencyCapsuleBody, VaultError> {
    bootstrap_payload.validate()?;
    if policy_epoch == 0
        || guardian_public_keys.is_empty()
        || guardian_public_keys.len() > MAX_EMERGENCY_GUARDIANS
        || !is_allowed_cooldown_hours(cooldown_hours)
    {
        return Err(VaultError::Crypto(
            "invalid emergency capsule policy parameters",
        ));
    }
    let total_guardians = u8::try_from(guardian_public_keys.len())
        .map_err(|_| VaultError::Crypto("invalid guardian count"))?;
    if threshold == 0 || threshold > total_guardians {
        return Err(VaultError::Crypto("invalid emergency threshold"));
    }
    let mut seen_fp = BTreeSet::new();
    for pk in guardian_public_keys {
        if !seen_fp.insert(pk.fingerprint_bytes()) {
            return Err(VaultError::Crypto(
                "duplicate guardian public key fingerprint",
            ));
        }
    }
    let sync_root = derive_sync_root_key(&bootstrap_payload.recovery_seed)?;
    let channel_id = blind_channel_id(&sync_root, bootstrap_payload.object_bytes)?;
    let k_emg = LockedKey::generate()?;
    let kemg_commitment = derive_key_commitment(k_emg.expose());
    let shares = shamir_split_key(k_emg.expose(), threshold, total_guardians)?;
    let params = EmergencyCapsuleParams {
        relationship_id,
        policy_epoch,
        threshold,
        total_guardians,
        cooldown_hours,
        blind_channel_id: channel_id,
        object_bytes: bootstrap_payload.object_bytes,
    };
    let mut guardian_grants = Vec::with_capacity(guardian_public_keys.len());
    for ((idx, share_y), pk) in shares.iter().zip(guardian_public_keys.iter()) {
        guardian_grants.push(seal_emergency_guardian_grant(&params, *idx, pk, share_y)?);
    }
    let grants_digest = emergency_grants_sha384(&guardian_grants);
    let bootstrap_aad = emergency_bootstrap_aad(&params, &kemg_commitment, &grants_digest);
    let serialized = Zeroizing::new(
        serde_json::to_vec(bootstrap_payload).map_err(|_| VaultError::Serialization)?,
    );
    if serialized.is_empty() || serialized.len() + 16 > MAX_SEALED_CAPSULE_BOX_BYTES {
        return Err(VaultError::Serialization);
    }
    let sealed_bootstrap_box = aead_seal_with_subkey(
        k_emg.expose(),
        EMERGENCY_BOOTSTRAP_SUBKEY,
        serialized.as_slice(),
        &bootstrap_aad,
    )?;
    let body = EmergencyCapsuleBody {
        format_revision: 1,
        relationship_id,
        policy_epoch,
        threshold,
        total_guardians,
        cooldown_hours,
        object_bytes: bootstrap_payload.object_bytes,
        blind_channel_id: channel_id,
        kemg_commitment,
        guardian_grants,
        sealed_bootstrap_box,
    };
    body.validate()?;
    Ok(body)
}

/// Verifies `body`, checks `kemg_commitment` in constant time **before** AEAD decryption, unseals
/// `sealed_bootstrap_box` under `k_emg`, validates [`BootstrapPayload`], and confirms
/// `blind_channel_id` matches `derive_sync_root_key(&payload.recovery_seed)`.
///
/// # Arguments
/// * `body` - Authenticated [`EmergencyCapsuleBody`] opened from a `0x07` frame.
/// * `k_emg` - Reconstructed 256-bit [`LockedKey`] from [`shamir_combine_key`].
///
/// # Returns
/// Returns the verified [`BootstrapPayload`], or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::UpdateRequired`] on commitment, grant-transcript AAD, or channel mismatch.
pub fn unseal_emergency_bootstrap(
    body: &EmergencyCapsuleBody,
    k_emg: &LockedKey,
) -> Result<BootstrapPayload, VaultError> {
    body.validate()?;
    verify_key_commitment(k_emg.expose(), &body.kemg_commitment)?;
    let params = EmergencyCapsuleParams {
        relationship_id: body.relationship_id,
        policy_epoch: body.policy_epoch,
        threshold: body.threshold,
        total_guardians: body.total_guardians,
        cooldown_hours: body.cooldown_hours,
        blind_channel_id: body.blind_channel_id,
        object_bytes: body.object_bytes,
    };
    let grants_digest = emergency_grants_sha384(&body.guardian_grants);
    let bootstrap_aad = emergency_bootstrap_aad(&params, &body.kemg_commitment, &grants_digest);
    let plaintext = aead_open_with_subkey(
        k_emg.expose(),
        EMERGENCY_BOOTSTRAP_SUBKEY,
        &body.sealed_bootstrap_box,
        &bootstrap_aad,
    )?;
    let payload: BootstrapPayload =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
    if payload.object_bytes != body.object_bytes {
        return Err(VaultError::AuthenticationFailed);
    }
    payload.validate()?;
    let sync_root = derive_sync_root_key(&payload.recovery_seed)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let expected_channel = blind_channel_id(&sync_root, payload.object_bytes)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if !bool::from(expected_channel.ct_eq(&body.blind_channel_id)) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(payload)
}

/// Assembles `(locator_info, locator_aad)` for a `0x07` Emergency Capsule outer locator.
///
/// # Arguments
/// * `channel` - 32-byte `blind_channel_id`.
/// * `object_id` - 16-byte `.bin` filename identifier.
/// * `salt` - 32-byte per-object `outer_salt` (`0..32`).
/// * `object_bytes` - Uniform blind-pool object byte length encoded as little-endian `u32`.
///
/// # Returns
/// Returns `(info, aad)` byte vectors prefixed with `coyote:v1:cnsa2:sync-emergency-locator*`.
fn emergency_locator_parts(
    channel: &[u8; 32],
    object_id: &[u8; 16],
    salt: &[u8; 32],
    object_bytes: u32,
) -> (Vec<u8>, Vec<u8>) {
    let size_bytes = object_bytes.to_le_bytes();
    let mut info = Vec::with_capacity(EMERGENCY_LOCATOR_INFO.len() + 32 + 16 + 4);
    append_parts(
        &mut info,
        &[EMERGENCY_LOCATOR_INFO, channel, object_id, &size_bytes],
    );
    let mut aad = Vec::with_capacity(EMERGENCY_LOCATOR_AAD.len() + 32 + 16 + 32 + 4);
    append_parts(
        &mut aad,
        &[EMERGENCY_LOCATOR_AAD, channel, object_id, salt, &size_bytes],
    );
    (info, aad)
}

/// Seals [`EmergencyCapsuleBody`] into a uniform `524,288`-byte (`object_bytes`) `0x07`
/// [`CloudSyncFrame`] allocated on the heap (`Zeroizing<Vec<u8>>`) and keyed strictly by
/// `locator_key` ($K_{\text{loc}}$).
///
/// # Arguments
/// * `locator_key` - Non-zero 32-byte Emergency Locator Key ($K_{\text{loc}}$).
/// * `body` - Validated [`EmergencyCapsuleBody`] to serialize, pad with CSPRNG tail noise, and encrypt.
/// * `object_id` - 16-byte `.bin` filename identifier bound into outer HKDF `info` and AAD.
///
/// # Returns
/// Returns the `524,288`-byte [`CloudSyncFrame`], or [`VaultError`] on validation, RNG, or AEAD failure.
pub fn seal_emergency_capsule_object(
    locator_key: &[u8; 32],
    body: &EmergencyCapsuleBody,
    object_id: &[u8; 16],
) -> Result<CloudSyncFrame, VaultError> {
    if bool::from(locator_key.ct_eq(&[0u8; 32])) {
        return Err(VaultError::Crypto("invalid all-zero emergency locator key"));
    }
    body.validate()?;
    let object_bytes = body.object_bytes;
    let inner_len = sync_inner_bytes(object_bytes);
    let serialized =
        Zeroizing::new(serde_json::to_vec(body).map_err(|_| VaultError::Serialization)?);
    if serialized.is_empty() || serialized.len() > inner_len.saturating_sub(5) {
        return Err(VaultError::Serialization);
    }
    let mut inner = Zeroizing::new(vec![0u8; inner_len]);
    let body_len = u32::try_from(serialized.len()).map_err(|_| VaultError::Serialization)?;
    let end = serialized
        .len()
        .checked_add(5)
        .ok_or(VaultError::Serialization)?;
    if let Some(kind) = inner.first_mut() {
        *kind = SYNC_KIND_EMERGENCY_CAPSULE;
    }
    if let Some(len_dst) = inner.get_mut(1..5) {
        len_dst.copy_from_slice(&body_len.to_le_bytes());
    }
    if let Some(payload_dst) = inner.get_mut(5..end) {
        payload_dst.copy_from_slice(serialized.as_slice());
    }
    if let Some(padding_dst) = inner.get_mut(end..) {
        getrandom::fill(padding_dst).map_err(|_| VaultError::Rng)?;
    }

    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    let mut descriptor = Zeroizing::new([0u8; LOCATOR_PLAINTEXT_BYTES]);
    if let Some(header) = descriptor.get_mut(0..4) {
        header.copy_from_slice(&[
            SYNC_KIND_EMERGENCY_CAPSULE,
            body.threshold,
            body.total_guardians,
            0u8,
        ]);
    }
    if let Some(size_dst) = descriptor.get_mut(4..8) {
        size_dst.copy_from_slice(&object_bytes.to_le_bytes());
    }
    if let Some(epoch_dst) = descriptor.get_mut(8..16) {
        epoch_dst.copy_from_slice(&body.policy_epoch.to_le_bytes());
    }

    let (locator_info, locator_aad) =
        emergency_locator_parts(&body.blind_channel_id, object_id, &salt, object_bytes);
    let locator = locator_seal(locator_key, &salt, &locator_info, &locator_aad, &descriptor)?;
    let size_bytes = object_bytes.to_le_bytes();
    let mut body_info = Vec::with_capacity(EMERGENCY_BODY_INFO.len() + 32 + 16 + 4);
    append_parts(
        &mut body_info,
        &[
            EMERGENCY_BODY_INFO,
            &body.blind_channel_id,
            object_id,
            &size_bytes,
        ],
    );
    seal_body(
        BodyContext {
            parent_key: locator_key,
            info: &body_info,
            aad_prefix: EMERGENCY_BODY_AAD,
            aad_context: &[&body.blind_channel_id],
            object_id,
            object_bytes,
        },
        &salt,
        &locator,
        &inner,
    )
}

/// Probes the 64-byte `outer_salt || blind_locator` header prefix of a `.bin` file under
/// `locator_key` ($K_{\text{loc}}$) for an authentic `0x07` Emergency Capsule locator.
///
/// # Arguments
/// * `locator_key` - 32-byte Emergency Locator Key ($K_{\text{loc}}$).
/// * `blind_channel` - Candidate 32-byte `blind_channel_id` parsed from `<data_dir>/<64-hex>/`.
/// * `object_bytes` - Candidate power-of-two blind-pool object byte size (`[512 KiB, 64 MiB]`).
/// * `object_id` - 16-byte `.bin` filename identifier.
/// * `prefix` - 64-byte `outer_salt || blind_locator` prefix slice.
///
/// # Returns
/// Returns `Ok(Some(EmergencyLocatorDescriptor))` when `prefix` authenticates as a `0x07` Emergency
/// Capsule, `Ok(None)` for non-matching objects (Setup Capsules, deltas, CAS slices, or chaff), or
/// [`VaultError::AuthenticationFailed`] if an authenticated `0x07` descriptor carries malformed fields.
pub fn probe_emergency_locator(
    locator_key: &[u8; 32],
    blind_channel: &[u8; 32],
    object_bytes: u32,
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<EmergencyLocatorDescriptor>, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes)
        || prefix.len() != SYNC_LOCATOR_PREFIX_BYTES
        || bool::from(locator_key.ct_eq(&[0u8; 32]))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let salt = bytes_to_array::<32>(
        prefix
            .get(..SYNC_OUTER_SALT_BYTES)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?;
    let locator = prefix
        .get(SYNC_OUTER_SALT_BYTES..SYNC_LOCATOR_PREFIX_BYTES)
        .ok_or(VaultError::AuthenticationFailed)?;
    let (info, aad) = emergency_locator_parts(blind_channel, object_id, &salt, object_bytes);
    let Ok(descriptor) = locator_open(locator_key, &salt, &info, &aad, locator) else {
        return Ok(None);
    };
    if descriptor.first() != Some(&SYNC_KIND_EMERGENCY_CAPSULE) {
        return Ok(None);
    }
    let threshold = *descriptor.get(1).ok_or(VaultError::AuthenticationFailed)?;
    let total_guardians = *descriptor.get(2).ok_or(VaultError::AuthenticationFailed)?;
    let reserved = *descriptor.get(3).ok_or(VaultError::AuthenticationFailed)?;
    let desc_object_bytes = u32::from_le_bytes(bytes_to_array::<4>(
        descriptor
            .get(4..8)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?);
    let policy_epoch = u64::from_le_bytes(bytes_to_array::<8>(
        descriptor
            .get(8..16)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?);
    if reserved != 0
        || desc_object_bytes != object_bytes
        || policy_epoch == 0
        || total_guardians == 0
        || (total_guardians as usize) > MAX_EMERGENCY_GUARDIANS
        || threshold == 0
        || threshold > total_guardians
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(Some(EmergencyLocatorDescriptor {
        threshold,
        total_guardians,
        object_bytes: desc_object_bytes,
        policy_epoch,
    }))
}

/// Opens and authenticates a full `524,288`-byte (`object_bytes`) `0x07` Emergency Capsule frame
/// under `locator_key` ($K_{\text{loc}}$), verifying exact consistency between the outer locator
/// descriptor and the decrypted [`EmergencyCapsuleBody`].
///
/// # Arguments
/// * `locator_key` - 32-byte Emergency Locator Key ($K_{\text{loc}}$).
/// * `expected_blind_channel` - Expected 32-byte `blind_channel_id` directory identifier.
/// * `object_bytes` - Expected uniform frame size in bytes (`524,288` in `v1`).
/// * `frame` - Candidate [`CloudSyncFrame`] read from `<data_dir>/<blind_channel_id>/<id>.bin`.
///
/// # Returns
/// Returns the authenticated [`EmergencyCapsuleBody`], [`VaultError::UpdateRequired`] if
/// `object_bytes` requires a newer Coyote release, or [`VaultError::AuthenticationFailed`] on any
/// key, locator, AEAD, or schema mismatch.
pub fn open_emergency_capsule_object(
    locator_key: &[u8; 32],
    expected_blind_channel: &[u8; 32],
    object_bytes: u32,
    frame: &CloudSyncFrame,
) -> Result<EmergencyCapsuleBody, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) || bool::from(locator_key.ct_eq(&[0u8; 32])) {
        return Err(VaultError::AuthenticationFailed);
    }
    let parts = split_object_for_bytes(frame, object_bytes)?;
    let mut prefix = Zeroizing::new(Vec::with_capacity(SYNC_LOCATOR_PREFIX_BYTES));
    append_parts(&mut prefix, &[&parts.salt, &parts.locator]);
    let Some(descriptor) = probe_emergency_locator(
        locator_key,
        expected_blind_channel,
        object_bytes,
        &frame.id,
        &prefix,
    )?
    else {
        return Err(VaultError::AuthenticationFailed);
    };
    ensure_supported_object_bytes(object_bytes)?;

    let size_bytes = object_bytes.to_le_bytes();
    let mut body_info = Vec::with_capacity(EMERGENCY_BODY_INFO.len() + 32 + 16 + 4);
    append_parts(
        &mut body_info,
        &[
            EMERGENCY_BODY_INFO,
            expected_blind_channel,
            &frame.id,
            &size_bytes,
        ],
    );
    let inner = open_body(
        BodyContext {
            parent_key: locator_key,
            info: &body_info,
            aad_prefix: EMERGENCY_BODY_AAD,
            aad_context: &[expected_blind_channel],
            object_id: &frame.id,
            object_bytes,
        },
        &parts,
    )?;
    if inner.first() != Some(&SYNC_KIND_EMERGENCY_CAPSULE) {
        return Err(VaultError::AuthenticationFailed);
    }
    let body_len = u32::from_le_bytes(bytes_to_array::<4>(
        inner.get(1..5).ok_or(VaultError::AuthenticationFailed)?,
    )?) as usize;
    let end = body_len
        .checked_add(5)
        .ok_or(VaultError::AuthenticationFailed)?;
    if body_len == 0 || end > inner.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let json_slice = inner.get(5..end).ok_or(VaultError::AuthenticationFailed)?;
    let body: EmergencyCapsuleBody =
        serde_json::from_slice(json_slice).map_err(|_| VaultError::AuthenticationFailed)?;
    if body.object_bytes != object_bytes
        || body.policy_epoch != descriptor.policy_epoch
        || body.threshold != descriptor.threshold
        || body.total_guardians != descriptor.total_guardians
        || !bool::from(body.blind_channel_id.ct_eq(expected_blind_channel))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    body.validate()?;
    Ok(body)
}

/// Derives the deterministic 4-word Short Authentication String (SAS, ~41.36 bits of MitM entropy)
/// from `SHA-384(coyote:v1:cnsa2:emergency-sas-v1: || relationship_id || x25519_pk || mlkem1024_pk)`.
///
/// Note: when `relationship_id` is unknown prior to Step-1 locator arrival, callers pass
/// `&Uuid::nil()` if needed or compute per-relationship SAS words using the contact pass's
/// `relationship_id` (and the optional `relationship_id` hint in [`EmergencyRecoveryRequest`]).
///
/// # Arguments
/// * `relationship_id` - Policy [`Uuid`] scoping the live-call SAS phrase.
/// * `recovery_pk` - Ephemeral recovering-device [`HybridPublicKey`] (`PK_rec`).
///
/// # Returns
/// Returns 4 `'static` words from [`EFF_SHORT_WORDLIST_2`].
pub fn compute_emergency_sas_words(
    relationship_id: &Uuid,
    recovery_pk: &HybridPublicKey,
) -> [&'static str; 4] {
    let mut hasher = Sha384::new();
    hasher.update(EMERGENCY_SAS_DOMAIN);
    hasher.update(relationship_id.as_bytes());
    hasher.update(recovery_pk.x25519_pk);
    hasher.update(recovery_pk.mlkem1024_pk.as_slice());
    let digest = hasher.finalize();
    let mut out = ["aardvark"; 4];
    for (slot_idx, out_word) in out.iter_mut().enumerate() {
        let start = slot_idx.saturating_mul(8);
        let end = start.saturating_add(8);
        if let Some(bytes) = digest.get(start..end)
            && let Ok(arr) = bytes_to_array::<8>(bytes)
        {
            let limb = u64::from_le_bytes(arr);
            let word_idx = (limb % (EFF_SHORT_WORDLIST_2.len() as u64)) as usize;
            if let Some(&word) = EFF_SHORT_WORDLIST_2.get(word_idx) {
                *out_word = word;
            }
        }
    }
    out
}

/// Computes the 48-byte `SHA-384` request identifier
/// `SHA-384(coyote:v1:cnsa2:emergency-request-id: || x25519_pk || mlkem1024_pk)` uniquely binding a
/// guardian's waiting-period timer and `CYEL1`/`CYRS1` replies to one recovering-device keypair.
///
/// # Arguments
/// * `recovery_pk` - Ephemeral recovering-device [`HybridPublicKey`] (`PK_rec`).
///
/// # Returns
/// Returns the 48-byte `SHA-384` request digest (`[u8; 48]`).
pub fn compute_emergency_request_id(recovery_pk: &HybridPublicKey) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(EMERGENCY_REQUEST_ID_DOMAIN);
    hasher.update(recovery_pk.x25519_pk);
    hasher.update(recovery_pk.mlkem1024_pk.as_slice());
    let mut out = [0u8; 48];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Serializes `payload` as compact JSON (`<= 16 KiB`) and formats it as a single-line armored
/// `PREFIX1-<STANDARD_NO_PAD_BASE64>` string.
///
/// # Arguments
/// * `prefix` - Exact token prefix ending with `'-'` (e.g., [`TOKEN_PREFIX_RECOVERY_REQUEST`]).
/// * `payload` - Serializable token struct.
///
/// # Returns
/// Returns the armored token `String`, or [`VaultError::Serialization`] if `payload` exceeds `16 KiB`.
fn encode_armored_token<T: Serialize>(prefix: &str, payload: &T) -> Result<String, VaultError> {
    let json = Zeroizing::new(serde_json::to_vec(payload).map_err(|_| VaultError::Serialization)?);
    if json.is_empty() || json.len() > MAX_EMERGENCY_TOKEN_BYTES {
        return Err(VaultError::Serialization);
    }
    let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(json.as_slice()));
    let mut token = String::with_capacity(prefix.len().saturating_add(encoded.len()));
    token.push_str(prefix);
    token.push_str(encoded.as_str());
    Ok(token)
}

/// Enforces pre-allocation byte bounds (`<= 24 KiB` raw text, `<= 16 KiB` decoded JSON), strips
/// accidental email/terminal ASCII whitespace line wraps, verifies `prefix`, and deserializes `T`.
///
/// # Arguments
/// * `prefix` - Expected armored prefix ending with `'-'`.
/// * `raw` - Untrusted pasted or file-loaded armored token text.
///
/// # Returns
/// Returns the deserialized `T`, or [`VaultError::AuthenticationFailed`] if empty, oversized, wrong
/// prefix, malformed Base64, or invalid JSON.
fn decode_armored_token<T: for<'de> Deserialize<'de>>(
    prefix: &str,
    raw: &str,
) -> Result<T, VaultError> {
    let trimmed = raw.trim_ascii();
    if trimmed.is_empty() || trimmed.len() > MAX_ARMORED_TOKEN_TEXT_BYTES || !trimmed.is_ascii() {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut compact = Zeroizing::new(String::with_capacity(trimmed.len()));
    for ch in trimmed.chars() {
        if !ch.is_ascii_whitespace() {
            compact.push(ch);
        }
    }
    let Some(b64_body) = compact.strip_prefix(prefix) else {
        return Err(VaultError::AuthenticationFailed);
    };
    let decoded = decode_base64_bounded(b64_body, MAX_EMERGENCY_TOKEN_BYTES)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    serde_json::from_slice(&decoded).map_err(|_| VaultError::AuthenticationFailed)
}

/// Validates a canonical 32-character lowercase hexadecimal public-key fingerprint string.
///
/// # Arguments
/// * `fingerprint` - Candidate 32-hex public-key fingerprint string.
///
/// # Returns
/// Returns `true` when `fingerprint` is exactly 32 lowercase ASCII hex digits and non-zero.
fn is_valid_short_fingerprint_hex(fingerprint: &str) -> bool {
    fingerprint.len() == 32
        && fingerprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && parse_hex_array::<16>(fingerprint)
            .is_ok_and(|bytes| !bool::from(bytes.ct_eq(&[0u8; 16])))
}

/// Appends a 64-bit little-endian length prefix and `bytes` onto `target` to prevent AAD field
/// boundary canonicalization collisions.
///
/// # Arguments
/// * `target` - Destination `Vec<u8>` AAD buffer.
/// * `bytes` - Variable-length field bytes to append.
///
/// # Returns
/// Returns `()`.
fn append_len_prefixed(target: &mut Vec<u8>, bytes: &[u8]) {
    target.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    target.extend_from_slice(bytes);
}

/// Guardian Invite (`CYGI1-...` / `.coyote-guardian`) carrying policy metadata and a hybrid-KEM
/// encrypted 32-byte `locator_key` ($K_{\text{loc}}$) so intercepted invite files never expose
/// plaintext $K_{\text{loc}}$.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GuardianInvitePayload {
    pub version: u16,
    #[zeroize(skip)]
    pub relationship_id: Uuid,
    pub policy_epoch: u64,
    pub owner_display_name: String,
    pub guardian_index: u8,
    pub guardian_fingerprint: String,
    pub threshold: u8,
    pub total_guardians: u8,
    pub cooldown_hours: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_question: Option<String>,
    #[zeroize(skip)]
    pub sealed_locator_key: SealedShareEnvelope,
}

impl std::fmt::Debug for GuardianInvitePayload {
    /// Formats [`GuardianInvitePayload`] redacting `owner_display_name` and `verification_question`.
    ///
    /// # Arguments
    /// * `&self` - Guardian invite payload being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// Returns [`std::fmt::Result`].
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuardianInvitePayload")
            .field("version", &self.version)
            .field("relationship_id", &self.relationship_id)
            .field("policy_epoch", &self.policy_epoch)
            .field("owner_display_name", &"[REDACTED]")
            .field("guardian_index", &self.guardian_index)
            .field("threshold", &self.threshold)
            .field("total_guardians", &self.total_guardians)
            .field("cooldown_hours", &self.cooldown_hours)
            .finish()
    }
}

/// Inputs for sealing a [`GuardianInvitePayload`] to one enrolled trusted contact.
pub struct GuardianInviteSpec<'a> {
    pub relationship_id: Uuid,
    pub policy_epoch: u64,
    pub owner_display_name: &'a str,
    pub guardian_index: u8,
    pub guardian_pk: &'a HybridPublicKey,
    pub threshold: u8,
    pub total_guardians: u8,
    pub cooldown_hours: u16,
    pub verification_question: Option<&'a str>,
    pub locator_key: &'a [u8; 32],
}

struct InviteAadFields<'a> {
    relationship_id: &'a Uuid,
    policy_epoch: u64,
    owner_display_name: &'a str,
    guardian_index: u8,
    guardian_fingerprint: &'a str,
    threshold: u8,
    total_guardians: u8,
    cooldown_hours: u16,
    verification_question: Option<&'a str>,
}

impl GuardianInvitePayload {
    /// Builds the context Associated Data (`coyote:v1:cnsa2:emergency-guardian-invite-aad:`)
    /// authenticating every outer metadata field of [`GuardianInvitePayload`] alongside `sealed_locator_key`.
    ///
    /// # Arguments
    /// * `fields` - Borrowed [`InviteAadFields`] metadata tuple to authenticate.
    ///
    /// # Returns
    /// Returns the assembled Associated Data `Vec<u8>`.
    fn build_aad(fields: &InviteAadFields<'_>) -> Vec<u8> {
        let mut aad = Vec::with_capacity(200);
        aad.extend_from_slice(EMERGENCY_INVITE_AAD);
        aad.extend_from_slice(&1u16.to_le_bytes());
        aad.extend_from_slice(fields.relationship_id.as_bytes());
        aad.extend_from_slice(&fields.policy_epoch.to_le_bytes());
        append_len_prefixed(&mut aad, fields.owner_display_name.as_bytes());
        aad.push(fields.guardian_index);
        append_len_prefixed(&mut aad, fields.guardian_fingerprint.as_bytes());
        aad.push(fields.threshold);
        aad.push(fields.total_guardians);
        aad.extend_from_slice(&fields.cooldown_hours.to_le_bytes());
        match fields.verification_question {
            Some(question) => {
                aad.push(1);
                append_len_prefixed(&mut aad, question.as_bytes());
            }
            None => aad.push(0),
        }
        aad
    }

    /// Builds the context Associated Data (`coyote:v1:cnsa2:emergency-guardian-invite-aad:`)
    /// for an existing [`GuardianInvitePayload`] instance.
    ///
    /// # Arguments
    /// * `&self` - Outer [`GuardianInvitePayload`] metadata fields to authenticate.
    ///
    /// # Returns
    /// Returns the assembled Associated Data `Vec<u8>`.
    fn metadata_aad(&self) -> Vec<u8> {
        Self::build_aad(&InviteAadFields {
            relationship_id: &self.relationship_id,
            policy_epoch: self.policy_epoch,
            owner_display_name: &self.owner_display_name,
            guardian_index: self.guardian_index,
            guardian_fingerprint: &self.guardian_fingerprint,
            threshold: self.threshold,
            total_guardians: self.total_guardians,
            cooldown_hours: self.cooldown_hours,
            verification_question: self.verification_question.as_deref(),
        })
    }

    /// Validates `spec` and hybrid-KEM-seals `locator_key` (`[u8; 32]`) to `spec.guardian_pk`.
    ///
    /// # Arguments
    /// * `spec` - [`GuardianInviteSpec`] supplying owner metadata, `policy_epoch`, guardian key, quorum, cooldown, and `locator_key`.
    ///
    /// # Returns
    /// Returns a sealed [`GuardianInvitePayload`], or [`VaultError`] if text, quorum, cooldown, or key checks fail.
    pub fn seal(spec: GuardianInviteSpec<'_>) -> Result<Self, VaultError> {
        if spec.policy_epoch == 0
            || spec.total_guardians == 0
            || (spec.total_guardians as usize) > MAX_EMERGENCY_GUARDIANS
            || spec.threshold == 0
            || spec.threshold > spec.total_guardians
            || spec.guardian_index == 0
            || spec.guardian_index > spec.total_guardians
            || !is_allowed_cooldown_hours(spec.cooldown_hours)
            || !valid_text(
                spec.owner_display_name,
                MAX_EMERGENCY_DISPLAY_NAME_CHARS,
                false,
                false,
            )
            || spec
                .verification_question
                .is_some_and(|q| !valid_text(q, MAX_EMERGENCY_QUESTION_CHARS, false, false))
            || bool::from(spec.locator_key.ct_eq(&[0u8; 32]))
        {
            return Err(VaultError::Crypto("invalid guardian invite parameters"));
        }
        let guardian_fingerprint = spec.guardian_pk.short_fingerprint();
        let aad = Self::build_aad(&InviteAadFields {
            relationship_id: &spec.relationship_id,
            policy_epoch: spec.policy_epoch,
            owner_display_name: spec.owner_display_name,
            guardian_index: spec.guardian_index,
            guardian_fingerprint: &guardian_fingerprint,
            threshold: spec.threshold,
            total_guardians: spec.total_guardians,
            cooldown_hours: spec.cooldown_hours,
            verification_question: spec.verification_question,
        });
        let sealed_locator_key = seal_share_payload(spec.guardian_pk, spec.locator_key, &aad)?;
        Ok(Self {
            version: 1,
            relationship_id: spec.relationship_id,
            policy_epoch: spec.policy_epoch,
            owner_display_name: spec.owner_display_name.to_owned(),
            guardian_index: spec.guardian_index,
            guardian_fingerprint,
            threshold: spec.threshold,
            total_guardians: spec.total_guardians,
            cooldown_hours: spec.cooldown_hours,
            verification_question: spec.verification_question.map(str::to_owned),
            sealed_locator_key,
        })
    }

    /// Validates structural bounds on [`GuardianInvitePayload`] before KEM decapsulation.
    ///
    /// # Arguments
    /// * `&self` - Untrusted [`GuardianInvitePayload`] decoded from a `CYGI1-` token or `.coyote-guardian` file.
    ///
    /// # Returns
    /// Returns `Ok(())` when all outer metadata and ciphertext lengths are valid, else
    /// [`VaultError::AuthenticationFailed`].
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.version != 1
            || self.policy_epoch == 0
            || self.total_guardians == 0
            || (self.total_guardians as usize) > MAX_EMERGENCY_GUARDIANS
            || self.threshold == 0
            || self.threshold > self.total_guardians
            || self.guardian_index == 0
            || self.guardian_index > self.total_guardians
            || !is_allowed_cooldown_hours(self.cooldown_hours)
            || !is_valid_short_fingerprint_hex(&self.guardian_fingerprint)
            || !valid_text(
                &self.owner_display_name,
                MAX_EMERGENCY_DISPLAY_NAME_CHARS,
                false,
                false,
            )
            || self
                .verification_question
                .as_deref()
                .is_some_and(|q| !valid_text(q, MAX_EMERGENCY_QUESTION_CHARS, false, false))
            || self.sealed_locator_key.payload.ciphertext.len() != 32 + 16
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Verifies `self.guardian_fingerprint` matches `guardian_pk`, decapsulates `sealed_locator_key`
    /// under `guardian_seed` (scrubbing expanded `ML-KEM-1024` keys), and constructs a
    /// [`GuardianPassMeta`] stamped at `accepted_at_unix`.
    ///
    /// # Arguments
    /// * `&self` - Incoming [`GuardianInvitePayload`].
    /// * `guardian_seed` - Contact vault's 96-byte page-locked [`LockedHybridSeed`].
    /// * `guardian_pk` - Contact vault's [`HybridPublicKey`].
    /// * `accepted_at_unix` - Acceptance Unix epoch timestamp in seconds.
    ///
    /// # Returns
    /// Returns the authenticated [`GuardianPassMeta`], or [`VaultError::AuthenticationFailed`] if
    /// the invite was addressed to another public key or tampered with.
    pub fn open_into_pass(
        &self,
        guardian_seed: &LockedHybridSeed,
        guardian_pk: &HybridPublicKey,
        accepted_at_unix: i64,
    ) -> Result<GuardianPassMeta, VaultError> {
        self.validate()?;
        if guardian_pk.short_fingerprint() != self.guardian_fingerprint {
            return Err(VaultError::AuthenticationFailed);
        }
        let aad = self.metadata_aad();
        let opened =
            open_share_payload(guardian_seed, guardian_pk, &self.sealed_locator_key, &aad)?;
        if opened.len() != 32 {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut locator_key = Zeroizing::new([0u8; 32]);
        locator_key.copy_from_slice(&opened);
        if bool::from(locator_key.as_slice().ct_eq(&[0u8; 32])) {
            return Err(VaultError::AuthenticationFailed);
        }
        let pass = GuardianPassMeta {
            relationship_id: self.relationship_id,
            policy_epoch: self.policy_epoch,
            owner_display_name: self.owner_display_name.clone(),
            guardian_index: self.guardian_index,
            guardian_fingerprint: self.guardian_fingerprint.clone(),
            threshold: self.threshold,
            total_guardians: self.total_guardians,
            cooldown_hours: self.cooldown_hours,
            verification_question: self.verification_question.clone(),
            locator_key,
            accepted_at_unix,
            active_claim: None,
        };
        pass.validate()?;
        Ok(pass)
    }

    /// Encodes this invite as a compact armored `CYGI1-...` token (`<= 16 KiB`).
    ///
    /// # Arguments
    /// * `&self` - Validated [`GuardianInvitePayload`].
    ///
    /// # Returns
    /// Returns the `CYGI1-...` armored token `String`, or [`VaultError::Serialization`].
    pub fn encode_token(&self) -> Result<String, VaultError> {
        encode_armored_token(TOKEN_PREFIX_GUARDIAN_INVITE, self)
    }

    /// Parses and validates a `CYGI1-...` armored token (or raw JSON `.coyote-guardian` file body).
    ///
    /// # Arguments
    /// * `raw` - Armored `CYGI1-...` string (or bounded JSON fallback `<= 16 KiB`).
    ///
    /// # Returns
    /// Returns the validated [`GuardianInvitePayload`], or [`VaultError::AuthenticationFailed`].
    pub fn decode_token(raw: &str) -> Result<Self, VaultError> {
        let trimmed = raw.trim_ascii();
        let parsed: Self = if trimmed.starts_with('{') {
            if trimmed.len() > MAX_EMERGENCY_TOKEN_BYTES {
                return Err(VaultError::AuthenticationFailed);
            }
            serde_json::from_str(trimmed).map_err(|_| VaultError::AuthenticationFailed)?
        } else {
            decode_armored_token(TOKEN_PREFIX_GUARDIAN_INVITE, trimmed)?
        };
        parsed.validate()?;
        Ok(parsed)
    }
}

/// Step-1 Emergency Recovery Request (`CYER1-...`) generated on the clean recovering device and
/// shared with trusted contacts to start the live-call SAS check and waiting-period timer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct EmergencyRecoveryRequest {
    pub version: u16,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_note: Option<String>,
    pub recovery_public_key: RecipientKeyBundle,
}

impl std::fmt::Debug for EmergencyRecoveryRequest {
    /// Formats [`EmergencyRecoveryRequest`] redacting `requester_note`.
    ///
    /// # Arguments
    /// * `&self` - Recovery request being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// Returns [`std::fmt::Result`].
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EmergencyRecoveryRequest")
            .field("version", &self.version)
            .field("relationship_id", &self.relationship_id)
            .field("has_requester_note", &self.requester_note.is_some())
            .finish()
    }
}

impl EmergencyRecoveryRequest {
    /// Constructs and validates a version-1 [`EmergencyRecoveryRequest`] for `recovery_pk`.
    ///
    /// # Arguments
    /// * `recovery_pk` - Ephemeral recovering-device [`HybridPublicKey`].
    /// * `relationship_id` - Optional known policy [`Uuid`] hint.
    /// * `requester_note` - Optional short human note (`<= 80` chars, BiDi/control-clean).
    ///
    /// # Returns
    /// Returns the validated [`EmergencyRecoveryRequest`], or [`VaultError::Crypto`] if `requester_note` is invalid.
    pub fn new(
        recovery_pk: &HybridPublicKey,
        relationship_id: Option<Uuid>,
        requester_note: Option<String>,
    ) -> Result<Self, VaultError> {
        let normalized_note = requester_note
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty());
        if let Some(note) = normalized_note.as_deref()
            && !valid_text(note, MAX_EMERGENCY_REQUESTER_NOTE_CHARS, false, false)
        {
            return Err(VaultError::Crypto(
                "invalid emergency recovery request note",
            ));
        }
        Ok(Self {
            version: 1,
            relationship_id,
            requester_note: normalized_note,
            recovery_public_key: RecipientKeyBundle::from_public_key(recovery_pk),
        })
    }

    /// Validates `version == 1`, `requester_note` bounds, and `recovery_public_key` curve/FIPS-203 bounds.
    ///
    /// # Arguments
    /// * `&self` - Untrusted [`EmergencyRecoveryRequest`].
    ///
    /// # Returns
    /// Returns the validated [`HybridPublicKey`], or [`VaultError::AuthenticationFailed`] if malformed.
    pub fn validate_public_key(&self) -> Result<HybridPublicKey, VaultError> {
        if self.version != 1
            || self.requester_note.as_deref().is_some_and(|note| {
                !valid_text(note, MAX_EMERGENCY_REQUESTER_NOTE_CHARS, false, false)
            })
        {
            return Err(VaultError::AuthenticationFailed);
        }
        self.recovery_public_key
            .to_public_key()
            .map_err(|_| VaultError::AuthenticationFailed)
    }

    /// Derives the 4-word SAS phrase (`[&'static str; 4]`) displayed on both the recovering device
    /// and the contact's approval modal for this request (`relationship_id.unwrap_or(Uuid::nil())`).
    ///
    /// # Arguments
    /// * `&self` - [`EmergencyRecoveryRequest`] whose optional `relationship_id` scopes SAS derivation.
    /// * `recovery_pk` - Validated [`HybridPublicKey`] extracted from `self.recovery_public_key`.
    ///
    /// # Returns
    /// Returns 4 `'static` words from [`EFF_SHORT_WORDLIST_2`].
    pub fn sas_words(&self, recovery_pk: &HybridPublicKey) -> [&'static str; 4] {
        let scope_id = self.relationship_id.unwrap_or(Uuid::nil());
        compute_emergency_sas_words(&scope_id, recovery_pk)
    }

    /// Encodes this request as a single-line armored `CYER1-...` token.
    ///
    /// # Arguments
    /// * `&self` - [`EmergencyRecoveryRequest`] to armor.
    ///
    /// # Returns
    /// Returns the `CYER1-...` token `String`, or [`VaultError::Serialization`].
    pub fn encode_token(&self) -> Result<String, VaultError> {
        encode_armored_token(TOKEN_PREFIX_RECOVERY_REQUEST, self)
    }

    /// Parses and validates a `CYER1-...` armored recovery request token.
    ///
    /// # Arguments
    /// * `raw` - Pasted or file-loaded `CYER1-...` token text.
    ///
    /// # Returns
    /// Returns `(EmergencyRecoveryRequest, HybridPublicKey)`, or [`VaultError::AuthenticationFailed`].
    pub fn decode_token(raw: &str) -> Result<(Self, HybridPublicKey), VaultError> {
        let parsed: Self = decode_armored_token(TOKEN_PREFIX_RECOVERY_REQUEST, raw)?;
        let pk = parsed.validate_public_key()?;
        Ok((parsed, pk))
    }
}

/// Step-1 Locator Reply (`CYEL1-...`, required from any `1` contact once the waiting timer expires)
/// hybrid-KEM-encrypting `[relationship_id (16B) || locator_key (32B)]` to `recovery_public_key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyLocatorReply {
    pub version: u16,
    pub relationship_id: Uuid,
    #[serde(with = "crate::files::sha384_base64")]
    pub request_id: [u8; 48],
    pub sealed_locator: SealedShareEnvelope,
}

impl EmergencyLocatorReply {
    /// Builds the Associated Data (`coyote:v1:cnsa2:emergency-locator-reply-aad: || relationship_id || request_id`).
    ///
    /// # Arguments
    /// * `relationship_id` - Policy [`Uuid`].
    /// * `request_id` - 48-byte `SHA-384` request ID of `recovery_pk`.
    ///
    /// # Returns
    /// Returns the Associated Data `Vec<u8>`.
    fn context_aad(relationship_id: &Uuid, request_id: &[u8; 48]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(EMERGENCY_LOCATOR_REPLY_AAD.len() + 16 + 48);
        append_parts(
            &mut aad,
            &[
                EMERGENCY_LOCATOR_REPLY_AAD,
                relationship_id.as_bytes(),
                request_id,
            ],
        );
        aad
    }

    /// Hybrid-KEM-seals `[relationship_id (16B) || locator_key (32B)]` to `recovery_pk` bound to `request_id`.
    ///
    /// # Arguments
    /// * `relationship_id` - Policy [`Uuid`] from the contact's [`GuardianPassMeta`].
    /// * `locator_key` - Non-zero 32-byte Emergency Locator Key ($K_{\text{loc}}$).
    /// * `recovery_pk` - Validated recovering-device [`HybridPublicKey`] from `active_claim`.
    ///
    /// # Returns
    /// Returns the sealed [`EmergencyLocatorReply`], or [`VaultError`] on invalid key or KEM failure.
    pub fn seal(
        relationship_id: Uuid,
        locator_key: &[u8; 32],
        recovery_pk: &HybridPublicKey,
    ) -> Result<Self, VaultError> {
        if bool::from(locator_key.ct_eq(&[0u8; 32])) {
            return Err(VaultError::Crypto("invalid all-zero emergency locator key"));
        }
        let request_id = compute_emergency_request_id(recovery_pk);
        let mut plaintext = Zeroizing::new([0u8; 48]);
        if let Some(id_dst) = plaintext.get_mut(0..16) {
            id_dst.copy_from_slice(relationship_id.as_bytes());
        }
        if let Some(key_dst) = plaintext.get_mut(16..48) {
            key_dst.copy_from_slice(locator_key);
        }
        let aad = Self::context_aad(&relationship_id, &request_id);
        let sealed_locator = seal_share_payload(recovery_pk, plaintext.as_slice(), &aad)?;
        Ok(Self {
            version: 1,
            relationship_id,
            request_id,
            sealed_locator,
        })
    }

    /// Verifies `request_id` against `recovery_pk`, decapsulates `sealed_locator` under
    /// `recovery_seed` (scrubbing expanded `ML-KEM-1024` private keys), and returns
    /// `(relationship_id, Zeroizing<[u8; 32]>)`.
    ///
    /// # Arguments
    /// * `&self` - Decoded [`EmergencyLocatorReply`].
    /// * `recovery_seed` - Ephemeral 96-byte ceremony [`LockedHybridSeed`] (`SK_rec`).
    /// * `recovery_pk` - Ephemeral ceremony [`HybridPublicKey`] (`PK_rec`).
    ///
    /// # Returns
    /// Returns `(relationship_id, locator_key)` on success, or [`VaultError::AuthenticationFailed`].
    pub fn open(
        &self,
        recovery_seed: &LockedHybridSeed,
        recovery_pk: &HybridPublicKey,
    ) -> Result<(Uuid, Zeroizing<[u8; 32]>), VaultError> {
        if self.version != 1 || self.sealed_locator.payload.ciphertext.len() != 48 + 16 {
            return Err(VaultError::AuthenticationFailed);
        }
        let expected_req_id = compute_emergency_request_id(recovery_pk);
        if !bool::from(expected_req_id.ct_eq(&self.request_id)) {
            return Err(VaultError::AuthenticationFailed);
        }
        let aad = Self::context_aad(&self.relationship_id, &self.request_id);
        let opened = open_share_payload(recovery_seed, recovery_pk, &self.sealed_locator, &aad)?;
        if opened.len() != 48 {
            return Err(VaultError::AuthenticationFailed);
        }
        let id_slice = opened.get(0..16).ok_or(VaultError::AuthenticationFailed)?;
        if !bool::from(id_slice.ct_eq(self.relationship_id.as_bytes())) {
            return Err(VaultError::AuthenticationFailed);
        }
        let key_slice = opened.get(16..48).ok_or(VaultError::AuthenticationFailed)?;
        let mut locator_key = Zeroizing::new([0u8; 32]);
        locator_key.copy_from_slice(key_slice);
        if bool::from(locator_key.as_slice().ct_eq(&[0u8; 32])) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok((self.relationship_id, locator_key))
    }

    /// Encodes this locator reply as a single-line armored `CYEL1-...` token.
    ///
    /// # Arguments
    /// * `&self` - [`EmergencyLocatorReply`] to armor.
    ///
    /// # Returns
    /// Returns the `CYEL1-...` token `String`, or [`VaultError::Serialization`].
    pub fn encode_token(&self) -> Result<String, VaultError> {
        encode_armored_token(TOKEN_PREFIX_LOCATOR_REPLY, self)
    }

    /// Parses a `CYEL1-...` armored locator reply token.
    ///
    /// # Arguments
    /// * `raw` - Pasted or file-loaded `CYEL1-...` token text.
    ///
    /// # Returns
    /// Returns [`EmergencyLocatorReply`], or [`VaultError::AuthenticationFailed`].
    pub fn decode_token(raw: &str) -> Result<Self, VaultError> {
        let parsed: Self = decode_armored_token(TOKEN_PREFIX_LOCATOR_REPLY, raw)?;
        if parsed.version != 1 || parsed.sealed_locator.payload.ciphertext.len() != 48 + 16 {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(parsed)
    }
}

/// Step-2 Per-Contact Challenge Ticket (`CYEC1-...`) extracted locally from `<0x07>.bin` on the
/// recovering device, carrying **only** that contact's `~1.7 KiB` [`EmergencyGuardianGrant`] and
/// never exposing `sealed_bootstrap_box`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyShareChallenge {
    pub version: u16,
    pub relationship_id: Uuid,
    pub policy_epoch: u64,
    pub threshold: u8,
    pub total_guardians: u8,
    #[serde(with = "array32_base64")]
    pub blind_channel_id: [u8; 32],
    pub object_bytes: u32,
    pub grant: EmergencyGuardianGrant,
    pub recovery_public_key: RecipientKeyBundle,
}

impl EmergencyShareChallenge {
    /// Extracts the per-guardian [`EmergencyShareChallenge`] tickets (`1..=total_guardians`) from
    /// an authenticated [`EmergencyCapsuleBody`] without including `sealed_bootstrap_box`.
    ///
    /// # Arguments
    /// * `body` - Authenticated [`EmergencyCapsuleBody`] opened from `<data_dir>/<channel>/<id>.bin`.
    /// * `recovery_pk` - Ephemeral recovering-device [`HybridPublicKey`] (`PK_rec`).
    ///
    /// # Returns
    /// Returns `Vec<EmergencyShareChallenge>` (`1..=body.total_guardians`), or [`VaultError`].
    pub fn extract_all_from_capsule(
        body: &EmergencyCapsuleBody,
        recovery_pk: &HybridPublicKey,
    ) -> Result<Vec<Self>, VaultError> {
        body.validate()?;
        let pk_bundle = RecipientKeyBundle::from_public_key(recovery_pk);
        let mut out = Vec::with_capacity(body.guardian_grants.len());
        for grant in &body.guardian_grants {
            out.push(Self {
                version: 1,
                relationship_id: body.relationship_id,
                policy_epoch: body.policy_epoch,
                threshold: body.threshold,
                total_guardians: body.total_guardians,
                blind_channel_id: body.blind_channel_id,
                object_bytes: body.object_bytes,
                grant: grant.clone(),
                recovery_public_key: pk_bundle.clone(),
            });
        }
        Ok(out)
    }

    /// Validates structural bounds and `recovery_public_key` on an incoming `CYEC1` challenge.
    ///
    /// # Arguments
    /// * `&self` - Untrusted [`EmergencyShareChallenge`].
    ///
    /// # Returns
    /// Returns `(EmergencyCapsuleParams, HybridPublicKey)` on success, or
    /// [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`].
    pub fn validate(&self) -> Result<(EmergencyCapsuleParams, HybridPublicKey), VaultError> {
        if self.version != 1
            || self.policy_epoch == 0
            || self.total_guardians == 0
            || (self.total_guardians as usize) > MAX_EMERGENCY_GUARDIANS
            || self.threshold == 0
            || self.threshold > self.total_guardians
            || self.grant.guardian_index == 0
            || self.grant.guardian_index > self.total_guardians
            || !is_allowed_cooldown_hours(self.grant.policy_cooldown_hours)
            || !is_valid_object_bytes_shape(self.object_bytes)
            || bool::from(self.blind_channel_id.ct_eq(&[0u8; 32]))
            || bool::from(self.grant.recipient_fingerprint.ct_eq(&[0u8; 16]))
            || self.grant.sealed_share.payload.ciphertext.len() != 33 + 16
        {
            return Err(VaultError::AuthenticationFailed);
        }
        ensure_supported_object_bytes(self.object_bytes)?;
        let recovery_pk = self
            .recovery_public_key
            .to_public_key()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        Ok((
            EmergencyCapsuleParams {
                relationship_id: self.relationship_id,
                policy_epoch: self.policy_epoch,
                threshold: self.threshold,
                total_guardians: self.total_guardians,
                cooldown_hours: self.grant.policy_cooldown_hours,
                blind_channel_id: self.blind_channel_id,
                object_bytes: self.object_bytes,
            },
            recovery_pk,
        ))
    }

    /// Encodes this challenge ticket as a single-line armored `CYEC1-...` token.
    ///
    /// # Arguments
    /// * `&self` - [`EmergencyShareChallenge`] to armor.
    ///
    /// # Returns
    /// Returns the `CYEC1-...` token `String`, or [`VaultError::Serialization`].
    pub fn encode_token(&self) -> Result<String, VaultError> {
        encode_armored_token(TOKEN_PREFIX_SHARE_CHALLENGE, self)
    }

    /// Parses and validates a `CYEC1-...` armored challenge ticket.
    ///
    /// # Arguments
    /// * `raw` - Pasted or file-loaded `CYEC1-...` token text.
    ///
    /// # Returns
    /// Returns `(EmergencyShareChallenge, EmergencyCapsuleParams, HybridPublicKey)`, or
    /// [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`].
    pub fn decode_token(
        raw: &str,
    ) -> Result<(Self, EmergencyCapsuleParams, HybridPublicKey), VaultError> {
        let parsed: Self = decode_armored_token(TOKEN_PREFIX_SHARE_CHALLENGE, raw)?;
        let (params, pk) = parsed.validate()?;
        Ok((parsed, params, pk))
    }
}

/// Step-2 Share Reply (`CYRS1-...`, required from `threshold` contacts) hybrid-KEM-encrypting
/// `[guardian_index (1B) || y_i (32B)]` to `recovery_public_key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyShareReply {
    pub version: u16,
    pub relationship_id: Uuid,
    pub policy_epoch: u64,
    pub guardian_index: u8,
    #[serde(with = "crate::files::sha384_base64")]
    pub request_id: [u8; 48],
    pub sealed_share_for_requester: SealedShareEnvelope,
}

impl EmergencyShareReply {
    /// Builds the Associated Data (`coyote:v1:cnsa2:emergency-share-reply-aad: || relationship_id || u64_le(policy_epoch) || blind_channel_id || guardian_index || request_id`).
    ///
    /// # Arguments
    /// * `relationship_id` - Policy [`Uuid`].
    /// * `policy_epoch` - Capsule `policy_epoch`.
    /// * `blind_channel_id` - 32-byte `blind_channel_id` of the `0x07` capsule.
    /// * `guardian_index` - 1-based guardian x-coordinate.
    /// * `request_id` - 48-byte `SHA-384` request ID of `PK_rec`.
    ///
    /// # Returns
    /// Returns the Associated Data `Vec<u8>`.
    fn context_aad(
        relationship_id: &Uuid,
        policy_epoch: u64,
        blind_channel_id: &[u8; 32],
        guardian_index: u8,
        request_id: &[u8; 48],
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(EMERGENCY_SHARE_REPLY_AAD.len() + 16 + 8 + 32 + 1 + 48);
        append_parts(
            &mut aad,
            &[
                EMERGENCY_SHARE_REPLY_AAD,
                relationship_id.as_bytes(),
                &policy_epoch.to_le_bytes(),
                blind_channel_id,
                &[guardian_index],
                request_id,
            ],
        );
        aad
    }

    /// Decapsulates the guardian's Shamir share $y_i$ from `challenge` using `guardian_seed`
    /// (scrubbing expanded `ML-KEM-1024` private keys) and immediately re-encapsulates
    /// `[guardian_index || y_i]` to `recovery_pk`, zeroizing `y_i` before returning.
    ///
    /// # Arguments
    /// * `challenge` - Validated [`EmergencyShareChallenge`] (`CYEC1`).
    /// * `params` - Validated [`EmergencyCapsuleParams`] extracted from `challenge`.
    /// * `recovery_pk` - Validated [`HybridPublicKey`] (`PK_rec`) verified against `active_claim`.
    /// * `guardian_seed` - Guardian vault's 96-byte page-locked [`LockedHybridSeed`].
    /// * `guardian_pk` - Guardian vault's [`HybridPublicKey`].
    ///
    /// # Returns
    /// Returns the sealed [`EmergencyShareReply`] (`CYRS1`), or [`VaultError::AuthenticationFailed`].
    pub fn approve_from_challenge(
        challenge: &EmergencyShareChallenge,
        params: &EmergencyCapsuleParams,
        recovery_pk: &HybridPublicKey,
        guardian_seed: &LockedHybridSeed,
        guardian_pk: &HybridPublicKey,
    ) -> Result<Self, VaultError> {
        let (validated_params, challenge_pk) = challenge.validate()?;
        if validated_params != *params || challenge_pk != *recovery_pk {
            return Err(VaultError::AuthenticationFailed);
        }
        let share_y = open_emergency_guardian_grant(
            &validated_params,
            &challenge.grant,
            guardian_seed,
            guardian_pk,
        )?;
        let request_id = compute_emergency_request_id(recovery_pk);
        let mut plaintext = Zeroizing::new([0u8; 33]);
        if let Some(first) = plaintext.first_mut() {
            *first = challenge.grant.guardian_index;
        }
        if let Some(body) = plaintext.get_mut(1..33) {
            body.copy_from_slice(share_y.as_slice());
        }
        let aad = Self::context_aad(
            &validated_params.relationship_id,
            validated_params.policy_epoch,
            &validated_params.blind_channel_id,
            challenge.grant.guardian_index,
            &request_id,
        );
        let sealed_share_for_requester =
            seal_share_payload(recovery_pk, plaintext.as_slice(), &aad)?;
        Ok(Self {
            version: 1,
            relationship_id: challenge.relationship_id,
            policy_epoch: challenge.policy_epoch,
            guardian_index: challenge.grant.guardian_index,
            request_id,
            sealed_share_for_requester,
        })
    }

    /// Authenticates `self` against `(expected_relationship_id, expected_policy_epoch,
    /// expected_blind_channel_id, total_guardians, recovery_pk)` and decapsulates
    /// `(guardian_index, Zeroizing<[u8; 32]>)` under `recovery_seed`.
    ///
    /// # Arguments
    /// * `&self` - Decoded [`EmergencyShareReply`] (`CYRS1`).
    /// * `expected_params` - Expected [`EmergencyCapsuleParams`] from the active `0x07` capsule.
    /// * `recovery_seed` - Ephemeral ceremony [`LockedHybridSeed`] (`SK_rec`).
    /// * `recovery_pk` - Ephemeral ceremony [`HybridPublicKey`] (`PK_rec`).
    ///
    /// # Returns
    /// Returns `ShamirShare` `(guardian_index, share_y)`, or [`VaultError::AuthenticationFailed`] on any mismatch.
    pub fn open(
        &self,
        expected_params: &EmergencyCapsuleParams,
        recovery_seed: &LockedHybridSeed,
        recovery_pk: &HybridPublicKey,
    ) -> Result<ShamirShare, VaultError> {
        let expected_req_id = compute_emergency_request_id(recovery_pk);
        if self.version != 1
            || self.relationship_id != expected_params.relationship_id
            || self.policy_epoch != expected_params.policy_epoch
            || self.guardian_index == 0
            || self.guardian_index > expected_params.total_guardians
            || (expected_params.total_guardians as usize) > MAX_EMERGENCY_GUARDIANS
            || !bool::from(expected_req_id.ct_eq(&self.request_id))
            || self.sealed_share_for_requester.payload.ciphertext.len() != 33 + 16
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let aad = Self::context_aad(
            &self.relationship_id,
            self.policy_epoch,
            &expected_params.blind_channel_id,
            self.guardian_index,
            &self.request_id,
        );
        let opened = open_share_payload(
            recovery_seed,
            recovery_pk,
            &self.sealed_share_for_requester,
            &aad,
        )?;
        if opened.len() != 33 {
            return Err(VaultError::AuthenticationFailed);
        }
        let idx_byte = *opened.first().ok_or(VaultError::AuthenticationFailed)?;
        if !bool::from(idx_byte.ct_eq(&self.guardian_index)) {
            return Err(VaultError::AuthenticationFailed);
        }
        let y_slice = opened.get(1..33).ok_or(VaultError::AuthenticationFailed)?;
        let mut share = Zeroizing::new([0u8; 32]);
        share.copy_from_slice(y_slice);
        Ok((self.guardian_index, share))
    }

    /// Encodes this share reply as a single-line armored `CYRS1-...` token.
    ///
    /// # Arguments
    /// * `&self` - [`EmergencyShareReply`] to armor.
    ///
    /// # Returns
    /// Returns the `CYRS1-...` token `String`, or [`VaultError::Serialization`].
    pub fn encode_token(&self) -> Result<String, VaultError> {
        encode_armored_token(TOKEN_PREFIX_SHARE_REPLY, self)
    }

    /// Parses a `CYRS1-...` armored share reply token.
    ///
    /// # Arguments
    /// * `raw` - Pasted or file-loaded `CYRS1-...` token text.
    ///
    /// # Returns
    /// Returns [`EmergencyShareReply`], or [`VaultError::AuthenticationFailed`].
    pub fn decode_token(raw: &str) -> Result<Self, VaultError> {
        let parsed: Self = decode_armored_token(TOKEN_PREFIX_SHARE_REPLY, raw)?;
        if parsed.version != 1
            || parsed.policy_epoch == 0
            || parsed.guardian_index == 0
            || (parsed.guardian_index as usize) > MAX_EMERGENCY_GUARDIANS
            || parsed.sealed_share_for_requester.payload.ciphertext.len() != 33 + 16
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(parsed)
    }
}

/// Enrolled trusted contact roster entry persisted inside [`EmergencyPolicyRecord`] so any paired
/// owner device has the full [`RecipientKeyBundle`] set needed to refresh `0x07` on `RotateRecoveryKit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct EnrolledGuardianMeta {
    pub guardian_index: u8,
    pub label: String,
    pub fingerprint: String,
    pub public_key_bundle: RecipientKeyBundle,
}

/// Singleton owner policy (`"system:emergency-policy:v1"` / `RecordKind::EmergencyPolicy`) synced
/// across owner devices under `RECORD_AAD_KIND_EMERGENCY_POLICY = 0x03`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct EmergencyPolicyRecord {
    pub active: bool,
    #[zeroize(skip)]
    pub relationship_id: Uuid,
    pub owner_display_name: String,
    pub policy_epoch: u64,
    pub threshold: u8,
    pub cooldown_hours: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_question: Option<String>,
    #[serde(with = "zeroizing_array32")]
    pub locator_key: Zeroizing<[u8; 32]>,
    #[serde(with = "array16_base64")]
    pub capsule_object_id: [u8; 16],
    pub guardians: Vec<EnrolledGuardianMeta>,
}

impl std::fmt::Debug for EmergencyPolicyRecord {
    /// Formats [`EmergencyPolicyRecord`] redacting `owner_display_name`, `verification_question`,
    /// `locator_key`, and guardian labels.
    ///
    /// # Arguments
    /// * `&self` - Policy record being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// Returns [`std::fmt::Result`].
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EmergencyPolicyRecord")
            .field("active", &self.active)
            .field("relationship_id", &self.relationship_id)
            .field("owner_display_name", &"[REDACTED]")
            .field("policy_epoch", &self.policy_epoch)
            .field("threshold", &self.threshold)
            .field("cooldown_hours", &self.cooldown_hours)
            .field(
                "has_verification_question",
                &self.verification_question.is_some(),
            )
            .field("locator_key", &"[REDACTED]")
            .field("capsule_object_id", &self.capsule_object_id)
            .field("guardian_count", &self.guardians.len())
            .finish()
    }
}

impl EmergencyPolicyRecord {
    /// Validates structural, quorum, cooldown, text-hygiene, public-key, and active/disabled
    /// invariants on [`EmergencyPolicyRecord`].
    ///
    /// # Arguments
    /// * `&self` - Candidate [`EmergencyPolicyRecord`] to validate prior to storage or CRDT merge.
    ///
    /// # Returns
    /// Returns `Ok(())` when valid, or [`VaultError::Crypto`] otherwise.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.policy_epoch == 0 || !is_allowed_cooldown_hours(self.cooldown_hours) {
            return Err(VaultError::Crypto(
                "invalid emergency policy epoch or cooldown",
            ));
        }
        if !self.active {
            if !valid_text(
                &self.owner_display_name,
                MAX_EMERGENCY_DISPLAY_NAME_CHARS,
                true,
                false,
            ) || self.verification_question.is_some()
                || self.threshold == 0
                || (self.threshold as usize) > MAX_EMERGENCY_GUARDIANS
                || !self.guardians.is_empty()
                || !bool::from(self.locator_key.as_slice().ct_eq(&[0u8; 32]))
                || self.capsule_object_id != [0u8; 16]
            {
                return Err(VaultError::Crypto(
                    "invalid disabled emergency policy state",
                ));
            }
            return Ok(());
        }
        if self.guardians.is_empty()
            || self.guardians.len() > MAX_EMERGENCY_GUARDIANS
            || !valid_text(
                &self.owner_display_name,
                MAX_EMERGENCY_DISPLAY_NAME_CHARS,
                false,
                false,
            )
            || self
                .verification_question
                .as_deref()
                .is_some_and(|q| !valid_text(q, MAX_EMERGENCY_QUESTION_CHARS, false, false))
            || bool::from(self.locator_key.as_slice().ct_eq(&[0u8; 32]))
            || self.capsule_object_id == [0u8; 16]
        {
            return Err(VaultError::Crypto("invalid active emergency policy state"));
        }
        let total = u8::try_from(self.guardians.len())
            .map_err(|_| VaultError::Crypto("invalid guardian count"))?;
        if self.threshold == 0 || self.threshold > total {
            return Err(VaultError::Crypto("invalid emergency policy threshold"));
        }
        let mut seen_fp = BTreeSet::new();
        for (idx, guardian) in self.guardians.iter().enumerate() {
            let expected_idx = u8::try_from(idx.saturating_add(1))
                .map_err(|_| VaultError::Crypto("invalid guardian index"))?;
            if guardian.guardian_index != expected_idx
                || !valid_text(
                    &guardian.label,
                    MAX_EMERGENCY_DISPLAY_NAME_CHARS,
                    false,
                    false,
                )
                || !is_valid_short_fingerprint_hex(&guardian.fingerprint)
                || !seen_fp.insert(guardian.fingerprint.clone())
                || guardian.public_key_bundle.max_supported_object_bytes < SYNC_OBJECT_BYTES_V1
            {
                return Err(VaultError::Crypto("invalid enrolled guardian metadata"));
            }
            let pk = guardian
                .public_key_bundle
                .to_public_key()
                .map_err(|_| VaultError::Crypto("invalid enrolled guardian public key"))?;
            if pk.short_fingerprint() != guardian.fingerprint {
                return Err(VaultError::Crypto(
                    "guardian public key fingerprint mismatch",
                ));
            }
        }
        Ok(())
    }

    /// Resolves all enrolled guardian [`RecipientKeyBundle`] entries into validated
    /// [`HybridPublicKey`]s in ascending `guardian_index` order (`1..=total_guardians`).
    ///
    /// # Arguments
    /// * `&self` - Validated active [`EmergencyPolicyRecord`].
    ///
    /// # Returns
    /// Returns `Vec<HybridPublicKey>`, or [`VaultError`] if inactive or any public key fails validation.
    pub fn validated_guardian_public_keys(&self) -> Result<Vec<HybridPublicKey>, VaultError> {
        self.validate()?;
        if !self.active {
            return Err(VaultError::Crypto("emergency policy is not active"));
        }
        let mut keys = Vec::with_capacity(self.guardians.len());
        for guardian in &self.guardians {
            keys.push(guardian.public_key_bundle.to_public_key()?);
        }
        Ok(keys)
    }
}

/// Persisted waiting-period claim state attached to a contact's [`GuardianPassMeta`] while a
/// recovery request (`CYER1`) is counting down or approved.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PendingGuardianClaim {
    #[serde(with = "crate::files::sha384_base64")]
    pub request_id: [u8; 48],
    pub recovery_public_key: RecipientKeyBundle,
    pub sas_words: [String; 4],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_note: Option<String>,
    pub started_at_unix: i64,
    pub last_observed_unix: i64,
    pub unlocks_at_unix: i64,
}

impl std::fmt::Debug for PendingGuardianClaim {
    /// Formats [`PendingGuardianClaim`] redacting `sas_words` and `requester_note`.
    ///
    /// # Arguments
    /// * `&self` - Active claim being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// Returns [`std::fmt::Result`].
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingGuardianClaim")
            .field("started_at_unix", &self.started_at_unix)
            .field("last_observed_unix", &self.last_observed_unix)
            .field("unlocks_at_unix", &self.unlocks_at_unix)
            .finish_non_exhaustive()
    }
}

impl PendingGuardianClaim {
    /// Validates `recovery_public_key`, constant-time `request_id` parity, canonical `sas_words`,
    /// `requester_note` hygiene, and monotonic `(started_at_unix <= last_observed_unix, started_at_unix <= unlocks_at_unix)`.
    ///
    /// # Arguments
    /// * `&self` - Candidate [`PendingGuardianClaim`].
    /// * `relationship_id` - Owning [`GuardianPassMeta::relationship_id`] scoping `sas_words`.
    ///
    /// # Returns
    /// Returns `Ok(())` when valid, or [`VaultError::Crypto`] otherwise.
    pub fn validate(&self, relationship_id: &Uuid) -> Result<(), VaultError> {
        let pk = self
            .recovery_public_key
            .to_public_key()
            .map_err(|_| VaultError::Crypto("invalid claim recovery public key"))?;
        let expected_req = compute_emergency_request_id(&pk);
        let expected_rel_sas = compute_emergency_sas_words(relationship_id, &pk);
        let expected_nil_sas = compute_emergency_sas_words(&Uuid::nil(), &pk);
        let sas_matches = self
            .sas_words
            .iter()
            .zip(expected_rel_sas.iter())
            .all(|(actual, expected)| actual == expected)
            || self
                .sas_words
                .iter()
                .zip(expected_nil_sas.iter())
                .all(|(actual, expected)| actual == expected);
        if !bool::from(expected_req.ct_eq(&self.request_id))
            || !sas_matches
            || self.requester_note.as_deref().is_some_and(|note| {
                !valid_text(note, MAX_EMERGENCY_REQUESTER_NOTE_CHARS, false, false)
            })
            || self.last_observed_unix < self.started_at_unix
            || self.unlocks_at_unix < self.started_at_unix
        {
            return Err(VaultError::Crypto("invalid pending guardian claim"));
        }
        Ok(())
    }
}

/// Encrypted Trusted Contact Pass stored on a guardian's vault (`RecordKind::GuardianPass` UUID row
/// in `vault_items`, excluded from normal credential listings, Trash, Lookout, and exports).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GuardianPassMeta {
    #[zeroize(skip)]
    pub relationship_id: Uuid,
    pub policy_epoch: u64,
    pub owner_display_name: String,
    pub guardian_index: u8,
    pub guardian_fingerprint: String,
    pub threshold: u8,
    pub total_guardians: u8,
    pub cooldown_hours: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_question: Option<String>,
    #[serde(with = "zeroizing_array32")]
    pub locator_key: Zeroizing<[u8; 32]>,
    pub accepted_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim: Option<PendingGuardianClaim>,
}

impl std::fmt::Debug for GuardianPassMeta {
    /// Formats [`GuardianPassMeta`] redacting `owner_display_name`, `locator_key`, and `verification_question`.
    ///
    /// # Arguments
    /// * `&self` - Guardian pass metadata being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// Returns [`std::fmt::Result`].
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuardianPassMeta")
            .field("relationship_id", &self.relationship_id)
            .field("policy_epoch", &self.policy_epoch)
            .field("owner_display_name", &"[REDACTED]")
            .field("guardian_index", &self.guardian_index)
            .field("threshold", &self.threshold)
            .field("total_guardians", &self.total_guardians)
            .field("cooldown_hours", &self.cooldown_hours)
            .field("locator_key", &"[REDACTED]")
            .field("has_active_claim", &self.active_claim.is_some())
            .finish()
    }
}

impl GuardianPassMeta {
    /// Validates `policy_epoch`, quorum, cooldown, text bounds, non-zero `locator_key`, and any `active_claim`.
    ///
    /// # Arguments
    /// * `&self` - Candidate [`GuardianPassMeta`] to validate.
    ///
    /// # Returns
    /// Returns `Ok(())` when all invariants hold, or [`VaultError::Crypto`] otherwise.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.policy_epoch == 0
            || self.total_guardians == 0
            || (self.total_guardians as usize) > MAX_EMERGENCY_GUARDIANS
            || self.threshold == 0
            || self.threshold > self.total_guardians
            || self.guardian_index == 0
            || self.guardian_index > self.total_guardians
            || !is_allowed_cooldown_hours(self.cooldown_hours)
            || !is_valid_short_fingerprint_hex(&self.guardian_fingerprint)
            || !valid_text(
                &self.owner_display_name,
                MAX_EMERGENCY_DISPLAY_NAME_CHARS,
                false,
                false,
            )
            || self
                .verification_question
                .as_deref()
                .is_some_and(|q| !valid_text(q, MAX_EMERGENCY_QUESTION_CHARS, false, false))
            || bool::from(self.locator_key.as_slice().ct_eq(&[0u8; 32]))
        {
            return Err(VaultError::Crypto("invalid guardian pass metadata"));
        }
        if let Some(claim) = &self.active_claim {
            claim.validate(&self.relationship_id)?;
            if claim
                .started_at_unix
                .saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                < self.accepted_at_unix
            {
                return Err(VaultError::Crypto(
                    "pending guardian claim started before pass acceptance",
                ));
            }
            let min_unlocks = claim
                .started_at_unix
                .checked_add(i64::from(self.cooldown_hours).saturating_mul(3600))
                .ok_or(VaultError::Crypto("waiting timer timestamp overflow"))?;
            if claim.unlocks_at_unix < min_unlocks {
                return Err(VaultError::Crypto(
                    "pending guardian claim unlock timestamp below policy cooldown",
                ));
            }
        }
        Ok(())
    }
}

/// Derives a deterministic, non-reserved RFC 4122 v4-shaped [`Uuid`] for a guardian's
/// [` crate::envelope::RecordKind::GuardianPass`] row from `(relationship_id, guardian_pk)` via
/// `blake3::derive_key("coyote.v2.guardian-pass-id", ...)`, ensuring paired guardian devices
/// accepting the same `CYGI1` invite converge on one CRDT record UUID without duplicate rows.
///
/// # Arguments
/// * `relationship_id` - Policy [`Uuid`] from [`GuardianInvitePayload`].
/// * `guardian_pk` - Contact vault's [`HybridPublicKey`].
///
/// # Returns
/// Deterministic non-reserved [`Uuid`] for the [`GuardianPassMeta`] record.
pub fn derive_guardian_pass_id(relationship_id: &Uuid, guardian_pk: &HybridPublicKey) -> Uuid {
    let fp = guardian_pk.fingerprint_bytes();
    let mut input = [0u8; 32];
    if let Some(left) = input.get_mut(0..16) {
        left.copy_from_slice(relationship_id.as_bytes());
    }
    if let Some(right) = input.get_mut(16..32) {
        right.copy_from_slice(&fp);
    }
    let derived = blake3::derive_key("coyote.v2.guardian-pass-id", &input);
    let mut uuid_bytes = [0u8; 16];
    if let Some(src) = derived.get(0..16) {
        uuid_bytes.copy_from_slice(src);
    }
    if let Some(ver) = uuid_bytes.get_mut(6) {
        *ver = (*ver & 0x0f) | 0x40;
    }
    if let Some(var) = uuid_bytes.get_mut(8) {
        *var = (*var & 0x3f) | 0x80;
    }
    let candidate = Uuid::from_bytes(uuid_bytes);
    if crate::envelope::is_reserved_system_record_id(&candidate) {
        if let Some(last) = uuid_bytes.get_mut(15) {
            *last ^= 0x01;
        }
        Uuid::from_bytes(uuid_bytes)
    } else {
        candidate
    }
}

/// Sorted 1,296-word EFF Short Wordlist #2 (CC BY 3.0), identical word-for-word to
/// `apps/coyote-desktop/ui/wordlist.js`, used for 4-word Emergency Recovery SAS verification.
pub static EFF_SHORT_WORDLIST_2: [&str; 1296] = [
    "aardvark",
    "abandoned",
    "abbreviate",
    "abdomen",
    "abhorrence",
    "abiding",
    "abnormal",
    "abrasion",
    "absorbing",
    "abundant",
    "abyss",
    "academy",
    "accountant",
    "acetone",
    "achiness",
    "acid",
    "acoustics",
    "acquire",
    "acrobat",
    "actress",
    "acuteness",
    "aerosol",
    "aesthetic",
    "affidavit",
    "afloat",
    "afraid",
    "aftershave",
    "again",
    "agency",
    "aggressor",
    "aghast",
    "agitate",
    "agnostic",
    "agonizing",
    "agreeing",
    "aidless",
    "aimlessly",
    "ajar",
    "alarmclock",
    "albatross",
    "alchemy",
    "alfalfa",
    "algae",
    "aliens",
    "alkaline",
    "almanac",
    "alongside",
    "alphabet",
    "already",
    "also",
    "altitude",
    "aluminum",
    "always",
    "amazingly",
    "ambulance",
    "amendment",
    "amiable",
    "ammunition",
    "amnesty",
    "amoeba",
    "amplifier",
    "amuser",
    "anagram",
    "anchor",
    "android",
    "anesthesia",
    "angelfish",
    "animal",
    "anklet",
    "announcer",
    "anonymous",
    "answer",
    "antelope",
    "anxiety",
    "anyplace",
    "aorta",
    "apartment",
    "apnea",
    "apostrophe",
    "apple",
    "apricot",
    "aquamarine",
    "arachnid",
    "arbitrate",
    "ardently",
    "arena",
    "argument",
    "aristocrat",
    "armchair",
    "aromatic",
    "arrowhead",
    "arsonist",
    "artichoke",
    "asbestos",
    "ascend",
    "aseptic",
    "ashamed",
    "asinine",
    "asleep",
    "asocial",
    "asparagus",
    "astronaut",
    "asymmetric",
    "atlas",
    "atmosphere",
    "atom",
    "atrocious",
    "attic",
    "atypical",
    "auctioneer",
    "auditorium",
    "augmented",
    "auspicious",
    "automobile",
    "auxiliary",
    "avalanche",
    "avenue",
    "aviator",
    "avocado",
    "awareness",
    "awhile",
    "awkward",
    "awning",
    "awoke",
    "axially",
    "azalea",
    "babbling",
    "backpack",
    "badass",
    "bagpipe",
    "bakery",
    "balancing",
    "bamboo",
    "banana",
    "barracuda",
    "basket",
    "bathrobe",
    "bazooka",
    "blade",
    "blender",
    "blimp",
    "blouse",
    "blurred",
    "boatyard",
    "bobcat",
    "body",
    "bogusness",
    "bohemian",
    "boiler",
    "bonnet",
    "boots",
    "borough",
    "bossiness",
    "bottle",
    "bouquet",
    "boxlike",
    "breath",
    "briefcase",
    "broom",
    "brushes",
    "bubblegum",
    "buckle",
    "buddhist",
    "buffalo",
    "bullfrog",
    "bunny",
    "busboy",
    "buzzard",
    "cabin",
    "cactus",
    "cadillac",
    "cafeteria",
    "cage",
    "cahoots",
    "cajoling",
    "cakewalk",
    "calculator",
    "camera",
    "canister",
    "capsule",
    "carrot",
    "cashew",
    "cathedral",
    "caucasian",
    "caviar",
    "ceasefire",
    "cedar",
    "celery",
    "cement",
    "census",
    "ceramics",
    "cesspool",
    "chalkboard",
    "cheesecake",
    "chimney",
    "chlorine",
    "chopsticks",
    "chrome",
    "chute",
    "cilantro",
    "cinnamon",
    "circle",
    "cityscape",
    "civilian",
    "clay",
    "clergyman",
    "clipboard",
    "clock",
    "clubhouse",
    "coathanger",
    "cobweb",
    "coconut",
    "codeword",
    "coexistent",
    "coffeecake",
    "cognitive",
    "cohabitate",
    "collarbone",
    "computer",
    "confetti",
    "copier",
    "cornea",
    "cosmetics",
    "cotton",
    "couch",
    "coverless",
    "coyote",
    "coziness",
    "crawfish",
    "crewmember",
    "crib",
    "croissant",
    "crumble",
    "crystal",
    "cubical",
    "cucumber",
    "cuddly",
    "cufflink",
    "cuisine",
    "culprit",
    "cup",
    "curry",
    "cushion",
    "cuticle",
    "cybernetic",
    "cyclist",
    "cylinder",
    "cymbal",
    "cynicism",
    "cypress",
    "cytoplasm",
    "dachshund",
    "daffodil",
    "dagger",
    "dairy",
    "dalmatian",
    "dandelion",
    "dartboard",
    "dastardly",
    "datebook",
    "daughter",
    "dawn",
    "daytime",
    "dazzler",
    "dealer",
    "debris",
    "decal",
    "dedicate",
    "deepness",
    "defrost",
    "degree",
    "dehydrator",
    "deliverer",
    "democrat",
    "dentist",
    "deodorant",
    "depot",
    "deranged",
    "desktop",
    "detergent",
    "device",
    "dexterity",
    "diamond",
    "dibs",
    "dictionary",
    "diffuser",
    "digit",
    "dilated",
    "dimple",
    "dinnerware",
    "dioxide",
    "diploma",
    "directory",
    "dishcloth",
    "ditto",
    "dividers",
    "dizziness",
    "doctor",
    "dodge",
    "doll",
    "dominoes",
    "donut",
    "doorstep",
    "dorsal",
    "double",
    "downstairs",
    "dozed",
    "drainpipe",
    "dresser",
    "driftwood",
    "droppings",
    "drum",
    "dryer",
    "dubiously",
    "duckling",
    "duffel",
    "dugout",
    "dumpster",
    "duplex",
    "durable",
    "dustpan",
    "dutiful",
    "duvet",
    "dwarfism",
    "dwelling",
    "dwindling",
    "dynamite",
    "dyslexia",
    "eagerness",
    "earlobe",
    "easel",
    "eavesdrop",
    "ebook",
    "eccentric",
    "echoless",
    "eclipse",
    "ecosystem",
    "ecstasy",
    "edged",
    "editor",
    "educator",
    "eelworm",
    "eerie",
    "effects",
    "eggnog",
    "egomaniac",
    "ejection",
    "elastic",
    "elbow",
    "elderly",
    "elephant",
    "elfishly",
    "eliminator",
    "elk",
    "elliptical",
    "elongated",
    "elsewhere",
    "elusive",
    "elves",
    "emancipate",
    "embroidery",
    "emcee",
    "emerald",
    "emission",
    "emoticon",
    "emperor",
    "emulate",
    "enactment",
    "enchilada",
    "endorphin",
    "energy",
    "enforcer",
    "engine",
    "enhance",
    "enigmatic",
    "enjoyably",
    "enlarged",
    "enormous",
    "enquirer",
    "enrollment",
    "ensemble",
    "entryway",
    "enunciate",
    "envoy",
    "enzyme",
    "epidemic",
    "equipment",
    "erasable",
    "ergonomic",
    "erratic",
    "eruption",
    "escalator",
    "eskimo",
    "esophagus",
    "espresso",
    "essay",
    "estrogen",
    "etching",
    "eternal",
    "ethics",
    "etiquette",
    "eucalyptus",
    "eulogy",
    "euphemism",
    "euthanize",
    "evacuation",
    "evergreen",
    "evidence",
    "evolution",
    "exam",
    "excerpt",
    "exerciser",
    "exfoliate",
    "exhale",
    "exist",
    "exorcist",
    "explode",
    "exquisite",
    "exterior",
    "exuberant",
    "fabric",
    "factory",
    "faded",
    "failsafe",
    "falcon",
    "family",
    "fanfare",
    "fasten",
    "faucet",
    "favorite",
    "feasibly",
    "february",
    "federal",
    "feedback",
    "feigned",
    "feline",
    "femur",
    "fence",
    "ferret",
    "festival",
    "fettuccine",
    "feudalist",
    "feverish",
    "fiberglass",
    "fictitious",
    "fiddle",
    "figurine",
    "fillet",
    "finalist",
    "fiscally",
    "fixture",
    "flashlight",
    "fleshiness",
    "flight",
    "florist",
    "flypaper",
    "foamless",
    "focus",
    "foggy",
    "folksong",
    "fondue",
    "footpath",
    "fossil",
    "fountain",
    "fox",
    "fragment",
    "freeway",
    "fridge",
    "frosting",
    "fruit",
    "fryingpan",
    "gadget",
    "gainfully",
    "gallstone",
    "gamekeeper",
    "gangway",
    "garlic",
    "gaslight",
    "gathering",
    "gauntlet",
    "gearbox",
    "gecko",
    "gem",
    "generator",
    "geographer",
    "gerbil",
    "gesture",
    "getaway",
    "geyser",
    "ghoulishly",
    "gibberish",
    "giddiness",
    "giftshop",
    "gigabyte",
    "gimmick",
    "giraffe",
    "giveaway",
    "gizmo",
    "glasses",
    "gleeful",
    "glisten",
    "glove",
    "glucose",
    "glycerin",
    "gnarly",
    "gnomish",
    "goatskin",
    "goggles",
    "goldfish",
    "gong",
    "gooey",
    "gorgeous",
    "gosling",
    "gothic",
    "gourmet",
    "governor",
    "grape",
    "greyhound",
    "grill",
    "groundhog",
    "grumbling",
    "guacamole",
    "guerrilla",
    "guitar",
    "gullible",
    "gumdrop",
    "gurgling",
    "gusto",
    "gutless",
    "gymnast",
    "gynecology",
    "gyration",
    "habitat",
    "hacking",
    "haggard",
    "haiku",
    "halogen",
    "hamburger",
    "handgun",
    "happiness",
    "hardhat",
    "hastily",
    "hatchling",
    "haughty",
    "hazelnut",
    "headband",
    "hedgehog",
    "hefty",
    "heinously",
    "helmet",
    "hemoglobin",
    "henceforth",
    "herbs",
    "hesitation",
    "hexagon",
    "hubcap",
    "huddling",
    "huff",
    "hugeness",
    "hullabaloo",
    "human",
    "hunter",
    "hurricane",
    "hushing",
    "hyacinth",
    "hybrid",
    "hydrant",
    "hygienist",
    "hypnotist",
    "ibuprofen",
    "icepack",
    "icing",
    "iconic",
    "identical",
    "idiocy",
    "idly",
    "igloo",
    "ignition",
    "iguana",
    "illuminate",
    "imaging",
    "imbecile",
    "imitator",
    "immigrant",
    "imprint",
    "iodine",
    "ionosphere",
    "ipad",
    "iphone",
    "iridescent",
    "irksome",
    "iron",
    "irrigation",
    "island",
    "isotope",
    "issueless",
    "italicize",
    "itemizer",
    "itinerary",
    "itunes",
    "ivory",
    "jabbering",
    "jackrabbit",
    "jaguar",
    "jailhouse",
    "jalapeno",
    "jamboree",
    "janitor",
    "jarring",
    "jasmine",
    "jaundice",
    "jawbreaker",
    "jaywalker",
    "jazz",
    "jealous",
    "jeep",
    "jelly",
    "jeopardize",
    "jersey",
    "jetski",
    "jezebel",
    "jiffy",
    "jigsaw",
    "jingling",
    "jobholder",
    "jockstrap",
    "jogging",
    "john",
    "joinable",
    "jokingly",
    "journal",
    "jovial",
    "joystick",
    "jubilant",
    "judiciary",
    "juggle",
    "juice",
    "jujitsu",
    "jukebox",
    "jumpiness",
    "junkyard",
    "juror",
    "justifying",
    "juvenile",
    "kabob",
    "kamikaze",
    "kangaroo",
    "karate",
    "kayak",
    "keepsake",
    "kennel",
    "kerosene",
    "ketchup",
    "khaki",
    "kickstand",
    "kilogram",
    "kimono",
    "kingdom",
    "kiosk",
    "kissing",
    "kite",
    "kleenex",
    "knapsack",
    "kneecap",
    "knickers",
    "koala",
    "krypton",
    "laboratory",
    "ladder",
    "lakefront",
    "lantern",
    "laptop",
    "laryngitis",
    "lasagna",
    "latch",
    "laundry",
    "lavender",
    "laxative",
    "lazybones",
    "lecturer",
    "leftover",
    "leggings",
    "leisure",
    "lemon",
    "length",
    "leopard",
    "leprechaun",
    "lettuce",
    "leukemia",
    "levers",
    "lewdness",
    "liability",
    "library",
    "licorice",
    "lifeboat",
    "lightbulb",
    "likewise",
    "lilac",
    "limousine",
    "lint",
    "lioness",
    "lipstick",
    "liquid",
    "listless",
    "litter",
    "liverwurst",
    "lizard",
    "llama",
    "luau",
    "lubricant",
    "lucidity",
    "ludicrous",
    "luggage",
    "lukewarm",
    "lullaby",
    "lumberjack",
    "lunchbox",
    "luridness",
    "luscious",
    "luxurious",
    "lyrics",
    "macaroni",
    "maestro",
    "magazine",
    "mahogany",
    "maimed",
    "majority",
    "makeover",
    "malformed",
    "mammal",
    "mango",
    "mapmaker",
    "marbles",
    "massager",
    "matchstick",
    "maverick",
    "maximum",
    "mayonnaise",
    "moaning",
    "mobilize",
    "moccasin",
    "modify",
    "moisture",
    "molecule",
    "momentum",
    "monastery",
    "moonshine",
    "mortuary",
    "mosquito",
    "motorcycle",
    "mousetrap",
    "movie",
    "mower",
    "mozzarella",
    "muckiness",
    "mudflow",
    "mugshot",
    "mule",
    "mummy",
    "mundane",
    "muppet",
    "mural",
    "mustard",
    "mutation",
    "myriad",
    "myspace",
    "myth",
    "nail",
    "namesake",
    "nanosecond",
    "napkin",
    "narrator",
    "nastiness",
    "natives",
    "nautically",
    "navigate",
    "nearest",
    "nebula",
    "nectar",
    "nefarious",
    "negotiator",
    "neither",
    "nemesis",
    "neoliberal",
    "nephew",
    "nervously",
    "nest",
    "netting",
    "neuron",
    "nevermore",
    "nextdoor",
    "nicotine",
    "niece",
    "nimbleness",
    "nintendo",
    "nirvana",
    "nuclear",
    "nugget",
    "nuisance",
    "nullify",
    "numbing",
    "nuptials",
    "nursery",
    "nutcracker",
    "nylon",
    "oasis",
    "oat",
    "obediently",
    "obituary",
    "object",
    "obliterate",
    "obnoxious",
    "observer",
    "obtain",
    "obvious",
    "occupation",
    "oceanic",
    "octopus",
    "ocular",
    "office",
    "oftentimes",
    "oiliness",
    "ointment",
    "older",
    "olympics",
    "omissible",
    "omnivorous",
    "oncoming",
    "onion",
    "onlooker",
    "onstage",
    "onward",
    "onyx",
    "oomph",
    "opaquely",
    "opera",
    "opium",
    "opossum",
    "opponent",
    "optical",
    "opulently",
    "oscillator",
    "osmosis",
    "ostrich",
    "otherwise",
    "ought",
    "outhouse",
    "ovation",
    "oven",
    "owlish",
    "oxford",
    "oxidize",
    "oxygen",
    "oyster",
    "ozone",
    "pacemaker",
    "padlock",
    "pageant",
    "pajamas",
    "palm",
    "pamphlet",
    "pantyhose",
    "paprika",
    "parakeet",
    "passport",
    "patio",
    "pauper",
    "pavement",
    "payphone",
    "pebble",
    "peculiarly",
    "pedometer",
    "pegboard",
    "pelican",
    "penguin",
    "peony",
    "pepperoni",
    "peroxide",
    "pesticide",
    "petroleum",
    "pewter",
    "pharmacy",
    "pheasant",
    "phonebook",
    "phrasing",
    "physician",
    "plank",
    "pledge",
    "plotted",
    "plug",
    "plywood",
    "pneumonia",
    "podiatrist",
    "poetic",
    "pogo",
    "poison",
    "poking",
    "policeman",
    "poncho",
    "popcorn",
    "porcupine",
    "postcard",
    "poultry",
    "powerboat",
    "prairie",
    "pretzel",
    "princess",
    "propeller",
    "prune",
    "pry",
    "pseudo",
    "psychopath",
    "publisher",
    "pucker",
    "pueblo",
    "pulley",
    "pumpkin",
    "punchbowl",
    "puppy",
    "purse",
    "pushup",
    "putt",
    "puzzle",
    "pyramid",
    "python",
    "quarters",
    "quesadilla",
    "quilt",
    "quote",
    "racoon",
    "radish",
    "ragweed",
    "railroad",
    "rampantly",
    "rancidity",
    "rarity",
    "raspberry",
    "ravishing",
    "rearrange",
    "rebuilt",
    "receipt",
    "reentry",
    "refinery",
    "register",
    "rehydrate",
    "reimburse",
    "rejoicing",
    "rekindle",
    "relic",
    "remote",
    "renovator",
    "reopen",
    "reporter",
    "request",
    "rerun",
    "reservoir",
    "retriever",
    "reunion",
    "revolver",
    "rewrite",
    "rhapsody",
    "rhetoric",
    "rhino",
    "rhubarb",
    "rhyme",
    "ribbon",
    "riches",
    "ridden",
    "rigidness",
    "rimmed",
    "riptide",
    "riskily",
    "ritzy",
    "riverboat",
    "roamer",
    "robe",
    "rocket",
    "romancer",
    "ropelike",
    "rotisserie",
    "roundtable",
    "royal",
    "rubber",
    "rudderless",
    "rugby",
    "ruined",
    "rulebook",
    "rummage",
    "running",
    "rupture",
    "rustproof",
    "sabotage",
    "sacrifice",
    "saddlebag",
    "saffron",
    "sainthood",
    "saltshaker",
    "samurai",
    "sandworm",
    "sapphire",
    "sardine",
    "sassy",
    "satchel",
    "sauna",
    "savage",
    "saxophone",
    "scarf",
    "scenario",
    "schoolbook",
    "scientist",
    "scooter",
    "scrapbook",
    "sculpture",
    "scythe",
    "secretary",
    "sedative",
    "segregator",
    "seismology",
    "selected",
    "semicolon",
    "senator",
    "septum",
    "sequence",
    "serpent",
    "sesame",
    "settler",
    "severely",
    "shack",
    "shelf",
    "shirt",
    "shovel",
    "shrimp",
    "shuttle",
    "shyness",
    "siamese",
    "sibling",
    "siesta",
    "silicon",
    "simmering",
    "singles",
    "sisterhood",
    "sitcom",
    "sixfold",
    "sizable",
    "skateboard",
    "skeleton",
    "skies",
    "skulk",
    "skylight",
    "slapping",
    "sled",
    "slingshot",
    "sloth",
    "slumbering",
    "smartphone",
    "smelliness",
    "smitten",
    "smokestack",
    "smudge",
    "snapshot",
    "sneezing",
    "sniff",
    "snowsuit",
    "snugness",
    "speakers",
    "sphinx",
    "spider",
    "splashing",
    "sponge",
    "sprout",
    "spur",
    "spyglass",
    "squirrel",
    "statue",
    "steamboat",
    "stingray",
    "stopwatch",
    "strawberry",
    "student",
    "stylus",
    "suave",
    "subway",
    "suction",
    "suds",
    "suffocate",
    "sugar",
    "suitcase",
    "sulphur",
    "superstore",
    "surfer",
    "sushi",
    "swan",
    "sweatshirt",
    "swimwear",
    "sword",
    "sycamore",
    "syllable",
    "symphony",
    "synagogue",
    "syringes",
    "systemize",
    "tablespoon",
    "taco",
    "tadpole",
    "taekwondo",
    "tagalong",
    "takeout",
    "tallness",
    "tamale",
    "tanned",
    "tapestry",
    "tarantula",
    "tastebud",
    "tattoo",
    "tavern",
    "thaw",
    "theater",
    "thimble",
    "thorn",
    "throat",
    "thumb",
    "thwarting",
    "tiara",
    "tidbit",
    "tiebreaker",
    "tiger",
    "timid",
    "tinsel",
    "tiptoeing",
    "tirade",
    "tissue",
    "tractor",
    "tree",
    "tripod",
    "trousers",
    "trucks",
    "tryout",
    "tubeless",
    "tuesday",
    "tugboat",
    "tulip",
    "tumbleweed",
    "tupperware",
    "turtle",
    "tusk",
    "tutorial",
    "tuxedo",
    "tweezers",
    "twins",
    "tyrannical",
    "ultrasound",
    "umbrella",
    "umpire",
    "unarmored",
    "unbuttoned",
    "uncle",
    "underwear",
    "unevenness",
    "unflavored",
    "ungloved",
    "unhinge",
    "unicycle",
    "unjustly",
    "unknown",
    "unlocking",
    "unmarked",
    "unnoticed",
    "unopened",
    "unpaved",
    "unquenched",
    "unroll",
    "unscrewing",
    "untied",
    "unusual",
    "unveiled",
    "unwrinkled",
    "unyielding",
    "unzip",
    "upbeat",
    "upcountry",
    "update",
    "upfront",
    "upgrade",
    "upholstery",
    "upkeep",
    "upload",
    "uppercut",
    "upright",
    "upstairs",
    "uptown",
    "upwind",
    "uranium",
    "urban",
    "urchin",
    "urethane",
    "urgent",
    "urologist",
    "username",
    "usher",
    "utensil",
    "utility",
    "utmost",
    "utopia",
    "utterance",
    "vacuum",
    "vagrancy",
    "valuables",
    "vanquished",
    "vaporizer",
    "varied",
    "vaseline",
    "vegetable",
    "vehicle",
    "velcro",
    "vendor",
    "vertebrae",
    "vestibule",
    "veteran",
    "vexingly",
    "vicinity",
    "videogame",
    "viewfinder",
    "vigilante",
    "village",
    "vinegar",
    "violin",
    "viperfish",
    "virus",
    "visor",
    "vitamins",
    "vivacious",
    "vixen",
    "vocalist",
    "vogue",
    "voicemail",
    "volleyball",
    "voucher",
    "voyage",
    "vulnerable",
    "waffle",
    "wagon",
    "wakeup",
    "walrus",
    "wanderer",
    "wasp",
    "water",
    "waving",
    "wheat",
    "whisper",
    "wholesaler",
    "wick",
    "widow",
    "wielder",
    "wifeless",
    "wikipedia",
    "wildcat",
    "windmill",
    "wipeout",
    "wired",
    "wishbone",
    "wizardry",
    "wobbliness",
    "wolverine",
    "womb",
    "woolworker",
    "workbasket",
    "wound",
    "wrangle",
    "wreckage",
    "wristwatch",
    "wrongdoing",
    "xerox",
    "xylophone",
    "yacht",
    "yahoo",
    "yard",
    "yearbook",
    "yesterday",
    "yiddish",
    "yield",
    "yo-yo",
    "yodel",
    "yogurt",
    "yuppie",
    "zealot",
    "zebra",
    "zeppelin",
    "zestfully",
    "zigzagged",
    "zillion",
    "zipping",
    "zirconium",
    "zodiac",
    "zombie",
    "zookeeper",
    "zucchini",
];
