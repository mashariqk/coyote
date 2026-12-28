// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Post-quantum shared folders, reverse epoch hash-chain anchors, and grant-bound sync envelopes.
//!
//! Shared folders isolate each folder encryption key (`FEK`) inside a 64 KiB page-locked
//! [`LockedKey`], track key rotations (`1..=1024`) against a quantum-resistant reverse `SHA-384`
//! epoch chain ([`SharedEpochAnchor`]), and authenticate per-recipient [`FolderKeyGrant`]
//! invitations using a static-`X25519` + `ML-KEM-1024`-public-key-transcript-bound owner MAC
//! ([`folder_grant_transcript`]) paired with monotonic `grant_seq` ordering.
//!
//! To prevent multi-recipient key-confusion and grant-stripping attacks in blind-pool sync shards,
//! [`SharedFolderSyncBundle`] binds a 32-byte `BLAKE3` `fek_commitment` (`"coyote.v2.key-commit"`)
//! together with the `SHA-384` digest of all `recipient_grants` ([`grants_sha384`]) into the
//! `XChaCha20-Poly1305` Associated Data ([`shared_sync_aad`]). Forward-compatible `object_bytes`
//! sync block capabilities are carried and verified across [`SharedEpochAnchor`],
//! [`FolderMember`], [`FolderInviteEnvelope`], and [`SharedFolderSyncBundle`].

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{XChaChaEnvelope, bytes_to_array},
    envelope::pad_payload,
    memory::LockedKey,
    pqc::{HybridPublicKey, RecipientKeyBundle, SealedShareEnvelope, seal_share_payload},
};

/// Maximum number of active members permitted in a single shared folder.
pub const MAX_FOLDER_MEMBERS: usize = 32;
/// Length of a shared folder's reverse SHA-384 epoch anchor chain (`1..=1024`).
pub const MAX_FOLDER_EPOCHS: u64 = 1024;

/// Reverse hash-chain epoch anchor paired with the channel's uniform sync object byte size.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct SharedEpochAnchor {
    #[serde(with = "crate::files::sha384_base64")]
    pub token: [u8; 48],
    pub object_bytes: u32,
}

impl fmt::Debug for SharedEpochAnchor {
    /// Formats [`SharedEpochAnchor`] with `token` redacted as `"[REDACTED]"` so reverse hash-chain
    /// preimages never leak into debug output.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`SharedEpochAnchor`] being formatted.
    /// * `formatter` - Destination [`fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedEpochAnchor")
            .field("token", &"[REDACTED]")
            .field("object_bytes", &self.object_bytes)
            .finish()
    }
}

impl SharedEpochAnchor {
    /// Validates that `object_bytes` is a power-of-two blind-sync block size supported by this
    /// Coyote release.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`SharedEpochAnchor`] whose `object_bytes` hook is being checked.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` when `object_bytes` has a valid shape and is supported by this build, or
    /// [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`] otherwise.
    pub fn validate(&self) -> Result<(), VaultError> {
        if !crate::sync::is_valid_object_bytes_shape(self.object_bytes) {
            return Err(VaultError::AuthenticationFailed);
        }
        crate::sync::ensure_supported_object_bytes(self.object_bytes)
    }
}

/// Authenticated shared-folder roster entry advertising hybrid public keys and block-size support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct FolderMember {
    pub label: String,
    pub fingerprint: String,
    pub max_supported_object_bytes: u32,
    pub bundle: RecipientKeyBundle,
}

/// Encrypted shared-folder state stored inside `RecordKind::SharedFolder` records.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SharedFolderMeta {
    pub key_epoch: u64,
    pub grant_seq: u64,
    pub owner_fingerprint: String,
    pub fek_base64: String,
    pub epoch_anchor: SharedEpochAnchor,
    pub members: Vec<FolderMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_upgrade_object_bytes: Option<u32>,
}

impl fmt::Debug for SharedFolderMeta {
    /// Formats [`SharedFolderMeta`] with `fek_base64` redacted as `"[REDACTED]"` while preserving
    /// non-secret epoch and roster diagnostics.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`SharedFolderMeta`] being formatted.
    /// * `formatter` - Destination [`fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedFolderMeta")
            .field("key_epoch", &self.key_epoch)
            .field("grant_seq", &self.grant_seq)
            .field("owner_fingerprint", &self.owner_fingerprint)
            .field("fek_base64", &"[REDACTED]")
            .field("epoch_anchor", &self.epoch_anchor)
            .field("members", &self.members)
            .field(
                "required_upgrade_object_bytes",
                &self.required_upgrade_object_bytes,
            )
            .finish()
    }
}

/// Per-recipient folder key grant sealed inside hybrid post-quantum envelopes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FolderKeyGrant {
    #[zeroize(skip)]
    pub folder_id: Uuid,
    pub name: String,
    pub key_epoch: u64,
    pub grant_seq: u64,
    pub object_bytes: u32,
    pub owner_fingerprint: String,
    pub fek_base64: String,
    #[serde(with = "crate::files::sha384_base64")]
    pub epoch_token: [u8; 48],
    #[serde(with = "crate::files::sha384_base64")]
    pub owner_auth_tag: [u8; 48],
    pub members: Vec<FolderMember>,
}

impl fmt::Debug for FolderKeyGrant {
    /// Formats [`FolderKeyGrant`] with `fek_base64` redacted and secret epoch/MAC tokens omitted
    /// via `finish_non_exhaustive`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`FolderKeyGrant`] being formatted.
    /// * `formatter` - Destination [`fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FolderKeyGrant")
            .field("folder_id", &self.folder_id)
            .field("name", &self.name)
            .field("key_epoch", &self.key_epoch)
            .field("grant_seq", &self.grant_seq)
            .field("object_bytes", &self.object_bytes)
            .field("fek_base64", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Out-of-band shared-folder invitation carrying `object_bytes` and a hybrid-sealed grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderInviteEnvelope {
    pub version: u32,
    pub object_bytes: u32,
    pub sealed_grant: SealedShareEnvelope,
}

/// Shared-folder sync bundle transported inside sharded `0x05` / `0x06` blind pool objects,
/// carrying a 32-byte `BLAKE3` `fek_commitment` (`"coyote.v2.key-commit"`) and `XChaCha20-Poly1305`
/// encrypted items so distinct keys cannot decrypt a crafted bundle header to two valid plaintexts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedFolderSyncBundle {
    pub version: u32,
    pub object_bytes: u32,
    pub folder_id: Uuid,
    pub key_epoch: u64,
    #[serde(with = "crate::lookout::bytes32_base64")]
    pub fek_commitment: [u8; 32],
    #[serde(deserialize_with = "deserialize_bounded_grants")]
    pub recipient_grants: Vec<SealedShareEnvelope>,
    pub encrypted_items: XChaChaEnvelope,
}

/// Streaming serde sequence deserializer that caps `recipient_grants` at `MAX_FOLDER_MEMBERS + 1`
/// elements before allocating, defeating pre-authentication memory exhaustion from untrusted sync
/// bundles.
///
/// # Arguments
///
/// * `deserializer` - Active serde [`serde::Deserializer`] reading the grant array.
///
/// # Returns
///
/// Returns `Ok(Vec<SealedShareEnvelope>)` containing at most `MAX_FOLDER_MEMBERS + 1` grants, or a
/// serde deserialization error if the array exceeds the member ceiling or contains malformed items.
fn deserialize_bounded_grants<'de, D>(deserializer: D) -> Result<Vec<SealedShareEnvelope>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedGrantsVisitor;

    impl<'de> serde::de::Visitor<'de> for BoundedGrantsVisitor {
        type Value = Vec<SealedShareEnvelope>;

        /// Describes the bounded grant array expected by `BoundedGrantsVisitor` for serde error
        /// messages.
        ///
        /// # Arguments
        ///
        /// * `&self` - Visitor instance.
        /// * `formatter` - Destination [`fmt::Formatter`] receiving the expectation text.
        ///
        /// # Returns
        ///
        /// Returns [`fmt::Result`] indicating whether writing the description succeeded.
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded array of sealed folder grants")
        }

        /// Streams elements from `seq` with capped pre-allocation and aborts immediately if more
        /// than `MAX_FOLDER_MEMBERS + 1` grants appear.
        ///
        /// # Arguments
        ///
        /// * `self` - Visitor instance.
        /// * `seq` - Serde [`serde::de::SeqAccess`] cursor over serialized [`SealedShareEnvelope`]
        ///   entries.
        ///
        /// # Returns
        ///
        /// Returns the bounded `Vec<SealedShareEnvelope>`, or `A::Error` if the limit is exceeded.
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let max_grants = MAX_FOLDER_MEMBERS + 1;
            let mut grants = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(max_grants));
            while let Some(grant) = seq.next_element()? {
                if grants.len() >= max_grants {
                    return Err(serde::de::Error::custom(
                        "shared folder recipient grants exceed maximum",
                    ));
                }
                grants.push(grant);
            }
            Ok(grants)
        }
    }

    deserializer.deserialize_seq(BoundedGrantsVisitor)
}

/// Zeroizing summary returned when listing shared folders in an unlocked vault.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SharedFolderSummary {
    #[zeroize(skip)]
    pub folder_id: Uuid,
    pub name: String,
    #[zeroize(skip)]
    pub key_epoch: u64,
    #[zeroize(skip)]
    pub member_count: usize,
    #[zeroize(skip)]
    pub is_owner: bool,
}

/// Builds an unsigned [`FolderKeyGrant`] template from [`SharedFolderMeta`] with an all-zero
/// `owner_auth_tag` placeholder ready to be signed by [`sealed_owner_folder_grant`].
///
/// # Arguments
///
/// * `folder_id` - Unique UUID of the shared folder.
/// * `name` - Human-readable folder title.
/// * `meta` - Active [`SharedFolderMeta`] supplying epoch, `object_bytes`, `FEK`, and roster state.
///
/// # Returns
///
/// Returns an unsigned [`FolderKeyGrant`] populated from `meta`.
pub fn folder_grant(folder_id: Uuid, name: &str, meta: &SharedFolderMeta) -> FolderKeyGrant {
    FolderKeyGrant {
        folder_id,
        name: name.to_owned(),
        key_epoch: meta.key_epoch,
        grant_seq: meta.grant_seq,
        object_bytes: meta.epoch_anchor.object_bytes,
        owner_fingerprint: meta.owner_fingerprint.clone(),
        fek_base64: meta.fek_base64.clone(),
        epoch_token: meta.epoch_anchor.token,
        owner_auth_tag: [0u8; 48],
        members: meta.members.clone(),
    }
}

/// Serializes `grant` to JSON inside a zeroizing buffer, pads it to a 512-byte ISO/IEC 7816-4
/// block boundary, and encapsulates it to `recipient` via hybrid `X25519` + `ML-KEM-1024`.
///
/// # Arguments
///
/// * `recipient` - Validated [`HybridPublicKey`] of the target folder member.
/// * `grant` - Populated [`FolderKeyGrant`] to serialize, pad, and encrypt.
/// * `context_aad` - Domain-separated context bytes bound into the hybrid `AES-256-GCM` AAD.
///
/// # Returns
///
/// Returns the [`SealedShareEnvelope`] addressed to `recipient`, or a [`VaultError`] if JSON
/// serialization, block padding, CSPRNG generation, or hybrid KEM encapsulation fails.
pub fn sealed_folder_grant(
    recipient: &HybridPublicKey,
    grant: &FolderKeyGrant,
    context_aad: &[u8],
) -> Result<SealedShareEnvelope, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(grant).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized)?;
    seal_share_payload(recipient, &padded, context_aad)
}

/// Alias for [`folder_grant`] used when constructing a [`FolderKeyGrant`] template from
/// [`SharedFolderMeta`].
///
/// # Arguments
///
/// * `folder_id` - Unique UUID of the shared folder.
/// * `name` - Human-readable folder title.
/// * `meta` - Active [`SharedFolderMeta`] supplying epoch, `object_bytes`, `FEK`, and roster state.
///
/// # Returns
///
/// Returns an unsigned [`FolderKeyGrant`] populated from `meta`.
pub fn grant_from_meta(folder_id: Uuid, name: &str, meta: &SharedFolderMeta) -> FolderKeyGrant {
    folder_grant(folder_id, name, meta)
}

/// Decodes a shared folder's Base64 `FEK` from [`SharedFolderMeta::fek_base64`] directly into a
/// 64 KiB page-pinned [`LockedKey`].
///
/// # Arguments
///
/// * `meta` - [`SharedFolderMeta`] containing the Base64-encoded 256-bit folder encryption key.
///
/// # Returns
///
/// Returns the page-locked [`LockedKey`], or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::MemoryLock`] if `fek_base64` is malformed or page pinning fails.
pub fn locked_fek(meta: &SharedFolderMeta) -> Result<LockedKey, VaultError> {
    locked_fek_base64(&meta.fek_base64)
}

/// Decodes a size-bounded Base64 string representing a 32-byte `FEK` into a zeroized staging array
/// and pins it inside a 64 KiB [`LockedKey`].
///
/// # Arguments
///
/// * `encoded` - Base64 string expected to decode to exactly `32` bytes.
///
/// # Returns
///
/// Returns the 32-byte page-pinned [`LockedKey`], or [`VaultError::AuthenticationFailed`] if
/// Base64 decoding or length validation fails, or [`VaultError::MemoryLock`] on `region::lock`
/// failure.
pub fn locked_fek_base64(encoded: &str) -> Result<LockedKey, VaultError> {
    let decoded = crate::pqc::decode_base64_bounded(encoded, 32)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let mut bytes = Zeroizing::new(bytes_to_array::<32>(&decoded)?);
    LockedKey::from_mut_array(&mut bytes)
}

/// Deterministically merges concurrent member lists from the same key epoch keyed by hybrid public
/// key `fingerprint` (`primary_members` winning ties over `secondary_members`), placing the folder
/// owner first and enforcing [`MAX_FOLDER_MEMBERS`].
///
/// # Arguments
///
/// * `owner_fingerprint` - Short hex fingerprint of the folder owner's [`HybridPublicKey`].
/// * `primary_members` - Local or higher-precedence member roster slice.
/// * `secondary_members` - Incoming or lower-precedence member roster slice.
///
/// # Returns
///
/// Returns the deduplicated, owner-first `Vec<FolderMember>`, or [`VaultError::Crypto`] if the
/// merged roster exceeds [`MAX_FOLDER_MEMBERS`].
pub fn merge_same_epoch_members(
    owner_fingerprint: &str,
    primary_members: &[FolderMember],
    secondary_members: &[FolderMember],
) -> Result<Vec<FolderMember>, VaultError> {
    let mut by_fingerprint = std::collections::BTreeMap::<String, FolderMember>::new();
    for member in secondary_members.iter().chain(primary_members) {
        by_fingerprint.insert(member.fingerprint.clone(), member.clone());
    }
    if by_fingerprint.len() > MAX_FOLDER_MEMBERS {
        return Err(VaultError::Crypto("folder member limit reached"));
    }
    let mut combined = Vec::with_capacity(by_fingerprint.len());
    if let Some(owner) = by_fingerprint.remove(owner_fingerprint) {
        combined.push(owner);
    }
    combined.extend(by_fingerprint.into_values());
    Ok(combined)
}

/// Computes a 48-byte `SHA-384` digest over `u64` little-endian length-prefixed JSON encodings of
/// every [`SealedShareEnvelope`] in `grants` so item ciphertexts in [`SharedFolderSyncBundle`]
/// remain cryptographically bound to the exact recipient grant list.
///
/// # Arguments
///
/// * `grants` - Ordered slice of recipient [`SealedShareEnvelope`] entries from a sync bundle.
///
/// # Returns
///
/// Returns the 48-byte `SHA-384` digest `[u8; 48]`, or [`VaultError::Serialization`] if JSON
/// encoding fails.
pub fn grants_sha384(grants: &[SealedShareEnvelope]) -> Result<[u8; 48], VaultError> {
    let mut hasher = Sha384::new();
    for grant in grants {
        let encoded =
            Zeroizing::new(serde_json::to_vec(grant).map_err(|_| VaultError::Serialization)?);
        hasher.update((encoded.len() as u64).to_le_bytes());
        hasher.update(encoded.as_slice());
    }
    let mut output = [0u8; 48];
    output.copy_from_slice(&hasher.finalize());
    Ok(output)
}

/// Constructs the domain-separated Associated Data (`coyote:v1:cnsa2:shared-folder-sync-aad:`) for
/// [`SharedFolderSyncBundle::encrypted_items`], binding `version`, `object_bytes`, `folder_id`,
/// `key_epoch`, the 32-byte `BLAKE3` `fek_commitment`, and the 48-byte `grant_hash`.
///
/// # Arguments
///
/// * `version` - Sync bundle wire format version.
/// * `object_bytes` - Uniform blind-pool object byte size (`524_288` in v1).
/// * `folder_id` - Shared folder UUID.
/// * `key_epoch` - Monotonic folder key epoch (`1..=1024`).
/// * `fek_commitment` - 32-byte `BLAKE3` `"coyote.v2.key-commit"` commitment to the folder's `FEK`.
/// * `grant_hash` - 48-byte [`grants_sha384`] digest over `recipient_grants`.
///
/// # Returns
///
/// Returns a `Vec<u8>` containing the canonical Associated Data slice.
pub fn shared_sync_aad(
    version: u32,
    object_bytes: u32,
    folder_id: &Uuid,
    key_epoch: u64,
    fek_commitment: &[u8; 32],
    grant_hash: &[u8; 48],
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:shared-folder-sync-aad:");
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(&object_bytes.to_le_bytes());
    aad.extend_from_slice(folder_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_le_bytes());
    aad.extend_from_slice(fek_commitment);
    aad.extend_from_slice(grant_hash);
    aad
}

/// Builds the domain-separated context AAD (`coyote:v1:cnsa2:folder-invite-v1:` +
/// `object_bytes_le`) for out-of-band [`FolderInviteEnvelope`] payloads so outer `object_bytes`
/// metadata cannot be tampered with prior to decapsulation.
///
/// # Arguments
///
/// * `object_bytes` - Uniform blind-pool object byte size advertised by the invitation.
///
/// # Returns
///
/// Returns the 38-byte context Associated Data `Vec<u8>`.
pub fn folder_invite_aad(object_bytes: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(38);
    aad.extend_from_slice(b"coyote:v1:cnsa2:folder-invite-v1:");
    aad.extend_from_slice(&object_bytes.to_le_bytes());
    aad
}

/// Appends a 64-bit little-endian byte-length prefix followed by `bytes` to a canonical grant
/// transcript buffer, preventing field-boundary ambiguity across variable-length fields.
///
/// # Arguments
///
/// * `output` - Mutable transcript byte vector being assembled.
/// * `bytes` - Field bytes to length-prefix and append.
///
/// # Returns
///
/// Returns `()` after extending `output`.
fn push_transcript_field(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    output.extend_from_slice(bytes);
}

/// Serializes an unambiguous `u64`-length-prefixed binary transcript over `FORMAT_VERSION`,
/// `object_bytes`, `folder_id`, `name`, `key_epoch`, `grant_seq`, `owner_fingerprint`,
/// `fek_base64`, `epoch_token`, and serialized `members` for owner grant-MAC computation and
/// verification.
///
/// # Arguments
///
/// * `grant` - [`FolderKeyGrant`] whose identity, key, sequence, epoch token, and roster fields are bound.
///
/// # Returns
///
/// Returns a `Zeroizing<Vec<u8>>` transcript buffer, or [`VaultError::Serialization`] if member
/// roster serialization fails.
pub fn folder_grant_transcript(grant: &FolderKeyGrant) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let members =
        Zeroizing::new(serde_json::to_vec(&grant.members).map_err(|_| VaultError::Serialization)?);
    let mut transcript = Zeroizing::new(Vec::new());
    push_transcript_field(
        &mut transcript,
        &crate::storage::FORMAT_VERSION.to_le_bytes(),
    );
    push_transcript_field(&mut transcript, &grant.object_bytes.to_le_bytes());
    push_transcript_field(&mut transcript, grant.folder_id.as_bytes());
    push_transcript_field(&mut transcript, grant.name.as_bytes());
    push_transcript_field(&mut transcript, &grant.key_epoch.to_le_bytes());
    push_transcript_field(&mut transcript, &grant.grant_seq.to_le_bytes());
    push_transcript_field(&mut transcript, grant.owner_fingerprint.as_bytes());
    push_transcript_field(&mut transcript, grant.fek_base64.as_bytes());
    push_transcript_field(&mut transcript, &grant.epoch_token);
    push_transcript_field(&mut transcript, &members);
    Ok(transcript)
}

/// Derives the quantum-resistant `SHA-384` reverse hash-chain `epoch_token` for `grant.key_epoch`
/// (`1..=1024`) from `owner_seed`, computes the 48-byte static-`X25519` +
/// `ML-KEM-1024`-public-key-transcript-bound `owner_auth_tag` for `recipient`, and hybrid-seals the
/// signed [`FolderKeyGrant`] under `context_aad`.
///
/// # Arguments
///
/// * `owner_seed` - Folder owner's 96-byte page-locked [`crate::memory::LockedHybridSeed`].
/// * `owner_pk` - Folder owner's [`HybridPublicKey`] corresponding to `owner_seed`.
/// * `recipient` - Target member's [`HybridPublicKey`].
/// * `grant` - Unsigned [`FolderKeyGrant`] template whose `epoch_token` and `owner_auth_tag` will
///   be populated on a cloned copy.
/// * `context_aad` - Outer context AAD (`folder_invite_aad` or sync grant context).
///
/// # Returns
///
/// Returns the [`SealedShareEnvelope`] containing the owner-signed grant, or a [`VaultError`] if
/// `object_bytes` or `key_epoch` is invalid, `owner_seed` does not match `owner_pk`, or sealing
/// fails.
pub fn sealed_owner_folder_grant(
    owner_seed: &crate::memory::LockedHybridSeed,
    owner_pk: &HybridPublicKey,
    recipient: &HybridPublicKey,
    grant: &FolderKeyGrant,
    context_aad: &[u8],
) -> Result<SealedShareEnvelope, VaultError> {
    if !crate::sync::is_valid_object_bytes_shape(grant.object_bytes) {
        return Err(VaultError::Serialization);
    }
    if grant.grant_seq == 0 {
        return Err(VaultError::Crypto("folder grant sequence must be nonzero"));
    }
    let mut grant = grant.clone();
    let root = crate::pqc::folder_epoch_root(owner_seed, &grant.folder_id)?;
    if !(1..=MAX_FOLDER_EPOCHS).contains(&grant.key_epoch) {
        return Err(VaultError::Crypto("folder epoch exceeds supported range"));
    }
    grant.epoch_token = crate::pqc::advance_epoch_token(&root, MAX_FOLDER_EPOCHS - grant.key_epoch);
    let transcript = folder_grant_transcript(&grant)?;
    grant.owner_auth_tag =
        crate::pqc::compute_owner_grant_tag(owner_seed, owner_pk, recipient, &transcript)?;
    sealed_folder_grant(recipient, &grant, context_aad)
}

/// Validates a decrypted [`FolderKeyGrant`] against expected `folder_id` and `key_epoch`, checks
/// folder name BiDi/control hygiene, verifies every member's unique fingerprint, hybrid public key
/// validity, and `max_supported_object_bytes >= grant.object_bytes` capability, and authenticates
/// `grant.owner_auth_tag` in constant time against the owner's public key in the roster.
///
/// # Arguments
///
/// * `grant` - Decrypted [`FolderKeyGrant`] under inspection.
/// * `folder_id` - Expected shared folder UUID from the outer envelope or bundle.
/// * `key_epoch` - Expected key epoch (`1..=1024`) from the outer envelope or bundle.
/// * `recipient_seed` - Local recipient's 96-byte page-locked [`crate::memory::LockedHybridSeed`].
/// * `recipient_pk` - Local recipient's [`HybridPublicKey`].
///
/// # Returns
///
/// Returns `Ok(())` when every structural, roster, public-key, capability, and owner-MAC check
/// succeeds, or [`VaultError::AuthenticationFailed`] / [`VaultError::MemoryLock`] otherwise.
pub fn validate_folder_grant(
    grant: &FolderKeyGrant,
    folder_id: &Uuid,
    key_epoch: u64,
    recipient_seed: &crate::memory::LockedHybridSeed,
    recipient_pk: &HybridPublicKey,
) -> Result<(), VaultError> {
    if grant.folder_id != *folder_id
        || grant.key_epoch != key_epoch
        || grant.grant_seq == 0
        || !crate::sync::is_valid_object_bytes_shape(grant.object_bytes)
        || !(1..=MAX_FOLDER_EPOCHS).contains(&grant.key_epoch)
        || grant.name.is_empty()
        || grant.name.chars().count() > 256
        || grant
            .name
            .chars()
            .any(|character| character.is_control() || crate::envelope::is_bidi_control(character))
        || grant.members.is_empty()
        || grant.members.len() > MAX_FOLDER_MEMBERS
    {
        return Err(VaultError::AuthenticationFailed);
    }
    locked_fek_base64(&grant.fek_base64)?;
    let mut fingerprints = std::collections::BTreeSet::new();
    let mut owner_pk = None;
    for member in &grant.members {
        crate::storage::validate_slot_label(&member.label)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if member.max_supported_object_bytes != member.bundle.max_supported_object_bytes
            || member.max_supported_object_bytes < grant.object_bytes
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let public_key = member
            .bundle
            .to_public_key()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if member.fingerprint != public_key.short_fingerprint()
            || !fingerprints.insert(member.fingerprint.clone())
        {
            return Err(VaultError::AuthenticationFailed);
        }
        if member.fingerprint == grant.owner_fingerprint {
            owner_pk = Some(public_key);
        }
    }
    let owner_pk = owner_pk.ok_or(VaultError::AuthenticationFailed)?;
    let transcript = folder_grant_transcript(grant)?;
    crate::pqc::verify_owner_grant_tag(
        recipient_seed,
        recipient_pk,
        &owner_pk,
        &transcript,
        &grant.owner_auth_tag,
    )
}
