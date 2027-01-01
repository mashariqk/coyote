// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust (`#![forbid(unsafe_code)]`) FIDO Alliance Credential Exchange Format (`CXF` v1.0)
//! JSON + PKCS#8 DER passkey codec and encrypted `.coyote-cxf` (`CYCXF1`) archive envelope.
//!
//! Security & interoperability invariants:
//! - Encodes and parses RFC 5958 / RFC 8410 Ed25519 (`OID 1.3.101.112`) and RFC 5958 / RFC 5915
//!   NIST P-256 (`id-ecPublicKey 1.2.840.10045.2.1` + `prime256v1 1.2.840.10045.3.1.7`) PKCS#8
//!   private keys using strict minimal-length ASN.1 DER without any external ASN.1 crate.
//! - Cryptographically verifies every imported private key scalar/seed and, whenever an optional
//!   PKCS#8 or `ECPrivateKey` public-key bitstring is present, requires exact byte equality with
//!   the derived public key before rebuilding canonical RFC 8949 CBOR `COSE_Key` bytes.
//! - Seals `.coyote-cxf` envelopes with `Argon2id` (`64 MiB, t = 3, p = 4` default), `HKDF-SHA384`
//!   subkey derivation, 32-byte `BLAKE3` `"coyote.v2.key-commit"` key commitment, `4,096`-byte
//!   `ISO/IEC 7816-4` block padding, and `XChaCha20-Poly1305`
//!   (`AAD = "coyote.v2.cxf-aad\0" || header_prefix || commitment`).
//! - Zeroizes every intermediate plaintext, JSON payload, DER key buffer, and derived key on drop.
//! - Uses `coyote:v1:cnsa2:cxf-xchacha20` (`HKDF-SHA384`), `coyote.v2.key-commit` (`BLAKE3`),
//!   and `coyote.v2.cxf-aad\0` (`XChaCha20-Poly1305` AAD).

#![forbid(unsafe_code)]

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use hkdf::Hkdf;
use p256::ecdsa::SigningKey as P256SigningKey;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{
        KdfParams, MAX_M_COST_KIB, MAX_P_COST, MAX_T_COST, MIN_TEST_M_COST_KIB, POLY1305_TAG_BYTES,
        XCHACHA_NONCE_BYTES, XChaChaEnvelope, derive_key_commitment, verify_key_commitment,
        xchacha_open_in_place, xchacha_seal_in_place,
    },
    envelope::{
        ItemType, MAX_ITEM_NOTES_CHARS, MAX_ITEM_PASSWORD_BYTES, MAX_ITEM_TITLE_CHARS,
        MAX_ITEM_URL_CHARS, MAX_ITEM_USERNAME_CHARS, MAX_TAGS_PER_ITEM, RecordKind, VaultRecord,
    },
    memory::LockedKey,
    passkey::{
        MAX_PASSKEY_CREDENTIAL_ID_BYTES, MAX_PASSKEY_LABEL_CHARS, MAX_PASSKEY_USER_HANDLE_BYTES,
        MIN_PASSKEY_CREDENTIAL_ID_BYTES, MIN_PASSKEY_USER_HANDLE_BYTES, PasskeyAlgorithm,
        PasskeyCredential, decode_b64url_bounded, derive_cose_public_key,
        normalize_and_validate_rp_id,
    },
    totp::{
        MAX_TOTP_DIGITS, MAX_TOTP_PERIOD, MIN_TOTP_DIGITS, MIN_TOTP_PERIOD, TotpAlgorithm,
        TotpConfig,
    },
};

/// 7-byte magic prefix identifying an encrypted `.coyote-cxf` binary container (`CYCXF1` + v1).
pub const ENCRYPTED_CXF_MAGIC: &[u8; 7] = b"CYCXF1\x01";
/// Fixed binary header byte length for `.coyote-cxf` containers:
/// `magic(7) + salt(16) + m_cost(4) + t_cost(4) + p_cost(4) + timestamp(8) + nonce(24) + commit(32) = 99`.
pub const ENCRYPTED_CXF_HEADER_BYTES: usize = 7 + 16 + 4 + 4 + 4 + 8 + XCHACHA_NONCE_BYTES + 32;
/// Padding block granularity (`4,096` bytes) applied to serialized CXF JSON before AEAD sealing.
pub const CXF_PAD_BLOCK_SIZE: usize = 4_096;
/// Maximum accepted CXF JSON payload byte length (`64 MiB`).
pub const MAX_CXF_JSON_BYTES: usize = 64 * 1024 * 1024;
/// Maximum accepted encrypted `.coyote-cxf` file byte length (`64 MiB + 16 KiB`).
pub const MAX_ENCRYPTED_CXF_BYTES: usize = MAX_CXF_JSON_BYTES + 16 * 1024;
/// Maximum number of accounts permitted in one CXF document (`16`).
pub const MAX_CXF_ACCOUNTS: usize = 16;
/// Maximum number of items permitted across one CXF document (`100,000`).
pub const MAX_CXF_ITEMS: usize = 100_000;
/// Maximum number of credential entries permitted inside a single CXF item (`256`).
pub const MAX_CREDENTIALS_PER_CXF_ITEM: usize = 256;
/// Maximum number of passkey credentials permitted inside a single CXF item (`64`).
pub const MAX_PASSKEYS_PER_CXF_ITEM: usize = 64;
/// Maximum cumulative expanded record payload bytes permitted across one CXF import (`64 MiB`).
pub const MAX_CXF_EXPANDED_RECORD_BYTES: usize = MAX_CXF_JSON_BYTES;
/// Maximum PKCS#8 DER byte length accepted for a passkey private key (`256` bytes).
pub const MAX_PKCS8_KEY_DER_BYTES: usize = 256;
/// Production Argon2id memory cost (`64 MiB`) for `.coyote-cxf` exports.
pub const CXF_PROD_M_COST_KIB: u32 = 65_536;
/// Production Argon2id iterations (`t = 3`) for `.coyote-cxf` exports.
pub const CXF_PROD_T_COST: u32 = 3;
/// Production Argon2id parallelism (`p = 4`) for `.coyote-cxf` exports.
pub const CXF_PROD_P_COST: u32 = 4;
/// Minimum Unicode scalar length (`12`) required for an encrypted `.coyote-cxf` export passphrase.
pub const MIN_CXF_PASSPHRASE_CHARS: usize = 12;
/// Maximum UTF-8 byte length (`1,024`) accepted for a `.coyote-cxf` passphrase.
pub const MAX_CXF_PASSPHRASE_BYTES: usize = 1_024;

const CXF_SUBKEY_INFO: &[u8] = b"coyote:v1:cnsa2:cxf-xchacha20";
const CXF_AAD_PREFIX: &[u8] = b"coyote.v2.cxf-aad\0";

/// DER OID bytes for `id-Ed25519` (`1.3.101.112`).
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
/// DER OID bytes for `id-ecPublicKey` (`1.2.840.10045.2.1`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// DER OID bytes for `prime256v1` / `secp256r1` (`1.2.840.10045.3.1.7`).
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// Parsed FIDO CXF import bundle carrying validated `VaultRecord` items and non-secret counters.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct ParsedCxfBundle {
    /// Validated passkey-bearing [`VaultRecord`] entries ready for vault insertion.
    pub records: Vec<VaultRecord>,
    /// Number of non-passkey or unsupported third-party CXF items skipped gracefully.
    #[zeroize(skip)]
    pub skipped_non_passkey_items: usize,
}

/// FIDO CXF v1.0 semantic version object (`{ "major": 1, "minor": 0 }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CxfVersion {
    major: u16,
    minor: u16,
}

/// Outbound FIDO CXF v1.0 JSON document envelope.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct OutboundCxfDocument {
    #[zeroize(skip)]
    version: CxfVersion,
    #[zeroize(skip)]
    exporter_rp_id: &'static str,
    #[zeroize(skip)]
    exporter_display_name: &'static str,
    #[zeroize(skip)]
    timestamp: i64,
    accounts: Vec<OutboundCxfAccount>,
}

/// Single account container inside an outbound FIDO CXF v1.0 document.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct OutboundCxfAccount {
    id: String,
    user_name: String,
    email: String,
    full_name: String,
    items: Vec<OutboundCxfItem>,
}

/// Single item container inside an outbound FIDO CXF v1.0 document.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct OutboundCxfItem {
    id: String,
    #[zeroize(skip)]
    creation_at: i64,
    #[zeroize(skip)]
    modified_at: i64,
    title: String,
    subtitle: String,
    #[zeroize(skip)]
    favorite: bool,
    scope: OutboundCxfScope,
    credentials: Vec<OutboundCxfCredential>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
}

/// Origin scope array attached to an outbound FIDO CXF item.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct OutboundCxfScope {
    urls: Vec<String>,
}

/// Credential union emitted inside an outbound FIDO CXF v1.0 item.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum OutboundCxfCredential {
    #[serde(rename_all = "camelCase")]
    Passkey {
        credential_id: String,
        rp_id: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        rp_name: String,
        user_name: String,
        user_display_name: String,
        user_handle: String,
        key: String,
    },
    #[serde(rename_all = "camelCase")]
    BasicAuth { username: String, password: String },
    #[serde(rename_all = "camelCase")]
    Totp {
        secret: String,
        #[zeroize(skip)]
        period: u64,
        #[zeroize(skip)]
        digits: u32,
        algorithm: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    Note { content: String },
}

/// Recursively zeroizes every string value and map key inside a `serde_json::Value` tree.
///
/// # Arguments
/// * `value` - Mutable JSON node to scrub in place.
///
/// # Returns
/// `()` after wiping all string allocations and resetting scalars to `Null`.
fn scrub_inbound_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_inbound_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (mut k, mut v) in std::mem::take(map) {
                k.zeroize();
                scrub_inbound_json_value(&mut v);
            }
        }
        _ => *value = serde_json::Value::Null,
    }
}

/// Inbound FIDO CXF v1.0 document structure for resilient cross-manager parsing.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboundCxfDocument {
    version: CxfVersion,
    #[serde(default)]
    timestamp: Option<i64>,
    accounts: Vec<InboundCxfAccount>,
}

/// Inbound FIDO CXF account block.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboundCxfAccount {
    #[serde(default)]
    items: Vec<InboundCxfItem>,
}

/// Inbound FIDO CXF item block.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboundCxfItem {
    #[serde(default)]
    creation_at: Option<i64>,
    #[serde(default)]
    modified_at: Option<i64>,
    #[serde(default)]
    title: String,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    scope: Option<InboundCxfScope>,
    #[serde(default)]
    credentials: Vec<serde_json::Value>,
    #[serde(default)]
    tags: Vec<String>,
}

impl Drop for InboundCxfItem {
    /// Zeroizes inbound titles, URLs, tags, and every parsed JSON credential node on drop.
    ///
    /// # Arguments
    /// * `&mut self` - Inbound CXF item leaving scope.
    ///
    /// # Returns
    /// `()` after scrubbing all secret and metadata strings.
    fn drop(&mut self) {
        self.title.zeroize();
        if let Some(ref mut scope) = self.scope {
            for url in &mut scope.urls {
                url.zeroize();
            }
        }
        for cred in &mut self.credentials {
            scrub_inbound_json_value(cred);
        }
        for tag in &mut self.tags {
            tag.zeroize();
        }
    }
}

/// Inbound FIDO CXF item URL scope.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboundCxfScope {
    #[serde(default)]
    urls: Vec<String>,
}

/// Returns `true` when `bytes` begins with the 7-byte encrypted `.coyote-cxf` magic (`CYCXF1\x01`).
///
/// # Arguments
/// * `bytes` - Raw file prefix or complete payload bytes.
///
/// # Returns
/// `true` if `bytes` starts with [`ENCRYPTED_CXF_MAGIC`]; `false` otherwise.
pub fn is_encrypted_cxf_payload(bytes: &[u8]) -> bool {
    bytes.starts_with(ENCRYPTED_CXF_MAGIC)
}

/// Encodes a Coyote passkey private seed as strict RFC 5958 PKCS#8 v1 ASN.1 DER bytes (RFC 8410
/// for Ed25519; RFC 5915 `ECPrivateKey` including `[1]` uncompressed public point for NIST P-256).
///
/// # Arguments
/// * `algorithm` - [`PasskeyAlgorithm`] (`Es256` or `EdDsa`).
/// * `seed` - 32-byte private scalar or Ed25519 seed.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing canonical PKCS#8 DER bytes, or [`VaultError::Crypto`].
pub fn encode_passkey_pkcs8_der(
    algorithm: PasskeyAlgorithm,
    seed: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    match algorithm {
        PasskeyAlgorithm::EdDsa => {
            let _ = Ed25519SigningKey::from_bytes(seed);
            let mut inner_oct = Zeroizing::new(Vec::with_capacity(34));
            der_push_tlv(&mut inner_oct, 0x04, seed)?;
            let mut alg_body = Vec::with_capacity(8);
            der_push_tlv(&mut alg_body, 0x06, OID_ED25519)?;
            let mut alg_seq = Vec::with_capacity(10);
            der_push_tlv(&mut alg_seq, 0x30, &alg_body)?;
            let mut pk_body = Zeroizing::new(Vec::with_capacity(50));
            der_push_tlv(&mut pk_body, 0x02, &[0x00])?;
            pk_body.extend_from_slice(&alg_seq);
            der_push_tlv(&mut pk_body, 0x04, &inner_oct)?;
            let mut out = Zeroizing::new(Vec::with_capacity(56));
            der_push_tlv(&mut out, 0x30, &pk_body)?;
            Ok(out)
        }
        PasskeyAlgorithm::Es256 => {
            let signing_key = P256SigningKey::from_slice(seed)
                .map_err(|_| VaultError::Crypto("invalid P-256 passkey private scalar"))?;
            let sec1 = signing_key.verifying_key().to_sec1_point(false);
            let pub_bytes = sec1.as_bytes();
            if pub_bytes.len() != 65 || pub_bytes.first() != Some(&0x04) {
                return Err(VaultError::Crypto("invalid uncompressed P-256 public key"));
            }

            let mut bitstring_val = Vec::with_capacity(66);
            bitstring_val.push(0x00); // unused bits = 0
            bitstring_val.extend_from_slice(pub_bytes);
            let mut pub_bitstring = Vec::with_capacity(70);
            der_push_tlv(&mut pub_bitstring, 0x03, &bitstring_val)?;
            let mut ctx1_pub = Vec::with_capacity(74);
            der_push_tlv(&mut ctx1_pub, 0xA1, &pub_bitstring)?;

            let mut ec_priv_body = Zeroizing::new(Vec::with_capacity(120));
            der_push_tlv(&mut ec_priv_body, 0x02, &[0x01])?; // ECPrivateKey version = 1
            der_push_tlv(&mut ec_priv_body, 0x04, seed)?;
            ec_priv_body.extend_from_slice(&ctx1_pub);
            let mut ec_priv_seq = Zeroizing::new(Vec::with_capacity(126));
            der_push_tlv(&mut ec_priv_seq, 0x30, &ec_priv_body)?;

            let mut alg_body = Vec::with_capacity(24);
            der_push_tlv(&mut alg_body, 0x06, OID_EC_PUBLIC_KEY)?;
            der_push_tlv(&mut alg_body, 0x06, OID_PRIME256V1)?;
            let mut alg_seq = Vec::with_capacity(28);
            der_push_tlv(&mut alg_seq, 0x30, &alg_body)?;

            let mut pk_body = Zeroizing::new(Vec::with_capacity(160));
            der_push_tlv(&mut pk_body, 0x02, &[0x00])?; // PKCS#8 version = 0
            pk_body.extend_from_slice(&alg_seq);
            der_push_tlv(&mut pk_body, 0x04, &ec_priv_seq)?;

            let mut out = Zeroizing::new(Vec::with_capacity(168));
            der_push_tlv(&mut out, 0x30, &pk_body)?;
            Ok(out)
        }
    }
}

/// Parses and cryptographically verifies an RFC 5958 PKCS#8 v1/v2 DER passkey private key for
/// NIST P-256 (`ES256`) or Ed25519 (`EdDSA`), rejecting trailing bytes, non-minimal DER lengths,
/// invalid scalars, and mismatched optional public keys.
///
/// # Arguments
/// * `der` - Raw PKCS#8 DER byte slice (`<= MAX_PKCS8_KEY_DER_BYTES`).
///
/// # Returns
/// `Ok((PasskeyAlgorithm, Zeroizing<[u8; 32]>))` containing the verified algorithm and 32-byte seed,
/// or [`VaultError::Crypto`] / [`VaultError::Serialization`].
pub fn parse_passkey_pkcs8_der(
    der: &[u8],
) -> Result<(PasskeyAlgorithm, Zeroizing<[u8; 32]>), VaultError> {
    if der.is_empty() || der.len() > MAX_PKCS8_KEY_DER_BYTES {
        return Err(VaultError::Serialization);
    }
    let (top_tag, top_val, top_rem) = der_read_tlv(der)?;
    if top_tag != 0x30 || !top_rem.is_empty() {
        return Err(VaultError::Serialization);
    }
    let (ver_tag, ver_val, rest) = der_read_tlv(top_val)?;
    if ver_tag != 0x02 || (ver_val != [0x00] && ver_val != [0x01]) {
        return Err(VaultError::Serialization);
    }
    let (alg_tag, alg_val, rest) = der_read_tlv(rest)?;
    if alg_tag != 0x30 {
        return Err(VaultError::Serialization);
    }
    let (oid1_tag, oid1_val, alg_rest) = der_read_tlv(alg_val)?;
    if oid1_tag != 0x06 {
        return Err(VaultError::Serialization);
    }
    let (pk_tag, pk_val, mut trailing) = der_read_tlv(rest)?;
    if pk_tag != 0x04 {
        return Err(VaultError::Serialization);
    }

    // Parse optional PKCS#8 `[0]` attributes and `[1]` publicKey strictly ascending and at most once.
    let mut seen_attrs = false;
    let mut outer_pub_bitstring: Option<&[u8]> = None;
    while !trailing.is_empty() {
        let (opt_tag, opt_val, next_rem) = der_read_tlv(trailing)?;
        match opt_tag {
            0xA0 if !seen_attrs && outer_pub_bitstring.is_none() => {
                // Validate that `[0]` attributes contain well-formed DER TLV elements.
                let mut attr_rem = opt_val;
                while !attr_rem.is_empty() {
                    let (_, _, next_attr) = der_read_tlv(attr_rem)?;
                    attr_rem = next_attr;
                }
                seen_attrs = true;
            }
            0x81 if outer_pub_bitstring.is_none() => {
                outer_pub_bitstring = Some(opt_val);
            }
            _ => return Err(VaultError::Serialization),
        }
        trailing = next_rem;
    }

    if oid1_val == OID_ED25519 {
        if !alg_rest.is_empty() {
            return Err(VaultError::Serialization);
        }
        let (inner_tag, inner_val, inner_rem) = der_read_tlv(pk_val)?;
        if inner_tag != 0x04 || !inner_rem.is_empty() || inner_val.len() != 32 {
            return Err(VaultError::Crypto("invalid Ed25519 PKCS#8 private key"));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(inner_val);
        let derived_pub = Ed25519SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        if let Some(bit_val) = outer_pub_bitstring
            && (bit_val.first() != Some(&0x00)
                || bit_val.get(1..).is_none_or(|raw| {
                    raw.len() != derived_pub.len() || !bool::from(raw.ct_eq(&derived_pub))
                }))
        {
            return Err(VaultError::Crypto(
                "Ed25519 PKCS#8 public key does not match private seed",
            ));
        }
        return Ok((PasskeyAlgorithm::EdDsa, seed));
    }

    if oid1_val == OID_EC_PUBLIC_KEY {
        let (oid2_tag, oid2_val, alg_tail) = der_read_tlv(alg_rest)?;
        if oid2_tag != 0x06 || oid2_val != OID_PRIME256V1 || !alg_tail.is_empty() {
            return Err(VaultError::Crypto(
                "unsupported EC curve in PKCS#8 passkey (expected P-256)",
            ));
        }
        let (ec_tag, ec_val, ec_rem) = der_read_tlv(pk_val)?;
        if ec_tag != 0x30 || !ec_rem.is_empty() {
            return Err(VaultError::Serialization);
        }
        let (ec_ver_tag, ec_ver_val, ec_rest) = der_read_tlv(ec_val)?;
        if ec_ver_tag != 0x02 || ec_ver_val != [0x01] {
            return Err(VaultError::Serialization);
        }
        let (priv_tag, priv_val, mut ec_opt) = der_read_tlv(ec_rest)?;
        if priv_tag != 0x04 || priv_val.is_empty() || priv_val.len() > 32 {
            return Err(VaultError::Crypto("invalid P-256 private scalar length"));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        let pad = 32usize.saturating_sub(priv_val.len());
        if let Some(dest) = seed.get_mut(pad..) {
            dest.copy_from_slice(priv_val);
        } else {
            return Err(VaultError::Crypto("invalid P-256 private scalar length"));
        }
        let signing_key = P256SigningKey::from_slice(seed.as_slice())
            .map_err(|_| VaultError::Crypto("invalid P-256 private scalar"))?;
        let derived_sec1 = signing_key.verifying_key().to_sec1_point(false);
        let derived_uncompressed = derived_sec1.as_bytes();

        let mut seen_ec_curve = false;
        let mut seen_ec_pub = false;
        while !ec_opt.is_empty() {
            let (tag, val, next_rem) = der_read_tlv(ec_opt)?;
            match tag {
                0xA0 if !seen_ec_curve && !seen_ec_pub => {
                    let (curve_tag, curve_val, curve_rem) = der_read_tlv(val)?;
                    if curve_tag != 0x06 || curve_val != OID_PRIME256V1 || !curve_rem.is_empty() {
                        return Err(VaultError::Crypto("ECPrivateKey curve parameter mismatch"));
                    }
                    seen_ec_curve = true;
                }
                0xA1 if !seen_ec_pub => {
                    let (bs_tag, bs_val, bs_rem) = der_read_tlv(val)?;
                    if bs_tag != 0x03
                        || !bs_rem.is_empty()
                        || bs_val.first() != Some(&0x00)
                        || bs_val.get(1..).is_none_or(|raw| {
                            raw.len() != derived_uncompressed.len()
                                || !bool::from(raw.ct_eq(derived_uncompressed))
                        })
                    {
                        return Err(VaultError::Crypto(
                            "P-256 ECPrivateKey public point does not match private scalar",
                        ));
                    }
                    seen_ec_pub = true;
                }
                _ => return Err(VaultError::Serialization),
            }
            ec_opt = next_rem;
        }
        if let Some(bit_val) = outer_pub_bitstring
            && (bit_val.first() != Some(&0x00)
                || bit_val.get(1..).is_none_or(|raw| {
                    raw.len() != derived_uncompressed.len()
                        || !bool::from(raw.ct_eq(derived_uncompressed))
                }))
        {
            return Err(VaultError::Crypto(
                "P-256 PKCS#8 public key does not match private scalar",
            ));
        }
        return Ok((PasskeyAlgorithm::Es256, seed));
    }

    Err(VaultError::Crypto(
        "unsupported PKCS#8 algorithm OID (expected P-256 or Ed25519)",
    ))
}

/// Serializes passkey-bearing [`VaultRecord`] items into a canonical FIDO Alliance `CXF` v1.0
/// UTF-8 JSON document wrapped in [`Zeroizing`].
///
/// # Arguments
/// * `account_id` - Account/profile identifier string recorded in `accounts[0].id`.
/// * `account_name` - Friendly profile label recorded in `accounts[0].fullName`.
/// * `records` - Slice of `(Uuid, VaultRecord)` entries (only active/requested logins carrying `passkey: Some(...)` are exported).
/// * `now_unix` - Export Unix timestamp in seconds.
///
/// # Returns
/// `Ok((Zeroizing<Vec<u8>>, usize))` pairing the serialized UTF-8 CXF JSON bytes with the exported
/// passkey item count, or [`VaultError`].
pub fn export_fido_cxf_json(
    account_id: &str,
    account_name: &str,
    records: &[(Uuid, VaultRecord)],
    now_unix: i64,
) -> Result<(Zeroizing<Vec<u8>>, usize), VaultError> {
    if records.len() > MAX_CXF_ITEMS {
        return Err(VaultError::Crypto("CXF export exceeds maximum item count"));
    }
    let mut items = Vec::new();
    for (id, record) in records {
        let Some(passkey) = record.passkey.as_ref() else {
            continue;
        };
        passkey.validate()?;
        let seed_raw = Zeroizing::new(decode_b64url_bounded(
            &passkey.private_key_seed_b64url,
            32,
            32,
        )?);
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&seed_raw);
        let pkcs8_der = encode_passkey_pkcs8_der(passkey.algorithm, &seed)?;
        let key_b64url = Zeroizing::new(URL_SAFE_NO_PAD.encode(pkcs8_der.as_slice()));

        let mut credentials = Vec::new();
        credentials.push(OutboundCxfCredential::Passkey {
            credential_id: passkey.credential_id_b64url.clone(),
            rp_id: passkey.rp_id.clone(),
            rp_name: passkey.rp_name.clone(),
            user_name: passkey.user_name.clone(),
            user_display_name: passkey.user_display_name.clone(),
            user_handle: passkey.user_handle_b64url.clone(),
            key: key_b64url.as_str().to_owned(),
        });
        if !record.username.is_empty() || !record.password.is_empty() {
            credentials.push(OutboundCxfCredential::BasicAuth {
                username: record.username.clone(),
                password: record.password.clone(),
            });
        }
        if let Some(totp_raw) = record.totp.as_deref().filter(|s| !s.trim().is_empty())
            && let Ok(cfg) = TotpConfig::parse(totp_raw)
        {
            let secret_b32 = cfg.encode_base32_secret();
            credentials.push(OutboundCxfCredential::Totp {
                secret: secret_b32.as_str().to_owned(),
                period: u64::from(cfg.period),
                digits: u32::from(cfg.digits),
                algorithm: cfg.algorithm.as_str().to_ascii_lowercase(),
                issuer: cfg.issuer.clone(),
            });
        }
        if let Some(notes) = record.notes.as_deref().filter(|s| !s.is_empty()) {
            credentials.push(OutboundCxfCredential::Note {
                content: notes.to_owned(),
            });
        }

        let mut urls = Vec::new();
        if let Some(url) = record.url.as_deref().filter(|s| !s.trim().is_empty()) {
            urls.push(url.to_owned());
        } else {
            urls.push(format!("https://{}", passkey.rp_id));
        }
        let subtitle = if !passkey.user_name.is_empty() {
            passkey.user_name.clone()
        } else {
            passkey.rp_id.clone()
        };
        items.push(OutboundCxfItem {
            id: id.to_string(),
            creation_at: passkey.created_at_unix,
            modified_at: record.updated_at_unix,
            title: record.title.clone(),
            subtitle,
            favorite: record.favorite,
            scope: OutboundCxfScope { urls },
            credentials,
            tags: record.tags.clone(),
        });
    }

    let exported_count = items.len();
    let doc = OutboundCxfDocument {
        version: CxfVersion { major: 1, minor: 0 },
        exporter_rp_id: "coyotevault.com",
        exporter_display_name: "Coyote Vault",
        timestamp: now_unix,
        accounts: vec![OutboundCxfAccount {
            id: account_id.to_owned(),
            user_name: account_name.to_owned(),
            email: String::new(),
            full_name: account_name.to_owned(),
            items,
        }],
    };
    let json_bytes =
        Zeroizing::new(serde_json::to_vec(&doc).map_err(|_| VaultError::Serialization)?);
    if json_bytes.len() > MAX_CXF_JSON_BYTES {
        return Err(VaultError::Crypto("serialized CXF document exceeds 64 MiB"));
    }
    Ok((json_bytes, exported_count))
}

/// Parses a structured inbound FIDO CXF `"totp"` credential object, combining its `secret`
/// (raw Base32 or `otpauth://totp/...` URI) with optional sibling `digits`, `period`, `algorithm`,
/// and `issuer` fields into a validated [`TotpConfig`].
///
/// # Arguments
/// * `cred_val` - JSON object for one `"type": "totp"` entry in `item.credentials`.
///
/// # Returns
/// `Some(TotpConfig)` when `secret` and every present sibling parameter are valid, or `None` if
/// any field is missing, malformed, or out of Coyote's TOTP bounds.
fn parse_inbound_cxf_totp(cred_val: &serde_json::Value) -> Option<TotpConfig> {
    let secret = cred_val.get("secret").and_then(serde_json::Value::as_str)?;
    let mut cfg = TotpConfig::parse(secret).ok()?;

    if let Some(digits_val) = cred_val.get("digits").filter(|v| !v.is_null()) {
        let digits_u64 = digits_val.as_u64()?;
        let digits = u8::try_from(digits_u64).ok()?;
        if !(MIN_TOTP_DIGITS..=MAX_TOTP_DIGITS).contains(&digits) {
            return None;
        }
        cfg.digits = digits;
    }

    if let Some(period_val) = cred_val.get("period").filter(|v| !v.is_null()) {
        let period_u64 = period_val.as_u64()?;
        let period = u16::try_from(period_u64).ok()?;
        if !(MIN_TOTP_PERIOD..=MAX_TOTP_PERIOD).contains(&period) {
            return None;
        }
        cfg.period = period;
    }

    if let Some(alg_val) = cred_val.get("algorithm").filter(|v| !v.is_null()) {
        let alg_raw = alg_val.as_str()?;
        let normalized = alg_raw.trim().to_ascii_uppercase().replace('-', "");
        cfg.algorithm = match normalized.as_str() {
            "SHA1" | "HMACSHA1" => TotpAlgorithm::Sha1,
            "SHA256" | "HMACSHA256" => TotpAlgorithm::Sha256,
            "SHA512" | "HMACSHA512" => TotpAlgorithm::Sha512,
            _ => return None,
        };
    }

    if let Some(issuer_val) = cred_val.get("issuer").filter(|v| !v.is_null()) {
        let issuer_raw = issuer_val.as_str()?;
        let cleaned = sanitize_cxf_label(issuer_raw, 128);
        if !cleaned.is_empty() {
            cfg.issuer = Some(cleaned);
        }
    }

    Some(cfg)
}

/// Parses and validates a standard FIDO Alliance `CXF` v1.0 JSON payload into validated
/// passkey-bearing [`VaultRecord`] entries, verifying every PKCS#8 private key cryptographically.
///
/// # Arguments
/// * `json_bytes` - Raw UTF-8 FIDO CXF v1.0 JSON bytes (`<= MAX_CXF_JSON_BYTES`).
/// * `now_unix` - Fallback Unix timestamp in seconds when an inbound item omits timestamps.
///
/// # Returns
/// `Ok(ParsedCxfBundle)` containing validated passkey `VaultRecord`s and skipped non-passkey count,
/// or [`VaultError`] if malformed, oversized, unsupported version, or key-verification fails.
pub fn parse_fido_cxf_json(
    json_bytes: &[u8],
    now_unix: i64,
) -> Result<ParsedCxfBundle, VaultError> {
    if json_bytes.is_empty() || json_bytes.len() > MAX_CXF_JSON_BYTES {
        return Err(VaultError::Serialization);
    }
    let doc: InboundCxfDocument =
        serde_json::from_slice(json_bytes).map_err(|_| VaultError::Serialization)?;
    if doc.version.major != 1 || doc.version.minor > 9 {
        return Err(VaultError::Crypto("unsupported FIDO CXF version"));
    }
    if doc.accounts.len() > MAX_CXF_ACCOUNTS {
        return Err(VaultError::Crypto(
            "CXF document exceeds maximum account count",
        ));
    }

    let fallback_ts = doc.timestamp.unwrap_or(now_unix).max(0);
    let mut records = Vec::new();
    let mut skipped_non_passkey_items = 0usize;
    let mut total_seen = 0usize;
    let mut total_expanded_bytes = 0usize;

    for account in doc.accounts {
        for mut item in account.items {
            total_seen = total_seen.saturating_add(1);
            if total_seen > MAX_CXF_ITEMS {
                return Err(VaultError::Crypto(
                    "CXF document exceeds maximum item count",
                ));
            }
            if item.credentials.len() > MAX_CREDENTIALS_PER_CXF_ITEM {
                return Err(VaultError::Crypto(
                    "CXF item exceeds maximum credential count",
                ));
            }
            let mut passkeys: Vec<PasskeyCredential> = Vec::new();
            let mut username = Zeroizing::new(String::new());
            let mut password = Zeroizing::new(String::new());
            let mut totp_cfg: Option<TotpConfig> = None;
            let mut notes: Option<Zeroizing<String>> = None;

            for cred_val in &item.credentials {
                let Some(cred_type) = cred_val.get("type").and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                match cred_type {
                    "passkey" => {
                        if passkeys.len() >= MAX_PASSKEYS_PER_CXF_ITEM {
                            return Err(VaultError::Crypto(
                                "CXF item exceeds maximum passkey count",
                            ));
                        }
                        if records.len().saturating_add(passkeys.len()) >= MAX_CXF_ITEMS {
                            return Err(VaultError::Crypto(
                                "CXF document exceeds maximum item count",
                            ));
                        }
                        let cred_id_raw = cred_val
                            .get("credentialId")
                            .and_then(serde_json::Value::as_str)
                            .ok_or(VaultError::Serialization)?;
                        let rp_id_raw = cred_val
                            .get("rpId")
                            .and_then(serde_json::Value::as_str)
                            .ok_or(VaultError::Serialization)?;
                        let user_handle_raw = cred_val
                            .get("userHandle")
                            .and_then(serde_json::Value::as_str)
                            .ok_or(VaultError::Serialization)?;
                        let key_b64 = cred_val
                            .get("key")
                            .and_then(serde_json::Value::as_str)
                            .ok_or(VaultError::Serialization)?;

                        let _ = decode_b64url_bounded(
                            cred_id_raw,
                            MIN_PASSKEY_CREDENTIAL_ID_BYTES,
                            MAX_PASSKEY_CREDENTIAL_ID_BYTES,
                        )?;
                        let _ = decode_b64url_bounded(
                            user_handle_raw,
                            MIN_PASSKEY_USER_HANDLE_BYTES,
                            MAX_PASSKEY_USER_HANDLE_BYTES,
                        )?;
                        let rp_id = normalize_and_validate_rp_id(rp_id_raw)?;
                        let pkcs8_der = Zeroizing::new(decode_b64url_bounded(
                            key_b64,
                            16,
                            MAX_PKCS8_KEY_DER_BYTES,
                        )?);
                        let (algorithm, seed) = parse_passkey_pkcs8_der(&pkcs8_der)?;
                        let public_key_cose = derive_cose_public_key(algorithm, &seed)?;

                        let user_name = sanitize_cxf_label(
                            cred_val
                                .get("userName")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or(""),
                            MAX_PASSKEY_LABEL_CHARS,
                        );
                        let user_display_name = sanitize_cxf_label(
                            cred_val
                                .get("userDisplayName")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or(&user_name),
                            MAX_PASSKEY_LABEL_CHARS,
                        );
                        let rp_name = sanitize_cxf_label(
                            cred_val
                                .get("rpName")
                                .and_then(serde_json::Value::as_str)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(if item.title.is_empty() {
                                    &rp_id
                                } else {
                                    &item.title
                                }),
                            MAX_PASSKEY_LABEL_CHARS,
                        );
                        let pk = PasskeyCredential {
                            credential_id_b64url: cred_id_raw.to_owned(),
                            rp_id,
                            rp_name,
                            user_handle_b64url: user_handle_raw.to_owned(),
                            user_name,
                            user_display_name,
                            algorithm,
                            private_key_seed_b64url: URL_SAFE_NO_PAD.encode(seed.as_slice()),
                            public_key_cose_b64url: URL_SAFE_NO_PAD.encode(&public_key_cose),
                            created_at_unix: item.creation_at.unwrap_or(fallback_ts).max(0),
                        };
                        pk.validate()?;
                        passkeys.push(pk);
                    }
                    "basic-auth" => {
                        if let Some(u) =
                            cred_val.get("username").and_then(serde_json::Value::as_str)
                        {
                            username = Zeroizing::new(truncate_chars(u, MAX_ITEM_USERNAME_CHARS));
                        }
                        if let Some(p) =
                            cred_val.get("password").and_then(serde_json::Value::as_str)
                            && p.len() <= MAX_ITEM_PASSWORD_BYTES
                        {
                            password = Zeroizing::new(p.to_owned());
                        }
                    }
                    "totp" => {
                        if totp_cfg.is_none() {
                            totp_cfg = parse_inbound_cxf_totp(cred_val);
                        }
                    }
                    "note" => {
                        if let Some(content) =
                            cred_val.get("content").and_then(serde_json::Value::as_str)
                            && content.chars().count() <= MAX_ITEM_NOTES_CHARS
                            && !content.is_empty()
                        {
                            notes = Some(Zeroizing::new(content.to_owned()));
                        }
                    }
                    _ => {}
                }
            }

            if passkeys.is_empty() {
                skipped_non_passkey_items = skipped_non_passkey_items.saturating_add(1);
                continue;
            }

            let base_title = sanitize_cxf_label(&item.title, MAX_ITEM_TITLE_CHARS);
            let scope_url = item
                .scope
                .as_ref()
                .and_then(|s| s.urls.first())
                .map(|u| sanitize_cxf_label(u, MAX_ITEM_URL_CHARS))
                .filter(|u| !u.is_empty());
            let base_tags = std::mem::take(&mut item.tags)
                .into_iter()
                .map(|t| sanitize_cxf_label(&t, 64))
                .filter(|t| !t.is_empty())
                .take(MAX_TAGS_PER_ITEM)
                .collect::<Vec<_>>();
            let base_tags_bytes: usize = base_tags.iter().map(String::len).sum();
            let updated_at_unix = item.modified_at.unwrap_or(fallback_ts).max(0);

            for passkey in passkeys {
                if records.len() >= MAX_CXF_ITEMS {
                    return Err(VaultError::Crypto(
                        "CXF document exceeds maximum item count",
                    ));
                }
                let title_len = if base_title.is_empty() {
                    passkey.rp_id.len()
                } else {
                    base_title.len()
                };
                let username_len = if username.is_empty() {
                    passkey.user_name.len()
                } else {
                    username.len()
                };
                let url_len = scope_url
                    .as_ref()
                    .map_or_else(|| 8usize.saturating_add(passkey.rp_id.len()), String::len);
                let fallback_acct = if !username.is_empty() {
                    username.as_str()
                } else if !passkey.user_name.is_empty() {
                    passkey.user_name.as_str()
                } else if !base_title.is_empty() {
                    base_title.as_str()
                } else {
                    passkey.rp_id.as_str()
                };
                let rec_totp = totp_cfg.as_ref().and_then(|cfg| {
                    let uri = cfg.to_otpauth_uri(fallback_acct);
                    TotpConfig::parse(uri.as_str()).ok().map(|_| uri)
                });
                let totp_actual_len = rec_totp.as_ref().map_or(0, |t| t.len());
                let passkey_bytes = passkey
                    .credential_id_b64url
                    .len()
                    .saturating_add(passkey.rp_id.len())
                    .saturating_add(passkey.rp_name.len())
                    .saturating_add(passkey.user_handle_b64url.len())
                    .saturating_add(passkey.user_name.len())
                    .saturating_add(passkey.user_display_name.len())
                    .saturating_add(passkey.private_key_seed_b64url.len())
                    .saturating_add(passkey.public_key_cose_b64url.len());
                let estimated_record_bytes = title_len
                    .saturating_add(username_len)
                    .saturating_add(password.len())
                    .saturating_add(notes.as_ref().map_or(0, |n| n.len()))
                    .saturating_add(url_len)
                    .saturating_add(totp_actual_len)
                    .saturating_add(base_tags_bytes)
                    .saturating_add(passkey_bytes);
                let next_total_bytes = total_expanded_bytes
                    .checked_add(estimated_record_bytes)
                    .ok_or(VaultError::Crypto(
                        "CXF expanded payload exceeds memory cap",
                    ))?;
                if next_total_bytes > MAX_CXF_EXPANDED_RECORD_BYTES {
                    return Err(VaultError::Crypto(
                        "CXF expanded payload exceeds memory cap",
                    ));
                }
                total_expanded_bytes = next_total_bytes;

                let title = if base_title.is_empty() {
                    sanitize_cxf_label(&passkey.rp_id, MAX_ITEM_TITLE_CHARS)
                } else {
                    base_title.clone()
                };
                let mut rec_username = if username.is_empty() {
                    Zeroizing::new(truncate_chars(&passkey.user_name, MAX_ITEM_USERNAME_CHARS))
                } else {
                    Zeroizing::new(username.as_str().to_owned())
                };
                let mut rec_password = Zeroizing::new(password.as_str().to_owned());
                let rec_notes = notes
                    .as_ref()
                    .map(|n| Zeroizing::new(n.as_str().to_owned()));
                let url = scope_url
                    .clone()
                    .or_else(|| Some(format!("https://{}", passkey.rp_id)));
                let record = VaultRecord {
                    kind: RecordKind::Real,
                    item_type: ItemType::Login,
                    revision: 1,
                    title,
                    username: std::mem::take(&mut *rec_username),
                    password: std::mem::take(&mut *rec_password),
                    totp: rec_totp.map(|mut t| std::mem::take(&mut *t)),
                    url,
                    notes: rec_notes.map(|mut n| std::mem::take(&mut *n)),
                    tags: base_tags.clone(),
                    favorite: item.favorite,
                    details: None,
                    custom_fields: Vec::new(),
                    password_history: Vec::new(),
                    history_cleared_hlc: crate::sync::HlcTimestamp::default(),
                    updated_at_unix,
                    hlc: crate::sync::HlcTimestamp::default(),
                    clocks: None,
                    folder_id: None,
                    personal_folder_id: None,
                    trashed_at_unix: None,
                    require_step_up: false,
                    shared_folder: None,
                    file: None,
                    integration_settings: None,
                    emergency_policy: None,
                    guardian_pass: None,
                    passkey: Some(passkey),
                };
                record.validate_real_payload()?;
                records.push(record);
            }
        }
    }

    Ok(ParsedCxfBundle {
        records,
        skipped_non_passkey_items,
    })
}

/// Seals a UTF-8 FIDO CXF JSON payload into a `CYCXF1` encrypted `.coyote-cxf` container using
/// production `64 MiB` (`t = 3, p = 4`) Argon2id parameters.
///
/// # Arguments
/// * `json_bytes` - Serialized CXF JSON bytes (`<= MAX_CXF_JSON_BYTES`).
/// * `passphrase` - Export passphrase (`>= 12` chars, `<= 1,024` UTF-8 bytes).
/// * `now_unix` - Export timestamp in seconds bound in the authenticated header.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the binary `.coyote-cxf` container, or [`VaultError`].
pub fn seal_encrypted_cxf(
    json_bytes: &[u8],
    passphrase: &str,
    now_unix: i64,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let kdf = KdfParams::with_costs(CXF_PROD_M_COST_KIB, CXF_PROD_T_COST, CXF_PROD_P_COST)?;
    seal_encrypted_cxf_with_kdf(json_bytes, passphrase, &kdf, now_unix)
}

/// Seals a UTF-8 FIDO CXF JSON payload into a `CYCXF1` encrypted `.coyote-cxf` container using
/// explicit [`KdfParams`] (allowing `MIN_TEST_M_COST_KIB` in fast test/fuzz fixtures).
///
/// # Arguments
/// * `json_bytes` - Serialized CXF JSON bytes (`<= MAX_CXF_JSON_BYTES`).
/// * `passphrase` - Export passphrase (`>= 12` chars, `<= 1,024` UTF-8 bytes).
/// * `kdf_params` - Validated Argon2id cost parameters.
/// * `now_unix` - Export timestamp in seconds bound into header AAD.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the binary `.coyote-cxf` container, or [`VaultError`].
pub fn seal_encrypted_cxf_with_kdf(
    json_bytes: &[u8],
    passphrase: &str,
    kdf_params: &KdfParams,
    now_unix: i64,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if json_bytes.is_empty() || json_bytes.len() > MAX_CXF_JSON_BYTES {
        return Err(VaultError::Crypto("CXF payload length out of bounds"));
    }
    if passphrase.chars().count() < MIN_CXF_PASSPHRASE_CHARS
        || passphrase.len() > MAX_CXF_PASSPHRASE_BYTES
    {
        return Err(VaultError::Crypto(
            "CXF export passphrase must be between 12 characters and 1024 bytes",
        ));
    }
    kdf_params.validate()?;

    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    let aead_key = derive_cxf_aead_key(passphrase.as_bytes(), &salt, kdf_params)?;
    let commitment = derive_key_commitment(aead_key.expose());

    let mut padded = iso7816_pad_cxf(json_bytes)?;
    let mut header_prefix = Vec::with_capacity(7 + 16 + 4 + 4 + 4 + 8);
    header_prefix.extend_from_slice(ENCRYPTED_CXF_MAGIC);
    header_prefix.extend_from_slice(&salt);
    header_prefix.extend_from_slice(&kdf_params.m_cost_kib.to_le_bytes());
    header_prefix.extend_from_slice(&kdf_params.t_cost.to_le_bytes());
    header_prefix.extend_from_slice(&kdf_params.p_cost.to_le_bytes());
    header_prefix.extend_from_slice(&now_unix.to_le_bytes());

    let mut aad = Vec::with_capacity(CXF_AAD_PREFIX.len() + header_prefix.len() + commitment.len());
    aad.extend_from_slice(CXF_AAD_PREFIX);
    aad.extend_from_slice(&header_prefix);
    aad.extend_from_slice(&commitment);

    let env: XChaChaEnvelope =
        xchacha_seal_in_place(&aead_key, std::mem::take(&mut *padded), &aad)?;
    let total_len = ENCRYPTED_CXF_HEADER_BYTES
        .checked_add(env.ciphertext.len())
        .ok_or(VaultError::Crypto("encrypted CXF size overflow"))?;
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(total_len)
        .map_err(|_| VaultError::Crypto("encrypted CXF allocation failed"))?;
    out.extend_from_slice(&header_prefix);
    out.extend_from_slice(&env.nonce);
    out.extend_from_slice(&commitment);
    out.extend_from_slice(&env.ciphertext);
    Ok(out)
}

/// Opens and authenticates a production `CYCXF1` encrypted `.coyote-cxf` container enforcing the
/// full `64 MiB` (`t = 3, p = 4`) Argon2id KDF cost floor pre-KDF.
///
/// # Arguments
/// * `container` - Raw `.coyote-cxf` bytes.
/// * `passphrase` - User-supplied decryption passphrase.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` holding the unpadded UTF-8 FIDO CXF JSON payload, or [`VaultError`].
pub fn open_encrypted_cxf(
    container: &[u8],
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    open_encrypted_cxf_with_min_kdf(container, passphrase, CXF_PROD_M_COST_KIB, CXF_PROD_T_COST)
}

/// Opens and authenticates a `CYCXF1` encrypted `.coyote-cxf` container using an explicit minimum
/// Argon2id floor (`MIN_TEST_M_COST_KIB` for tests, `CXF_PROD_M_COST_KIB` for production).
///
/// # Arguments
/// * `container` - Raw `.coyote-cxf` bytes.
/// * `passphrase` - User-supplied decryption passphrase.
/// * `min_m_cost_kib` - Minimum accepted Argon2id memory cost in KiB (clamped `>= MIN_TEST_M_COST_KIB`).
/// * `min_t_cost` - Minimum accepted Argon2id iteration count (`>= 1`).
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` holding the unpadded UTF-8 FIDO CXF JSON payload, or [`VaultError`].
pub fn open_encrypted_cxf_with_min_kdf(
    container: &[u8],
    passphrase: &str,
    min_m_cost_kib: u32,
    min_t_cost: u32,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if container.len() < ENCRYPTED_CXF_HEADER_BYTES.saturating_add(POLY1305_TAG_BYTES)
        || container.len() > MAX_ENCRYPTED_CXF_BYTES
        || !is_encrypted_cxf_payload(container)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if passphrase.is_empty() || passphrase.len() > MAX_CXF_PASSPHRASE_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let header_prefix = container
        .get(..43)
        .ok_or(VaultError::AuthenticationFailed)?;
    let salt: [u8; 16] = container
        .get(7..23)
        .and_then(|s| s.try_into().ok())
        .ok_or(VaultError::AuthenticationFailed)?;
    let m_cost_kib = u32::from_le_bytes(
        container
            .get(23..27)
            .and_then(|s| s.try_into().ok())
            .ok_or(VaultError::AuthenticationFailed)?,
    );
    let t_cost = u32::from_le_bytes(
        container
            .get(27..31)
            .and_then(|s| s.try_into().ok())
            .ok_or(VaultError::AuthenticationFailed)?,
    );
    let p_cost = u32::from_le_bytes(
        container
            .get(31..35)
            .and_then(|s| s.try_into().ok())
            .ok_or(VaultError::AuthenticationFailed)?,
    );
    let floor_m = min_m_cost_kib.max(MIN_TEST_M_COST_KIB);
    let floor_t = min_t_cost.max(1);
    if m_cost_kib < floor_m
        || m_cost_kib > MAX_M_COST_KIB
        || t_cost < floor_t
        || t_cost > MAX_T_COST
        || p_cost == 0
        || p_cost > MAX_P_COST
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let kdf = KdfParams::with_costs(m_cost_kib, t_cost, p_cost)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let nonce: [u8; XCHACHA_NONCE_BYTES] = container
        .get(43..67)
        .and_then(|s| s.try_into().ok())
        .ok_or(VaultError::AuthenticationFailed)?;
    let commitment: [u8; 32] = container
        .get(67..99)
        .and_then(|s| s.try_into().ok())
        .ok_or(VaultError::AuthenticationFailed)?;
    let ciphertext = container
        .get(ENCRYPTED_CXF_HEADER_BYTES..)
        .ok_or(VaultError::AuthenticationFailed)?;
    if ciphertext.len() < CXF_PAD_BLOCK_SIZE + POLY1305_TAG_BYTES
        || !(ciphertext.len().saturating_sub(POLY1305_TAG_BYTES)).is_multiple_of(CXF_PAD_BLOCK_SIZE)
    {
        return Err(VaultError::AuthenticationFailed);
    }

    let aead_key = derive_cxf_aead_key(passphrase.as_bytes(), &salt, &kdf)?;
    verify_key_commitment(aead_key.expose(), &commitment)?;

    let mut aad = Vec::with_capacity(CXF_AAD_PREFIX.len() + header_prefix.len() + commitment.len());
    aad.extend_from_slice(CXF_AAD_PREFIX);
    aad.extend_from_slice(header_prefix);
    aad.extend_from_slice(&commitment);

    let mut ct_vec = Vec::new();
    ct_vec
        .try_reserve_exact(ciphertext.len())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    ct_vec.extend_from_slice(ciphertext);
    let env = XChaChaEnvelope {
        nonce,
        ciphertext: ct_vec,
    };
    let mut buf = xchacha_open_in_place(&aead_key, &env, &aad)?;
    iso7816_unpad_cxf(&mut buf)?;
    if buf.is_empty() || buf.len() > MAX_CXF_JSON_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(buf)
}

/// Derives the 32-byte `XChaCha20-Poly1305` encryption key for a `.coyote-cxf` container via
/// `Argon2id` followed by `HKDF-SHA384`.
///
/// # Arguments
/// * `passphrase` - UTF-8 passphrase bytes.
/// * `salt` - 16-byte random Argon2id salt.
/// * `kdf_params` - Validated [`KdfParams`].
///
/// # Returns
/// `Ok(LockedKey)` holding the derived 32-byte AEAD key, or [`VaultError`].
fn derive_cxf_aead_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    kdf_params: &KdfParams,
) -> Result<LockedKey, VaultError> {
    let params = Params::new(
        kdf_params.m_cost_kib,
        kdf_params.t_cost,
        kdf_params.p_cost,
        Some(32),
    )
    .map_err(|_| VaultError::AuthenticationFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut root = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, root.as_mut())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let hk = Hkdf::<Sha384>::new(Some(salt), root.as_slice());
    let mut subkey = Zeroizing::new([0u8; 32]);
    hk.expand(CXF_SUBKEY_INFO, subkey.as_mut())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    LockedKey::from_mut_array(&mut subkey)
}

/// Applies `ISO/IEC 7816-4` padding (`0x80` followed by `0x00` bytes) to align `raw` to a
/// [`CXF_PAD_BLOCK_SIZE`] (`4,096`-byte) boundary.
///
/// # Arguments
/// * `raw` - Plaintext bytes to pad.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` aligned to a `4,096`-byte multiple, or [`VaultError::Crypto`].
fn iso7816_pad_cxf(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let needed = raw
        .len()
        .checked_add(1)
        .ok_or(VaultError::Crypto("CXF padding size overflow"))?;
    let rem = needed % CXF_PAD_BLOCK_SIZE;
    let padded_len = if rem == 0 {
        needed
    } else {
        needed
            .checked_add(CXF_PAD_BLOCK_SIZE.saturating_sub(rem))
            .ok_or(VaultError::Crypto("CXF padding size overflow"))?
    };
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(padded_len)
        .map_err(|_| VaultError::Crypto("CXF padding allocation failed"))?;
    out.extend_from_slice(raw);
    out.push(0x80);
    out.resize(padded_len, 0x00);
    Ok(out)
}

/// Removes and validates `ISO/IEC 7816-4` padding in place.
///
/// # Arguments
/// * `buf` - Decrypted padded buffer.
///
/// # Returns
/// `Ok(())` after truncating padding bytes, or [`VaultError::AuthenticationFailed`].
fn iso7816_unpad_cxf(buf: &mut Zeroizing<Vec<u8>>) -> Result<(), VaultError> {
    if buf.is_empty() || !buf.len().is_multiple_of(CXF_PAD_BLOCK_SIZE) {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut idx = buf.len();
    while idx > 0 {
        idx = idx.saturating_sub(1);
        match buf.get(idx) {
            Some(&0x00) => continue,
            Some(&0x80) => {
                buf.truncate(idx);
                return Ok(());
            }
            _ => return Err(VaultError::AuthenticationFailed),
        }
    }
    Err(VaultError::AuthenticationFailed)
}

/// Encodes one ASN.1 DER Tag-Length-Value element into `out`.
///
/// # Arguments
/// * `out` - Destination byte vector.
/// * `tag` - Single-octet DER tag byte.
/// * `value` - Value bytes.
///
/// # Returns
/// `Ok(())` when `value.len() <= 65,535`, or [`VaultError::Serialization`].
fn der_push_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), VaultError> {
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| VaultError::Serialization)?);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(len).map_err(|_| VaultError::Serialization)?);
    } else if len <= 0xFFFF {
        out.push(0x82);
        let be = u16::try_from(len)
            .map_err(|_| VaultError::Serialization)?
            .to_be_bytes();
        out.extend_from_slice(&be);
    } else {
        return Err(VaultError::Serialization);
    }
    out.extend_from_slice(value);
    Ok(())
}

/// Reads one strict minimal-length ASN.1 DER Tag-Length-Value element from `input`.
///
/// # Arguments
/// * `input` - Remaining DER byte slice.
///
/// # Returns
/// `Ok((tag, value_slice, remainder))`, or [`VaultError::Serialization`] on truncation,
/// indefinite length, or non-minimal DER length encoding.
fn der_read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), VaultError> {
    let (&tag, after_tag) = input.split_first().ok_or(VaultError::Serialization)?;
    let (&first_len, after_len0) = after_tag.split_first().ok_or(VaultError::Serialization)?;
    let (val_len, body_start) = if first_len < 0x80 {
        (usize::from(first_len), after_len0)
    } else if first_len == 0x81 {
        let (&b0, rest) = after_len0.split_first().ok_or(VaultError::Serialization)?;
        if b0 < 0x80 {
            return Err(VaultError::Serialization); // non-minimal DER length
        }
        (usize::from(b0), rest)
    } else if first_len == 0x82 {
        let (len_bytes, rest) = after_len0
            .split_at_checked(2)
            .ok_or(VaultError::Serialization)?;
        let len_arr: [u8; 2] = len_bytes
            .try_into()
            .map_err(|_| VaultError::Serialization)?;
        let len = usize::from(u16::from_be_bytes(len_arr));
        if len <= 0xFF {
            return Err(VaultError::Serialization); // non-minimal DER length
        }
        (len, rest)
    } else {
        return Err(VaultError::Serialization);
    };
    let (val, rem) = body_start
        .split_at_checked(val_len)
        .ok_or(VaultError::Serialization)?;
    Ok((tag, val, rem))
}

/// Sanitizes an inbound CXF single-line label by stripping control and BiDi characters and
/// capping length to `max_chars` Unicode scalars.
///
/// # Arguments
/// * `raw` - Raw inbound text string.
/// * `max_chars` - Maximum permitted scalar count.
///
/// # Returns
/// Sanitized single-line `String`.
fn sanitize_cxf_label(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control() && !crate::envelope::is_bidi_control(*ch))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Truncates `raw` to at most `max_chars` Unicode scalars without stripping internal printable chars.
///
/// # Arguments
/// * `raw` - Input string slice.
/// * `max_chars` - Maximum scalar count.
///
/// # Returns
/// Truncated `String`.
fn truncate_chars(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autofill::ParsedAutofillOrigin;
    use crate::passkey::{create_passkey_credential, sign_passkey_assertion};

    #[test]
    fn pkcs8_der_round_trips_and_rejects_mismatched_public_keys() {
        let origin = ParsedAutofillOrigin::parse("https://login.example.com").unwrap();
        let challenge = URL_SAFE_NO_PAD.encode([0x11u8; 32]);
        let user_handle = URL_SAFE_NO_PAD.encode([0x22u8; 16]);

        for alg in [PasskeyAlgorithm::Es256, PasskeyAlgorithm::EdDsa] {
            let created = create_passkey_credential(
                "example.com",
                "Example",
                &user_handle,
                "alice@example.com",
                "Alice",
                &challenge,
                &origin,
                alg,
                1_750_000_000,
            )
            .unwrap();
            let seed_raw =
                decode_b64url_bounded(&created.credential.private_key_seed_b64url, 32, 32).unwrap();
            let seed: [u8; 32] = seed_raw.try_into().unwrap();
            let der = encode_passkey_pkcs8_der(alg, &seed).unwrap();
            let (parsed_alg, parsed_seed) = parse_passkey_pkcs8_der(&der).unwrap();
            assert_eq!(parsed_alg, alg);
            assert_eq!(*parsed_seed, seed);

            // Corrupting the trailing P-256 public key bitstring must fail verification.
            if alg == PasskeyAlgorithm::Es256 {
                let mut tampered = der.to_vec();
                let last = tampered.len() - 1;
                tampered[last] ^= 0x01;
                assert!(parse_passkey_pkcs8_der(&tampered).is_err());
            }
        }
    }

    #[test]
    fn fido_cxf_json_and_encrypted_envelope_round_trip_and_sign_assertions() {
        let origin = ParsedAutofillOrigin::parse("https://app.example.com").unwrap();
        let challenge = URL_SAFE_NO_PAD.encode([0x33u8; 32]);
        let user_handle = URL_SAFE_NO_PAD.encode([0x44u8; 16]);
        let es256 = create_passkey_credential(
            "example.com",
            "Example",
            &user_handle,
            "alice@example.com",
            "Alice",
            &challenge,
            &origin,
            PasskeyAlgorithm::Es256,
            1_750_000_100,
        )
        .unwrap();
        let eddsa = create_passkey_credential(
            "example.com",
            "Example Ed",
            &URL_SAFE_NO_PAD.encode([0x55u8; 16]),
            "bob@example.com",
            "Bob",
            &challenge,
            &origin,
            PasskeyAlgorithm::EdDsa,
            1_750_000_200,
        )
        .unwrap();

        let mk_record = |title: &str, pk: PasskeyCredential| VaultRecord {
            kind: RecordKind::Real,
            item_type: ItemType::Login,
            revision: 1,
            title: title.into(),
            username: pk.user_name.clone(),
            password: "backup-password-123".into(),
            totp: None,
            url: Some("https://app.example.com".into()),
            notes: Some("passkey note".into()),
            tags: vec!["work".into()],
            favorite: true,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: crate::sync::HlcTimestamp::default(),
            updated_at_unix: 1_750_000_300,
            hlc: crate::sync::HlcTimestamp::default(),
            clocks: None,
            folder_id: None,
            personal_folder_id: None,
            trashed_at_unix: None,
            require_step_up: false,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: Some(pk),
        };
        let exported_records = vec![
            (
                Uuid::new_v4(),
                mk_record("Example ES256", es256.credential.clone()),
            ),
            (
                Uuid::new_v4(),
                mk_record("Example EdDSA", eddsa.credential.clone()),
            ),
        ];

        let (json, count) =
            export_fido_cxf_json("acct-1", "Personal", &exported_records, 1_750_000_400).unwrap();
        assert_eq!(count, 2);

        let test_kdf = KdfParams::new_for_testing().unwrap();
        let sealed = seal_encrypted_cxf_with_kdf(
            &json,
            "correct-horse-cxf-passphrase",
            &test_kdf,
            1_750_000_400,
        )
        .unwrap();
        assert!(is_encrypted_cxf_payload(&sealed));
        assert!(
            open_encrypted_cxf_with_min_kdf(
                &sealed,
                "wrong-passphrase-value",
                MIN_TEST_M_COST_KIB,
                1
            )
            .is_err()
        );
        let opened = open_encrypted_cxf_with_min_kdf(
            &sealed,
            "correct-horse-cxf-passphrase",
            MIN_TEST_M_COST_KIB,
            1,
        )
        .unwrap();
        let parsed = parse_fido_cxf_json(&opened, 1_750_000_500).unwrap();
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.skipped_non_passkey_items, 0);

        // Verify both re-imported passkeys sign valid WebAuthn assertions.
        for rec in &parsed.records {
            let pk = rec.passkey.as_ref().unwrap();
            let assertion = sign_passkey_assertion(pk, &pk.rp_id, &challenge, &origin).unwrap();
            assert!(!assertion.signature.is_empty());
        }
    }

    #[test]
    fn pkcs8_v0_with_0x81_public_key_round_trips_and_rejects_mismatch() {
        // 1. Ed25519 PKCS#8 version=0 with RFC 5958/8410 [1] IMPLICIT BIT STRING (0x81) public key
        //    (emitted by WebCrypto / BoringSSL / ring dialects).
        let ed_seed = [0x42u8; 32];
        let ed_pub = Ed25519SigningKey::from_bytes(&ed_seed)
            .verifying_key()
            .to_bytes();
        let mut ed_alg = Vec::new();
        der_push_tlv(&mut ed_alg, 0x06, OID_ED25519).unwrap();
        let mut ed_inner = Vec::new();
        der_push_tlv(&mut ed_inner, 0x04, &ed_seed).unwrap();
        let mut ed_bit = vec![0x00u8];
        ed_bit.extend_from_slice(&ed_pub);
        let mut ed_body = Vec::new();
        der_push_tlv(&mut ed_body, 0x02, &[0x00]).unwrap(); // version = 0
        der_push_tlv(&mut ed_body, 0x30, &ed_alg).unwrap();
        der_push_tlv(&mut ed_body, 0x04, &ed_inner).unwrap();
        der_push_tlv(&mut ed_body, 0x81, &ed_bit).unwrap();
        let mut ed_v0_der = Vec::new();
        der_push_tlv(&mut ed_v0_der, 0x30, &ed_body).unwrap();

        let (parsed_alg, parsed_seed) = parse_passkey_pkcs8_der(&ed_v0_der).unwrap();
        assert_eq!(parsed_alg, PasskeyAlgorithm::EdDsa);
        assert_eq!(*parsed_seed, ed_seed);

        let mut tampered_ed = ed_v0_der.clone();
        let last = tampered_ed.len() - 1;
        tampered_ed[last] ^= 0x01;
        assert!(parse_passkey_pkcs8_der(&tampered_ed).is_err());

        // 2. P-256 PKCS#8 version=0 with [1] IMPLICIT BIT STRING (0x81) public key.
        let p256_seed = [0x24u8; 32];
        let p256_sk = P256SigningKey::from_slice(&p256_seed).unwrap();
        let p256_pub = p256_sk.verifying_key().to_sec1_point(false);
        let mut ec_alg = Vec::new();
        der_push_tlv(&mut ec_alg, 0x06, OID_EC_PUBLIC_KEY).unwrap();
        der_push_tlv(&mut ec_alg, 0x06, OID_PRIME256V1).unwrap();
        let mut ec_priv_body = Vec::new();
        der_push_tlv(&mut ec_priv_body, 0x02, &[0x01]).unwrap();
        der_push_tlv(&mut ec_priv_body, 0x04, &p256_seed).unwrap();
        let mut ec_priv = Vec::new();
        der_push_tlv(&mut ec_priv, 0x30, &ec_priv_body).unwrap();
        let mut p256_bit = vec![0x00u8];
        p256_bit.extend_from_slice(p256_pub.as_bytes());
        let mut p256_body = Vec::new();
        der_push_tlv(&mut p256_body, 0x02, &[0x00]).unwrap(); // version = 0
        der_push_tlv(&mut p256_body, 0x30, &ec_alg).unwrap();
        der_push_tlv(&mut p256_body, 0x04, &ec_priv).unwrap();
        der_push_tlv(&mut p256_body, 0x81, &p256_bit).unwrap();
        let mut p256_v0_der = Vec::new();
        der_push_tlv(&mut p256_v0_der, 0x30, &p256_body).unwrap();

        let (parsed_p256_alg, parsed_p256_seed) = parse_passkey_pkcs8_der(&p256_v0_der).unwrap();
        assert_eq!(parsed_p256_alg, PasskeyAlgorithm::Es256);
        assert_eq!(*parsed_p256_seed, p256_seed);

        let mut tampered_p256 = p256_v0_der.clone();
        let last = tampered_p256.len() - 1;
        tampered_p256[last] ^= 0x01;
        assert!(parse_passkey_pkcs8_der(&tampered_p256).is_err());
    }

    #[test]
    fn cxf_exports_raw_base32_totp_and_reconstructs_structured_inbound_totp() {
        let origin = ParsedAutofillOrigin::parse("https://github.com").unwrap();
        let challenge = URL_SAFE_NO_PAD.encode([0x66u8; 32]);
        let user_handle = URL_SAFE_NO_PAD.encode([0x77u8; 16]);
        let created = create_passkey_credential(
            "github.com",
            "GitHub",
            &user_handle,
            "octocat@github.com",
            "Octocat",
            &challenge,
            &origin,
            PasskeyAlgorithm::Es256,
            1_750_000_000,
        )
        .unwrap();
        let orig_totp = "otpauth://totp/GitHub:octocat%40github.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60&issuer=GitHub";
        let orig_cfg = TotpConfig::parse(orig_totp).unwrap();

        let rec = VaultRecord {
            kind: RecordKind::Real,
            item_type: ItemType::Login,
            revision: 1,
            title: "GitHub".into(),
            username: "octocat@github.com".into(),
            password: "backup-pw".into(),
            totp: Some(orig_totp.into()),
            url: Some("https://github.com".into()),
            notes: None,
            tags: Vec::new(),
            favorite: false,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: crate::sync::HlcTimestamp::default(),
            updated_at_unix: 1_750_000_000,
            hlc: crate::sync::HlcTimestamp::default(),
            clocks: None,
            folder_id: None,
            personal_folder_id: None,
            trashed_at_unix: None,
            require_step_up: false,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: Some(created.credential.clone()),
        };

        // 1. Outbound CXF must emit raw uppercase Base32 `secret` (not `otpauth://...`).
        let (json_bytes, count) = export_fido_cxf_json(
            "acct-1",
            "Personal",
            &[(Uuid::new_v4(), rec)],
            1_750_000_100,
        )
        .unwrap();
        assert_eq!(count, 1);
        let parsed_json: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        let creds = parsed_json["accounts"][0]["items"][0]["credentials"]
            .as_array()
            .unwrap();
        let totp_cred = creds.iter().find(|c| c["type"] == "totp").unwrap();
        assert_eq!(totp_cred["secret"], "JBSWY3DPEHPK3PXP");
        assert!(!totp_cred["secret"].as_str().unwrap().contains("otpauth://"));
        assert_eq!(totp_cred["digits"], 8);
        assert_eq!(totp_cred["period"], 60);
        assert_eq!(totp_cred["algorithm"], "sha256");
        assert_eq!(totp_cred["issuer"], "GitHub");

        // 2. Inbound external CXF with `"totp"` preceding `"passkey"` reconstructs full metadata.
        let mut reordered = parsed_json.clone();
        reordered["accounts"][0]["items"][0]["credentials"]
            .as_array_mut()
            .unwrap()
            .reverse();
        let reordered_bytes = serde_json::to_vec(&reordered).unwrap();
        let bundle = parse_fido_cxf_json(&reordered_bytes, 1_750_000_200).unwrap();
        assert_eq!(bundle.records.len(), 1);
        let imported_totp = bundle.records[0].totp.as_deref().unwrap();
        let imported_cfg = TotpConfig::parse(imported_totp).unwrap();
        assert_eq!(imported_cfg.digits, 8);
        assert_eq!(imported_cfg.period, 60);
        assert_eq!(imported_cfg.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(imported_cfg.issuer.as_deref(), Some("GitHub"));
        assert_eq!(
            imported_cfg
                .generate_at(1_750_000_500)
                .unwrap()
                .code
                .as_str(),
            orig_cfg.generate_at(1_750_000_500).unwrap().code.as_str()
        );

        // 3. Invalid sibling TOTP parameters (e.g. digits=99 or algorithm="md5") are rejected safely.
        let mut bad_totp_doc = parsed_json;
        for c in bad_totp_doc["accounts"][0]["items"][0]["credentials"]
            .as_array_mut()
            .unwrap()
        {
            if c["type"] == "totp" {
                c["algorithm"] = serde_json::json!("md5");
            }
        }
        let bad_bundle =
            parse_fido_cxf_json(&serde_json::to_vec(&bad_totp_doc).unwrap(), 1_750_000_200)
                .unwrap();
        assert_eq!(bad_bundle.records.len(), 1);
        assert!(bad_bundle.records[0].totp.is_none());
    }

    #[test]
    fn cxf_imports_all_passkeys_from_multi_passkey_item() {
        let origin = ParsedAutofillOrigin::parse("https://app.example.com").unwrap();
        let challenge = URL_SAFE_NO_PAD.encode([0x88u8; 32]);
        let pk1 = create_passkey_credential(
            "example.com",
            "Example",
            &URL_SAFE_NO_PAD.encode([0x11u8; 16]),
            "alice@example.com",
            "Alice",
            &challenge,
            &origin,
            PasskeyAlgorithm::Es256,
            1_750_000_000,
        )
        .unwrap();
        let pk2 = create_passkey_credential(
            "example.com",
            "Example",
            &URL_SAFE_NO_PAD.encode([0x22u8; 16]),
            "alice-work@example.com",
            "Alice Work",
            &challenge,
            &origin,
            PasskeyAlgorithm::EdDsa,
            1_750_000_010,
        )
        .unwrap();

        let seed1: [u8; 32] =
            decode_b64url_bounded(&pk1.credential.private_key_seed_b64url, 32, 32)
                .unwrap()
                .try_into()
                .unwrap();
        let seed2: [u8; 32] =
            decode_b64url_bounded(&pk2.credential.private_key_seed_b64url, 32, 32)
                .unwrap()
                .try_into()
                .unwrap();
        let key1 = URL_SAFE_NO_PAD.encode(
            encode_passkey_pkcs8_der(PasskeyAlgorithm::Es256, &seed1)
                .unwrap()
                .as_slice(),
        );
        let key2 = URL_SAFE_NO_PAD.encode(
            encode_passkey_pkcs8_der(PasskeyAlgorithm::EdDsa, &seed2)
                .unwrap()
                .as_slice(),
        );

        let multi_doc = serde_json::json!({
            "version": { "major": 1, "minor": 0 },
            "timestamp": 1_750_000_100,
            "accounts": [{
                "id": "acct-multi",
                "items": [{
                    "title": "Example Multi-Passkey",
                    "scope": { "urls": ["https://app.example.com"] },
                    "tags": ["shared-team"],
                    "credentials": [
                        {
                            "type": "passkey",
                            "credentialId": pk1.credential.credential_id_b64url,
                            "rpId": "example.com",
                            "rpName": "Example",
                            "userName": "alice@example.com",
                            "userDisplayName": "Alice",
                            "userHandle": pk1.credential.user_handle_b64url,
                            "key": key1
                        },
                        {
                            "type": "passkey",
                            "credentialId": pk2.credential.credential_id_b64url,
                            "rpId": "example.com",
                            "rpName": "Example",
                            "userName": "alice-work@example.com",
                            "userDisplayName": "Alice Work",
                            "userHandle": pk2.credential.user_handle_b64url,
                            "key": key2
                        },
                        {
                            "type": "totp",
                            "secret": "JBSWY3DPEHPK3PXP",
                            "digits": 7,
                            "period": 45,
                            "algorithm": "sha512",
                            "issuer": "Example"
                        }
                    ]
                }]
            }]
        });

        let bundle =
            parse_fido_cxf_json(&serde_json::to_vec(&multi_doc).unwrap(), 1_750_000_200).unwrap();
        assert_eq!(bundle.records.len(), 2);
        assert_eq!(bundle.skipped_non_passkey_items, 0);
        assert_eq!(bundle.records[0].username, "alice@example.com");
        assert_eq!(bundle.records[1].username, "alice-work@example.com");
        for rec in &bundle.records {
            let pk = rec.passkey.as_ref().unwrap();
            let assertion = sign_passkey_assertion(pk, &pk.rp_id, &challenge, &origin).unwrap();
            assert!(!assertion.signature.is_empty());
            let totp = TotpConfig::parse(rec.totp.as_deref().unwrap()).unwrap();
            assert_eq!(totp.digits, 7);
            assert_eq!(totp.period, 45);
            assert_eq!(totp.algorithm, TotpAlgorithm::Sha512);
        }

        // Long CJK issuer + long title must still import TOTP cleanly without exceeding 2048 chars.
        let mut long_meta_doc = multi_doc.clone();
        long_meta_doc["accounts"][0]["items"][0]["title"] =
            serde_json::json!("タイトル".repeat(500));
        long_meta_doc["accounts"][0]["items"][0]["credentials"][2]["issuer"] =
            serde_json::json!("発行者".repeat(42));
        let long_bundle =
            parse_fido_cxf_json(&serde_json::to_vec(&long_meta_doc).unwrap(), 1_750_000_200)
                .unwrap();
        assert_eq!(long_bundle.records.len(), 2);
        for rec in &long_bundle.records {
            let totp = TotpConfig::parse(rec.totp.as_deref().unwrap()).unwrap();
            assert_eq!(totp.digits, 7);
            assert_eq!(totp.period, 45);
            assert_eq!(totp.algorithm, TotpAlgorithm::Sha512);
        }

        // Per-item passkey cap (> MAX_PASSKEYS_PER_CXF_ITEM) and credential cap must fail closed.
        let mut fanout_creds = Vec::new();
        for _ in 0..=MAX_PASSKEYS_PER_CXF_ITEM {
            fanout_creds.push(multi_doc["accounts"][0]["items"][0]["credentials"][0].clone());
        }
        let fanout_doc = serde_json::json!({
            "version": { "major": 1, "minor": 0 },
            "accounts": [{ "id": "a", "items": [{ "title": "Flood", "credentials": fanout_creds }] }]
        });
        assert!(
            parse_fido_cxf_json(&serde_json::to_vec(&fanout_doc).unwrap(), 1_750_000_200).is_err()
        );

        // Per-item credential cap (> MAX_CREDENTIALS_PER_CXF_ITEM) must fail closed even on empty entries.
        let dummy_creds = vec![serde_json::json!({}); MAX_CREDENTIALS_PER_CXF_ITEM + 1];
        let dummy_doc = serde_json::json!({
            "version": { "major": 1, "minor": 0 },
            "accounts": [{ "id": "a", "items": [{ "title": "FloodCreds", "credentials": dummy_creds }] }]
        });
        assert!(
            parse_fido_cxf_json(&serde_json::to_vec(&dummy_doc).unwrap(), 1_750_000_200).is_err()
        );

        // Cumulative expanded-byte cap must block quadratic password*passkeys amplification.
        let big_password = "A".repeat(MAX_ITEM_PASSWORD_BYTES);
        let mut amp_creds = vec![serde_json::json!({
            "type": "basic-auth",
            "username": "alice",
            "password": big_password
        })];
        for _ in 0..MAX_PASSKEYS_PER_CXF_ITEM {
            amp_creds.push(multi_doc["accounts"][0]["items"][0]["credentials"][0].clone());
        }
        let amp_item = serde_json::json!({ "title": "Amp", "credentials": amp_creds });
        let amp_doc = serde_json::json!({
            "version": { "major": 1, "minor": 0 },
            "accounts": [{ "id": "a", "items": [amp_item.clone(), amp_item] }]
        });
        assert!(
            parse_fido_cxf_json(&serde_json::to_vec(&amp_doc).unwrap(), 1_750_000_200).is_err()
        );
    }
}
