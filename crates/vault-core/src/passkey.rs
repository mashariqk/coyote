// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust (`#![forbid(unsafe_code)]`) synced WebAuthn / FIDO2 passkey cryptography, canonical
//! RFC 8949 CBOR `COSE_Key` / `attestationObject` encoding, and strict `psl` + `idna` `rpId`
//! verification shared across `coyoted`, Chrome/Firefox extensions, and iOS/Android AutoFill.
//!
//! Security invariants:
//! - Uses exclusively `p256` (`ES256`, COSE alg `-7`) and `ed25519-dalek` (`EdDSA`, COSE alg `-8`)
//!   with zero new external crates and zero raw `unsafe`.
//! - Stores private key seeds in `Zeroizing` buffers and zeroizes `PasskeyCredential` on drop.
//! - Rejects ALL IPv4/IPv6 literals and bare public suffixes (`com`, `co.uk`, `github.io`) as
//!   `rpId` values, and requires `https://` origins (or exact `localhost`).
//! - Emits constant `signCount = 0` so multi-device synced passkeys never trip clone-detection
//!   lockouts across desktop, browser, and mobile clients.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as P256Signer,
};
use psl::{List, Psl};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    autofill::{ParsedAutofillOrigin, normalize_dns_host},
    envelope::valid_text,
};

/// Minimum decoded byte length of a WebAuthn `credentialId` (`16` bytes).
pub const MIN_PASSKEY_CREDENTIAL_ID_BYTES: usize = 16;
/// Maximum decoded byte length of a WebAuthn `credentialId` (`64` bytes).
pub const MAX_PASSKEY_CREDENTIAL_ID_BYTES: usize = 64;
/// Generated `credentialId` byte width (`32` bytes).
pub const GENERATED_PASSKEY_CREDENTIAL_ID_BYTES: usize = 32;
/// Minimum decoded byte length of a WebAuthn `user.id` handle (`1` byte).
pub const MIN_PASSKEY_USER_HANDLE_BYTES: usize = 1;
/// Maximum decoded byte length of a WebAuthn `user.id` handle (`64` bytes).
pub const MAX_PASSKEY_USER_HANDLE_BYTES: usize = 64;
/// Minimum decoded byte length of a WebAuthn ceremony `challenge` (`16` bytes).
pub const MIN_PASSKEY_CHALLENGE_BYTES: usize = 16;
/// Maximum decoded byte length of a WebAuthn ceremony `challenge` (`128` bytes).
pub const MAX_PASSKEY_CHALLENGE_BYTES: usize = 128;
/// Maximum UTF-8 character count for `rp_name`, `user_name`, or `user_display_name` (`256`).
pub const MAX_PASSKEY_LABEL_CHARS: usize = 256;
/// Maximum serialized byte length for a `COSE_Key` public key blob (`256` bytes).
pub const MAX_PASSKEY_COSE_BYTES: usize = 256;
/// Authenticator data flags for synced user-present, user-verified, backup-eligible, backed-up passkeys.
pub const WEBAUTHN_FLAGS_ASSERTION: u8 = 0x01 | 0x04 | 0x08 | 0x10;
/// Authenticator data flags for registration including `AT` (`0x40`) attested credential data.
pub const WEBAUTHN_FLAGS_ATTESTATION: u8 = WEBAUTHN_FLAGS_ASSERTION | 0x40;

/// Supported WebAuthn / COSE signature algorithms for synced Coyote passkeys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyAlgorithm {
    /// NIST P-256 ECDSA with SHA-256 (`COSE alg = -7`, ASN.1 DER signature).
    Es256,
    /// Pure Ed25519 (`COSE alg = -8`, 64-byte signature).
    EdDsa,
}

impl PasskeyAlgorithm {
    /// Returns the numeric IANA COSE algorithm identifier (`-7` for ES256, `-8` for EdDSA).
    ///
    /// # Arguments
    /// * `self` - Algorithm variant.
    ///
    /// # Returns
    /// Signed COSE algorithm integer (`-7` or `-8`).
    pub const fn cose_alg(self) -> i32 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
        }
    }

    /// Parses a numeric IANA COSE algorithm identifier into [`PasskeyAlgorithm`].
    ///
    /// # Arguments
    /// * `alg` - COSE algorithm integer from WebAuthn `pubKeyCredParams`.
    ///
    /// # Returns
    /// `Some(PasskeyAlgorithm)` for `-7` or `-8`, otherwise `None`.
    pub const fn from_cose_alg(alg: i32) -> Option<Self> {
        match alg {
            -7 => Some(Self::Es256),
            -8 => Some(Self::EdDsa),
            _ => None,
        }
    }

    /// Returns the canonical lowercase wire name (`"es256"` or `"eddsa"`).
    ///
    /// # Arguments
    /// * `self` - Algorithm variant.
    ///
    /// # Returns
    /// Static algorithm string slice.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "es256",
            Self::EdDsa => "eddsa",
        }
    }
}

/// Encrypted WebAuthn passkey material stored strictly inside `ItemType::Login` `VaultRecord`s.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasskeyCredential {
    /// Base64URL (no padding) WebAuthn credential ID (`16..=64` decoded bytes).
    pub credential_id_b64url: String,
    /// Canonical lowercase ASCII/Punycode Relying Party ID (`<= 253` bytes, never an IP literal).
    pub rp_id: String,
    /// Display name of the Relying Party (`<= 256` chars).
    pub rp_name: String,
    /// Base64URL (no padding) WebAuthn `user.id` handle (`1..=64` decoded bytes).
    pub user_handle_b64url: String,
    /// Account username / email reported by the Relying Party (`<= 256` chars).
    pub user_name: String,
    /// Friendly user display name reported by the Relying Party (`<= 256` chars).
    pub user_display_name: String,
    /// Signature algorithm (`Es256` or `EdDsa`).
    pub algorithm: PasskeyAlgorithm,
    /// Base64URL (no padding) 32-byte private key seed (P-256 scalar or Ed25519 seed).
    pub private_key_seed_b64url: String,
    /// Base64URL (no padding) deterministic RFC 8949 CBOR `COSE_Key` public key.
    pub public_key_cose_b64url: String,
    /// Creation timestamp (Unix seconds).
    #[zeroize(skip)]
    pub created_at_unix: i64,
}

impl std::fmt::Debug for PasskeyCredential {
    /// Formats [`PasskeyCredential`] redacting private key seed and user identity fields.
    ///
    /// # Arguments
    /// * `&self` - Passkey credential to format.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// [`std::fmt::Result`].
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasskeyCredential")
            .field("credential_id_b64url", &self.credential_id_b64url)
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field("user_handle_b64url", &"[REDACTED]")
            .field("user_name", &"[REDACTED]")
            .field("user_display_name", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("private_key_seed_b64url", &"[REDACTED]")
            .field("public_key_cose_b64url", &self.public_key_cose_b64url)
            .field("created_at_unix", &self.created_at_unix)
            .finish()
    }
}

/// Output produced by [`create_passkey_credential`] for WebAuthn `navigator.credentials.create`.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CreatedPasskeyResult {
    /// Persisted [`PasskeyCredential`] ready to store on a `VaultRecord`.
    pub credential: PasskeyCredential,
    /// Canonical `clientDataJSON` UTF-8 bytes built from the verified caller origin.
    #[zeroize(skip)]
    pub client_data_json: Vec<u8>,
    /// WebAuthn `authenticatorData` bytes including attested credential data.
    #[zeroize(skip)]
    pub authenticator_data: Vec<u8>,
    /// Canonical RFC 8949 CBOR `"none"` `attestationObject` bytes.
    #[zeroize(skip)]
    pub attestation_object: Vec<u8>,
    /// Canonical RFC 8949 CBOR `COSE_Key` public key bytes.
    #[zeroize(skip)]
    pub public_key_cose: Vec<u8>,
}

/// Output produced by [`sign_passkey_assertion`] for WebAuthn `navigator.credentials.get`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyAssertionOutput {
    /// Base64URL (no padding) credential ID.
    pub credential_id_b64url: String,
    /// Base64URL (no padding) user handle bytes.
    pub user_handle_b64url: String,
    /// WebAuthn `authenticatorData` bytes (`37` bytes: `rpIdHash || flags || signCount`).
    pub authenticator_data: Vec<u8>,
    /// Canonical `clientDataJSON` UTF-8 bytes signed by this assertion.
    pub client_data_json: Vec<u8>,
    /// Signature bytes (`ES256` ASN.1 DER or `EdDSA` 64-byte raw signature).
    pub signature: Vec<u8>,
}

impl PasskeyCredential {
    /// Validates all structural, length, Base64URL, domain, and key-consistency invariants of
    /// [`PasskeyCredential`] prior to persistence or sync merge.
    ///
    /// # Arguments
    /// * `&self` - Candidate passkey credential.
    ///
    /// # Returns
    /// `Ok(())` when valid, or [`VaultError::Crypto`] when malformed or inconsistent.
    pub fn validate(&self) -> Result<(), VaultError> {
        let cred_id = decode_b64url_bounded(
            &self.credential_id_b64url,
            MIN_PASSKEY_CREDENTIAL_ID_BYTES,
            MAX_PASSKEY_CREDENTIAL_ID_BYTES,
        )?;
        let _ = cred_id;
        let _ = decode_b64url_bounded(
            &self.user_handle_b64url,
            MIN_PASSKEY_USER_HANDLE_BYTES,
            MAX_PASSKEY_USER_HANDLE_BYTES,
        )?;
        let canonical_rp = normalize_and_validate_rp_id(&self.rp_id)?;
        if canonical_rp != self.rp_id {
            return Err(VaultError::Crypto("non-canonical passkey rp_id"));
        }
        if !valid_text(&self.rp_name, MAX_PASSKEY_LABEL_CHARS, true, false)
            || !valid_text(&self.user_name, MAX_PASSKEY_LABEL_CHARS, true, false)
            || !valid_text(
                &self.user_display_name,
                MAX_PASSKEY_LABEL_CHARS,
                true,
                false,
            )
            || self.created_at_unix < 0
        {
            return Err(VaultError::Crypto("invalid passkey metadata bounds"));
        }
        let seed_raw = Zeroizing::new(decode_b64url_bounded(
            &self.private_key_seed_b64url,
            32,
            32,
        )?);
        if seed_raw.len() != 32 {
            return Err(VaultError::Crypto("invalid passkey seed length"));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&seed_raw);
        let cose_stored =
            decode_b64url_bounded(&self.public_key_cose_b64url, 1, MAX_PASSKEY_COSE_BYTES)?;
        let cose_expected = derive_cose_public_key(self.algorithm, &seed)?;
        if cose_stored != cose_expected {
            return Err(VaultError::Crypto(
                "passkey public key does not match private seed",
            ));
        }
        Ok(())
    }
}

/// Validates and canonicalizes a WebAuthn `rpId` string, strictly rejecting ALL IPv4/IPv6
/// literals, schemes, ports, paths, trailing dots, and bare public suffixes (`com`, `co.uk`, etc.).
///
/// # Arguments
/// * `raw_rp_id` - Candidate Relying Party identifier.
///
/// # Returns
/// Canonical lowercase ASCII/Punycode `rpId` string, or [`VaultError::Serialization`].
pub fn normalize_and_validate_rp_id(raw_rp_id: &str) -> Result<String, VaultError> {
    let trimmed = raw_rp_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains([':', '/', '?', '#', '@', '[', ']', ' ', '\t', '\r', '\n'])
        || trimmed.ends_with('.')
        || trimmed.starts_with('.')
        || trimmed.parse::<core::net::IpAddr>().is_ok()
    {
        return Err(VaultError::Serialization);
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok("localhost".to_owned());
    }
    let canonical = normalize_dns_host(trimmed).ok_or(VaultError::Serialization)?;
    if canonical.parse::<core::net::IpAddr>().is_ok() || canonical.len() > 253 {
        return Err(VaultError::Serialization);
    }
    if canonical == "localhost" {
        return Ok(canonical);
    }
    let Some(domain) = List.domain(canonical.as_bytes()) else {
        return Err(VaultError::Serialization);
    };
    let suffix = domain.suffix();
    if !suffix.is_known() || domain.as_bytes() == suffix.as_bytes() {
        return Err(VaultError::Serialization);
    }
    let domain_str =
        std::str::from_utf8(domain.as_bytes()).map_err(|_| VaultError::Serialization)?;
    // Reject bare public suffixes or domains lacking a registrable label.
    if domain_str.is_empty() || !domain_str.contains('.') {
        return Err(VaultError::Serialization);
    }
    // Reject all-numeric final labels (e.g., decimal/hex IPv4 aliases like `2130706433`).
    if let Some(last_label) = canonical.rsplit('.').next()
        && last_label.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(VaultError::Serialization);
    }
    Ok(canonical)
}

/// Verifies that `rp_id` is authorized for `request_origin` per WebAuthn Level 2, rejecting ALL
/// IP literals, bare public suffixes, non-HTTPS origins (except exact `localhost`), cross-domain
/// origins, and unverified `android://` origins without a verified web origin.
///
/// # Arguments
/// * `rp_id` - Requested Relying Party ID string.
/// * `request_origin` - Verified [`ParsedAutofillOrigin`] of the caller tab or verified browser.
///
/// # Returns
/// Canonicalized effective `rpId` string, or [`VaultError::Serialization`].
pub fn verify_rp_id_for_origin(
    rp_id: &str,
    request_origin: &ParsedAutofillOrigin,
) -> Result<String, VaultError> {
    let ParsedAutofillOrigin::Web { scheme, host, .. } = request_origin else {
        return Err(VaultError::Serialization);
    };
    if scheme != "https" && host != "localhost" {
        return Err(VaultError::Serialization);
    }
    let canonical_rp = normalize_and_validate_rp_id(rp_id)?;
    let matches = if host == &canonical_rp {
        true
    } else if canonical_rp == "localhost" {
        false
    } else {
        host.len() > canonical_rp.len() + 1
            && host.ends_with(&canonical_rp)
            && host.as_bytes().get(host.len() - canonical_rp.len() - 1) == Some(&b'.')
    };
    if !matches {
        return Err(VaultError::Serialization);
    }
    Ok(canonical_rp)
}

/// Generates a new synced WebAuthn passkey bound to `request_origin` and constructs its canonical
/// `clientDataJSON`, `authenticatorData`, and `"none"` `attestationObject`.
///
/// # Arguments
/// * `rp_id` - Relying Party ID requested by the page/app (validated against `request_origin`).
/// * `rp_name` - Human-readable Relying Party display name.
/// * `user_handle_b64url` - Base64URL (no-pad) WebAuthn `user.id` bytes (`1..=64` bytes).
/// * `user_name` - Account username / email.
/// * `user_display_name` - Friendly user display name.
/// * `challenge_b64url` - Base64URL (no-pad) WebAuthn challenge (`16..=128` decoded bytes).
/// * `request_origin` - Verified caller [`ParsedAutofillOrigin`].
/// * `algorithm` - Requested [`PasskeyAlgorithm`] (`Es256` or `EdDsa`).
/// * `now_unix` - Current wall-clock Unix timestamp in seconds supplied by the caller.
///
/// # Returns
/// [`CreatedPasskeyResult`] containing the persisted credential and WebAuthn ceremony payloads.
#[expect(clippy::too_many_arguments)]
pub fn create_passkey_credential(
    rp_id: &str,
    rp_name: &str,
    user_handle_b64url: &str,
    user_name: &str,
    user_display_name: &str,
    challenge_b64url: &str,
    request_origin: &ParsedAutofillOrigin,
    algorithm: PasskeyAlgorithm,
    now_unix: i64,
) -> Result<CreatedPasskeyResult, VaultError> {
    let effective_rp_id = verify_rp_id_for_origin(rp_id, request_origin)?;
    let _ = decode_b64url_bounded(
        user_handle_b64url,
        MIN_PASSKEY_USER_HANDLE_BYTES,
        MAX_PASSKEY_USER_HANDLE_BYTES,
    )?;
    if !valid_text(rp_name, MAX_PASSKEY_LABEL_CHARS, true, false)
        || !valid_text(user_name, MAX_PASSKEY_LABEL_CHARS, true, false)
        || !valid_text(user_display_name, MAX_PASSKEY_LABEL_CHARS, true, false)
        || now_unix < 0
    {
        return Err(VaultError::Serialization);
    }
    let canonical_origin = request_origin.canonical_origin();
    let client_data_json =
        build_client_data_json("webauthn.create", challenge_b64url, &canonical_origin)?;

    let mut cred_id = [0u8; GENERATED_PASSKEY_CREDENTIAL_ID_BYTES];
    getrandom::fill(&mut cred_id).map_err(|_| VaultError::Rng)?;
    let seed = generate_valid_key_seed(algorithm)?;
    let public_key_cose = derive_cose_public_key(algorithm, &seed)?;
    let authenticator_data =
        build_authenticator_data(&effective_rp_id, Some((&cred_id, &public_key_cose)))?;
    let attestation_object = encode_none_attestation_object(&authenticator_data);

    let credential = PasskeyCredential {
        credential_id_b64url: URL_SAFE_NO_PAD.encode(cred_id),
        rp_id: effective_rp_id,
        rp_name: rp_name.to_owned(),
        user_handle_b64url: user_handle_b64url.to_owned(),
        user_name: user_name.to_owned(),
        user_display_name: user_display_name.to_owned(),
        algorithm,
        private_key_seed_b64url: URL_SAFE_NO_PAD.encode(seed.as_slice()),
        public_key_cose_b64url: URL_SAFE_NO_PAD.encode(&public_key_cose),
        created_at_unix: now_unix,
    };
    credential.validate()?;

    Ok(CreatedPasskeyResult {
        credential,
        client_data_json,
        authenticator_data,
        attestation_object,
        public_key_cose,
    })
}

/// Signs a WebAuthn assertion over `authenticatorData || SHA256(client_data_json)` after confirming
/// `passkey.rp_id == effective_rp_id` and `effective_rp_id` is valid for `request_origin`.
///
/// # Arguments
/// * `passkey` - Stored [`PasskeyCredential`] decrypted from a `VaultRecord`.
/// * `rp_id` - Relying Party ID requested by the ceremony.
/// * `challenge_b64url` - Base64URL (no-pad) ceremony challenge (`16..=128` decoded bytes).
/// * `request_origin` - Verified caller [`ParsedAutofillOrigin`].
///
/// # Returns
/// [`PasskeyAssertionOutput`] containing `authenticatorData`, canonical `clientDataJSON`, and signature.
pub fn sign_passkey_assertion(
    passkey: &PasskeyCredential,
    rp_id: &str,
    challenge_b64url: &str,
    request_origin: &ParsedAutofillOrigin,
) -> Result<PasskeyAssertionOutput, VaultError> {
    let effective_rp_id = verify_rp_id_for_origin(rp_id, request_origin)?;
    if passkey.rp_id != effective_rp_id {
        return Err(VaultError::AuthenticationFailed);
    }
    passkey.validate()?;
    let canonical_origin = request_origin.canonical_origin();
    let client_data_json =
        build_client_data_json("webauthn.get", challenge_b64url, &canonical_origin)?;
    let client_data_hash = Sha256::digest(&client_data_json);
    let mut out = sign_passkey_assertion_with_client_data_hash(
        passkey,
        &effective_rp_id,
        client_data_hash.as_slice(),
    )?;
    out.client_data_json = client_data_json;
    Ok(out)
}

/// Generates a new synced WebAuthn passkey bound directly to a platform-supplied 32-byte
/// `client_data_hash` (for Apple `ASPasskeyCredentialRequest.clientDataHash` on iOS 17+).
///
/// Unlike [`create_passkey_credential`], this does not synthesize a `clientDataJSON` document;
/// `result.client_data_json` is left empty so callers return the OS-supplied hash verbatim.
///
/// # Arguments
/// * `rp_id` - Relying Party ID validated via [`verify_rp_id_for_origin`].
/// * `rp_name` - Human-readable Relying Party display name.
/// * `user_handle_b64url` - Base64URL (no-pad) WebAuthn `user.id` bytes (`1..=64` bytes).
/// * `user_name` - Account username / email.
/// * `user_display_name` - Friendly user display name.
/// * `client_data_hash` - Exact 32-byte `SHA-256(clientDataJSON)` supplied by the OS.
/// * `request_origin` - Verified caller [`ParsedAutofillOrigin`].
/// * `algorithm` - Requested [`PasskeyAlgorithm`] (`Es256` or `EdDsa`).
/// * `now_unix` - Current wall-clock Unix timestamp in seconds supplied by the caller.
///
/// # Returns
/// [`CreatedPasskeyResult`] with empty `client_data_json` and canonical `"none"` attestation.
#[expect(clippy::too_many_arguments)]
pub fn create_passkey_with_client_data_hash(
    rp_id: &str,
    rp_name: &str,
    user_handle_b64url: &str,
    user_name: &str,
    user_display_name: &str,
    client_data_hash: &[u8],
    request_origin: &ParsedAutofillOrigin,
    algorithm: PasskeyAlgorithm,
    now_unix: i64,
) -> Result<CreatedPasskeyResult, VaultError> {
    if client_data_hash.len() != 32 {
        return Err(VaultError::Serialization);
    }
    let effective_rp_id = verify_rp_id_for_origin(rp_id, request_origin)?;
    let _ = decode_b64url_bounded(
        user_handle_b64url,
        MIN_PASSKEY_USER_HANDLE_BYTES,
        MAX_PASSKEY_USER_HANDLE_BYTES,
    )?;
    if !valid_text(rp_name, MAX_PASSKEY_LABEL_CHARS, true, false)
        || !valid_text(user_name, MAX_PASSKEY_LABEL_CHARS, true, false)
        || !valid_text(user_display_name, MAX_PASSKEY_LABEL_CHARS, true, false)
        || now_unix < 0
    {
        return Err(VaultError::Serialization);
    }
    let mut cred_id = [0u8; GENERATED_PASSKEY_CREDENTIAL_ID_BYTES];
    getrandom::fill(&mut cred_id).map_err(|_| VaultError::Rng)?;
    let seed = generate_valid_key_seed(algorithm)?;
    let public_key_cose = derive_cose_public_key(algorithm, &seed)?;
    let authenticator_data =
        build_authenticator_data(&effective_rp_id, Some((&cred_id, &public_key_cose)))?;
    let attestation_object = encode_none_attestation_object(&authenticator_data);

    let credential = PasskeyCredential {
        credential_id_b64url: URL_SAFE_NO_PAD.encode(cred_id),
        rp_id: effective_rp_id,
        rp_name: rp_name.to_owned(),
        user_handle_b64url: user_handle_b64url.to_owned(),
        user_name: user_name.to_owned(),
        user_display_name: user_display_name.to_owned(),
        algorithm,
        private_key_seed_b64url: URL_SAFE_NO_PAD.encode(seed.as_slice()),
        public_key_cose_b64url: URL_SAFE_NO_PAD.encode(&public_key_cose),
        created_at_unix: now_unix,
    };
    credential.validate()?;

    Ok(CreatedPasskeyResult {
        credential,
        client_data_json: Vec::new(),
        authenticator_data,
        attestation_object,
        public_key_cose,
    })
}

/// Signs a WebAuthn assertion directly over `authenticatorData || client_data_hash` for OS
/// APIs that supply a pre-hashed 32-byte `SHA-256(clientDataJSON)` (such as iOS 17+
/// `ASPasskeyCredentialRequest.clientDataHash`).
///
/// # Arguments
/// * `passkey` - Stored [`PasskeyCredential`] decrypted from a `VaultRecord`.
/// * `effective_rp_id` - Already-validated canonical Relying Party ID.
/// * `client_data_hash` - Exact 32-byte `SHA-256(clientDataJSON)` digest.
///
/// # Returns
/// [`PasskeyAssertionOutput`] with empty `client_data_json` and signature over
/// `authenticatorData || client_data_hash`.
pub fn sign_passkey_assertion_with_client_data_hash(
    passkey: &PasskeyCredential,
    effective_rp_id: &str,
    client_data_hash: &[u8],
) -> Result<PasskeyAssertionOutput, VaultError> {
    if client_data_hash.len() != 32 {
        return Err(VaultError::Serialization);
    }
    let canonical_rp = normalize_and_validate_rp_id(effective_rp_id)?;
    if passkey.rp_id != canonical_rp {
        return Err(VaultError::AuthenticationFailed);
    }
    passkey.validate()?;
    let authenticator_data = build_authenticator_data(&canonical_rp, None)?;

    let mut message = Vec::with_capacity(authenticator_data.len() + client_data_hash.len());
    message.extend_from_slice(&authenticator_data);
    message.extend_from_slice(client_data_hash);

    let seed_raw = Zeroizing::new(decode_b64url_bounded(
        &passkey.private_key_seed_b64url,
        32,
        32,
    )?);
    if seed_raw.len() != 32 {
        return Err(VaultError::Crypto("invalid passkey seed length"));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&seed_raw);

    let signature = match passkey.algorithm {
        PasskeyAlgorithm::Es256 => {
            let signing_key = P256SigningKey::from_slice(seed.as_slice())
                .map_err(|_| VaultError::Crypto("invalid ES256 passkey scalar"))?;
            let sig: P256Signature = signing_key.sign(&message);
            sig.to_der().as_bytes().to_vec()
        }
        PasskeyAlgorithm::EdDsa => {
            let signing_key = Ed25519SigningKey::from_bytes(&seed);
            signing_key.sign(&message).to_bytes().to_vec()
        }
    };

    Ok(PasskeyAssertionOutput {
        credential_id_b64url: passkey.credential_id_b64url.clone(),
        user_handle_b64url: passkey.user_handle_b64url.clone(),
        authenticator_data,
        client_data_json: Vec::new(),
        signature,
    })
}

/// Builds canonical WebAuthn `clientDataJSON` UTF-8 bytes using a verified caller origin.
///
/// # Arguments
/// * `ceremony_type` - Strictly `"webauthn.create"` or `"webauthn.get"`.
/// * `challenge_b64url` - Base64URL (no-pad) challenge (`16..=128` decoded bytes).
/// * `canonical_origin` - Verified canonical origin string from [`ParsedAutofillOrigin::canonical_origin`].
///
/// # Returns
/// Canonical UTF-8 `clientDataJSON` bytes, or [`VaultError::Serialization`].
pub fn build_client_data_json(
    ceremony_type: &str,
    challenge_b64url: &str,
    canonical_origin: &str,
) -> Result<Vec<u8>, VaultError> {
    if ceremony_type != "webauthn.create" && ceremony_type != "webauthn.get" {
        return Err(VaultError::Serialization);
    }
    let _ = decode_b64url_bounded(
        challenge_b64url,
        MIN_PASSKEY_CHALLENGE_BYTES,
        MAX_PASSKEY_CHALLENGE_BYTES,
    )?;
    if canonical_origin.is_empty()
        || canonical_origin.len() > 2048
        || canonical_origin.chars().any(char::is_control)
    {
        return Err(VaultError::Serialization);
    }
    let type_json = serde_json::to_string(ceremony_type).map_err(|_| VaultError::Serialization)?;
    let chal_json =
        serde_json::to_string(challenge_b64url).map_err(|_| VaultError::Serialization)?;
    let origin_json =
        serde_json::to_string(canonical_origin).map_err(|_| VaultError::Serialization)?;
    Ok(format!(
        "{{\"type\":{type_json},\"challenge\":{chal_json},\"origin\":{origin_json},\"crossOrigin\":false}}"
    )
    .into_bytes())
}

/// Builds WebAuthn `authenticatorData` (`rpIdHash[32] || flags[1] || signCount=0[4] [|| attested]`).
///
/// # Arguments
/// * `rp_id` - Canonical Relying Party ID string.
/// * `attested` - Optional `(credential_id, cose_public_key_bytes)` for `webauthn.create`.
///
/// # Returns
/// Serialized `authenticatorData` bytes, or [`VaultError::Serialization`].
pub fn build_authenticator_data(
    rp_id: &str,
    attested: Option<(&[u8], &[u8])>,
) -> Result<Vec<u8>, VaultError> {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut out =
        Vec::with_capacity(37 + attested.map_or(0, |(cid, cose)| 16 + 2 + cid.len() + cose.len()));
    out.extend_from_slice(&rp_hash);
    if let Some((cred_id, cose_pub)) = attested {
        let cred_len = u16::try_from(cred_id.len()).map_err(|_| VaultError::Serialization)?;
        if cred_id.len() < MIN_PASSKEY_CREDENTIAL_ID_BYTES
            || cred_id.len() > MAX_PASSKEY_CREDENTIAL_ID_BYTES
            || cose_pub.is_empty()
            || cose_pub.len() > MAX_PASSKEY_COSE_BYTES
        {
            return Err(VaultError::Serialization);
        }
        out.push(WEBAUTHN_FLAGS_ATTESTATION);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&[0u8; 16]); // AAGUID = all zeros for synced passkey
        out.extend_from_slice(&cred_len.to_be_bytes());
        out.extend_from_slice(cred_id);
        out.extend_from_slice(cose_pub);
    } else {
        out.push(WEBAUTHN_FLAGS_ASSERTION);
        out.extend_from_slice(&0u32.to_be_bytes());
    }
    Ok(out)
}

/// Encodes a canonical RFC 8949 CBOR `"none"` WebAuthn `attestationObject`.
///
/// Keys are emitted in canonical CBOR byte-length-then-lexicographical order:
/// `"fmt"` (3 B), `"attStmt"` (7 B), `"authData"` (8 B).
///
/// # Arguments
/// * `auth_data` - Serialized `authenticatorData` bytes.
///
/// # Returns
/// Canonical CBOR bytes for `{"fmt": "none", "attStmt": {}, "authData": bstr(auth_data)}`.
pub fn encode_none_attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + auth_data.len());
    out.push(0xa3); // map(3)
    cbor_push_tstr(&mut out, "fmt");
    cbor_push_tstr(&mut out, "none");
    cbor_push_tstr(&mut out, "attStmt");
    out.push(0xa0); // map(0)
    cbor_push_tstr(&mut out, "authData");
    cbor_push_bstr(&mut out, auth_data);
    out
}

/// Derives a canonical RFC 8949 CBOR `COSE_Key` public key from a 32-byte private key seed.
///
/// # Arguments
/// * `algorithm` - [`PasskeyAlgorithm`] (`Es256` or `EdDsa`).
/// * `seed` - 32-byte private scalar (`Es256`) or Ed25519 seed (`EdDsa`).
///
/// # Returns
/// Canonical CBOR `COSE_Key` bytes, or [`VaultError::Crypto`] on invalid scalar.
pub(crate) fn derive_cose_public_key(
    algorithm: PasskeyAlgorithm,
    seed: &[u8; 32],
) -> Result<Vec<u8>, VaultError> {
    match algorithm {
        PasskeyAlgorithm::Es256 => {
            let signing_key = P256SigningKey::from_slice(seed)
                .map_err(|_| VaultError::Crypto("invalid ES256 passkey scalar"))?;
            let encoded = signing_key.verifying_key().to_sec1_point(false);
            let x = encoded
                .x()
                .ok_or(VaultError::Crypto("missing P-256 X coordinate"))?;
            let y = encoded
                .y()
                .ok_or(VaultError::Crypto("missing P-256 Y coordinate"))?;
            let mut out = Vec::with_capacity(80);
            out.push(0xa5); // map(5)
            // Canonical CBOR key order: 1, 3, -1, -2, -3
            cbor_push_uint(&mut out, 1); // kty
            cbor_push_uint(&mut out, 2); // EC2
            cbor_push_uint(&mut out, 3); // alg
            cbor_push_nint(&mut out, -7); // ES256
            cbor_push_nint(&mut out, -1); // crv
            cbor_push_uint(&mut out, 1); // P-256
            cbor_push_nint(&mut out, -2); // x
            cbor_push_bstr(&mut out, x.as_slice());
            cbor_push_nint(&mut out, -3); // y
            cbor_push_bstr(&mut out, y.as_slice());
            Ok(out)
        }
        PasskeyAlgorithm::EdDsa => {
            let signing_key = Ed25519SigningKey::from_bytes(seed);
            let pk = signing_key.verifying_key().to_bytes();
            let mut out = Vec::with_capacity(48);
            out.push(0xa4); // map(4)
            // Canonical CBOR key order: 1, 3, -1, -2
            cbor_push_uint(&mut out, 1); // kty
            cbor_push_uint(&mut out, 1); // OKP
            cbor_push_uint(&mut out, 3); // alg
            cbor_push_nint(&mut out, -8); // EdDSA
            cbor_push_nint(&mut out, -1); // crv
            cbor_push_uint(&mut out, 6); // Ed25519
            cbor_push_nint(&mut out, -2); // x
            cbor_push_bstr(&mut out, &pk);
            Ok(out)
        }
    }
}

/// Generates a fresh 32-byte CSPRNG private key seed validated for `algorithm`.
///
/// # Arguments
/// * `algorithm` - Target [`PasskeyAlgorithm`].
///
/// # Returns
/// `Zeroizing<[u8; 32]>` valid private seed, or [`VaultError::Rng`].
fn generate_valid_key_seed(algorithm: PasskeyAlgorithm) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    for _ in 0..16 {
        getrandom::fill(seed.as_mut()).map_err(|_| VaultError::Rng)?;
        match algorithm {
            PasskeyAlgorithm::Es256 => {
                if P256SigningKey::from_slice(seed.as_slice()).is_ok() {
                    return Ok(seed);
                }
            }
            PasskeyAlgorithm::EdDsa => return Ok(seed),
        }
    }
    Err(VaultError::Rng)
}

/// Decodes a Base64URL (no-pad) string verifying exact byte bounds `[min_len, max_len]`.
///
/// # Arguments
/// * `raw` - Base64URL-encoded input string (must not contain padding or whitespace).
/// * `min_len` - Minimum allowed decoded byte length.
/// * `max_len` - Maximum allowed decoded byte length.
///
/// # Returns
/// Decoded `Vec<u8>`, or [`VaultError::Serialization`] on invalid encoding or out-of-range length.
pub fn decode_b64url_bounded(
    raw: &str,
    min_len: usize,
    max_len: usize,
) -> Result<Vec<u8>, VaultError> {
    if raw.is_empty()
        || raw.len() > max_len.saturating_mul(2)
        || raw.contains('=')
        || raw.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(VaultError::Serialization);
    }
    let mut decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(raw.as_bytes())
            .map_err(|_| VaultError::Serialization)?,
    );
    if decoded.len() < min_len || decoded.len() > max_len {
        return Err(VaultError::Serialization);
    }
    Ok(std::mem::take(&mut *decoded))
}

/// Appends a CBOR major-type-0 unsigned integer to `out`.
///
/// # Arguments
/// * `out` - Destination CBOR byte vector.
/// * `value` - Non-negative integer value.
///
/// # Returns
/// `()`.
fn cbor_push_uint(out: &mut Vec<u8>, value: u64) {
    cbor_push_header(out, 0, value);
}

/// Appends a CBOR major-type-1 negative integer (`value < 0`) to `out`.
///
/// # Arguments
/// * `out` - Destination CBOR byte vector.
/// * `value` - Negative integer value.
///
/// # Returns
/// `()`.
fn cbor_push_nint(out: &mut Vec<u8>, value: i32) {
    let encoded = u64::try_from((-1i64).saturating_sub(i64::from(value))).unwrap_or(0);
    cbor_push_header(out, 1, encoded);
}

/// Appends a CBOR major-type-2 byte string to `out`.
///
/// # Arguments
/// * `out` - Destination CBOR byte vector.
/// * `bytes` - Byte slice payload.
///
/// # Returns
/// `()`.
fn cbor_push_bstr(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_push_header(out, 2, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Appends a CBOR major-type-3 UTF-8 text string to `out`.
///
/// # Arguments
/// * `out` - Destination CBOR byte vector.
/// * `text` - UTF-8 text slice.
///
/// # Returns
/// `()`.
fn cbor_push_tstr(out: &mut Vec<u8>, text: &str) {
    cbor_push_header(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

/// Appends a minimal-length RFC 8949 major-type + argument header to `out`.
///
/// # Arguments
/// * `out` - Destination CBOR byte vector.
/// * `major` - CBOR major type (`0..=7`).
/// * `arg` - Unsigned argument value.
///
/// # Returns
/// `()`.
fn cbor_push_header(out: &mut Vec<u8>, major: u8, arg: u64) {
    let prefix = major << 5;
    if arg < 24 {
        out.push(prefix | (arg as u8));
    } else if let Ok(v) = u8::try_from(arg) {
        out.push(prefix | 24);
        out.push(v);
    } else if let Ok(v) = u16::try_from(arg) {
        out.push(prefix | 25);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(arg) {
        out.push(prefix | 26);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature as EdSig, Verifier as _};

    #[test]
    fn verify_rp_id_rejects_ips_public_suffixes_and_cross_domain_origins() {
        let https_app = ParsedAutofillOrigin::parse("https://login.example.com").unwrap();
        assert_eq!(
            verify_rp_id_for_origin("example.com", &https_app).unwrap(),
            "example.com"
        );
        assert_eq!(
            verify_rp_id_for_origin("login.example.com", &https_app).unwrap(),
            "login.example.com"
        );
        assert!(verify_rp_id_for_origin("com", &https_app).is_err());
        assert!(verify_rp_id_for_origin("evil.com", &https_app).is_err());
        assert!(verify_rp_id_for_origin("notexample.com", &https_app).is_err());
        assert!(verify_rp_id_for_origin("127.0.0.1", &https_app).is_err());
        assert!(verify_rp_id_for_origin("::1", &https_app).is_err());

        let github_pages = ParsedAutofillOrigin::parse("https://alice.github.io").unwrap();
        assert!(verify_rp_id_for_origin("github.io", &github_pages).is_err());
        assert_eq!(
            verify_rp_id_for_origin("alice.github.io", &github_pages).unwrap(),
            "alice.github.io"
        );

        let localhost = ParsedAutofillOrigin::parse("http://localhost:3000").unwrap();
        assert_eq!(
            verify_rp_id_for_origin("localhost", &localhost).unwrap(),
            "localhost"
        );
        let loopback_ip = ParsedAutofillOrigin::parse("http://127.0.0.1:3000").unwrap();
        assert!(verify_rp_id_for_origin("127.0.0.1", &loopback_ip).is_err());
        assert!(verify_rp_id_for_origin("localhost", &loopback_ip).is_err());

        let android = ParsedAutofillOrigin::parse(
            "android://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef@com.example.app",
        )
        .unwrap();
        assert!(verify_rp_id_for_origin("example.com", &android).is_err());
    }

    #[test]
    fn create_and_assert_es256_and_eddsa_passkeys_verify_cryptographically() {
        let origin = ParsedAutofillOrigin::parse("https://accounts.example.com").unwrap();
        let challenge = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
        let user_handle = URL_SAFE_NO_PAD.encode([0x11u8; 16]);

        for alg in [PasskeyAlgorithm::Es256, PasskeyAlgorithm::EdDsa] {
            let created = create_passkey_credential(
                "example.com",
                "Example Inc",
                &user_handle,
                "alice@example.com",
                "Alice",
                &challenge,
                &origin,
                alg,
                1_700_000_000,
            )
            .unwrap();
            assert_eq!(created.authenticator_data[32], WEBAUTHN_FLAGS_ATTESTATION);
            assert_eq!(&created.authenticator_data[33..37], &[0, 0, 0, 0]);
            assert_eq!(created.attestation_object[0], 0xa3);

            let assert_chal = URL_SAFE_NO_PAD.encode([0x99u8; 32]);
            let assertion =
                sign_passkey_assertion(&created.credential, "example.com", &assert_chal, &origin)
                    .unwrap();
            assert_eq!(assertion.authenticator_data.len(), 37);
            assert_eq!(assertion.authenticator_data[32], WEBAUTHN_FLAGS_ASSERTION);

            let mut signed = assertion.authenticator_data.clone();
            signed.extend_from_slice(&Sha256::digest(&assertion.client_data_json));
            let seed_bytes: [u8; 32] =
                decode_b64url_bounded(&created.credential.private_key_seed_b64url, 32, 32)
                    .unwrap()
                    .try_into()
                    .unwrap();
            match alg {
                PasskeyAlgorithm::Es256 => {
                    let vk = *P256SigningKey::from_slice(&seed_bytes)
                        .unwrap()
                        .verifying_key();
                    let sig = P256Signature::from_der(&assertion.signature).unwrap();
                    vk.verify(&signed, &sig).unwrap();
                }
                PasskeyAlgorithm::EdDsa => {
                    let vk = Ed25519SigningKey::from_bytes(&seed_bytes).verifying_key();
                    let sig = EdSig::from_slice(&assertion.signature).unwrap();
                    vk.verify(&signed, &sig).unwrap();
                }
            }

            // Phishing origin mismatch must fail closed.
            let evil = ParsedAutofillOrigin::parse("https://evil.example.org").unwrap();
            assert!(
                sign_passkey_assertion(&created.credential, "example.com", &assert_chal, &evil)
                    .is_err()
            );

            // Direct 32-byte clientDataHash API (iOS 17+ ASPasskeyCredentialRequest contract).
            let raw_hash = [0xabu8; 32];
            assert!(
                create_passkey_with_client_data_hash(
                    "example.com",
                    "Example Inc",
                    &user_handle,
                    "alice@example.com",
                    "Alice",
                    &raw_hash[..31],
                    &origin,
                    alg,
                    1_700_000_000,
                )
                .is_err()
            );
            let direct_created = create_passkey_with_client_data_hash(
                "example.com",
                "Example Inc",
                &user_handle,
                "alice@example.com",
                "Alice",
                &raw_hash,
                &origin,
                alg,
                1_700_000_000,
            )
            .unwrap();
            assert!(direct_created.client_data_json.is_empty());
            let direct_assertion = sign_passkey_assertion_with_client_data_hash(
                &direct_created.credential,
                "example.com",
                &raw_hash,
            )
            .unwrap();
            assert!(direct_assertion.client_data_json.is_empty());
            let mut direct_signed = direct_assertion.authenticator_data.clone();
            direct_signed.extend_from_slice(&raw_hash);
            let direct_seed: [u8; 32] =
                decode_b64url_bounded(&direct_created.credential.private_key_seed_b64url, 32, 32)
                    .unwrap()
                    .try_into()
                    .unwrap();
            match alg {
                PasskeyAlgorithm::Es256 => {
                    let vk = *P256SigningKey::from_slice(&direct_seed)
                        .unwrap()
                        .verifying_key();
                    let sig = P256Signature::from_der(&direct_assertion.signature).unwrap();
                    vk.verify(&direct_signed, &sig).unwrap();
                }
                PasskeyAlgorithm::EdDsa => {
                    let vk = Ed25519SigningKey::from_bytes(&direct_seed).verifying_key();
                    let sig = EdSig::from_slice(&direct_assertion.signature).unwrap();
                    vk.verify(&direct_signed, &sig).unwrap();
                }
            }
        }
    }
}
