// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Opaque cryptographic error boundary for `coyote-vault-core`.
//!
//! All wrong-password, wrong-device-key, wrong-YubiKey, malformed-header, bad-AEAD-tag,
//! AAD-mismatch, public-key-mismatch, and padding failures collapse into
//! [`VaultError::AuthenticationFailed`] so callers and observers cannot distinguish failure
//! modes or extract secret material from error messages.

use thiserror::Error;
use uuid::Uuid;

/// Typed error returned by all fallible operations in `coyote-vault-core`.
#[derive(Debug, Error)]
pub enum VaultError {
    /// Opaque authentication or integrity failure across any cryptographic boundary.
    #[error("authentication failed or vault data tampered")]
    AuthenticationFailed,
    /// Recipient hybrid (`X25519` + `ML-KEM-1024`) public key failed structural or subgroup checks.
    #[error("invalid or unreduced hybrid recipient public key")]
    InvalidPublicKey,
    /// Physical RAM page locking (`mlock` / `VirtualLock`) failed for a secret allocation.
    #[error("failed to pin secret memory in physical RAM: {0}")]
    MemoryLock(String),
    /// Operating-system CSPRNG (`getrandom`) failed to supply random bytes.
    #[error("OS CSPRNG failure")]
    Rng,
    /// Deterministic parameter, bounds, or state validation error (never secret-dependent).
    #[error("cryptographic configuration error: {0}")]
    Crypto(&'static str),
    /// Record, manifest, or wire frame serialization/size-bound failure.
    #[error("data serialization error")]
    Serialization,
    /// Requested live vault item UUID does not exist in `vault_items`.
    #[error("vault entry not found: {0}")]
    ItemNotFound(Uuid),
    /// Requested personal or shared folder UUID does not exist.
    #[error("shared folder not found: {0}")]
    FolderNotFound(Uuid),
    /// Requested encrypted file record or block set does not exist.
    #[error("vault file not found: {0}")]
    FileNotFound(Uuid),
    /// Underlying SQLite cache error.
    #[error("storage engine error: {0}")]
    Storage(#[from] rusqlite::Error),
    /// Local filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Malformed `.key` Device Key or `CYQ1` Recovery Kit string/checksum.
    #[error("invalid keyfile: {0}")]
    InvalidKeyfile(String),
    /// Hardware token transport or presence error (distinct from wrong cryptographic key).
    #[error("hardware security key error: {0}")]
    HardwareKey(String),
    /// Target unlock slot UUID was not found in `vault_key_slots`.
    #[error("unlock slot not found: {0}")]
    SlotNotFound(Uuid),
    /// Attempted to revoke the sole remaining unlock slot on a local vault cache.
    #[error("cannot revoke the last remaining unlock slot")]
    LastUnlockSlot,
    /// Authentic sync anchor, invite, or upgrade notice requires a newer Coyote release
    /// supporting a larger uniform object size. Outbound writes on that channel are paused.
    #[error(
        "this vault folder uses a newer Coyote storage format ({required_object_bytes} bytes); update Coyote to continue syncing"
    )]
    UpdateRequired {
        /// Object frame byte length required by the newer channel format.
        required_object_bytes: u32,
    },
}
