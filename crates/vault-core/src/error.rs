// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("authentication failed or vault data tampered")]
    AuthenticationFailed,
    #[error("invalid or unreduced hybrid recipient public key")]
    InvalidPublicKey,
    #[error("failed to pin secret memory in physical RAM: {0}")]
    MemoryLock(String),
    #[error("OS CSPRNG failure")]
    Rng,
    #[error("cryptographic configuration error: {0}")]
    Crypto(&'static str),
    #[error("data serialization error")]
    Serialization,
    #[error("vault entry not found: {0}")]
    ItemNotFound(Uuid),
    #[error("shared folder not found: {0}")]
    FolderNotFound(Uuid),
    #[error("vault file not found: {0}")]
    FileNotFound(Uuid),
    #[error("storage engine error: {0}")]
    Storage(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid Sync v2 recovery key format or checksum")]
    InvalidSyncRecoveryKey,
    #[error("invalid keyfile: {0}")]
    InvalidKeyfile(String),
    #[error("hardware security key error: {0}")]
    HardwareKey(String),
    #[error("unlock slot not found: {0}")]
    SlotNotFound(Uuid),
    #[error("cannot revoke the last remaining unlock slot")]
    LastUnlockSlot,
}
