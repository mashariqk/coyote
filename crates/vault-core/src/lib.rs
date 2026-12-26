// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Headless zero-knowledge, post-quantum cryptographic, and storage engine for Coyote.
//!
//! `coyote-vault-core` implements Coyote's transport-agnostic security core:
//! - **Page-isolated secret memory (`memory`)**: Long-lived keys (`DEK`, `LockedHybridSeed`,
//!   unlock-time `BLAKE3` session domain subkeys, and factor keys) live inside 64 KiB
//!   page-aligned heap allocations pinned in physical RAM via OS page locks and scrubbed before
//!   unlock and deallocation.
//! - **Quantum-resistant symmetric & hybrid post-quantum primitives (`crypto`, `pqc`)**:
//!   `XChaCha20-Poly1305` (192-bit CSPRNG nonces, row-bound AAD, and `BLAKE3` header key
//!   commitment) for SQLite records and 64 KiB file chunks, Argon2id (`V0x13`) with
//!   possession-factor secrets bound into the RFC 9106 secret slot, single-use HKDF-SHA384
//!   AES-256-GCM subkeys for key-slot/manifest wrapping and blind-sync outer framing, and
//!   `X25519` + `ML-KEM-1024` hybrid KEM.
//! - **Mandatory 512-bit Device Key (`keyfile`, `hardware`)**: Every local SQLite cache slot
//!   permanently binds both the Master Password and a non-zero 64-byte `.key` factor, with
//!   optional YubiKey hardware presence layered on top as a third factor.
//! - **Immutable 37-byte `CYQ1` Recovery Kit (`recovery_qr`)**: Paper/QR recovery seed with
//!   pre-KDF IEEE CRC-32 validation and a pure-Rust ISO/IEC 18004 Version 6-M encoder.
//! - **Uniform `512 KiB` Blind Sync Pool (`sync`)**: Magic-free `524,288`-byte encrypted
//!   objects (`Quantum: 8`), HLC/CRDT field-level conflict resolution, content-addressed
//!   attachment slices, and forward-compatible `object_bytes` anchors.
//! - **Zero-metadata local SQLite cache (`storage`, `envelope`, `files`, `sharing`)**: Four
//!   SQLite tables (`vault_header`, `vault_key_slots`, `vault_items`, `vault_blocks`) storing
//!   512-byte-padded records and quantized decoy chaff with zero plaintext metadata columns.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

pub mod crypto;
pub mod envelope;
pub mod error;
#[doc(hidden)]
pub mod failpoints;
pub mod files;
pub mod hardware;
pub mod keyfile;
pub mod lookout;
pub mod memory;
pub mod pqc;
pub mod recovery_qr;
pub mod sharing;
pub mod ssh;
pub mod storage;
pub mod sync;
pub mod totp;

pub use error::VaultError;
