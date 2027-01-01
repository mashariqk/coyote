// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Headless zero-knowledge, post-quantum cryptographic, and storage engine for Coyote Vault.
//!
//! `coyote-vault-core` is the pure-Rust (`#![forbid(unsafe_code)]`) cryptographic and SQLite
//! persistence kernel at the center of the Coyote workspace. It enforces strict trust-boundary
//! isolation: this crate never touches OS keychains, network sockets, environment variables,
//! child processes, terminal prompts, hardware HID transports, or background filesystem watchers.
//!
//! # Core Security Capabilities
//!
//! - **Page-isolated secret memory ([`memory`])**: Long-lived keys (`DEK`, `LockedHybridSeed`,
//!   unlock-time `BLAKE3` session domain subkeys, and possession-factor digests) reside inside
//!   64 KiB page-aligned heap allocations pinned in physical RAM via OS page locks and zeroized
//!   before unlock and deallocation.
//! - **Quantum-resistant symmetric & hybrid post-quantum primitives ([`crypto`], [`pqc`])**:
//!   `XChaCha20-Poly1305` (192-bit CSPRNG nonces, row-bound AAD, and `BLAKE3` header key
//!   commitment) for SQLite records and 64 KiB file chunks, `Argon2id` (`V0x13`) with
//!   possession-factor secrets bound into the RFC 9106 secret slot, single-use `HKDF-SHA384`
//!   `AES-256-GCM` subkeys for key-slot/manifest wrapping and blind-sync outer framing, and
//!   `X25519` + `ML-KEM-1024` (FIPS 203) hybrid KEM for post-quantum folder sharing.
//! - **Mandatory 512-bit Device Key ([`keyfile`], [`hardware`])**: Every local SQLite cache
//!   unlock slot permanently binds both the human Master Password and a non-zero 64-byte `.key`
//!   Device Key, with optional YubiKey challenge-response layered on top as a third factor.
//! - **Immutable 37-byte `CYQ1` Recovery Kit ([`recovery_qr`])**: Zero-oracle 37-byte paper/QR
//!   recovery payload (`version = 1 || recovery_seed[32] || crc32_le[4]`) with pre-KDF IEEE
//!   CRC-32 validation and a pure-Rust ISO/IEC 18004 Version 6-M QR encoder.
//! - **Uniform `512 KiB` Blind Sync Pool ([`sync`])**: Magic-free `524,288`-byte encrypted sync
//!   frames quantized to multiples of `8` with at least `3` decoy chaff objects, HLC/CRDT
//!   field-level conflict resolution, content-addressed attachment slices, and forward-compatible
//!   `object_bytes` anchors.
//! - **Zero-metadata local SQLite cache ([`storage`], [`envelope`], [`files`], [`sharing`])**:
//!   Four fixed SQLite tables (`vault_header`, `vault_key_slots`, `vault_items`, `vault_blocks`)
//!   storing 512-byte-padded ciphertexts and quantized decoy chaff with `secure_delete = ON` and
//!   zero plaintext metadata columns.
//!
//! # Module Guide
//!
//! | Module | Responsibility |
//! | :--- | :--- |
//! | [`autofill`] | Phishing-resistant web/Android origin matching (`eTLD+1`, HTTPS/port guards) and unbiased CSPRNG password/EFF-passphrase generators. |
//! | [`crypto`] | `Argon2id` slot KDF, `BLAKE3` session subkeys/commitments, `XChaCha20-Poly1305` record sealing, and `HKDF-SHA384` + `AES-256-GCM` slot/sync envelopes. |
//! | [`drop_share`] | Serverless post-quantum (`X25519` + `ML-KEM-1024`) and passphrase (`Argon2id` + `XChaCha20-Poly1305`) one-off `CYDP1-` secret drops. |
//! | [`emergency`] | Trusted Contact Emergency Recovery (`0x07` blind capsules, table-free `GF(2^8)` Shamir Secret Sharing, 4-word EFF SAS, and `CY*1-` exchange tokens). |
//! | [`envelope`] | `VaultRecord`, `ItemType`, `ItemDetails`, `SlotsManifest`, and 512-byte uniform plaintext block padding. |
//! | [`error`] | Opaque [`VaultError`] hierarchy collapsing all cryptographic or integrity mismatches to [`VaultError::AuthenticationFailed`]. |
//! | [`files`] | Content-addressed 64 KiB `XChaCha20-Poly1305` attachment and standalone file chunking (up to 12 MiB per file) with decoy block chaff. |
//! | [`hardware`] | Transport-agnostic [`hardware::HardwareKeyProvider`] trait and YubiKey OTP/FIDO2 slot configuration types. |
//! | [`keyfile`] | Mandatory 64-byte (512-bit) `.key` Device Key validation and `HKDF-SHA384` factor derivation. |
//! | [`lookout`] | Offline vault health analyzer for weak, reused, expired, and breach-flagged credentials plus TOTP coverage. |
//! | [`memory`] | Page-aligned, RAM-pinned [`memory::LockedBuffer`] and [`memory::LockedKey`] secret containers. |
//! | [`pqc`] | Hybrid `X25519` + `ML-KEM-1024` key generation, encapsulation, decapsulation, and recipient key validation. |
//! | [`recovery_qr`] | Immutable 37-byte `CYQ1` Base32 recovery codec and pure-Rust ISO/IEC 18004 QR SVG/ASCII renderer. |
//! | [`sharing`] | Post-quantum shared-folder key wrapping, member invites, and folder-DEK rotation envelopes. |
//! | [`ssh`] | Pure-Rust `Ed25519`, `ECDSA-P256`, and `ECDSA-P384` OpenSSH private/public keypair generation and `SHA256` fingerprinting. |
//! | [`storage`] | [`storage::Vault`] SQLite cache lifecycle, slot authentication, O(1) item CRUD, CRDT sync merge, and emergency header shredding. |
//! | [`sync`] | `512 KiB` blind-pool framing, two-layer Setup Capsule bootstrap, HLC clocks, and compact binary checkpoint encoding. |
//! | [`totp`] | RFC 6238 / RFC 4226 `otpauth://` URI parser and constant-discipline `SHA-1`/`SHA-256`/`SHA-512` TOTP generator. |
//!
//! # Quick Start
//!
//! ```no_run
//! use std::path::Path;
//! use secrecy::SecretString;
//! use coyote_vault_core::{
//!     crypto::KdfParams,
//!     envelope::{ItemType, RecordKind, VaultRecord},
//!     keyfile::{derive_keyfile_slices_factor, generate_keyfile_bytes},
//!     storage::{NewSlotEnrollment, UnlockFactors, Vault},
//!     sync::HlcTimestamp,
//! };
//!
//! # fn run() -> Result<(), coyote_vault_core::VaultError> {
//! let cache_path = Path::new("/tmp/example-device-cache.vault");
//! let password = SecretString::from("correct horse battery staple solar canyon");
//! let raw_device_key = generate_keyfile_bytes()?;
//! let device_factor = derive_keyfile_slices_factor(&[raw_device_key.as_bytes()])?;
//!
//! let mut vault = Vault::init_with_enrollment(
//!     cache_path,
//!     NewSlotEnrollment {
//!         label: "Primary Workstation".into(),
//!         master_password: &password,
//!         keyfile_factor: &device_factor,
//!         yubikey: None,
//!         kdf_params: KdfParams::new_default()?,
//!     },
//! )?;
//!
//! let login = VaultRecord {
//!     kind: RecordKind::Real,
//!     revision: 1,
//!     title: "GitHub".into(),
//!     username: "octocat".into(),
//!     password: "s3cr3t-passphrase".into(),
//!     item_type: ItemType::Login,
//!     totp: None,
//!     details: None,
//!     custom_fields: Vec::new(),
//!     password_history: Vec::new(),
//!     history_cleared_hlc: HlcTimestamp::default(),
//!     url: Some("https://github.com".into()),
//!     notes: None,
//!     updated_at_unix: 1_700_000_000,
//!     folder_id: None,
//!     favorite: false,
//!     personal_folder_id: None,
//!     tags: Vec::new(),
//!     trashed_at_unix: None,
//!     require_step_up: false,
//!     hlc: HlcTimestamp::default(),
//!     clocks: None,
//!     shared_folder: None,
//!     file: None,
//!     integration_settings: None,
//!     emergency_policy: None,
//!     guardian_pass: None,
//!     passkey: None,
//! };
//! let item_id = vault.add_item(&login)?;
//! drop(vault);
//!
//! let reopened = Vault::open_with_factors(
//!     cache_path,
//!     UnlockFactors {
//!         master_password: &password,
//!         keyfile_factor: &device_factor,
//!         hardware_provider: None,
//!         target_slot_id: None,
//!     },
//! )?;
//! let record = reopened.get_item(&item_id)?;
//! assert_eq!(record.title, "GitHub");
//! # Ok(())
//! # }
//! ```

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

pub mod autofill;
pub mod crypto;
pub mod cxf;
pub mod drop_share;
pub mod emergency;
pub mod envelope;
pub mod error;
#[doc(hidden)]
pub mod failpoints;
pub mod files;
pub mod hardware;
pub mod keyfile;
pub mod lookout;
pub mod memory;
pub mod passkey;
pub mod pqc;
pub mod recovery_qr;
pub mod sharing;
pub mod ssh;
pub mod storage;
pub mod sync;
pub mod totp;

pub use error::VaultError;
