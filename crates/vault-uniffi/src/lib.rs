// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! `UniFFI` Rust mobile controller crate (`coyote-vault-uniffi`) powering Coyote Vault on iOS
//! (SwiftUI + `ASCredentialProviderViewController`) and Android (Jetpack Compose + `AutofillService`).
//!
//! Architectural & trust boundaries:
//! - Keeps 100% of vault cryptography (`XChaCha20-Poly1305`, `BLAKE3`, `Argon2id`, `HKDF-SHA384`,
//!   `AES-256-GCM`, hybrid `X25519 + ML-KEM-1024`, Shamir `GF(256)`), SQLite storage, `CYQ1` QR
//!   framing, `512 KiB` blind-pool synchronization, origin/APK autofill matching, cross-process
//!   `10-in-10s` Velocity Guard enforcement, and Distress PIN shredding inside Rust.
//! - Swift and Kotlin UI layers hold zero `DEK`s, zero SQLite connections, and zero cipher logic;
//!   they interact exclusively through opaque [`CoyoteMobileVault`] handles and provide hardware
//!   Keychain/Keystore callbacks via [`MobileSecureStore`].

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
    )
)]

pub mod controller;
#[forbid(unsafe_code)]
pub mod keystore;
#[forbid(unsafe_code)]
pub mod mobile_sync;
pub mod models;

pub use controller::{CoyoteMobileVault, canonicalize_autofill_origin};
pub use models::{
    MobileAliasKind, MobileApiCredentialDetails, MobileAutofillCandidate, MobileAutofillCredential,
    MobileBlindPoolTransport, MobileCardDetails, MobileCompromisedItemView, MobileCustomField,
    MobileEmergencyCeremonyStatus, MobileEmergencyChallenge, MobileEmergencyInvite,
    MobileEmergencyRequestInspection, MobileEmergencyStatus, MobileFidoCxfExport,
    MobileFidoCxfImportReport, MobileFileSummary, MobileGuardianInput, MobileGuardianPassView,
    MobileHarvestIncidentView, MobileIdentityDetails, MobileItemDetail, MobileItemInput,
    MobileItemSummary, MobileItemType, MobileLoginDetail, MobileLookoutFinding,
    MobileLookoutReport, MobilePersonalFolderView, MobileRecoveryKitView, MobileSecretField,
    MobileSecureStore, MobileSharedFolderMemberView, MobileSharedFolderView, MobileSshKeyAlgorithm,
    MobileSshKeyDetails, MobileSshKeypair, MobileStepUpAuth, MobileSyncReport, MobileTotpCode,
    MobileVaultCreated, MobileVaultError, MobileVaultStatus,
};

uniffi::setup_scaffolding!("coyote_mobile");
