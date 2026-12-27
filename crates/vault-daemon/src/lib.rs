// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Localdaemon library (`coyoted`) owning OS biometrics, keychains, profiles, Distress PINs,
//! `512 KiB` blind sync directory transport, and authenticated local IPC.
//!
//! Architectural boundaries:
//! - Secrets cross IPC exclusively inside single-use `HKDF-SHA384` `AES-256-GCM` envelopes bound
//!   to per-connection UUIDs and monotonic sequence numbers (`ipc`, `protocol`).
//! - Every vault profile maps a canonical user-chosen Vault Data Folder (`data_dir`) to a private
//!   `0600` local SQLite cache under `state_dir/vaults/<profile_id>.vault` (`profiles`).
//! - Hardware keys, OS keychains, and OS biometrics live strictly in `coyote-vault-daemon` and
//!   never leak platform dependencies into `coyote-vault-core`.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]

pub mod archive_worker;
pub mod atomic_fs;
pub mod biometrics;
pub mod distress;
pub mod export_vault;
pub mod hardware;
pub mod import_1pux;
pub mod import_kdbx;
pub mod integrations;
pub mod ipc;
pub mod keychain;
pub mod profiles;
pub mod protocol;
pub mod session;
pub mod subprocess;
pub mod summary_index;
pub mod sync_transport;

pub use base64;
pub use coyote_vault_core::{VaultError, crypto, lookout, memory, recovery_qr, sync};
pub use coyote_vault_integrations;
pub use ipc::{DaemonClient, DaemonClientError, DaemonServer, ServerConfig};
pub use profiles::{VaultProfileEntry, VaultProfileRegistry};
pub use protocol::{
    ActivitySnapshotView, BreachAuditPhase, BreachAuditStatusView, CategoryCountView,
    DaemonErrorKind, DaemonRequest, DaemonResponse, DaemonStatus, ExportFormat,
    ExportVaultReportView, IntegrationCapabilities, ItemBreachFindingView, ItemQueryPageView,
    ItemQueryParams, ItemQueryScope, KdbxImportReportView, LinkedItemEdgeView, LockReasonView,
    MAX_ACTIVITY_WATCH_TIMEOUT_MS, PersonalFolderCountView, ProviderMode, RandomAliasKind,
    SessionState, SidebarMetricsView, StepUpAuth, TagCountView, VaultProfileView,
    extract_valid_recovery_qr,
};
pub use secrecy;
pub use serde;
pub use session::{
    AntiHarvestPolicy, DEFAULT_IDLE_TIMEOUT_SECS, DEFAULT_MAX_LIFETIME_SECS,
    MAX_BIOMETRIC_RESUME_FAILURES, OsSystemIdleProvider, ScreenLockState, SimulatedIdleProvider,
    SystemIdleProvider, VaultActivityNotifier,
};
pub use zeroize::Zeroizing;
