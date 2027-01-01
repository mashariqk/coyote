// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Background vault daemon library (`coyoted`) owning OS biometrics, keychains, multi-vault
//! profiles, Distress PIN stealth neutralization, `512 KiB` blind sync transport, and
//! authenticated local IPC.
//!
//! `coyote-vault-daemon` bridges the pure-Rust [`coyote_vault_core`] cryptographic engine and
//! [`coyote_vault_integrations`] breach/alias providers with host operating-system facilities
//! while keeping the CLI (`coyote`) and Tauri desktop bridge (`coyote-desktop`) zero-knowledge.
//!
//! # Architectural & Security Boundaries
//!
//! - **Authenticated, Replay-Protected Local IPC ([`ipc`], [`protocol`])**: Local clients
//!   authenticate with a `0600` 256-bit runtime cookie mixed with ephemeral `X25519` key
//!   agreement into single-use `HKDF-SHA384` `AES-256-GCM` envelopes bound to per-connection
//!   UUIDs and monotonic frame sequence numbers.
//! - **Disjoint Vault Data Folder & Local Cache ([`profiles`], [`sync_transport`])**: Every
//!   vault profile maps a canonical user-chosen Vault Data Folder (`data_dir`, holding only the
//!   uniform `524,288`-byte `.bin` blind pool) to a private `0600` SQLite cache under
//!   `state_dir/vaults/<profile_id>.vault`.
//! - **Coercion & Bulk-Harvesting Defenses ([`distress`], [`session`])**: Pre-slot Emergency
//!   Distress PIN verification neutralizes local keychain, biometric, `.key`, and SQLite unlock
//!   headers while returning an indistinguishable [`VaultError::AuthenticationFailed`]. The
//!   Velocity Guard cold-locks the session on `10` distinct secret-bearing target reads within
//!   `10` seconds before returning target `#10`.
//! - **O(1) 50,000+-Item In-Memory Index ([`summary_index`])**: While unlocked, `coyoted`
//!   maintains a zeroize-on-drop summary projection supporting paginated search, category/tag
//!   counts, and sidebar metrics without re-scanning SQLite on every UI query.
//!
//! # Module Guide
//!
//! | Module | Responsibility |
//! | :--- | :--- |
//! | [`archive_worker`] | Sandboxed out-of-process worker for untrusted `.kdbx` and `.1pux` archive parsing under strict byte/time budgets. |
//! | [`atomic_fs`] | Crash-safe temp-file creation, `0600`/`0700` permission enforcement, `sync_all`, and no-overwrite atomic publication. |
//! | [`biometrics`] | Touch ID, Windows Hello, and Linux Secret Service split-secret enrollment and cryptographic soft-lock resume. |
//! | [`browser_bridge`] | OS-Keychain-sealed browser extension pairing registry, replay-protected WebCrypto HMAC verifier, and Native Messaging manifest installer. |
//! | [`distress`] | Keychain-peppered `Argon2id` Distress PIN enrollment, stealth credential destruction, and verified SQLite header shredding. |
//! | [`export_vault`] | Step-up-authenticated `.kdbx` (KDBX 4), `.1pux`, and formula-hardened `.csv` vault exporters. |
//! | [`hardware`] | `ykman` OTP challenge-response and optional CTAP2/FIDO2 `hmac-secret` hardware security key providers. |
//! | [`import_1pux`] | Streaming `.1pux` ZIP/JSON parser mapping items, custom fields, TOTP URIs, and attachments into `VaultRecord`s. |
//! | [`import_kdbx`] | KeePass `.kdbx` importer (feature `kdbx-import`) preserving groups, history, custom attributes, and binaries. |
//! | [`integrations`] | Transient `IntegrationSettingsRecord` decryption, SimpleLogin alias workflows, and background HIBP/raw-dump breach audits. |
//! | [`ipc`] | Unix domain socket / Windows TCP+cookie `DaemonServer`, `DaemonClient`, request router, and background sync loop. |
//! | [`keychain`] | Cross-platform OS credential store providers (macOS Keychain, Windows DPAPI, Linux `secret-tool`) for sealed `.key` factors and peppers. |
//! | [`profiles`] | Atomic `profiles.json` multi-vault registry, disjoint `data_dir`/`state_dir` path validation, and active profile switching. |
//! | [`protocol`] | Wire-serializable [`DaemonRequest`], [`DaemonResponse`], [`StepUpAuth`], pagination views, and secret-zeroizing DTOs. |
//! | [`session`] | Three-way unlock state machine, background OS idle/screen-lock observer, mandatory cold-lock window, and Velocity Guard. |
//! | [`subprocess`] | Bounded-output, deadline-enforced child-process runner that kills and reaps hung or overflowing OS helpers. |
//! | [`summary_index`] | Zeroize-on-drop in-memory item summary index for instant paginated desktop/CLI filtering and sorting. |
//! | [`sync_transport`] | `512 KiB` blind-pool directory reader/writer, Setup Capsule rotation, quantized decoy maintenance, and conflict-safe GC. |
//!
//! # Cargo Features
//!
//! - `kdbx-import` *(enabled by default)*: Enables KeePass `.kdbx` archive import support via
//!   [`import_kdbx`].
//! - `fido2-hid`: Enables direct USB HID CTAP2 / FIDO2 `hmac-secret` hardware token support in
//!   [`hardware`].
//!
//! # Client Example
//!
//! ```no_run
//! use std::path::Path;
//! use coyote_vault_daemon::{DaemonClient, DaemonRequest, DaemonResponse, SessionState, VaultError};
//!
//! # fn query_daemon() -> Result<(), VaultError> {
//! let client = DaemonClient::connect(Path::new("/tmp/coyoted-runtime"))?;
//!
//! if let DaemonResponse::Status { ref status } = client.request(&DaemonRequest::Status)? {
//!     let _is_unlocked = status.state == SessionState::Unlocked;
//! }
//! # Ok(())
//! # }
//! ```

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
pub mod browser_bridge;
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
pub mod ssh_agent;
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
    CxfImportReportView, DaemonErrorKind, DaemonRequest, DaemonResponse, DaemonStatus,
    ExportFormat, ExportVaultReportView, IntegrationCapabilities, ItemBreachFindingView,
    ItemQueryPageView, ItemQueryParams, ItemQueryScope, KdbxImportReportView, LinkedItemEdgeView,
    LockReasonView, MAX_ACTIVITY_WATCH_TIMEOUT_MS, PersonalFolderCountView, ProviderMode,
    RandomAliasKind, SessionState, SidebarMetricsView, StepUpAuth, TagCountView, VaultProfileView,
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
