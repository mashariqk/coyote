// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

pub mod biometrics;
pub mod distress;
pub mod hardware;
pub mod import_1pux;
pub mod ipc;
pub mod keychain;
pub mod protocol;
pub mod session;
pub mod sync_transport;

pub use base64;
pub use coyote_vault_core::{crypto, memory, recovery_qr, sync};
pub use ipc::{DaemonClient, DaemonClientError, DaemonServer, ServerConfig};
pub use protocol::{
    DaemonRequest, DaemonResponse, DaemonStatus, SessionState, extract_valid_recovery_qr,
};
pub use secrecy;
pub use serde;
pub use session::{
    DEFAULT_IDLE_TIMEOUT_SECS, DEFAULT_MAX_LIFETIME_SECS, MAX_BIOMETRIC_RESUME_FAILURES,
};
pub use zeroize::Zeroizing;
