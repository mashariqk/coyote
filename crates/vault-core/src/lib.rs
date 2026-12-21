// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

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
pub mod files;
pub mod hardware;
pub mod keyfile;
pub mod memory;
pub mod pqc;
pub mod recovery_qr;
pub mod sharing;
pub mod ssh;
pub mod storage;
pub mod sync;
pub mod totp;
pub mod watchtower;

pub use error::VaultError;
