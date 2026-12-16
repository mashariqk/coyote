// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

pub mod crypto;
pub mod envelope;
pub mod error;
pub mod hardware;
pub mod keyfile;
pub mod memory;
pub mod pqc;
pub mod storage;

pub use error::VaultError;
