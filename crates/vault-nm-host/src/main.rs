// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Binary entrypoint for `coyote-nm-host`, the zero-knowledge WebExtension Native Messaging proxy
//! spawned on demand by Chrome, Chromium, Brave, Edge, and Mozilla Firefox.
//!
//! Validates the browser-supplied caller extension origin from `argv` and bridges 4-byte
//! native-endian length-prefixed JSON messages over `stdin`/`stdout` to the running `coyoted`
//! daemon without ever touching vault SQLite files or encryption keys.

#![forbid(unsafe_code)]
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

use std::{io, process::ExitCode};

use coyote_vault_nm_host::{parse_nm_host_args, run_nm_stdio_loop};

/// Validates browser Native Messaging `argv` and runs the capability-firewalled `stdio` loop
/// directly over locked `stdin` and `stdout` without unzeroized intermediate `BufReader`/`BufWriter` buffers.
///
/// # Arguments
/// * None (`std::env::args()` inspected after `argv[0]`).
///
/// # Returns
/// * [`ExitCode::SUCCESS`] on clean `stdin` EOF, or `ExitCode::from(1)` on invalid caller origin or I/O error.
fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(config) = parse_nm_host_args(&raw_args) else {
        let _ = io::Write::write_all(
            &mut io::stderr(),
            b"coyote-nm-host must be launched by an authorized Chrome or Firefox WebExtension.\n",
        );
        return ExitCode::from(1);
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    match run_nm_stdio_loop(&config, &mut reader, &mut writer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}
