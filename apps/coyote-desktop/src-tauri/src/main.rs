// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Binary entrypoint for the isolated Tauri v2 desktop client (`coyote-desktop`).
//!
//! Suppresses the auxiliary console window on release Windows builds and delegates window
//! lifecycle, native clipboard isolation, and authenticated `coyoted` IPC to [`app_lib::run`].

#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Err(error) = app_lib::run() {
        eprintln!("Coyote desktop failed: {error}");
        std::process::exit(1);
    }
}
