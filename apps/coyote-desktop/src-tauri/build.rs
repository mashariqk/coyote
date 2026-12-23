// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

fn main() {
    println!("cargo:rerun-if-changed=icons/icon.png");
    println!("cargo:rerun-if-changed=icons/icon.ico");
    println!("cargo:rerun-if-changed=icons/icon.icns");

    let icon = std::path::Path::new("icons/icon.png");
    let bytes = std::fs::read(icon).expect("icons/icon.png must be present");
    let valid_signature = bytes.get(..8) == Some(b"\x89PNG\r\n\x1a\n");
    let width = bytes
        .get(16..20)
        .and_then(|value| <[u8; 4]>::try_from(value).ok())
        .map(u32::from_be_bytes);
    let height = bytes
        .get(20..24)
        .and_then(|value| <[u8; 4]>::try_from(value).ok())
        .map(u32::from_be_bytes);
    let valid_header = bytes.get(12..16) == Some(b"IHDR")
        && matches!((width, height), (Some(w), Some(h)) if w == h && (32..=1024).contains(&w))
        && bytes.get(24) == Some(&8)
        && bytes.get(25) == Some(&6);
    assert!(
        valid_signature && valid_header,
        "icons/icon.png must be a square 32..=1024px, 8-bit RGBA PNG"
    );
    let ico = std::fs::read("icons/icon.ico").expect("icons/icon.ico must be present");
    assert!(
        ico.get(..4) == Some(b"\0\0\x01\0"),
        "icons/icon.ico must be a valid icon"
    );
    let icns = std::fs::read("icons/icon.icns").expect("icons/icon.icns must be present");
    assert!(
        icns.get(..4) == Some(b"icns"),
        "icons/icon.icns must be a valid macOS ICNS container"
    );
    tauri_build::build()
}
