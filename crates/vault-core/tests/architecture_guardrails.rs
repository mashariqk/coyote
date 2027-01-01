// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Workspace-wide structural, cryptographic, WebView CSP/DOM, license, and documentation
//! guardrail test suite for Coyote Vault.
//!
//! Verifies static and runtime invariants across `crates/*`, `apps/coyote-desktop`, `.agents/*`,
//! and `docs/architecture/*` (skipping monorepo-relative checks cleanly when executed inside a
//! standalone published `.crate` tarball).

use std::{fs, path::Path, path::PathBuf};

use coyote_vault_core::{
    crypto::{DEFAULT_M_COST_KIB, DEFAULT_P_COST, DEFAULT_T_COST, KdfParams},
    envelope::{MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES, PAD_BLOCK_SIZE},
    files::{BLOCK_BUCKET_QUANTUM, FILE_BLOCK_SIZE, MAX_FILE_BYTES, MIN_BLOCK_CHAFF_RESERVE},
    keyfile::derive_keyfile_slices_factor,
    lookout::MAX_CACHED_BREACH_ENTRIES,
    memory::ISOLATED_PAGE_ALIGN,
    storage::{CHAFF_BUCKET_QUANTUM, FORMAT_VERSION, MIN_CHAFF_RESERVE, NewSlotEnrollment, Vault},
    sync::{
        MAX_CHECKPOINT_BYTES, MAX_CHECKPOINT_RECORDS, MAX_SYNC_BUNDLE_PLAINTEXT_BYTES,
        SYNC_MIN_CHAFF_OBJECTS, SYNC_OBJECT_BYTES_V1, SYNC_POOL_QUANTUM,
    },
};
use rusqlite::Connection;
use tempfile::TempDir;

const COPYRIGHT: &str = "// Copyright 2026 Mashariq Khan and Coyote Contributors";
const SPDX: &str = "// SPDX-License-Identifier: Apache-2.0";
const MIN_RAW_LEAK_SENTINEL_BYTES: usize = 14;

fn assert_no_raw_leak(haystack: &[u8], needle: &[u8]) {
    assert!(
        needle.len() >= MIN_RAW_LEAK_SENTINEL_BYTES,
        "raw-ciphertext leakage sentinel {:?} ({} bytes) must be >= {} bytes",
        String::from_utf8_lossy(needle),
        needle.len(),
        MIN_RAW_LEAK_SENTINEL_BYTES,
    );
    assert!(
        !haystack
            .windows(needle.len())
            .any(|window| window == needle),
        "plaintext sentinel {:?} leaked into encrypted bytes",
        String::from_utf8_lossy(needle),
    );
}

fn workspace() -> PathBuf {
    crate_dir().join("../..")
}

fn crate_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn is_monorepo(root: &Path) -> bool {
    root.join("crates/vault-daemon/Cargo.toml").is_file()
}

fn rust_files(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_rust_files(directory, &mut files);
    files
}

fn collect_rust_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == "node_modules")
            {
                continue;
            }
            collect_rust_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

fn all_files(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_all_files(directory, &mut files);
    files
}

fn collect_all_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == "node_modules")
            {
                continue;
            }
            collect_all_files(&path, files);
        } else {
            files.push(path);
        }
    }
}

fn read_lf(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

fn read_module_tree_lf(root_file: PathBuf, subdir: PathBuf) -> String {
    let mut parts = Vec::new();
    if root_file.is_file() {
        parts.push(read_lf(&root_file));
    }
    if subdir.is_dir() {
        let mut sub_files = rust_files(&subdir);
        sub_files.sort();
        for p in sub_files {
            if p != root_file {
                parts.push(read_lf(&p));
            }
        }
    }
    parts.join("\n")
}

fn read_js_tree_lf(root_file: PathBuf, subdir: PathBuf) -> String {
    let mut parts = Vec::new();
    if root_file.is_file() {
        parts.push(read_lf(&root_file));
    }
    if subdir.is_dir() {
        let mut sub_files: Vec<PathBuf> = all_files(&subdir)
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "js"))
            .collect();
        sub_files.sort();
        for p in sub_files {
            parts.push(read_lf(&p));
        }
    }
    parts.join("\n")
}

fn assert_spdx(path: &Path) {
    let source = read_lf(path);
    assert!(source.starts_with(COPYRIGHT), "missing copyright: {path:?}");
    assert!(
        source.lines().nth(1) == Some(SPDX),
        "missing SPDX header: {path:?}"
    );
}

#[test]
fn test_coyote_vault_core_forbids_unsafe_panics_indexing_and_io_pollution() {
    let lib = read_lf(crate_dir().join("src/lib.rs"));
    assert!(lib.contains("#![forbid(unsafe_code)]"));
    for lint in [
        "clippy::unwrap_used",
        "clippy::expect_used",
        "clippy::panic",
        "clippy::todo",
        "clippy::unimplemented",
        "clippy::indexing_slicing",
        "clippy::dbg_macro",
        "clippy::print_stdout",
        "clippy::print_stderr",
    ] {
        assert!(lib.contains(lint), "missing forbidden lint {lint}");
        assert!(lib.contains("forbid("));
    }

    for path in rust_files(&crate_dir().join("src")) {
        assert_spdx(&path);
        let source = read_lf(&path);
        for forbidden in [
            "std::process::Command",
            "std::env::var",
            "std::net",
            "println!(",
            "eprintln!(",
            "dbg!(",
            "#[allow(clippy::",
            "unsafe ",
            "coyote:v2:",
            "coyote:v3:",
        ] {
            assert!(!source.contains(forbidden), "{forbidden} found in {path:?}");
        }
    }
}

#[test]
fn test_workspace_manifest_release_profile_and_no_patches() {
    let root = workspace();
    assert_eq!(
        crate_dir().ends_with("crates/vault-core"),
        is_monorepo(&root)
    );
    if !is_monorepo(&root) {
        return;
    }
    for path in [
        root.join("Cargo.toml"),
        root.join("crates/vault-core/Cargo.toml"),
        root.join("crates/vault-integrations/Cargo.toml"),
        root.join("crates/vault-daemon/Cargo.toml"),
        root.join("crates/vault-cli/Cargo.toml"),
        root.join("crates/vault-nm-host/Cargo.toml"),
        root.join("crates/vault-browser-wasm/Cargo.toml"),
        root.join("crates/vault-uniffi/Cargo.toml"),
        root.join("apps/coyote-desktop/src-tauri/Cargo.toml"),
    ] {
        let manifest = read_lf(path);
        assert!(
            manifest.contains("license = \"Apache-2.0\"")
                || manifest.contains("license.workspace = true")
        );
        assert!(!manifest.contains("MIT"));
        assert!(!manifest.contains("[patch."));
        assert!(!manifest.contains("vendor/"));
        assert!(!manifest.contains("git ="));
    }
    let root_manifest = read_lf(root.join("Cargo.toml"));
    assert!(root_manifest.contains("rust-version = \"1.89\""));
    assert!(
        root_manifest
            .contains("exclude = [\"apps/coyote-desktop/src-tauri\", \"crates/vault-uniffi\"]")
    );
    let desktop_manifest = read_lf(root.join("apps/coyote-desktop/src-tauri/Cargo.toml"));
    let uniffi_manifest = read_lf(root.join("crates/vault-uniffi/Cargo.toml"));
    assert!(desktop_manifest.contains("rust-version = \"1.92\""));
    assert!(desktop_manifest.contains("[workspace]"));
    assert!(uniffi_manifest.contains("[workspace]"));
    assert!(!desktop_manifest.contains("vault-core"));
    assert!(!desktop_manifest.contains("rusqlite"));
    for setting in [
        "[profile.release]",
        "lto = true",
        "codegen-units = 1",
        "panic = \"abort\"",
        "strip = true",
    ] {
        assert!(root_manifest.contains(setting), "root missing {setting}");
        assert!(
            desktop_manifest.contains(setting),
            "desktop missing {setting}"
        );
        assert!(
            uniffi_manifest.contains(setting),
            "vault-uniffi missing {setting}"
        );
    }
    for zeroize_dep in [
        "argon2 = { version = \"0.6\", default-features = false, features = [\"alloc\", \"zeroize\"] }",
        "chacha20poly1305 = { version = \"0.11\", default-features = false, features = [\"alloc\", \"zeroize\"] }",
        "blake3 = { version = \"1.8\", default-features = false, features = [\"std\", \"zeroize\"] }",
        "sha2 = { version = \"0.11\", features = [\"zeroize\"] }",
        "hmac = { version = \"0.13\", features = [\"zeroize\"] }",
        "sha1 = { version = \"0.11\", features = [\"zeroize\"] }",
    ] {
        assert!(
            root_manifest.contains(zeroize_dep),
            "missing zeroize feature in root Cargo.toml: {zeroize_dep}"
        );
    }
    assert!(!root_manifest.contains("\"pure\""));
    assert!(!root_manifest.contains("reduced-round"));
    assert!(!read_lf(root.join("crates/vault-core/Cargo.toml")).contains("reduced-round"));
    assert!(
        root.join("apps/coyote-desktop/src-tauri/deny.toml")
            .is_file()
    );
    assert!(root.join("crates/vault-uniffi/deny.toml").is_file());
    assert!(root.join("crates/vault-uniffi/Cargo.lock").is_file());
    let root_license = fs::read(root.join("LICENSE")).unwrap();
    let root_notice = fs::read(root.join("NOTICE")).unwrap();
    for crate_dir_name in [
        "vault-core",
        "vault-integrations",
        "vault-daemon",
        "vault-cli",
        "vault-nm-host",
        "vault-browser-wasm",
        "vault-uniffi",
    ] {
        assert_eq!(
            fs::read(root.join("crates").join(crate_dir_name).join("LICENSE")).unwrap(),
            root_license,
            "LICENSE drift in crates/{crate_dir_name}"
        );
        assert_eq!(
            fs::read(root.join("crates").join(crate_dir_name).join("NOTICE")).unwrap(),
            root_notice,
            "NOTICE drift in crates/{crate_dir_name}"
        );
    }
}

#[test]
fn test_legacy_sync_recovery_and_device_key_removal_paths_are_absent() {
    let root = workspace();
    if !is_monorepo(&root) {
        return;
    }
    let mut paths = Vec::new();
    for directory in [
        "crates/vault-core/src",
        "crates/vault-integrations/src",
        "crates/vault-daemon/src",
        "crates/vault-cli/src",
        "apps/coyote-desktop/src-tauri/src",
        "apps/coyote-desktop/ui",
    ] {
        paths.extend(all_files(&root.join(directory)));
    }
    for path in paths {
        let source = read_lf(&path);
        for forbidden in [
            "COY2",
            ".cys",
            "CYT1",
            "CYT2",
            "Coy2Directory",
            "InitCloudSync",
            "init_cloud_sync",
            "EncryptedSyncBundle",
            "TransportBundleEnvelope",
            "SyncChannelKind",
            "ExportSyncRecoveryKit",
            "SyncRecoveryKitExported",
            "export_sync_recovery_kit",
            "RotateSyncChannel",
            "rotate_sync_channel",
            "encode_sync_recovery_key",
            "decode_sync_recovery_key",
            "UnlockWithRecoveryQr",
            "unlock_with_recovery_qr",
            "recover_local_with_recovery_qr",
            "RemoveKeyfile",
            "RemoveDeviceKey",
            "UnpairDeviceKey",
            "ForgetDeviceKey",
            "DeleteSlotKeyfile",
            "remove_keyfile",
            "remove_device_key",
            "unpair_device_key",
            "forget_device_key",
            "strip_keyfile",
            "disable_keyfile",
            "downgrade_slot_factors",
            "--no-key-file",
            "shred_vault_headers",
            "distress_shreds_vault_headers",
            "shredVaultHeaders",
            "distress-modal-shred-headers",
        ] {
            assert!(!source.contains(forbidden), "{forbidden} found in {path:?}");
        }
    }
}

#[test]
fn test_cryptographic_floor_constants_and_zero_metadata_schema() {
    assert_eq!(FORMAT_VERSION, 1);
    const {
        assert!(DEFAULT_M_COST_KIB >= 262_144);
        assert!(DEFAULT_T_COST >= 3);
        assert!(DEFAULT_P_COST >= 4);
        assert!(PAD_BLOCK_SIZE >= 512);
        assert!(ISOLATED_PAGE_ALIGN >= 65_536);
        assert!(CHAFF_BUCKET_QUANTUM >= 64);
        assert!(MIN_CHAFF_RESERVE >= 16);
        assert!(MAX_FILE_BYTES == 12 * 1024 * 1024);
        assert!(FILE_BLOCK_SIZE == 65_536);
        assert!(BLOCK_BUCKET_QUANTUM >= 16);
        assert!(MIN_BLOCK_CHAFF_RESERVE >= 4);
        assert!(SYNC_OBJECT_BYTES_V1 == 524_288);
        assert!(SYNC_POOL_QUANTUM == 8);
        assert!(SYNC_MIN_CHAFF_OBJECTS == 3);
        assert!(MAX_CHECKPOINT_RECORDS >= 262_144);
        assert!(MAX_CACHED_BREACH_ENTRIES == MAX_CHECKPOINT_RECORDS);
        assert!(MAX_SYNC_BUNDLE_PLAINTEXT_BYTES == MAX_CHECKPOINT_BYTES);
        assert!(MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES == 96 * 1024 * 1024);
        assert!(
            coyote_vault_core::storage::MAX_INDEX_SHARED_MEMBERS
                == MAX_CHECKPOINT_RECORDS + coyote_vault_core::storage::MAX_INDEX_FILES
        );
        assert!(
            coyote_vault_core::sync::MAX_UNION_DIRTY_RECORDS
                == MAX_CHECKPOINT_RECORDS + 65_536 + 16_384 + 4_096 + 66
        );
        assert!(
            coyote_vault_core::lookout::compact_breach_cache::MAX_PACKED_RAW_BYTES
                == 8 * 1024 * 1024
        );
    }

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("schema.vault");
    let keyfile = test_device_key(b"schema-test-keyfile");
    let vault = Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary-slot-sentinel".into(),
            master_password: &secrecy::SecretString::from("test password"),
            keyfile_factor: &keyfile,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing().unwrap(),
        },
    )
    .unwrap();

    let conn = Connection::open(&path).unwrap();
    let item_columns = table_columns(&conn, "vault_items");
    assert_eq!(item_columns, ["id", "nonce", "ciphertext"]);
    assert!(!read_lf(crate_dir().join("Cargo.toml")).contains("keepass"));
    assert_eq!(
        table_columns(&conn, "vault_key_slots"),
        [
            "slot_id",
            "factor_mask",
            "kdf_params",
            "yubikey_challenge",
            "yubikey_config",
            "dek_salt",
            "dek_nonce",
            "wrapped_dek",
        ]
    );
    let header_columns = table_columns(&conn, "vault_header");
    assert_eq!(
        header_columns,
        [
            "id",
            "version",
            "cipher_suite",
            "dek_commitment",
            "identity_salt",
            "identity_nonce",
            "wrapped_identity_seed",
            "slots_manifest_salt",
            "slots_manifest_nonce",
            "blocks_manifest_salt",
            "blocks_manifest_nonce",
            "wrapped_slots_manifest",
            "wrapped_blocks_manifest",
        ]
    );
    let (cipher_suite, commitment_len): (i64, i64) = conn
        .query_row(
            "SELECT cipher_suite, length(dek_commitment) FROM vault_header WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(cipher_suite, 1);
    assert_eq!(commitment_len, 32);
    assert_eq!(
        table_columns(&conn, "vault_blocks"),
        ["block_id", "nonce", "ciphertext"]
    );
    let (block_count, valid_blocks): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), SUM(length(nonce) == 24 AND length(ciphertext) == 65552) FROM vault_blocks",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(block_count, 16);
    assert_eq!(valid_blocks, 16);
    let raw = fs::read(&path).unwrap();
    for needle in [
        b"primary-slot-sentinel".as_slice(),
        b"{\"m_cost_kib\":".as_slice(),
        b"\"yubikey_config\"".as_slice(),
        b"\"otp_hmac_sha1\"".as_slice(),
        b"fido2_hmac_secret".as_slice(),
        vault.public_key().x25519_pk.as_slice(),
        vault.public_key().mlkem1024_pk.as_slice(),
    ] {
        assert_no_raw_leak(&raw, needle);
    }
}

fn test_device_key(label: &[u8]) -> coyote_vault_core::memory::LockedKey {
    let mut raw = [0u8; 64];
    for (slot, byte) in raw.iter_mut().zip(label.iter().cycle()) {
        *slot = *byte;
    }
    derive_keyfile_slices_factor(&[&raw]).unwrap()
}

fn table_columns(conn: &Connection, table: &str) -> Vec<String> {
    let mut statement = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .unwrap();
    let rows = statement
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap();
    rows.map(|row| row.unwrap()).collect()
}

#[test]
fn test_cli_contains_at_most_one_unix_rlimit_unsafe_block_and_spdx_headers() {
    let root = workspace();
    assert_eq!(
        crate_dir().ends_with("crates/vault-core"),
        is_monorepo(&root)
    );
    if !is_monorepo(&root) {
        return;
    }
    let files = rust_files(&root.join("crates/vault-cli/src"));
    assert!(!files.is_empty());
    let mut unsafe_count = 0usize;
    for path in files {
        assert_spdx(&path);
        let source = read_lf(&path);
        unsafe_count += source.matches("unsafe").count();
        if source.contains("unsafe") {
            assert!(path.ends_with("main.rs"));
            assert!(source.contains("RLIMIT_CORE"));
            assert!(source.contains("PT_DENY_ATTACH"));
            assert!(source.contains("PR_SET_DUMPABLE"));
            assert!(source.contains("WerSetFlags"));
        }
    }
    assert_eq!(unsafe_count, 1);
}

#[test]
fn test_daemon_desktop_and_frontend_guardrails() {
    let root = workspace();
    assert_eq!(
        crate_dir().ends_with("crates/vault-core"),
        is_monorepo(&root)
    );
    if !is_monorepo(&root) {
        return;
    }
    let daemon_build = read_lf(root.join("crates/vault-daemon/build.rs"));
    assert!(daemon_build.contains("touchid_helper.macho"));
    assert!(daemon_build.contains("fs::remove_dir_all(&staging_root)"));
    assert_spdx(&root.join("crates/vault-daemon/build.rs"));
    let daemon_files = rust_files(&root.join("crates/vault-daemon/src"));
    assert!(!daemon_files.is_empty());
    for path in daemon_files {
        assert_spdx(&path);
        let source = read_lf(&path);
        let expected_mentions = if path.ends_with("main.rs") || path.ends_with("lib.rs") {
            1
        } else {
            0
        };
        assert_eq!(
            source.matches("unsafe").count(),
            expected_mentions,
            "{path:?}"
        );
        if path.ends_with("main.rs") {
            assert_eq!(source.matches("unsafe {").count(), 1);
            assert!(source.contains("RLIMIT_CORE"));
            assert!(source.contains("PT_DENY_ATTACH"));
            assert!(source.contains("PR_SET_DUMPABLE"));
            assert!(source.contains("is_confined_linux_snap"));
            assert!(source.contains("WerSetFlags"));
            assert!(source.contains("WinCreatorOwnerRightsSid"));
        } else {
            assert_eq!(source.matches("unsafe {").count(), 0);
            if path.ends_with("lib.rs") {
                assert!(source.contains("#![forbid(unsafe_code)]"));
            }
        }
    }
    let integrations_lib = read_lf(root.join("crates/vault-integrations/src/lib.rs"));
    assert!(integrations_lib.contains("#![forbid(unsafe_code)]"));
    for path in rust_files(&root.join("crates/vault-integrations/src")) {
        assert_spdx(&path);
        let source = read_lf(&path);
        assert_eq!(source.matches("unsafe {").count(), 0, "{path:?}");
    }
    let desktop_lib = read_module_tree_lf(
        root.join("apps/coyote-desktop/src-tauri/src/lib.rs"),
        root.join("apps/coyote-desktop/src-tauri/src"),
    );
    assert!(desktop_lib.contains("#![forbid(unsafe_code)]"));
    for path in rust_files(&root.join("apps/coyote-desktop/src-tauri/src")) {
        assert_spdx(&path);
        let source = read_lf(&path);
        if path.ends_with("main.rs") {
            assert_eq!(source.matches("unsafe").count(), 1, "{path:?}");
            assert_eq!(source.matches("unsafe {").count(), 1, "{path:?}");
            assert!(source.contains("RLIMIT_CORE"));
            assert!(source.contains("WerSetFlags"));
            assert!(
                !source.contains("PT_DENY_ATTACH")
                    && !source.contains("PR_SET_DUMPABLE")
                    && !source.contains("WinCreatorOwnerRightsSid"),
                "coyote-desktop main.rs must preserve WebView child compositor visibility"
            );
        } else {
            assert_eq!(source.matches("unsafe {").count(), 0, "{path:?}");
        }
    }
    let nm_host_lib = read_lf(root.join("crates/vault-nm-host/src/lib.rs"));
    assert!(
        nm_host_lib.contains("#![forbid(unsafe_code)]"),
        "vault-nm-host missing #![forbid(unsafe_code)]"
    );
    for path in rust_files(&root.join("crates/vault-nm-host/src")) {
        assert_spdx(&path);
        let source = read_lf(&path);
        if path.ends_with("main.rs") {
            assert_eq!(source.matches("unsafe").count(), 1, "{path:?}");
            assert_eq!(source.matches("unsafe {").count(), 1, "{path:?}");
            assert!(source.contains("RLIMIT_CORE"));
            assert!(source.contains("PT_DENY_ATTACH"));
            assert!(source.contains("PR_SET_DUMPABLE"));
            assert!(source.contains("WerSetFlags"));
        } else {
            assert_eq!(source.matches("unsafe {").count(), 0, "{path:?}");
        }
    }
    let wasm_lib = read_lf(root.join("crates/vault-browser-wasm/src/lib.rs"));
    assert!(
        wasm_lib.contains("#![cfg_attr(not(target_arch = \"wasm32\"), forbid(unsafe_code))]")
            && wasm_lib.contains("#![cfg_attr(target_arch = \"wasm32\", deny(unsafe_code))]")
            && wasm_lib.contains("#[forbid(unsafe_code)]\npub mod classifier;"),
        "vault-browser-wasm missing strict unsafe_code gates"
    );
    let uniffi_lib = read_lf(root.join("crates/vault-uniffi/src/lib.rs"));
    assert!(
        uniffi_lib.contains("#[forbid(unsafe_code)]\npub mod keystore;")
            && uniffi_lib.contains("#[forbid(unsafe_code)]\npub mod mobile_sync;"),
        "vault-uniffi missing #[forbid(unsafe_code)] on pure-Rust modules"
    );
    for crate_name in ["vault-browser-wasm", "vault-uniffi"] {
        for path in rust_files(&root.join("crates").join(crate_name).join("src")) {
            assert_spdx(&path);
            let source = read_lf(&path);
            assert_eq!(source.matches("unsafe {").count(), 0, "{path:?}");
        }
    }
    for crate_name in [
        "vault-core",
        "vault-daemon",
        "vault-cli",
        "vault-nm-host",
        "vault-uniffi",
    ] {
        for path in rust_files(&root.join("crates").join(crate_name).join("tests")) {
            assert_spdx(&path);
        }
    }
    assert_spdx(&root.join("apps/coyote-desktop/src-tauri/build.rs"));
    for path in all_files(&root.join("apps/coyote-desktop/ui")) {
        let source = read_lf(&path);
        for forbidden in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "createContextualFragment",
            "document.write",
            "window.confirm",
            "window.prompt",
            "window.alert",
            "eval(",
            "new Function",
            "srcdoc",
            "http://",
            "https://",
        ] {
            assert!(!source.contains(forbidden), "{forbidden} found in {path:?}");
        }
    }
    let frontend = read_js_tree_lf(
        root.join("apps/coyote-desktop/ui/app.js"),
        root.join("apps/coyote-desktop/ui/modules"),
    );
    assert!(!frontend.contains("status.status.state"));
    assert!(frontend.contains("return status.state;"));
    assert!(!frontend.contains("byId(\"current-keyfile-note\").textContent"));
    let html = read_lf(root.join("apps/coyote-desktop/ui/index.html"));
    assert!(html.contains("class=\"eye-toggle\" tabindex=\"-1\""));
    assert!(!html.contains(">Show</button>"));
    assert!(html.contains("<svg class=\"svg-sprite\" aria-hidden=\"true\">"));
    assert!(!html.contains("<svg hidden aria-hidden=\"true\">"));
    assert!(frontend.contains("response.used_keychain"));
    assert!(frontend.contains("click the eye icon or type to replace"));
    assert!(frontend.contains("existing_index:"));
    assert!(!frontend.contains("existingIndex:"));
    assert!(frontend.contains("byId(\"vault-content\").hidden = false;"));
    let styles = read_lf(root.join("apps/coyote-desktop/ui/styles.css"));
    assert!(styles.contains(".svg-sprite {"));
    assert!(styles.contains("z-index: 25"));
    assert!(styles.contains("#emergency-keyfile-modal { z-index: 20; }"));
    assert!(
        !styles.contains("SF Pro Text"),
        "avoid named SF Pro Text in WKWebView CSS to prevent CoreText .SFNS fallback warnings"
    );
    assert!(
        !frontend.contains("copyPublicText(currentRecoveryQr"),
        "CYQ1 recovery code copies must use concealed copy_secret"
    );
    assert_eq!(
        coyote_vault_core::sync::MAX_CHECKPOINT_BYTES,
        384 * 1024 * 1024
    );
    assert_eq!(
        coyote_vault_core::sync::MAX_BATCH_REASSEMBLED_BYTES,
        448 * 1024 * 1024
    );
    let envelope_source = read_lf(root.join("crates/vault-core/src/envelope.rs"));
    assert!(
        envelope_source.contains("impl Drop for VaultRecord")
            && envelope_source.contains("self.zeroize();"),
        "VaultRecord must implement Drop calling self.zeroize() so filtered or unwound plaintexts never linger on heap"
    );
    let profiles_source = read_lf(root.join("crates/vault-daemon/src/profiles.rs"));
    for helper in [
        "pub fn resolve_with_existing_ancestor",
        "pub fn path_starts_with_mode",
        "pub fn path_starts_with",
        "pub fn paths_equal",
        "pub fn path_overlaps_root",
        "pub fn paths_overlap_either_direction",
    ] {
        assert!(
            profiles_source.contains(helper),
            "missing shared path helper: {helper}"
        );
    }
    let protocol_source = read_lf(root.join("crates/vault-daemon/src/protocol.rs"));
    assert!(protocol_source.contains("StepUpRequired"));
    assert!(protocol_source.contains("RetrievePendingRecoveryKit"));
    assert!(protocol_source.contains("FinalizeRecoveryKitRotation"));
    assert!(protocol_source.contains("recent_secret_targets_in_window"));
    let ipc_source = read_module_tree_lf(
        root.join("crates/vault-daemon/src/ipc.rs"),
        root.join("crates/vault-daemon/src/ipc"),
    );
    assert!(!ipc_source.contains("resolve_path_preserving_leaf"));
    assert!(ipc_source.contains("require_human_step_up_for_shared_boundary"));
    assert!(ipc_source.contains("status_posture("));
    assert!(ipc_source.contains("first_dirty_mutation_ms"));
    assert!(ipc_source.contains("export_shared_folder_delta"));
    assert!(ipc_source.contains("coyoted-idle-probe"));
    let daemon_integrations = read_lf(root.join("crates/vault-daemon/src/integrations.rs"));
    assert!(!daemon_integrations.contains("BTreeSet<[u8; 20]>"));
    assert!(!daemon_integrations.contains("BTreeMap<String"));
    let core_storage_source = read_module_tree_lf(
        root.join("crates/vault-core/src/storage.rs"),
        root.join("crates/vault-core/src/storage"),
    );
    assert!(core_storage_source.contains("PRAGMA fullfsync = ON;"));
    assert!(core_storage_source.contains("PRAGMA checkpoint_fullfsync = ON;"));
    assert!(core_storage_source.contains("pub fn prepare_recovery_kit_rotation("));
    assert!(core_storage_source.contains("pub fn commit_recovery_kit_rotation("));
    assert!(core_storage_source.contains("pub fn get_item_summary("));
    let core_envelope_source = read_lf(root.join("crates/vault-core/src/envelope.rs"));
    assert!(core_envelope_source.contains("pub fn decrypt_record_with_scratch("));
    let readme_source = read_lf(root.join("README.md"));
    assert!(
        readme_source.contains("In today's era of agentic coding"),
        "README.md must retain the original agentic-coding motivation section"
    );
    assert!(
        root.join("docs/trusted-contact-recovery.webp").is_file()
            && readme_source.contains("docs/trusted-contact-recovery.webp"),
        "README.md must embed docs/trusted-contact-recovery.webp"
    );
    let core_crypto_source = read_lf(root.join("crates/vault-core/src/crypto.rs"));
    assert!(core_crypto_source.contains("pub struct VaultRuntimeIndex"));
    let core_sync_binary = read_lf(root.join("crates/vault-core/src/sync/binary.rs"));
    assert!(core_sync_binary.contains("pub file_cas_blobs:"));
    let sync_transport_source = read_lf(root.join("crates/vault-daemon/src/sync_transport.rs"));
    assert!(
        !sync_transport_source.contains("pub fn read_object_prefix"),
        "read_object_prefix must not be pub in sync_transport.rs"
    );
    let cli_root = read_lf(root.join("crates/vault-cli/src/main.rs"));
    let cli_source = read_module_tree_lf(
        root.join("crates/vault-cli/src/main.rs"),
        root.join("crates/vault-cli/src"),
    );
    assert!(!cli_source.contains("fn resolve_with_existing_ancestor"));
    let bridge = read_module_tree_lf(
        root.join("apps/coyote-desktop/src-tauri/src/lib.rs"),
        root.join("apps/coyote-desktop/src-tauri/src"),
    );
    for (crate_label, strict_source) in [
        (
            "vault-daemon",
            read_lf(root.join("crates/vault-daemon/src/lib.rs")),
        ),
        (
            "vault-daemon-bin",
            read_lf(root.join("crates/vault-daemon/src/main.rs")),
        ),
        ("vault-cli", cli_root.clone()),
        ("vault-nm-host", nm_host_lib.clone()),
        (
            "vault-nm-host-bin",
            read_lf(root.join("crates/vault-nm-host/src/main.rs")),
        ),
        ("vault-browser-wasm", wasm_lib.clone()),
        ("vault-uniffi", uniffi_lib.clone()),
        ("coyote-desktop", bridge.clone()),
        (
            "coyote-desktop-bin",
            read_lf(root.join("apps/coyote-desktop/src-tauri/src/main.rs")),
        ),
    ] {
        for lint in [
            "clippy::unwrap_used",
            "clippy::expect_used",
            "clippy::panic",
            "clippy::indexing_slicing",
        ] {
            assert!(
                strict_source.contains(lint),
                "{crate_label} missing non-test deny({lint})"
            );
        }
    }
    assert!(bridge.contains("org.nspasteboard.LocalOnlyType"));
    assert!(!bridge.contains("fn path_starts_with"));
    assert!(!bridge.contains("fn path_overlaps_root"));
    assert!(bridge.contains("TRUSTED_LINUX_CLIPBOARD_DIRS"));
    assert!(bridge.contains("resolve_trusted_linux_clipboard_binary"));
    assert!(bridge.contains("tauri::WindowEvent::CloseRequested"));
    assert!(bridge.contains("tauri::RunEvent::Reopen"));
    assert!(bridge.contains("fn reveal_auxiliary_window("));
    assert!(bridge.contains(".visible(false)"));
    let core_ssh_source = read_lf(root.join("crates/vault-core/src/ssh.rs"));
    assert!(core_ssh_source.contains("EcdsaP256"));
    assert!(core_ssh_source.contains("EcdsaP384"));
    assert!(
        root.join("apps/coyote-desktop/src-tauri/Cargo.lock")
            .is_file()
    );
    assert!(
        root.join("apps/coyote-desktop/src-tauri/icons/icon.png")
            .is_file()
    );
    assert!(
        root.join("apps/coyote-desktop/src-tauri/icons/icon.ico")
            .is_file()
    );
    assert!(
        root.join("apps/coyote-desktop/src-tauri/icons/icon.icns")
            .is_file()
    );
    assert!(
        root.join("apps/coyote-desktop/src-tauri/entitlements.plist")
            .is_file()
    );
    let entitlements = read_lf(root.join("apps/coyote-desktop/src-tauri/entitlements.plist"));
    assert!(
        entitlements.contains("com.apple.security.device.camera"),
        "entitlements.plist must retain camera access for getUserMedia CYQ1 QR recovery"
    );
    assert!(
        !entitlements.contains("com.apple.security.automation.apple-events"),
        "entitlements.plist must not request unused AppleEvents automation privileges"
    );
    assert!(root.join("scripts/package-macos-dmg.sh").is_file());
    assert!(root.join("scripts/package-windows-installer.ps1").is_file());
    assert!(root.join("scripts/package-linux-deb.sh").is_file());
    for doc_path in [
        root.join("README.md"),
        root.join("SECURITY.md"),
        root.join("docs/architecture/CURRENT_ARCHITECTURE.md"),
        root.join("docs/architecture/DECISIONS.md"),
        root.join("apps/coyote-desktop/ui/styles.css"),
    ] {
        let content = read_lf(&doc_path).to_ascii_lowercase();
        for forbidden_brand_ux in [
            "1password-grade",
            "1password-style",
            "like 1password",
            "vault 1password",
            "1password grouped",
            "1password elevated",
        ] {
            assert!(
                !content.contains(forbidden_brand_ux),
                "non-import/export brand UX wording ({forbidden_brand_ux}) in {doc_path:?}"
            );
        }
    }
}

#[test]
fn test_frontend_module_structure_and_consumer_features() {
    let root = workspace();
    if !is_monorepo(&root) {
        return;
    }
    let ui = root.join("apps/coyote-desktop/ui");
    let html = read_lf(ui.join("index.html"));
    let mut ids = std::collections::BTreeSet::new();
    for id in html
        .split("id=\"")
        .skip(1)
        .map(|part| part.split('"').next().unwrap())
    {
        assert!(ids.insert(id), "duplicate element id: {id}");
    }
    let app = read_js_tree_lf(ui.join("app.js"), ui.join("modules"));
    assert!(app.contains("function currentAuthArgs("));
    assert!(app.contains("document.querySelectorAll(\"[data-close-modal]\")"));
    for form in html.split("<form").skip(1) {
        let id = form
            .split("id=\"")
            .nth(1)
            .and_then(|part| part.split('"').next())
            .unwrap();
        assert!(
            app.contains(&format!("byId(\"{id}\").addEventListener(\"submit\"")),
            "missing form submit handler: {id}"
        );
    }
    let mut functions = std::collections::BTreeSet::new();
    for declaration in app.lines().filter_map(|line| {
        line.strip_prefix("function ")
            .or_else(|| line.strip_prefix("async function "))
    }) {
        let name = declaration.split('(').next().unwrap();
        assert!(
            functions.insert(name),
            "duplicate module declaration: {name}"
        );
    }
    assert!(!app.contains("= function"));
    assert!(!app.contains("= async function"));
    for forbidden in ["Locked · quick resume", "Cold lock", "Resume with"] {
        assert!(!app.contains(forbidden), "stale lock wording: {forbidden}");
    }
    for feature in [
        "copy_item_secret",
        "reveal_item_secret",
        "create_personal_folder",
        "audit_lookout",
        "generate_ssh_key",
        "set_quick_access_window",
        "open_mini_item_window",
        "open_item_url",
        "openPreferences",
        "save_desktop_preferences",
        "send_to_background",
        "quit_application",
        "verify_distress_pin",
        "applyThemeMode",
        "rebuildSearchIndex",
        "size_desc",
        "crypto.getRandomValues",
        "get_integration_capabilities",
        "update_integration_settings",
        "fetch_alias_options",
        "create_random_alias",
        "create_custom_alias",
        "start_breach_audit",
        "cancel_breach_audit",
        "import_kdbx",
        "reverify_master_password",
        "set_master_password_cadence",
        "updateCustomAliasPreview",
        "appendNextItemBatch",
        "contextualNewItemType",
        "updateNewItemSplitButton",
        "toggleNewItemMenu",
        "preview_system_chime",
        "reveal_auxiliary_window",
        "markAuxiliaryWindowReady",
        "resolveWebsiteBrand",
        "regenerateCurrentItemIcon",
        "renderVirtualItemWindow",
        "ensureCachedSortOrder",
        "get_item_summary",
        "query_items",
        "get_item_summaries",
        "get_linked_items",
        "queryPagedVaultViewport",
        "guardUnsavedItemDraft",
        "openFolderContextMenu",
        "autoSaveSimpleLoginSettings",
        "syncLockControlTooltips",
        "normalizeWebsiteUrlForSave",
        "syncSshAlgorithmLabel",
    ] {
        assert!(app.contains(feature), "missing frontend feature: {feature}");
    }
    for forbidden_list_copy in [
        "rowCopyActions",
        "openListItemMenu",
        "closeListItemMenu",
        "item-row-menu-btn",
    ] {
        assert!(
            !app.contains(forbidden_list_copy),
            "item listing rows must remain free of copy controls/menus: {forbidden_list_copy}"
        );
    }
    assert!(
        !html.contains("list-item-menu"),
        "index.html must not render list-item-menu"
    );
    let styles = read_lf(ui.join("styles.css"));
    for forbidden_style in [
        ".row-copy-actions",
        ".item-row-menu-btn",
        ".nav-folder-actions",
    ] {
        assert!(
            !styles.contains(forbidden_style),
            "styles.css must not retain {forbidden_style}"
        );
    }
    for forbidden_sl_placeholder in ["Provider default mailbox", "Load Mailboxes"] {
        assert!(
            !html.contains(forbidden_sl_placeholder) && !app.contains(forbidden_sl_placeholder),
            "regressed SimpleLogin placeholder/button copy: {forbidden_sl_placeholder}"
        );
    }
    assert!(
        !html.contains("data-new-type=\"login\"><svg><use href=\"#login-symbol\"/></svg><span><strong>Login</strong><small>Website, app, or account</small></span><kbd>1</kbd>"),
        "item-type-picker cards must not display count-like numeric <kbd> badges"
    );
    for id in [
        "item-inspector",
        "item-type-picker",
        "new-item-split",
        "new-item-label",
        "new-item-menu-toggle",
        "new-item-menu",
        "generator-modal",
        "quick-access-modal",
        "quick-access-detail",
        "preferences-tabs",
        "header-preferences",
        "lookout-view",
        "clipboard-timer-pill",
        "shared-step-up-modal",
        "toggle-item-notes",
        "theme-switcher",
        "pref-theme",
        "pref-auto-lock",
        "pref-fixed-lock",
        "pref-keep-in-background",
        "pref-lock-on-close",
        "pref-lock-on-screen-lock",
        "pref-master-password-cadence",
        "require-password-lock-button",
        "reverify-password-modal",
        "unlock-password-required-banner",
        "alias-custom-preview",
        "verify-distress-pin-modal",
        "skip-distress-pin-onboarding",
        "quit-app-completely",
        "sort-files",
        "alias-popover",
        "integrations-preferences-card",
        "pref-sl-mailbox-row",
        "import-kdbx-modal",
        "check-data-breaches",
        "breach-audit-pill",
        "workspace-degraded-banner",
        "velocity-warning-banner",
        "lookout-breach-privacy-note",
        "pref-hibp-privacy-disclosure",
        "harvest-incident-form",
        "pref-amber-activity-cue",
        "pref-sound-activity-cue",
        "pref-activity-chime",
        "preview-activity-chime",
        "header-workspace-tools",
        "cryo-lock-symbol",
        "inspector-regenerate-icon",
        "menu-regenerate-icon",
        "alias-advanced-options",
        "alias-sender-name",
        "alias-mailbox-checklist",
        "folder-context-menu",
        "delete-personal-folder-modal",
        "unsaved-changes-modal",
        "menu-copy-primary",
        "ssh-algorithm",
        "composer-credentials-card",
    ] {
        assert!(ids.contains(id), "missing consumer surface: {id}");
    }
    let wordlist = read_lf(ui.join("wordlist.js"));
    let count = wordlist
        .lines()
        .filter(|line| line.starts_with("  \"") && line.ends_with("\","))
        .count();
    assert!(count >= 1024, "curated wordlist has only {count} words");
    for path in all_files(&ui) {
        let source = read_lf(path).to_ascii_lowercase();
        assert!(!source.contains(&("watch".to_owned() + "tower")));
    }
    for path in rust_files(&root.join("crates")) {
        let source = read_lf(path);
        assert!(!source.contains(&("Directory".to_owned() + "SyncTransport")));
        assert!(!source.contains(&(".coyote".to_owned() + "sync")));
    }
    let workflow = read_lf(root.join(".github/workflows/ci.yml"));
    assert!(workflow.contains("node --check app.js"));
    assert!(workflow.contains("node --test ../tests/ui_smoke.test.mjs"));
}

#[test]
fn test_ci_release_workflows_and_governance_files_stay_hardened() {
    let root = workspace();
    assert_eq!(
        crate_dir().ends_with("crates/vault-core"),
        is_monorepo(&root)
    );
    if !is_monorepo(&root) {
        return;
    }
    let root_manifest = read_lf(root.join("Cargo.toml"));
    let workspace_version = root_manifest
        .lines()
        .find_map(|line| {
            line.strip_prefix("version = \"")
                .and_then(|line| line.strip_suffix('"'))
        })
        .unwrap();
    assert_eq!(workspace_version, "0.2.10");
    let ver_parts: Vec<u32> = workspace_version
        .split('.')
        .map(|part| part.parse::<u32>().unwrap())
        .collect();
    assert_eq!(ver_parts.len(), 3);
    assert!(ver_parts[1] < 100 && ver_parts[2] < 100);
    let expected_version_code = ver_parts[0] * 10_000 + ver_parts[1] * 100 + ver_parts[2];
    let integrations_manifest = read_lf(root.join("crates/vault-integrations/Cargo.toml"));
    assert!(integrations_manifest.contains(&format!(
        "coyote-vault-core = {{ path = \"../vault-core\", version = \"{workspace_version}\" }}"
    )));
    let daemon_manifest = read_lf(root.join("crates/vault-daemon/Cargo.toml"));
    assert!(daemon_manifest.contains(&format!(
        "coyote-vault-core = {{ path = \"../vault-core\", version = \"{workspace_version}\" }}"
    )));
    assert!(daemon_manifest.contains(&format!(
        "coyote-vault-integrations = {{ path = \"../vault-integrations\", version = \"{workspace_version}\" }}"
    )));
    let cli_manifest = read_lf(root.join("crates/vault-cli/Cargo.toml"));
    assert!(cli_manifest.contains(&format!(
        "coyote-vault-core = {{ path = \"../vault-core\", version = \"{workspace_version}\" }}"
    )));
    assert!(cli_manifest.contains(&format!(
        "coyote-vault-daemon = {{ path = \"../vault-daemon\", version = \"{workspace_version}\", default-features = false }}"
    )));
    let nm_host_manifest = read_lf(root.join("crates/vault-nm-host/Cargo.toml"));
    assert!(nm_host_manifest.contains(&format!(
        "coyote-vault-core = {{ path = \"../vault-core\", version = \"{workspace_version}\" }}"
    )));
    assert!(nm_host_manifest.contains(&format!(
        "coyote-vault-daemon = {{ path = \"../vault-daemon\", version = \"{workspace_version}\", default-features = false }}"
    )));
    let uniffi_manifest = read_lf(root.join("crates/vault-uniffi/Cargo.toml"));
    assert!(uniffi_manifest.contains(&format!(
        "name = \"coyote-vault-uniffi\"\nversion = \"{workspace_version}\""
    )));
    assert!(uniffi_manifest.contains(&format!(
        "coyote-vault-core = {{ path = \"../vault-core\", version = \"{workspace_version}\" }}"
    )));
    assert!(uniffi_manifest.contains(&format!(
        "coyote-vault-integrations = {{ path = \"../vault-integrations\", version = \"{workspace_version}\" }}"
    )));
    for ext_manifest_rel in [
        "apps/coyote-extension/manifest.json",
        "apps/coyote-extension/manifest.firefox.json",
    ] {
        let ext_manifest = read_lf(root.join(ext_manifest_rel));
        assert!(
            ext_manifest.contains(&format!("\"version\": \"{workspace_version}\"")),
            "{ext_manifest_rel} version must match workspace version"
        );
    }
    let android_gradle = read_lf(root.join("apps/coyote-android/app/build.gradle.kts"));
    assert!(
        android_gradle.contains(&format!("versionName = \"{workspace_version}\"")),
        "apps/coyote-android/app/build.gradle.kts versionName must match workspace version"
    );
    assert!(
        android_gradle.contains(&format!("versionCode = {expected_version_code}")),
        "apps/coyote-android/app/build.gradle.kts versionCode must match computed {expected_version_code}"
    );
    let ios_project = read_lf(root.join("apps/coyote-ios/project.yml"));
    if ios_project.contains("MARKETING_VERSION:") {
        assert!(
            ios_project.contains(&format!("MARKETING_VERSION: \"{workspace_version}\"")),
            "apps/coyote-ios/project.yml MARKETING_VERSION must match workspace version"
        );
        assert!(
            ios_project.contains(&format!(
                "CURRENT_PROJECT_VERSION: \"{expected_version_code}\""
            )),
            "apps/coyote-ios/project.yml CURRENT_PROJECT_VERSION must match computed {expected_version_code}"
        );
    }
    let desktop_manifest = read_lf(root.join("apps/coyote-desktop/src-tauri/Cargo.toml"));
    assert!(desktop_manifest.contains(&format!(
        "name = \"coyote-desktop\"\nversion = \"{workspace_version}\""
    )));
    assert!(desktop_manifest.contains("\"custom-protocol\""));
    assert!(desktop_manifest.contains(&format!(
        "coyote-vault-daemon = {{ path = \"../../../crates/vault-daemon\", version = \"{workspace_version}\", default-features = false }}"
    )));
    let desktop_config = read_lf(root.join("apps/coyote-desktop/src-tauri/tauri.conf.json"));
    assert!(desktop_config.contains(&format!("\"version\": \"{workspace_version}\"")));
    assert!(
        desktop_config.contains("\"contentProtected\": true")
            && !desktop_config.contains("\"contentProtected\": false"),
        "main desktop window must ship with contentProtected: true"
    );
    let desktop_capabilities =
        read_lf(root.join("apps/coyote-desktop/src-tauri/capabilities/default.json"));
    for required_window in ["\"main\"", "\"quick-access\"", "\"mini-item\""] {
        assert!(
            desktop_capabilities.contains(required_window),
            "Tauri capability ACL missing window label {required_window}"
        );
    }
    for csp_directive in [
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
        "object-src 'none'",
    ] {
        assert!(
            desktop_config.contains(csp_directive),
            "missing CSP directive: {csp_directive}"
        );
    }
    let expected_workflows = ["ci.yml", "release.yml", "codeql.yml"];
    for entry in fs::read_dir(root.join(".github/workflows")).unwrap() {
        let path = entry.unwrap().path();
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext == "yml" || ext == "yaml")
        {
            let name = path.file_name().and_then(|value| value.to_str()).unwrap();
            assert!(
                expected_workflows.contains(&name),
                "unverified workflow in .github/workflows: {name}"
            );
        }
    }
    for workflow in expected_workflows {
        let path = root.join(".github/workflows").join(workflow);
        assert!(path.exists());
        let source = read_lf(path);
        assert!(source.contains("permissions:\n  contents: read"));
        assert!(!source.contains("actions/checkout"));
        assert!(
            source.contains("git config --local credential.helper \"\"")
                && source.contains("-c protocol.file.allow=never")
                && source.contains("--unset-all http.https://github.com/.extraheader"),
            "missing hardened SHA-256 checkout scrub/protocol guard in {workflow}"
        );
        for line in source.lines().filter(|line| line.contains("uses:")) {
            let action = line
                .split_once("uses:")
                .and_then(|(_, value)| value.split_whitespace().next())
                .unwrap();
            let sha = action.rsplit_once('@').map(|(_, sha)| sha).unwrap();
            assert_eq!(sha.len(), 40, "unpinned action in {workflow}: {action}");
            assert!(
                sha.bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "action is not pinned to a lowercase commit SHA in {workflow}: {action}"
            );
        }
    }

    let codeql = read_lf(root.join(".github/workflows/codeql.yml"));
    assert!(codeql.contains("github/codeql-action/init@"));
    assert!(codeql.contains("github/codeql-action/analyze@"));
    assert!(codeql.contains("queries: +security-and-quality"));
    assert!(codeql.contains("threat-models:"));
    assert!(codeql.contains("CARGO_NET_OFFLINE=true"));
    assert!(codeql.contains("upload-database: false"));
    assert!(codeql.contains("label: rust-linux"));
    assert!(codeql.contains("label: rust-windows"));
    assert!(codeql.contains("apps/coyote-desktop/src-tauri/Cargo.toml"));
    assert!(codeql.contains("crates/vault-uniffi/Cargo.toml"));

    let ci = read_lf(root.join(".github/workflows/ci.yml"));
    assert!(ci.contains("on:\n  push:"));
    assert!(ci.contains("  pull_request:"));
    assert!(ci.contains("guardrails:"));
    assert!(ci.contains("supply-chain:"));
    assert!(ci.contains("desktop-ui:"));
    assert!(ci.contains("android-app:"));
    assert!(ci.contains("*.pyc|*__pycache__*"));
    assert!(ci.contains("coyote-uniffi-bindgen"));
    assert!(ci.contains("ios-app:"));
    assert!(ci.contains("/usr/bin/xcrun --sdk iphonesimulator swiftc -typecheck"));
    assert!(ci.contains("platforms;android-36"));
    assert!(ci.contains("os: [ubuntu-latest, windows-latest]"));
    assert_eq!(
        ci.matches("runs-on: macos-latest").count(),
        1,
        "only the dedicated ios-app typecheck job should run on macos-latest"
    );
    assert!(
        ci.matches("--document-private-items").count() >= 3,
        "ci.yml must run cargo doc with --document-private-items across workspace, UniFFI, and desktop"
    );
    assert!(
        ci.contains("crates/vault-uniffi/Cargo.toml --all-targets --all-features")
            && ci.contains("COYOTE_TEST_WASM_PATH"),
        "ci.yml must check vault-uniffi --all-features and run extension_smoke.test.mjs with freshly built COYOTE_TEST_WASM_PATH"
    );
    assert!(ci.contains(
        "if: runner.os == 'Windows'\n        shell: bash\n        run: echo \"RUST_TEST_THREADS=1\" >> \"$GITHUB_ENV\""
    ));

    let release = read_lf(root.join(".github/workflows/release.yml"));
    assert!(release.contains("export RUST_TEST_THREADS=1"));
    assert!(release.contains("--verify-tag"));
    assert!(release.contains("cp LICENSE NOTICE README.md"));
    assert!(release.contains("uses: actions/attest@"));
    assert!(release.contains("uses: rust-lang/crates-io-auth-action@"));
    assert!(release.contains("environment: release"));
    assert!(release.contains("cargo publish --workspace --locked"));
    assert!(release.contains("github-token: ${{ github.token }}"));
    assert!(release.contains("build-macos-dmg:"));
    assert!(release.contains("scripts/package-macos-dmg.sh"));
    assert!(release.contains("build-windows-installer:"));
    assert!(release.contains("choco install nsis"));
    assert!(release.contains("scripts/package-windows-installer.ps1"));
    assert!(root.join("scripts/release.sh").is_file());
    assert!(release.contains("build-linux-deb:"));
    assert!(release.contains("scripts/package-linux-deb.sh"));
    assert!(release.contains("build-browser-extensions:"));
    assert!(release.contains("scripts/package-browser-extensions.sh"));
    assert!(release.contains("Expected 17 release archives"));
    assert!(release.contains("x86_64-apple-darwin"));
    assert!(!release.contains("macos-15-intel"));

    let codeowners_path = root.join(".github/CODEOWNERS");
    assert!(codeowners_path.exists());
    let codeowners = read_lf(codeowners_path);
    for protected in [
        "/.github/",
        "/.cargo/",
        "/AGENTS.md",
        "/deny.toml",
        "/crates/vault-core/",
        "/crates/vault-integrations/",
        "/crates/vault-daemon/",
        "/crates/vault-cli/",
        "/crates/vault-nm-host/",
        "/crates/vault-browser-wasm/",
        "/crates/vault-uniffi/",
        "/apps/coyote-desktop/",
        "/apps/coyote-extension/",
        "/apps/coyote-ios/",
        "/apps/coyote-android/",
    ] {
        assert!(codeowners.contains(protected));
    }

    let security_path = root.join("SECURITY.md");
    assert!(security_path.exists());
    assert!(read_lf(security_path).contains("/security/advisories/new"));
}

fn read_context_markdown(path: &Path, maximum_bytes: u64) -> String {
    let metadata = fs::metadata(path).unwrap();
    assert!(metadata.is_file(), "context path is not a file: {path:?}");
    assert!(metadata.len() > 0, "empty context file: {path:?}");
    assert!(
        metadata.len() <= maximum_bytes,
        "context file exceeds {maximum_bytes} bytes: {path:?}"
    );
    let source = read_lf(path);
    assert!(
        !source.contains("@["),
        "inline expansion link found in {path:?}"
    );
    source
}

fn context_frontmatter(source: &str) -> std::collections::BTreeMap<String, String> {
    let normalized = source.replace("\r\n", "\n");
    let body = normalized
        .strip_prefix("---\n")
        .and_then(|body| {
            body.split_once("\n---\n")
                .map(|(frontmatter, _)| frontmatter)
        })
        .unwrap();
    body.lines()
        .map(|line| {
            let (key, value) = line.split_once(':').unwrap();
            assert!(!key.trim().is_empty(), "empty frontmatter key");
            (key.to_owned(), value.trim().to_owned())
        })
        .collect()
}

#[test]
fn test_antigravity_context_architecture_and_loader_invariants() {
    let root = workspace();
    if !is_monorepo(&root) {
        return;
    }

    let agents = read_context_markdown(&root.join("AGENTS.md"), 12_000);
    for stale_marker in [
        "COY2_MAGIC",
        "Coy2Directory",
        "EncryptedSyncBundle",
        "TransportBundleEnvelope",
        "CYT1",
        "CYT2",
    ] {
        assert!(
            !agents.contains(stale_marker),
            "stale sync marker in AGENTS.md: {stale_marker}"
        );
    }
    assert!(!root.join("GEMINI.md").exists());
    assert!(!root.join(".agents/workflows").exists());

    let expected_rules = [
        "vault-core-crypto.md",
        "daemon-cli-ipc.md",
        "desktop-webview-tauri.md",
        "blind-pool-and-cyq1-spec.md",
        "auth-coercion-and-device-key.md",
        "security-audit-rubric.md",
    ];
    let rules_directory = root.join(".agents/rules");
    let mut rule_names = Vec::new();
    for entry in fs::read_dir(&rules_directory).unwrap() {
        let path = entry.unwrap().path();
        assert!(!path.is_dir(), "rules must be flat: {path:?}");
        assert!(path.is_file(), "rules entry is not a file: {path:?}");
        assert_eq!(
            path.extension().and_then(|value| value.to_str()),
            Some("md")
        );
        let name = path.file_name().and_then(|value| value.to_str()).unwrap();
        rule_names.push(name.to_owned());
        let rule = read_context_markdown(&path, 11_999);
        let frontmatter = context_frontmatter(&rule);
        assert!(
            frontmatter
                .get("description")
                .is_some_and(|value| !value.trim_matches(|ch| ch == '"' || ch == '\'').is_empty()),
            "missing rule description: {path:?}"
        );
        let trigger = frontmatter.get("trigger").map(String::as_str).unwrap();
        assert!(
            ["always_on", "model_decision", "glob", "manual"].contains(&trigger),
            "invalid rule trigger in {path:?}: {trigger}"
        );
        if trigger == "glob" {
            let globs = frontmatter.get("globs").map(String::as_str).unwrap();
            assert!(
                globs.len() > 2 && globs.starts_with('"') && globs.ends_with('"'),
                "glob rule needs a quoted, non-empty globs string: {path:?}"
            );
        }
    }
    for expected in expected_rules {
        assert!(
            rule_names.iter().any(|name| name == expected),
            "missing Antigravity rule: {expected}"
        );
    }

    let skills_directory = root.join(".agents/skills");
    for skill_name in [
        "adversarial-implementation",
        "cross-platform-parity",
        "pre-commit-self-audit",
        "verify-and-commit",
        "update-architecture-state",
        "security-audit",
        "performance-engineering",
    ] {
        let skill_directory = skills_directory.join(skill_name);
        let skill = read_context_markdown(&skill_directory.join("SKILL.md"), 23_999);
        let frontmatter = context_frontmatter(&skill);
        let actual_name = frontmatter
            .get("name")
            .unwrap()
            .trim_matches(|ch| ch == '"' || ch == '\'');
        assert_eq!(actual_name, skill_name);
        assert!(
            frontmatter
                .get("description")
                .is_some_and(|value| !value.trim_matches(|ch| ch == '"' || ch == '\'').is_empty()),
            "missing skill description: {skill_name}"
        );
    }
    let full_check = skills_directory.join("verify-and-commit/scripts/full-check.sh");
    let self_audit = skills_directory.join("pre-commit-self-audit/scripts/self-audit.py");
    assert!(full_check.is_file());
    assert!(self_audit.is_file());
    assert!(fs::metadata(&full_check).unwrap().len() > 0);
    assert!(fs::metadata(&self_audit).unwrap().len() > 0);
    let full_check_source = read_lf(&full_check);
    assert!(
        full_check_source.contains(".agents/skills/pre-commit-self-audit/scripts/self-audit.py"),
        "full-check.sh must invoke deterministic pre-commit self-audit.py gate"
    );
    for required_target in [
        "x86_64-pc-windows-msvc",
        "x86_64-unknown-linux-gnu",
        "wasm32-unknown-unknown",
        "COYOTE_TEST_WASM_PATH",
        "coyote_wasm_classify_forms",
        "coyote-uniffi-bindgen",
    ] {
        assert!(
            full_check_source.contains(required_target),
            "full-check.sh missing cross-target/WASM gate for {required_target}"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(
            fs::metadata(&full_check).unwrap().permissions().mode() & 0o111,
            0,
            "full-check.sh must be executable"
        );
        assert_ne!(
            fs::metadata(&self_audit).unwrap().permissions().mode() & 0o111,
            0,
            "self-audit.py must be executable"
        );
    }

    for document in ["CURRENT_ARCHITECTURE.md", "DECISIONS.md"] {
        let path = root.join("docs/architecture").join(document);
        assert!(path.is_file(), "missing architecture document: {path:?}");
        assert!(!read_lf(path).trim().is_empty());
    }

    // Enforce ADR-026 greenfield symmetry, epoch-bound background workers, Step-Up ordering, and UI epoch guards.
    let core_storage = read_module_tree_lf(
        root.join("crates/vault-core/src/storage.rs"),
        root.join("crates/vault-core/src/storage"),
    );
    assert!(
        !core_storage.contains("unpopulated_legacy_trash")
            && !core_storage.contains("Unpopulated trash set"),
        "storage.rs must not contain legacy empty-trash fallback branches"
    );
    assert!(
        core_storage.contains("index.validate_structural_invariants(false)?")
            && core_storage.contains("self.validate_structural_invariants(true)?"),
        "InMemoryRuntimeIndex must enforce symmetric validate_structural_invariants on both read and write"
    );
    let export_qr_fn = core_storage
        .split("pub fn export_recovery_qr(")
        .nth(1)
        .and_then(|rest| rest.split("pub fn prepare_recovery_kit_rotation(").next())
        .expect("locate export_recovery_qr");
    let reverify_pos = export_qr_fn
        .find("self.reverify_current_slot(")
        .expect("export_recovery_qr must call reverify_current_slot");
    let seed_pos = export_qr_fn
        .find("self.recovery_seed()")
        .expect("export_recovery_qr must unwrap recovery_seed");
    assert!(
        reverify_pos < seed_pos,
        "export_recovery_qr must verify current slot before unwrapping recovery_seed"
    );

    let daemon_ipc = read_module_tree_lf(
        root.join("crates/vault-daemon/src/ipc.rs"),
        root.join("crates/vault-daemon/src/ipc"),
    );
    assert!(
        daemon_ipc.contains("struct SyncSessionBinding")
            && daemon_ipc.contains("ensure_sync_write_allowed")
            && daemon_ipc.contains("set_on_lock_hook")
            && daemon_ipc.contains("list_all_bounded"),
        "daemon ipc.rs must bind sync/breach passes to (profile_id, unlock_epoch), hook lock cancellation, and bound ListItems"
    );
    let daemon_integrations = read_lf(root.join("crates/vault-daemon/src/integrations.rs"));
    assert!(
        daemon_integrations.contains("fn ct_opt_tag_eq(")
            && daemon_integrations.contains("check_sorted_sha1_cancellable("),
        "daemon integrations.rs must use constant-time HMAC tag checks and cancellable password breach providers"
    );
    let export_vault = read_lf(root.join("crates/vault-daemon/src/export_vault.rs"));
    assert!(
        export_vault.contains("zero_wipe_and_remove_file(dest_path)")
            && export_vault.contains("impl Drop for CollectedStructure"),
        "export_vault.rs must zero-wipe failed non-hardlink destinations and zeroize CollectedStructure on drop"
    );
    let app_js = read_js_tree_lf(
        root.join("apps/coyote-desktop/ui/app.js"),
        root.join("apps/coyote-desktop/ui/modules"),
    );
    assert!(
        app_js.contains("pending.epoch === workspaceEpoch")
            && app_js.contains("LINK_FILTER_DEBOUNCE_MS"),
        "ui/app.js must bind unsaved-draft continuations to workspaceEpoch and debounce link filter inputs"
    );
    let tauri_lib = read_module_tree_lf(
        root.join("apps/coyote-desktop/src-tauri/src/lib.rs"),
        root.join("apps/coyote-desktop/src-tauri/src"),
    );
    assert!(
        tauri_lib.contains("CHIME_PREVIEW_ACTIVE"),
        "src-tauri/src/lib.rs must coalesce overlapping preview_system_chime requests"
    );

    // Enforce ADR-028 string-interned CYBC1, grant_seq invite parity, pre-write Windows DACLs,
    // READY-handshaked idle worker teardown, webcam track teardown, and single-pass 100k exports.
    let core_lookout = read_lf(root.join("crates/vault-core/src/lookout.rs"));
    assert!(
        core_lookout.contains("pub const MAX_UNIQUE_BREACH_TITLES: usize = 8_192;")
            && core_lookout.contains("pub fn sanitize_and_fit_breach_cache_entries("),
        "lookout.rs must intern unique breach titles in CYBC1 and fit entries under 8 MiB"
    );
    assert!(
        core_storage.contains("grant.grant_seq <= existing_meta.grant_seq")
            && core_storage.contains("fn verify_cached_block_pool_partition(")
            && core_storage.contains("indexed_keys.sort_unstable_by(|left, right|"),
        "storage.rs must enforce grant_seq in accept_folder_invite, verify cached block partitions in list_files, and sort batch primary keys"
    );
    let daemon_biometrics = read_lf(root.join("crates/vault-daemon/src/biometrics.rs"));
    assert!(
        daemon_biometrics.contains("fn normalize_windows_icacls_path_str(")
            && daemon_biometrics.contains("pub fn create_new_private_file_sync("),
        "biometrics.rs must normalize Windows icacls paths and harden 0-byte handles before writing bytes"
    );
    let daemon_session = read_lf(root.join("crates/vault-daemon/src/session.rs"));
    assert!(
        daemon_session.contains("fn on_session_locked(&self)")
            && daemon_session.contains("[Console]::Out.WriteLine('READY')"),
        "session.rs must handshake WindowsIdleWorker READY and tear down warm workers on session lock"
    );
    assert!(
        export_vault.contains("pub fn export_vault_to_path_with_summaries("),
        "export_vault.rs must reuse warm VaultSummaryIndex summaries for single-pass 100k exports"
    );
    assert!(
        app_js.contains("document.addEventListener(\"visibilitychange\"")
            && app_js.contains("window.addEventListener(\"pagehide\""),
        "ui/app.js must stop getUserMedia camera tracks on visibilitychange and pagehide"
    );

    // Enforce ADR-029 O(1) breach-status projection, 3-zone DACLs, bundled Touch ID helper,
    // CLI-to-daemon external data_version sync wakeup, and allowlisted reveal_in_folder.
    assert!(
        daemon_session.contains("pub(crate) struct CachedBreachProjection")
            && daemon_session.contains("fn project_breach_audit_status_background(")
            && daemon_session.contains("fn poll_external_sqlite_mutation_background("),
        "session.rs must cache breach status projections and poll external SQLite data_version mutations"
    );
    assert!(
        core_storage.contains("pub fn breach_cache_meta(")
            && core_storage.contains("pub fn has_pending_outbound_sync("),
        "storage.rs must expose O(1) breach_cache_meta and has_pending_outbound_sync probes"
    );
    let sync_transport = read_lf(root.join("crates/vault-daemon/src/sync_transport.rs"));
    assert!(
        sync_transport.contains("fn ensure_sync_channel_directory(")
            && sync_transport.contains("fn write_new_sync_ciphertext_file(")
            && !sync_transport.contains("write_new_private_file"),
        "sync_transport.rs must decouple blind-pool ciphertext writes from local secret DACL stripping"
    );
    assert!(
        daemon_biometrics.contains("pub fn is_cached_hardened_private_directory(")
            && daemon_biometrics.contains("fn is_windows_non_acl_volume_exit_code(")
            && daemon_biometrics.contains("fn resolve_bundled_helper_from_exe_path("),
        "biometrics.rs must cache hardened private directories, classify FAT32/exFAT exit codes, and prefer bundled macOS Touch ID helpers"
    );
    let macos_helper_plist = read_lf(root.join("crates/vault-daemon/macos/Info.plist"));
    let package_macos_dmg = read_lf(root.join("scripts/package-macos-dmg.sh"));
    assert!(
        macos_helper_plist.contains("<key>LSBackgroundOnly</key><true/>")
            && package_macos_dmg.contains("Coyote Vault Auth.app")
            && !package_macos_dmg.contains("NSAppleEventsUsageDescription"),
        "macOS Touch ID helper must set LSBackgroundOnly and be bundled/signed inside Coyote Vault.app without NSAppleEventsUsageDescription"
    );
    assert!(
        tauri_lib.contains("fn authorize_reveal_target_path(")
            && tauri_lib.contains("fn clear_approved_reveal_paths(")
            && !tauri_lib.contains("raw_arg(format!(\"/select,"),
        "src-tauri/src/lib.rs must authorize reveal_in_folder paths, clear session reveal capabilities on lock/switch, and avoid Windows raw_arg quote stripping"
    );

    // Enforce ADR-030 persisted CloudSyncState shared-folder dirty queues, O(|compromised|)
    // breach projection + inline header stamps, Zone-1 vs Zone-3 DACL split, and bundled helper codesign.
    let core_sync_bin = read_lf(root.join("crates/vault-core/src/sync/binary.rs"));
    assert!(
        core_sync_bin.contains("pub dirty_shared_records:")
            && core_sync_bin.contains("pub full_shared_checkpoint_folders:")
            && core_storage.contains("pub fn collect_breach_candidates_for_ids(")
            && core_storage.contains("fn read_verified_header_manifest_stamps(")
            && core_storage.contains("fn read_header_manifest_stamps("),
        "vault-core must persist shared-folder dirty queues in CloudSyncState, expose O(|compromised|) breach candidate lookups, and probe inline vault_header stamps without reading overflow BLOBs"
    );
    let daemon_ipc = read_module_tree_lf(
        root.join("crates/vault-daemon/src/ipc.rs"),
        root.join("crates/vault-daemon/src/ipc"),
    );
    let cli_main = read_module_tree_lf(
        root.join("crates/vault-cli/src/main.rs"),
        root.join("crates/vault-cli/src"),
    );
    assert!(
        daemon_biometrics.contains("pub fn create_new_external_user_file_sync(")
            && daemon_biometrics.contains("pub fn should_tolerate_windows_icacls_exit_code(")
            && daemon_biometrics.contains("fn verify_bundled_helper_for_exe(")
            && cli_main.contains("create_new_external_user_file_sync(")
            && tauri_lib.contains("create_new_external_user_file_sync(")
            && daemon_ipc.contains("fn bump_vault_generation(")
            && !daemon_ipc.contains("dirty_shared_folders"),
        "daemon/CLI/Tauri must separate Zone-1 vs Zone-3 file creation, verify bundled macOS helper codesign + TeamIdentifier, wake WatchVaultActivity via bump_vault_generation, and avoid ephemeral dirty_shared_folders RAM state"
    );
}

#[test]
fn test_raw_ciphertext_leakage_assertions_enforce_collision_safe_sentinel_floor() {
    let core_tests = crate_dir().join("tests");
    let mut targets = vec![
        (core_tests.join("architecture_guardrails.rs"), 1usize),
        (core_tests.join("security_invariants.rs"), 1usize),
    ];
    let root = workspace();
    if is_monorepo(&root) {
        targets.push((
            root.join("crates/vault-daemon/tests/daemon_security.rs"),
            1usize,
        ));
        targets.push((root.join("crates/vault-daemon/src/import_kdbx.rs"), 0usize));
    }

    let windows_prefix = concat!(".", "windows(");
    let fixed_floor_decl = "const MIN_RAW_LEAK_SENTINEL_BYTES: usize = 14;";
    for (path, expected_dynamic_windows) in targets {
        let source = read_lf(&path);
        assert!(
            source.contains(fixed_floor_decl),
            "{path:?} must declare {fixed_floor_decl} to guard raw-ciphertext leakage tests against short-needle random AEAD collisions"
        );
        let mut dynamic_window_calls = 0usize;
        for (line_idx, line) in source.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if let Some(offset) = line.find(windows_prefix) {
                let rest = &line[offset + windows_prefix.len()..];
                if rest.starts_with("2)") {
                    continue;
                }
                assert!(
                    rest.contains(".len())"),
                    "forbidden literal-width byte window in {path:?}:{} (`{}`); use assert_no_raw_leak (>= 14 bytes)",
                    line_idx + 1,
                    trimmed
                );
                dynamic_window_calls += 1;
            }
        }
        assert_eq!(
            dynamic_window_calls, expected_dynamic_windows,
            "{path:?} has {dynamic_window_calls} dynamic byte-window call(s), expected {expected_dynamic_windows}; route all raw-ciphertext leakage checks through assert_no_raw_leak / contains_bytes"
        );
    }
}

fn find_cfg_test_line_indices(lines: &[&str]) -> std::collections::HashSet<usize> {
    let mut test_lines = std::collections::HashSet::new();
    let mut index = 0usize;
    while index < lines.len() {
        let stripped = lines[index].trim();
        if stripped == "#[cfg(test)]" || stripped.starts_with("#[cfg(all(test,") {
            let start = index;
            let mut cursor = index + 1;
            while cursor < lines.len() {
                let candidate = lines[cursor].trim();
                if candidate.starts_with("#[")
                    || candidate.starts_with("//")
                    || candidate.is_empty()
                {
                    cursor += 1;
                } else {
                    break;
                }
            }
            if cursor >= lines.len() {
                test_lines.insert(start);
                break;
            }
            let mut brace_depth = 0i32;
            let mut saw_open = false;
            let mut scan = cursor;
            while scan < lines.len() {
                let code_part = lines[scan].split("//").next().unwrap_or("");
                for ch in code_part.chars() {
                    if ch == '{' {
                        brace_depth += 1;
                        saw_open = true;
                    } else if ch == '}' {
                        brace_depth -= 1;
                    }
                }
                if saw_open && brace_depth <= 0 {
                    for covered in start..=scan {
                        test_lines.insert(covered);
                    }
                    index = scan + 1;
                    break;
                }
                if !saw_open && code_part.contains(';') {
                    for covered in start..=scan {
                        test_lines.insert(covered);
                    }
                    index = scan + 1;
                    break;
                }
                scan += 1;
            }
            if scan >= lines.len() {
                for covered in start..lines.len() {
                    test_lines.insert(covered);
                }
                break;
            }
            continue;
        }
        index += 1;
    }
    test_lines
}

fn extract_rust_fn_declaration_name(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    if rest.starts_with("//")
        || rest.starts_with('*')
        || rest.starts_with('#')
        || rest.starts_with('"')
    {
        return None;
    }
    if let Some(after_pub) = rest.strip_prefix("pub") {
        if let Some(after_paren) = after_pub.strip_prefix('(') {
            let close = after_paren.find(')')?;
            rest = after_paren[close + 1..].trim_start();
        } else if after_pub.starts_with(char::is_whitespace) {
            rest = after_pub.trim_start();
        }
    }
    loop {
        if let Some(next) = rest.strip_prefix("default")
            && next.starts_with(char::is_whitespace)
        {
            rest = next.trim_start();
            continue;
        }
        if let Some(next) = rest.strip_prefix("const")
            && next.starts_with(char::is_whitespace)
        {
            rest = next.trim_start();
            continue;
        }
        if let Some(next) = rest.strip_prefix("async")
            && next.starts_with(char::is_whitespace)
        {
            rest = next.trim_start();
            continue;
        }
        if let Some(next) = rest.strip_prefix("unsafe")
            && next.starts_with(char::is_whitespace)
        {
            rest = next.trim_start();
            continue;
        }
        if let Some(after_extern) = rest.strip_prefix("extern") {
            let trimmed_extern = after_extern.trim_start();
            if let Some(after_quote) = trimmed_extern.strip_prefix('"') {
                let end_quote = after_quote.find('"')?;
                rest = after_quote[end_quote + 1..].trim_start();
                continue;
            } else if after_extern.starts_with(char::is_whitespace) {
                rest = trimmed_extern;
                continue;
            }
        }
        break;
    }
    let after_fn = rest.strip_prefix("fn")?;
    if !after_fn.starts_with(char::is_whitespace) {
        return None;
    }
    let ident_start = after_fn.trim_start();
    let ident_len = ident_start
        .chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .count();
    if ident_len == 0 {
        return None;
    }
    Some(&ident_start[..ident_len])
}

fn assert_rust_file_and_method_documentation(path: &Path, check_methods: bool) {
    let source = read_lf(path);
    let lines: Vec<&str> = source.lines().collect();
    let module_doc_count = lines
        .iter()
        .take(220)
        .filter(|line| line.trim_start().starts_with("//!"))
        .count();
    assert!(
        module_doc_count >= 3,
        "{path:?} must include a descriptive `//!` file-level purpose header (>= 3 `//!` lines, found {module_doc_count})"
    );
    if !check_methods {
        return;
    }
    let cfg_test_lines = find_cfg_test_line_indices(&lines);
    for (idx, line) in lines.iter().enumerate() {
        if cfg_test_lines.contains(&idx) {
            continue;
        }
        let Some(fn_name) = extract_rust_fn_declaration_name(line) else {
            continue;
        };
        let mut doc_lines = Vec::new();
        let mut cursor = idx;
        while cursor > 0 {
            cursor -= 1;
            let prev = lines[cursor].trim();
            if prev.starts_with("///") && !prev.starts_with("////") {
                doc_lines.push(prev[3..].trim());
                continue;
            }
            if prev.starts_with("#[") {
                continue;
            }
            if prev.ends_with(")]") && !prev.starts_with("//") {
                while cursor > 0 && !lines[cursor].trim().starts_with("#[") {
                    cursor -= 1;
                }
                continue;
            }
            break;
        }
        doc_lines.reverse();
        assert!(
            !doc_lines.is_empty(),
            "{path:?}:{} non-test fn `{fn_name}` is missing a `///` doc comment",
            idx + 1
        );
        let doc_blob = doc_lines.join("\n");
        let has_summary = doc_lines
            .iter()
            .any(|ln| !ln.is_empty() && !ln.starts_with("# ") && !ln.starts_with("- "));
        let has_inputs = doc_blob.contains("# Arguments") || doc_blob.contains("# Inputs");
        let has_outputs = doc_blob.contains("# Returns") || doc_blob.contains("# Outputs");
        assert!(
            has_summary && has_inputs && has_outputs,
            "{path:?}:{} non-test fn `{fn_name}` doc comment must explain (1) summary/what it does, (2) `# Arguments`, and (3) `# Returns`",
            idx + 1
        );
    }
}

#[test]
fn test_all_files_and_non_test_methods_carry_structured_documentation() {
    for path in rust_files(&crate_dir().join("src")) {
        assert_rust_file_and_method_documentation(&path, true);
    }
    for path in rust_files(&crate_dir().join("tests")) {
        assert_rust_file_and_method_documentation(&path, false);
    }

    let root = workspace();
    if !is_monorepo(&root) {
        return;
    }

    for src_dir in [
        "crates/vault-integrations/src",
        "crates/vault-daemon/src",
        "crates/vault-cli/src",
        "crates/vault-nm-host/src",
        "crates/vault-browser-wasm/src",
        "crates/vault-uniffi/src",
        "apps/coyote-desktop/src-tauri/src",
    ] {
        for path in rust_files(&root.join(src_dir)) {
            assert_rust_file_and_method_documentation(&path, true);
        }
    }
    for build_script in [
        "crates/vault-daemon/build.rs",
        "apps/coyote-desktop/src-tauri/build.rs",
    ] {
        assert_rust_file_and_method_documentation(&root.join(build_script), true);
    }
    for test_dir in [
        "crates/vault-daemon/tests",
        "crates/vault-cli/tests",
        "crates/vault-nm-host/tests",
        "crates/vault-uniffi/tests",
    ] {
        for path in rust_files(&root.join(test_dir)) {
            assert_rust_file_and_method_documentation(&path, false);
        }
    }

    let mut js_targets = vec![root.join("apps/coyote-desktop/ui/app.js")];
    let modules_dir = root.join("apps/coyote-desktop/ui/modules");
    if modules_dir.is_dir() {
        let mut module_files: Vec<PathBuf> = all_files(&modules_dir)
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "js"))
            .collect();
        module_files.sort();
        js_targets.extend(module_files);
    }
    let mut seen_js_fns: std::collections::HashMap<String, (String, usize)> =
        std::collections::HashMap::new();
    for js_path in js_targets {
        let rel_js = js_path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let js_src = read_lf(&js_path);
        let js_lines: Vec<&str> = js_src.lines().collect();
        if js_path == root.join("apps/coyote-desktop/ui/app.js") {
            assert!(
                js_lines.len() <= 4_500,
                "{rel_js} root length {} exceeds 4,500-line ceiling",
                js_lines.len()
            );
        } else if js_path.parent() == Some(modules_dir.as_path()) {
            assert!(
                js_lines.len() <= 3_500,
                "{rel_js} submodule length {} exceeds 3,500-line ceiling",
                js_lines.len()
            );
        }
        assert!(
            js_lines
                .iter()
                .take(40)
                .any(|line| line.contains("Purpose:") || line.contains("File Purpose")),
            "{rel_js} must start with a descriptive file-level purpose header"
        );
        for (idx, line) in js_lines.iter().enumerate() {
            let trimmed_export = line.strip_prefix("export ").unwrap_or(line);
            let after_fn = trimmed_export
                .strip_prefix("function ")
                .or_else(|| trimmed_export.strip_prefix("async function "));
            let Some(rest) = after_fn else {
                continue;
            };
            let fn_name: String = rest
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                .collect();
            if fn_name.is_empty() || !rest[fn_name.len()..].trim_start().starts_with('(') {
                continue;
            }
            if let Some((prev_rel, prev_line)) =
                seen_js_fns.insert(fn_name.clone(), (rel_js.clone(), idx + 1))
            {
                panic!(
                    "{rel_js}:{} duplicate top-level JS function `{fn_name}` (first at {prev_rel}:{prev_line})",
                    idx + 1
                );
            }
            assert!(
                idx > 0 && js_lines[idx - 1].trim().ends_with("*/"),
                "{rel_js}:{} top-level function `{fn_name}` is missing a `/** ... */` JSDoc block",
                idx + 1
            );
            let mut cursor = idx - 1;
            let mut block = Vec::new();
            let mut found_open = false;
            loop {
                let trimmed = js_lines[cursor].trim();
                block.push(trimmed);
                if trimmed.starts_with("/**") {
                    found_open = true;
                    break;
                }
                if cursor == 0 {
                    break;
                }
                cursor -= 1;
            }
            assert!(
                found_open,
                "{rel_js}:{} malformed JSDoc block above `{fn_name}`",
                idx + 1
            );
            block.reverse();
            let blob = block.join("\n");
            assert!(
                (blob.contains("@param") || blob.contains("Inputs:"))
                    && (blob.contains("@returns") || blob.contains("Outputs:")),
                "{rel_js}:{} JSDoc for `{fn_name}` must document inputs (`@param` / `Inputs:`) and outputs (`@returns` / `Outputs:`)",
                idx + 1
            );
        }
    }

    for (rel_path, marker) in [
        ("apps/coyote-desktop/ui/coyote-icon.js", "/*"),
        ("apps/coyote-desktop/ui/wordlist.js", "/*"),
        ("apps/coyote-desktop/ui/styles.css", "/*"),
        ("apps/coyote-desktop/ui/index.html", "<!--"),
        ("apps/coyote-desktop/tests/ui_smoke.test.mjs", "/*"),
        ("scripts/package-macos-dmg.sh", "# "),
        ("scripts/package-linux-deb.sh", "# "),
        ("scripts/package-windows-installer.ps1", "<#"),
        ("scripts/build-browser-wasm.sh", "# "),
        ("scripts/package-browser-extensions.sh", "# "),
        ("scripts/release.sh", "# "),
        (
            ".agents/skills/verify-and-commit/scripts/full-check.sh",
            "# ",
        ),
        (
            ".agents/skills/pre-commit-self-audit/scripts/self-audit.py",
            "# ",
        ),
    ] {
        let full_path = root.join(rel_path);
        let text = read_lf(&full_path);
        let header: String = text.lines().take(30).collect::<Vec<_>>().join("\n");
        assert!(
            header.contains(marker),
            "{rel_path} must carry a descriptive file-level header comment ({marker})"
        );
    }

    // ADR-031 structural invariants: DistressEnrollment stores strictly one-way verifier hashes
    // (never plaintext/reversible `distress_pin`), and `vault-cli` delegates `.kdbx` parsing to
    // `vault-daemon`'s isolated archive worker without a duplicate parser or direct `keepass` dep.
    let distress_src = read_lf(root.join("crates/vault-daemon/src/distress.rs"));
    let struct_start = distress_src
        .find("struct DistressEnrollment {")
        .expect("DistressEnrollment struct must exist");
    let struct_end = distress_src[struct_start..]
        .find('}')
        .map(|off| struct_start + off)
        .unwrap();
    let enrollment_struct_body = &distress_src[struct_start..=struct_end];
    assert!(
        !enrollment_struct_body.contains("distress_pin"),
        "DistressEnrollment must store only one-way verifier_hash, never reversible distress_pin"
    );
    assert!(
        !root.join("crates/vault-cli/src/import_kdbx.rs").exists(),
        "crates/vault-cli/src/import_kdbx.rs must stay deleted; KDBX parsing runs out-of-process in vault-daemon"
    );
    let cli_cargo = read_lf(root.join("crates/vault-cli/Cargo.toml"));
    let cli_runtime_deps = cli_cargo
        .split("[dependencies]")
        .nth(1)
        .unwrap()
        .split("\n[")
        .next()
        .unwrap();
    assert!(
        !cli_runtime_deps.contains("keepass"),
        "vault-cli [dependencies] must not depend directly on keepass; route through coyote-vault-daemon/kdbx-import"
    );

    // ADR-032 structural invariants: packed binary `personal_folder_members_base64: String`,
    // bounded `wait_for_inflight_sync_bounded` draining on lock/Distress, streaming multi-part
    // archive worker + standalone CLI `--internal-parse-archive`, and macOS Touch ID helper
    // `CFBundleIdentifier` + ad-hoc digest pinning.
    let crypto_src = read_lf(root.join("crates/vault-core/src/crypto.rs"));
    assert!(
        crypto_src.contains("pub personal_folder_members_base64: String,"),
        "VaultRuntimeIndex.personal_folder_members_base64 must use a single packed binary-Base64 String"
    );
    let ipc_src = read_module_tree_lf(
        root.join("crates/vault-daemon/src/ipc.rs"),
        root.join("crates/vault-daemon/src/ipc"),
    );
    assert!(
        ipc_src.contains("fn wait_for_inflight_sync_bounded(")
            && ipc_src.contains("struct SyncLockGuard<"),
        "ipc.rs must track sync_in_flight via SyncLockGuard and drain boundedly via wait_for_inflight_sync_bounded"
    );
    let worker_src = read_lf(root.join("crates/vault-daemon/src/archive_worker.rs"));
    assert!(
        worker_src.contains("fn read_worker_multipart_stream(")
            && worker_src.contains("fn locate_archive_worker_from_exe(")
            && !worker_src.contains("run_command_with_timeout_bounded("),
        "archive_worker.rs must stream child stdout directly and canonicalize current_exe()"
    );
    let cli_main_src = read_module_tree_lf(
        root.join("crates/vault-cli/src/main.rs"),
        root.join("crates/vault-cli/src"),
    );
    assert!(
        cli_main_src.contains("maybe_run_internal_archive_worker_from_args()")
            && cli_main_src.contains("--internal-parse-archive"),
        "vault-cli must handle --internal-parse-archive early for standalone installs without coyoted"
    );
    let bio_src = read_lf(root.join("crates/vault-daemon/src/biometrics.rs"));
    assert!(
        bio_src.contains("EXPECTED_TOUCHID_HELPER_BUNDLE_ID")
            && bio_src.contains("\"com.coyotevault.touchid\"")
            && bio_src.contains("fn parse_codesign_identity_info(")
            && bio_src.contains("pub fn stage_embedded_macos_touchid_helper_bundle("),
        "biometrics.rs must pin Identifier=com.coyotevault.touchid and expose deterministic embedded helper staging"
    );

    // ADR-033 structural invariants: deterministic embedded Touch ID staging in `package-macos-dmg.sh`
    // (zero secondary `/usr/bin/clang` compilation), symmetric `personal_folder_ids` subset check in
    // `validate_structural_invariants`, per-profile `profile_sync_locks`, and in-place `SlotsManifest` AEAD.
    let dmg_script = read_lf(root.join("scripts/package-macos-dmg.sh"));
    assert!(
        dmg_script.contains("--internal-stage-touchid-helper")
            && dmg_script.contains("touchid_helper.macho")
            && !dmg_script.contains("/usr/bin/clang"),
        "package-macos-dmg.sh must stage the embedded build.rs Touch ID helper without invoking clang a second time"
    );
    let storage_src = read_module_tree_lf(
        root.join("crates/vault-core/src/storage.rs"),
        root.join("crates/vault-core/src/storage"),
    );
    assert!(
        storage_src.contains("!self.personal_folder_ids.contains(folder_id)")
            && storage_src.contains("!self.shared_folder_ids.contains(folder_id)"),
        "validate_structural_invariants must enforce folder-key subset invariants across both shared and personal folder member maps"
    );
    assert!(
        ipc_src.contains("profile_sync_locks:")
            && ipc_src.contains("struct ProfileSyncMutex")
            && !ipc_src.contains("sync_lock: Mutex<()>"),
        "ServerInner must isolate sync locks per profile_id rather than using a single global sync_lock"
    );
    assert!(
        crypto_src.contains("pub fn aead_seal_owned_with_subkey(")
            && crypto_src.contains("pub fn aead_open_in_place_with_subkey("),
        "crypto.rs must seal and open SlotsManifest envelopes in place without multi-buffer duplication"
    );

    // ADR-034 structural invariants: O(1) `unresolved_personal_folder_members_base64` replacing the
    // `scan_items_matching_inner` fallback in `merge_records_atomic`, selective `items_mutation_epoch`
    // preservation across no-op merges and `compact_tombstones`, pre-unlink `Session` cold-lock +
    // bounded sync draining, hot-path AST scan gate in `self-audit.py`, and reclaimed context budgets.
    assert!(
        crypto_src.contains("pub unresolved_personal_folder_members_base64: String,"),
        "VaultRuntimeIndex must persist unresolved_personal_folder_members_base64 for O(1) out-of-order folder reconciliation"
    );
    assert!(
        !storage_src.contains("had_preexisting_unindexed_real")
            && !storage_src.contains("newly_activated_personal_folders")
            && !storage_src.contains("unindexed_folder_tombstones")
            && storage_src.contains("fn take_mutation_cache_probe_without_epoch(")
            && storage_src.contains("fn finish_local_mutation_with_manifest_scoped("),
        "storage.rs must reconcile out-of-order personal folders in O(1) without scan_items_matching_inner fallbacks and preserve warm items_mutation_epoch on 0-change merges and tombstone GC"
    );
    let self_audit_src =
        read_lf(root.join(".agents/skills/pre-commit-self-audit/scripts/self-audit.py"));
    assert!(
        self_audit_src.contains("HOT_STORAGE_O1_FNS")
            && self_audit_src.contains("FORBIDDEN_FULL_VAULT_SCAN_CALLS")
            && self_audit_src
                .contains("cleanup_vault_cache_and_sidecars(&previous.cache_vault_path)"),
        "self-audit.py must enforce O(1) hot-path scan bans and pre-unlink handle quiescing"
    );
    let agents_bytes = fs::metadata(root.join("AGENTS.md")).unwrap().len();
    assert!(
        (4_000..=7_300).contains(&agents_bytes),
        "AGENTS.md byte size {agents_bytes} must stay within [4000, 7300]"
    );
    let skills_dir = root.join(".agents/skills");
    for skill_name in [
        "adversarial-implementation",
        "cross-platform-parity",
        "pre-commit-self-audit",
        "verify-and-commit",
        "update-architecture-state",
        "security-audit",
        "performance-engineering",
    ] {
        let skill_bytes = fs::metadata(skills_dir.join(skill_name).join("SKILL.md"))
            .unwrap()
            .len();
        assert!(
            skill_bytes <= 10_500,
            "{skill_name}/SKILL.md byte size {skill_bytes} exceeds 10,500-byte headroom ceiling"
        );
    }

    // ADR-036 structural invariants: `EFF_SHORT_WORDLIST_2` matches `apps/coyote-desktop/ui/wordlist.js`
    // word-for-word (1,296 sorted EFF words), `CachedManifestState` pins `locator_key` inside
    // `LockedBuffer<160>`, `GuardianInvitePayload` (`CYGI1`) hybrid-KEM-seals `locator_key`,
    // `EmergencyShareChallenge` (`CYEC1`) omits `sealed_bootstrap_box`, and `self-audit.py` gates
    // `complete_emergency_recovery` + `O(1)` emergency helpers.
    assert_eq!(
        coyote_vault_core::emergency::EFF_SHORT_WORDLIST_2.len(),
        1_296
    );
    let wordlist_js = read_lf(root.join("apps/coyote-desktop/ui/wordlist.js"));
    let js_words: Vec<&str> = wordlist_js
        .split('"')
        .enumerate()
        .filter_map(|(i, tok)| (i % 2 == 1).then_some(tok))
        .collect();
    assert_eq!(
        js_words.as_slice(),
        coyote_vault_core::emergency::EFF_SHORT_WORDLIST_2.as_slice(),
        "EFF_SHORT_WORDLIST_2 in emergency.rs must match PASSPHRASE_WORDS in ui/wordlist.js word-for-word"
    );
    assert!(
        storage_src.contains("LockedBuffer<160>"),
        "CachedManifestState must pin emergency_recovery.locator_key in LockedBuffer<160>"
    );
    let emergency_src = read_lf(root.join("crates/vault-core/src/emergency.rs"));
    let chal_start = emergency_src
        .find("pub struct EmergencyShareChallenge {")
        .expect("EmergencyShareChallenge struct must exist");
    let chal_end = chal_start + emergency_src[chal_start..].find('}').unwrap();
    assert!(
        !emergency_src[chal_start..=chal_end].contains("sealed_bootstrap_box"),
        "EmergencyShareChallenge (CYEC1) must never expose sealed_bootstrap_box to contacts"
    );
    let inv_start = emergency_src
        .find("pub struct GuardianInvitePayload {")
        .expect("GuardianInvitePayload struct must exist");
    let inv_end = inv_start + emergency_src[inv_start..].find('}').unwrap();
    assert!(
        emergency_src[inv_start..=inv_end].contains("sealed_locator_key: SealedShareEnvelope"),
        "GuardianInvitePayload (CYGI1) must hybrid-KEM-seal locator_key"
    );
    assert!(
        self_audit_src.contains("\"complete_emergency_recovery\"")
            && self_audit_src.contains("\"emergency_policy\""),
        "self-audit.py must gate complete_emergency_recovery and O(1) emergency helpers"
    );

    // ADR-037 structural invariants: browser extensions + mobile Swift/Kotlin shells remain 100%
    // free of core vault cipher tokens and DOM XSS sinks.
    assert!(
        root.join("apps/coyote-extension/wasm/coyote_browser_wasm.wasm")
            .is_file(),
        "compiled pure-Rust browser form classifier WASM must be present"
    );
    assert!(
        root.join("apps/coyote-ios/Generated/coyote_mobile.swift")
            .is_file()
            && root
                .join("apps/coyote-android/app/src/main/java/uniffi/coyote_mobile/coyote_mobile.kt")
                .is_file(),
        "generated Swift and Kotlin UniFFI bindings must be present"
    );
    for ext_js in [
        "apps/coyote-extension/background.js",
        "apps/coyote-extension/content.js",
        "apps/coyote-extension/popup.js",
        "apps/coyote-extension/wasm_loader.js",
        "apps/coyote-extension/webauthn_page.js",
    ] {
        let js_src = read_lf(root.join(ext_js));
        for forbidden in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "eval(",
            "new Function",
            "XChaCha20",
            "Argon2id",
            "ML-KEM",
            "rusqlite",
        ] {
            assert!(
                !js_src.contains(forbidden),
                "{forbidden} found in zero-knowledge browser extension {ext_js}"
            );
        }
    }
    for mobile_dir in [
        "apps/coyote-ios/CoyoteVault",
        "apps/coyote-ios/AutoFillExtension",
        "apps/coyote-android/app/src/main/java/com/coyotevault/android",
    ] {
        for path in all_files(&root.join(mobile_dir)) {
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if ext != "swift" && ext != "kt" {
                continue;
            }
            assert_spdx(&path);
            let src = read_lf(&path);
            for forbidden in ["XChaCha20", "Argon2id", "ML-KEM-1024", "rusqlite"] {
                assert!(
                    !src.contains(forbidden),
                    "{forbidden} found in thin mobile UI shell {path:?}"
                );
            }
        }
    }

    // ADR-039 structural invariants: authoritative `psl` + `idna` domain parsing (zero hardcoded
    // public-suffix lists) and non-extractable IndexedDB WebCrypto `CryptoKey` pairing storage.
    for path in rust_files(&root.join("crates")) {
        let src = read_lf(&path);
        for legacy_psl in [
            concat!("TWO_LABEL_", "PUBLIC_SUFFIXES"),
            concat!("THREE_LABEL_", "PUBLIC_SUFFIXES"),
            concat!("MULTI_LABEL_", "PUBLIC_SUFFIXES"),
        ] {
            assert!(
                !src.contains(legacy_psl),
                "hardcoded {legacy_psl} found in {path:?}; use authoritative psl + idna"
            );
        }
    }
    let ext_bg = read_lf(root.join("apps/coyote-extension/background.js"));
    assert!(
        ext_bg.contains("export function openPairingKeyDb(")
            && ext_bg.contains("candidate.extractable === false"),
        "apps/coyote-extension/background.js must store non-extractable WebCrypto CryptoKey handles in IndexedDB"
    );
}
