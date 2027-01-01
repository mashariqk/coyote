// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Black-box binary integration tests for the `coyote` command-line client.
//!
//! Spawns the compiled `coyote` executable across `--stdin` and daemon-backed workflows to
//! verify Apache-2.0 `notice` attribution, `0600` `.key` generation, vault initialization, item
//! CRUD, `CYQ1` recovery bootstrap, `.kdbx` import, and secret-free argument handling.

use std::{fs, path::Path, process::Command};

use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_coyote")
}

#[test]
fn notice_outputs_clean_plain_text_attribution() {
    let output = Command::new(binary()).arg("notice").output().unwrap();
    assert!(output.status.success());
    let expected = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("NOTICE")).unwrap();
    assert_eq!(output.stdout, expected);
    assert!(!output.stdout.windows(2).any(|window| window == b"]("));
}

#[test]
fn keyfile_generate_creates_0600_file_and_refuses_overwrite() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("generated.key");
    let output = Command::new(binary())
        .args(["keyfile", "generate"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(fs::metadata(&path).unwrap().len() > 0);
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let before = fs::read(&path).unwrap();
    let second = Command::new(binary())
        .args(["keyfile", "generate"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn init_rejects_empty_label_before_prompting_or_creating_files() {
    let directory = TempDir::new().unwrap();
    let data_dir = directory.path().join("vault-data");
    fs::create_dir(&data_dir).unwrap();
    let state_dir = directory.path().join("state");
    let output = Command::new(binary())
        .current_dir(directory.path())
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("init")
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["--label", ""])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid unlock slot label"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Master Password"));
    assert!(!state_dir.exists());
}

#[test]
fn init_rejects_missing_parent_directory_and_keyfile_inside_data_dir_before_prompting() {
    let directory = TempDir::new().unwrap();
    let data_dir = directory.path().join("vault-data");
    fs::create_dir(&data_dir).unwrap();
    let state_dir = directory.path().join("state");
    let runtime_dir = directory.path().join("runtime");
    let path = directory.path().join("missing_subdir/coyote.vault");
    let output = Command::new(binary())
        .current_dir(directory.path())
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--runtime-dir")
        .arg(&runtime_dir)
        .arg("--cache-path")
        .arg(&path)
        .arg("init")
        .arg("--data-dir")
        .arg(&data_dir)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("parent directory"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Master Password"));
    assert!(!path.exists());

    // Reject .key Device Key inside Vault Data Folder before prompting.
    let bad_key = data_dir.join("device.key");
    let key_in_data_dir = Command::new(binary())
        .current_dir(directory.path())
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--runtime-dir")
        .arg(&runtime_dir)
        .arg("--key-file")
        .arg(&bad_key)
        .arg("init")
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["--generate-key-file", "--no-keychain"])
        .output()
        .unwrap();
    assert!(!key_in_data_dir.status.success());
    assert!(
        String::from_utf8_lossy(&key_in_data_dir.stderr).contains("Vault Data Folder"),
        "unexpected rejection: {}",
        String::from_utf8_lossy(&key_in_data_dir.stderr)
    );
    assert!(!String::from_utf8_lossy(&key_in_data_dir.stderr).contains("Master Password"));
    assert!(!bad_key.exists());

    // Reject Vault Data Folder resolving inside state_dir before prompting.
    fs::create_dir_all(&state_dir).unwrap();
    let nested_data = state_dir.join("vaults");
    let overlapping_data = Command::new(binary())
        .current_dir(directory.path())
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--runtime-dir")
        .arg(&runtime_dir)
        .arg("init")
        .arg("--data-dir")
        .arg(&nested_data)
        .output()
        .unwrap();
    assert!(!overlapping_data.status.success());
    assert!(!String::from_utf8_lossy(&overlapping_data.stderr).contains("Master Password"));
}

#[cfg(feature = "kdbx-import")]
#[test]
fn import_kdbx_rejects_missing_file_and_directory_before_prompting() {
    let directory = TempDir::new().unwrap();
    let missing = Command::new(binary())
        .current_dir(directory.path())
        .arg("import-kdbx")
        .arg("nonexistent.kdbx")
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("cannot access input file"));

    let directory_input = Command::new(binary())
        .arg("import-kdbx")
        .arg(directory.path())
        .output()
        .unwrap();
    assert!(!directory_input.status.success());
    assert!(String::from_utf8_lossy(&directory_input.stderr).contains("not a regular file"));

    let dummy_kdbx = directory.path().join("dummy.kdbx");
    fs::write(&dummy_kdbx, b"not an empty database").unwrap();
    let vault_directory = directory.path().join("vault-directory");
    fs::create_dir(&vault_directory).unwrap();
    let directory_vault = Command::new(binary())
        .current_dir(directory.path())
        .arg("--cache-path")
        .arg(&vault_directory)
        .arg("import-kdbx")
        .arg(&dummy_kdbx)
        .output()
        .unwrap();
    assert!(!directory_vault.status.success());
    assert!(
        String::from_utf8_lossy(&directory_vault.stderr)
            .contains("vault path is not a regular file")
    );
    assert!(
        !String::from_utf8_lossy(&directory_vault.stderr).contains("KeePassXC (.kdbx) Password")
    );
}

#[cfg(not(feature = "kdbx-import"))]
#[test]
fn import_kdbx_reports_feature_disabled_without_default_features() {
    let output = Command::new(binary())
        .args(["import-kdbx", "any.kdbx"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("requires building with --features kdbx-import")
    );
}

#[test]
fn export_pubkey_rejects_existing_output_before_prompting() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("existing.json");
    fs::write(&path, b"preserve-this").unwrap();
    let output = Command::new(binary())
        .current_dir(directory.path())
        .arg("export-pubkey")
        .arg("--out")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("refusing to overwrite"));
    assert_eq!(fs::read(path).unwrap(), b"preserve-this");
}

#[test]
fn export_pubkey_rejects_uppercase_forbidden_extension_before_prompting() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("bad.VAULT");
    let output = Command::new(binary())
        .current_dir(directory.path())
        .arg("export-pubkey")
        .arg("--out")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("overlaps vault or keyfile"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Master Password"));
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn export_pubkey_rejects_dangling_symlink_before_prompting() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("dangling.json");
    std::os::unix::fs::symlink(directory.path().join("missing.json"), &path).unwrap();
    let output = Command::new(binary())
        .current_dir(directory.path())
        .arg("export-pubkey")
        .arg("--out")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("refusing to overwrite"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Master Password"));
    assert!(path.symlink_metadata().is_ok());
}

#[test]
fn recovery_qr_and_rich_item_inputs_fail_before_password_prompts() {
    let directory = TempDir::new().unwrap();
    let existing_path = directory.path().join("existing.txt");
    fs::write(&existing_path, b"preserve").unwrap();
    for (name, output) in [
        ("existing output", "existing.txt"),
        ("protected extension", "bad.vault"),
    ] {
        let result = Command::new(binary())
            .current_dir(directory.path())
            .args(["keyfile", "qr-export", "--out", output])
            .output()
            .unwrap();
        assert!(!result.status.success(), "{name}");
        assert!(
            !String::from_utf8_lossy(&result.stderr).contains("Master Password"),
            "{name}"
        );
    }
    assert_eq!(fs::read(existing_path).unwrap(), b"preserve");

    let malformed = Command::new(binary())
        .current_dir(directory.path())
        .args(["add", "--title", "Bad", "--field", "missing_equals"])
        .output()
        .unwrap();
    assert!(!malformed.status.success());
    let stderr = String::from_utf8_lossy(&malformed.stderr);
    assert!(stderr.contains("--field requires LABEL=VALUE"));
    assert!(!stderr.contains("Master Password"));
}

#[test]
fn file_inputs_and_outputs_fail_before_password_prompts() {
    let directory = TempDir::new().unwrap();
    let missing = Command::new(binary())
        .current_dir(directory.path())
        .args(["file", "add", "nonexistent.bin"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("cannot access input file"));
    assert!(!String::from_utf8_lossy(&missing.stderr).contains("Master Password"));

    let file_id = "00000000-0000-0000-0000-000000000000";
    let forbidden = Command::new(binary())
        .current_dir(directory.path())
        .args(["file", "save", file_id, "--out", "bad.vault"])
        .output()
        .unwrap();
    assert!(!forbidden.status.success());
    assert!(String::from_utf8_lossy(&forbidden.stderr).contains("overlaps vault or keyfile"));
    assert!(!String::from_utf8_lossy(&forbidden.stderr).contains("Master Password"));

    fs::write(directory.path().join("existing.bin"), b"preserve").unwrap();
    let existing = Command::new(binary())
        .current_dir(directory.path())
        .args(["file", "save", file_id, "--out", "existing.bin"])
        .output()
        .unwrap();
    assert!(!existing.status.success());
    assert!(String::from_utf8_lossy(&existing.stderr).contains("refusing to overwrite"));
    assert!(!String::from_utf8_lossy(&existing.stderr).contains("Master Password"));
    assert_eq!(
        fs::read(directory.path().join("existing.bin")).unwrap(),
        b"preserve"
    );
}

#[test]
fn protected_auth_output_fails_before_password_prompt() {
    let directory = TempDir::new().unwrap();
    let data_dir = directory.path().join("vault-data");
    fs::create_dir(&data_dir).unwrap();
    let output = Command::new(binary())
        .current_dir(directory.path())
        .arg("--state-dir")
        .arg(directory.path().join("state"))
        .arg("--runtime-dir")
        .arg(directory.path().join("runtime"))
        .arg("init")
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["--save-kit", "bad.auth"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("overlaps vault or keyfile material"));
    assert!(!stderr.contains("Master Password"));
}

#[cfg(unix)]
#[test]
fn export_pubkey_rejects_symlinked_runtime_parent_before_prompting() {
    let directory = TempDir::new().unwrap();
    let runtime = directory.path().join("runtime");
    fs::create_dir(&runtime).unwrap();
    let linked = directory.path().join("linked-runtime");
    std::os::unix::fs::symlink(&runtime, &linked).unwrap();
    let output = Command::new(binary())
        .current_dir(directory.path())
        .arg("--runtime-dir")
        .arg(&runtime)
        .arg("export-pubkey")
        .arg("--out")
        .arg(linked.join("pub.json"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("overlaps vault or keyfile material"),
        "unexpected stderr: {stderr}"
    );
    assert!(!stderr.contains("Master Password"));
    assert!(!runtime.join("pub.json").exists());
}

#[test]
fn connect_and_folder_paths_fail_before_password_prompts() {
    let directory = TempDir::new().unwrap();
    let data_dir = directory.path().join("vault-data");
    fs::create_dir(&data_dir).unwrap();
    let missing_output = directory.path().join("missing/recovery.txt");
    let init_export = Command::new(binary())
        .current_dir(directory.path())
        .arg("--state-dir")
        .arg(directory.path().join("state"))
        .arg("--runtime-dir")
        .arg(directory.path().join("runtime"))
        .arg("init")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--save-kit")
        .arg(&missing_output)
        .output()
        .unwrap();
    assert!(!init_export.status.success());
    assert!(String::from_utf8_lossy(&init_export.stderr).contains("parent directory"));
    assert!(!String::from_utf8_lossy(&init_export.stderr).contains("Master Password"));

    let connect_stdin = Command::new(binary())
        .current_dir(directory.path())
        .arg("--state-dir")
        .arg(directory.path().join("state"))
        .arg("--runtime-dir")
        .arg(directory.path().join("runtime"))
        .arg("connect")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--stdin")
        .output()
        .unwrap();
    assert!(!connect_stdin.status.success());
    assert!(
        String::from_utf8_lossy(&connect_stdin.stderr).contains("expected 2 non-empty secret line")
    );
    assert!(!String::from_utf8_lossy(&connect_stdin.stderr).contains("Master Password"));

    let folder_invite = Command::new(binary())
        .current_dir(directory.path())
        .args([
            "folder",
            "invite",
            "00000000-0000-0000-0000-000000000000",
            "--pubkey",
            "missing.json",
            "--label",
            "Bob",
            "--out",
            "invite.json",
        ])
        .output()
        .unwrap();
    assert!(!folder_invite.status.success());
    assert!(String::from_utf8_lossy(&folder_invite.stderr).contains("cannot access input file"));
    assert!(!String::from_utf8_lossy(&folder_invite.stderr).contains("Master Password"));
}

#[test]
fn empty_titles_and_zero_yubikey_serials_fail_before_password_prompts() {
    let directory = TempDir::new().unwrap();
    let empty_title = Command::new(binary())
        .current_dir(directory.path())
        .args(["add", "--title", ""])
        .output()
        .unwrap();
    assert!(!empty_title.status.success());
    assert!(String::from_utf8_lossy(&empty_title.stderr).contains("item text"));
    assert!(!String::from_utf8_lossy(&empty_title.stderr).contains("Master Password"));

    for arguments in [
        vec!["add", "--title", "Example", "--yubikey-serial", "0"],
        vec!["slot", "add", "--new-yubikey-serial", "0"],
    ] {
        let output = Command::new(binary())
            .current_dir(directory.path())
            .args(arguments)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("Master Password"));
    }
}

#[test]
fn sync_and_distress_commands_require_tty_without_creating_missing_state_dir() {
    let directory = TempDir::new().unwrap();
    let data_dir = directory.path().join("vault-data");
    fs::create_dir(&data_dir).unwrap();
    let state_dir = directory.path().join("missing/nested/state");
    let runtime_dir = directory.path().join("runtime");
    let init_output = Command::new(binary())
        .current_dir(directory.path())
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--runtime-dir")
        .arg(&runtime_dir)
        .arg("init")
        .arg("--data-dir")
        .arg(&data_dir)
        .output()
        .unwrap();
    assert!(!init_output.status.success());
    let stderr = String::from_utf8_lossy(&init_output.stderr);
    assert!(stderr.contains("failed to read password from TTY"));
    assert!(!directory.path().join("missing").exists());

    for subcommand in [vec!["sync", "now"], vec!["distress", "status"]] {
        let output = Command::new(binary())
            .current_dir(directory.path())
            .arg("--state-dir")
            .arg(&state_dir)
            .arg("--runtime-dir")
            .arg(&runtime_dir)
            .args(subcommand)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains("failed to read password from TTY"));
        assert!(!directory.path().join("missing").exists());
    }
}

#[test]
fn slot_add_rejects_missing_explicit_new_factor_before_unlock() {
    let directory = TempDir::new().unwrap();
    let output = Command::new(binary())
        .current_dir(directory.path())
        .args(["slot", "add"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("requires an explicit new-slot possession factor")
    );
}

#[test]
fn daemon_status_reports_missing_daemon_without_password_prompt() {
    let directory = TempDir::new().unwrap();
    let output = Command::new(binary())
        .arg("--runtime-dir")
        .arg(directory.path().join("runtime"))
        .args(["daemon", "status"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("coyoted is not running"));
    assert!(!stderr.contains("Master Password"));
}

#[test]
fn biometric_status_is_headless_and_does_not_unlock_a_vault() {
    let directory = TempDir::new().unwrap();
    let output = Command::new(binary())
        .arg("--state-dir")
        .arg(directory.path())
        .args(["biometric", "status"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Backend:"));
    assert!(stdout.contains("Available:"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Master Password"));
}

#[test]
fn daemon_and_biometric_validate_paths_and_labels_before_prompting() {
    let directory = TempDir::new().unwrap();
    let file_path = directory.path().join("not-a-directory");
    fs::write(&file_path, b"preserve").unwrap();
    let daemon = Command::new(binary())
        .arg("--runtime-dir")
        .arg(&file_path)
        .args(["daemon", "start"])
        .output()
        .unwrap();
    assert!(!daemon.status.success());
    assert!(String::from_utf8_lossy(&daemon.stderr).contains("runtime path is not a directory"));

    let biometric = Command::new(binary())
        .arg("--state-dir")
        .arg(directory.path())
        .args(["biometric", "enroll", "--label", ""])
        .output()
        .unwrap();
    assert!(!biometric.status.success());
    let stderr = String::from_utf8_lossy(&biometric.stderr);
    assert!(stderr.contains("invalid biometric device label"));
    assert!(!stderr.contains("Master Password"));
    assert_eq!(fs::read(file_path).unwrap(), b"preserve");
}

#[test]
fn add_defaults_to_login_without_item_type_flag() {
    let directory = TempDir::new().unwrap();
    let output = Command::new(binary())
        .current_dir(directory.path())
        .args(["add", "--title", "Example", "--username", "alice"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("failed to read password from TTY"));
    assert!(!stderr.contains("--item-type"));
}

fn run_non_tty(arguments: Vec<std::ffi::OsString>) -> std::process::Output {
    Command::new(binary())
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn path_arg(path: &Path) -> std::ffi::OsString {
    path.as_os_str().to_owned()
}

fn assert_fails_before_secret_prompt(output: &std::process::Output) {
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stderr.contains("Master Password"),
        "unexpected prompt: {stderr}"
    );
    assert!(
        !stdout.contains("Master Password"),
        "unexpected prompt: {stdout}"
    );
    assert!(
        !stderr.contains("KDBX Export Password"),
        "unexpected archive prompt: {stderr}"
    );
    assert!(
        !stdout.contains("KDBX Export Password"),
        "unexpected archive prompt: {stdout}"
    );
}

fn export_arguments(
    state: &Path,
    runtime: &Path,
    format: &str,
    out: &Path,
) -> Vec<std::ffi::OsString> {
    vec![
        "--state-dir".into(),
        path_arg(state),
        "--runtime-dir".into(),
        path_arg(runtime),
        "export".into(),
        "--format".into(),
        format.into(),
        "--out".into(),
        path_arg(out),
    ]
}

fn backup_arguments(state: &Path, runtime: &Path, out: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "--state-dir".into(),
        path_arg(state),
        "--runtime-dir".into(),
        path_arg(runtime),
        "keyfile".into(),
        "export-backup".into(),
        "--out".into(),
        path_arg(out),
    ]
}

fn write_test_registry(root: &Path) -> coyote_vault_daemon::VaultProfileEntry {
    let data_dir = root.join("VaultData");
    fs::create_dir_all(&data_dir).unwrap();
    let state_dir = root.join("state");
    let entry = coyote_vault_daemon::VaultProfileEntry {
        profile_id: uuid::Uuid::new_v4(),
        display_name: "Profile B".into(),
        data_dir,
        blind_channel_id: "a".repeat(64),
        cache_vault_path: state_dir.join("vaults/profile.vault"),
        last_opened_unix: 0,
        master_password_due_at_unix: None,
        force_master_password_unlock: false,
    };
    let mut registry = coyote_vault_daemon::VaultProfileRegistry::default();
    registry.upsert(entry.clone());
    registry.save(&state_dir).unwrap();
    entry
}

#[test]
fn export_formats_reject_all_invalid_destinations_before_secret_prompts() {
    for format in ["kdbx", "1pux", "csv"] {
        let directory = TempDir::new().unwrap();
        let state = directory.path().join("state");
        let runtime = directory.path().join("runtime");
        let extension = format;

        let wrong_extension = directory.path().join("wrong.txt");
        assert_fails_before_secret_prompt(&run_non_tty(export_arguments(
            &state,
            &runtime,
            format,
            &wrong_extension,
        )));

        let existing = directory.path().join(format!("existing.{extension}"));
        fs::write(&existing, b"preserve-existing-export").unwrap();
        assert_fails_before_secret_prompt(&run_non_tty(export_arguments(
            &state, &runtime, format, &existing,
        )));
        assert_eq!(fs::read(&existing).unwrap(), b"preserve-existing-export");

        let missing_parent = directory.path().join(format!("missing/output.{extension}"));
        assert_fails_before_secret_prompt(&run_non_tty(export_arguments(
            &state,
            &runtime,
            format,
            &missing_parent,
        )));
        let file_parent = directory.path().join("not-a-directory");
        fs::write(&file_parent, b"preserve-parent").unwrap();
        let file_child = file_parent.join(format!("output.{extension}"));
        assert_fails_before_secret_prompt(&run_non_tty(export_arguments(
            &state,
            &runtime,
            format,
            &file_child,
        )));
        assert_eq!(fs::read(&file_parent).unwrap(), b"preserve-parent");

        let entry = write_test_registry(directory.path());
        for protected in [
            state
                .join("deep/missing")
                .join(format!("output.{extension}")),
            runtime
                .join("deep/missing")
                .join(format!("output.{extension}")),
            entry
                .data_dir
                .join("deep/missing")
                .join(format!("output.{extension}")),
            entry.cache_vault_path.with_extension("vault-wal"),
            directory.path().join("device.key"),
        ] {
            let mut arguments = export_arguments(&state, &runtime, format, &protected);
            if protected == directory.path().join("device.key") {
                arguments.splice(0..0, ["--key-file".into(), path_arg(&protected)]);
            }
            assert_fails_before_secret_prompt(&run_non_tty(arguments));
        }

        let unknown = directory.path().join(format!("unknown.{extension}"));
        let mut unknown_arguments = vec!["--profile".into(), "unknown-profile".into()];
        unknown_arguments.extend(export_arguments(&state, &runtime, format, &unknown));
        assert_fails_before_secret_prompt(&run_non_tty(unknown_arguments));

        let empty_state = directory.path().join("empty-state");
        let empty_runtime = directory.path().join("empty-runtime");
        let empty_output = directory.path().join(format!("empty.{extension}"));
        assert_fails_before_secret_prompt(&run_non_tty(export_arguments(
            &empty_state,
            &empty_runtime,
            format,
            &empty_output,
        )));
        assert!(!empty_output.exists());

        #[cfg(unix)]
        {
            let dangling = directory.path().join(format!("dangling.{extension}"));
            std::os::unix::fs::symlink(directory.path().join("absent-target"), &dangling).unwrap();
            assert_fails_before_secret_prompt(&run_non_tty(export_arguments(
                &state, &runtime, format, &dangling,
            )));
            assert!(dangling.symlink_metadata().is_ok());
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn export_and_backup_reject_case_variant_data_folder_paths() {
    let directory = TempDir::new().unwrap();
    let entry = write_test_registry(directory.path());
    let parent = entry.data_dir.parent().unwrap();
    let case_variant = parent.join(
        entry
            .data_dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_uppercase(),
    );
    let state = directory.path().join("state");
    let runtime = directory.path().join("runtime");
    let export = case_variant.join("deep/missing/export.csv");
    assert_fails_before_secret_prompt(&run_non_tty(export_arguments(
        &state, &runtime, "csv", &export,
    )));
    let backup = case_variant.join("deep/missing/device.key");
    assert_fails_before_secret_prompt(&run_non_tty(backup_arguments(&state, &runtime, &backup)));
}

#[test]
fn keyfile_backup_and_1pux_import_validate_paths_before_unlock() {
    let directory = TempDir::new().unwrap();
    let state = directory.path().join("state");
    let runtime = directory.path().join("runtime");
    let entry = write_test_registry(directory.path());

    let wrong_extension = directory.path().join("backup.txt");
    assert_fails_before_secret_prompt(&run_non_tty(backup_arguments(
        &state,
        &runtime,
        &wrong_extension,
    )));
    let existing = directory.path().join("existing.key");
    fs::write(&existing, b"preserve-key-backup").unwrap();
    assert_fails_before_secret_prompt(&run_non_tty(backup_arguments(&state, &runtime, &existing)));
    assert_eq!(fs::read(&existing).unwrap(), b"preserve-key-backup");

    for protected in [
        directory.path().join("missing/backup.key"),
        state.join("deep/missing/backup.key"),
        runtime.join("deep/missing/backup.key"),
        entry.data_dir.join("deep/missing/backup.key"),
        entry.cache_vault_path.with_extension("vault-wal"),
    ] {
        assert_fails_before_secret_prompt(&run_non_tty(backup_arguments(
            &state, &runtime, &protected,
        )));
    }
    let keyfile = directory.path().join("device.key");
    fs::write(&keyfile, b"test-keyfile").unwrap();
    let mut keyfile_arguments = vec!["--key-file".into(), path_arg(&keyfile)];
    keyfile_arguments.extend(backup_arguments(&state, &runtime, &keyfile));
    assert_fails_before_secret_prompt(&run_non_tty(keyfile_arguments));

    let wrong_import_extension = directory.path().join("input.txt");
    fs::write(&wrong_import_extension, b"not-a-1pux-archive").unwrap();
    let wrong_import = Command::new(binary())
        .arg("import-1pux")
        .arg(&wrong_import_extension)
        .output()
        .unwrap();
    assert_fails_before_secret_prompt(&wrong_import);

    let protected_import = entry
        .data_dir
        .join(&entry.blind_channel_id)
        .join("input.1pux");
    fs::create_dir_all(protected_import.parent().unwrap()).unwrap();
    fs::write(&protected_import, b"protected-pool-input").unwrap();
    let import = Command::new(binary())
        .arg("--state-dir")
        .arg(&state)
        .arg("--runtime-dir")
        .arg(&runtime)
        .arg("import-1pux")
        .arg(&protected_import)
        .output()
        .unwrap();
    assert_fails_before_secret_prompt(&import);

    #[cfg(unix)]
    {
        let dangling_backup = directory.path().join("dangling.key");
        std::os::unix::fs::symlink(directory.path().join("absent.key"), &dangling_backup).unwrap();
        assert_fails_before_secret_prompt(&run_non_tty(backup_arguments(
            &state,
            &runtime,
            &dangling_backup,
        )));
        assert!(dangling_backup.symlink_metadata().is_ok());
    }
}

#[test]
fn kdbx_archive_password_policy_is_enforced_before_vault_kdf() {
    use coyote_vault_daemon::export_vault::validate_kdbx_export_password;
    for invalid in [
        "short",
        "            ",
        "contains\ncontrol",
        "contains\u{202e}bidi",
    ] {
        assert!(validate_kdbx_export_password(invalid).is_err());
    }
    assert!(validate_kdbx_export_password("a sufficiently long archive password").is_ok());
}

#[test]
fn explicit_profile_b_export_and_lookout_switch_from_unlocked_profile_a() {
    use coyote_vault_daemon::{
        DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
        biometrics::SimulatedBiometricProvider,
        protocol::{FactorCredentials, SensitiveString, SessionState},
    };
    use std::sync::Arc;

    let directory = TempDir::new().unwrap();
    let state = directory.path().join("state");
    let runtime = directory.path().join("runtime");
    let mut config = ServerConfig::new(runtime.clone(), state.clone()).unwrap();
    config.set_kdf_costs(19_456, 1, 1).unwrap();
    let _server = DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = DaemonClient::connect(&runtime).unwrap();

    let create = |name: &str, password: &str| {
        let data_dir = directory.path().join(format!("{name}-data"));
        fs::create_dir(&data_dir).unwrap();
        let keyfile = directory.path().join(format!("{name}.key"));
        match client
            .request(&DaemonRequest::CreateVault {
                display_name: name.into(),
                data_dir,
                master_password: SensitiveString::new(password),
                label: "primary".into(),
                keyfile_path: Some(keyfile.clone()),
                remember_in_keychain: false,
                enroll_biometric: false,
            })
            .unwrap()
        {
            DaemonResponse::VaultCreated { ref profile, .. } => (profile.clone(), keyfile),
            _ => unreachable!(),
        }
    };
    let (profile_a, key_a) = create("ProfileA", "profile-a-password");
    let (profile_b, key_b) = create("ProfileB", "profile-b-password");
    for (profile, marker) in [
        (&profile_a, "Profile A Marker"),
        (&profile_b, "Profile B Marker"),
    ] {
        let (password, keyfile) = if profile.profile_id == profile_a.profile_id {
            ("profile-a-password", &key_a)
        } else {
            ("profile-b-password", &key_b)
        };
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile.profile_id),
                credentials: FactorCredentials {
                    master_password: SensitiveString::new(password),
                    keyfile_paths: vec![keyfile.clone()],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
                target_slot_id: None,
            })
            .unwrap();
        match client
            .request(&DaemonRequest::AddItem {
                title: marker.into(),
                username: "user".into(),
                password: SensitiveString::new("weak"),
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: None,
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { .. } => {}
            _ => unreachable!(),
        }
    }

    client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "Test biometric".into(),
            current: FactorCredentials {
                master_password: SensitiveString::new("profile-b-password"),
                keyfile_paths: vec![key_b],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new("profile-a-password"),
                keyfile_paths: vec![key_a.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();

    let output_path = directory.path().join("profile-b.csv");
    let export = Command::new(binary())
        .arg("--state-dir")
        .arg(&state)
        .arg("--runtime-dir")
        .arg(&runtime)
        .arg("--profile")
        .arg("ProfileB")
        .args(["export", "--format", "csv", "--biometric"])
        .arg("--out")
        .arg(&output_path)
        .output()
        .unwrap();
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    if let DaemonResponse::Status { ref status } = client.request(&DaemonRequest::Status).unwrap() {
        assert_eq!(status.active_profile_id, Some(profile_b.profile_id));
    }
    let csv = fs::read_to_string(&output_path).unwrap();
    assert!(csv.contains("Profile B Marker"));
    assert!(!csv.contains("Profile A Marker"));

    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new("profile-a-password"),
                keyfile_paths: vec![key_a.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    let lookout = Command::new(binary())
        .arg("--state-dir")
        .arg(&state)
        .arg("--runtime-dir")
        .arg(&runtime)
        .arg("--profile")
        .arg("ProfileB")
        .args(["lookout", "--biometric"])
        .output()
        .unwrap();
    assert!(
        lookout.status.success(),
        "{}",
        String::from_utf8_lossy(&lookout.stderr)
    );
    assert!(String::from_utf8_lossy(&lookout.stdout).contains("Profile B Marker"));
    match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert_eq!(status.state, SessionState::Unlocked);
            assert_eq!(status.active_profile_id, Some(profile_b.profile_id));
        }
        _ => unreachable!(),
    }
}

#[test]
fn cli_add_after_checkpoint_failure_does_not_duplicate_on_retry() {
    use coyote_vault_core::failpoints::{CoreFailpoint, FailpointAction, install_failpoint};
    use coyote_vault_daemon::{
        DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
        VaultProfileRegistry, biometrics::SimulatedBiometricProvider, protocol::SensitiveString,
    };
    use std::sync::Arc;

    let directory = TempDir::new().unwrap();
    let state = directory.path().join("state");
    let runtime = directory.path().join("rt");
    let data_dir = directory.path().join("data");
    let key_path = directory.path().join("device.key");
    fs::create_dir_all(&data_dir).unwrap();

    let mut cfg = ServerConfig::new(runtime.clone(), state.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 3, 4).unwrap();
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = DaemonClient::connect(&runtime).unwrap();
    let profile_id = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "CLI Checkpoint Test".into(),
            data_dir,
            master_password: SensitiveString::new("cli-checkpoint-passphrase!"),
            label: "primary".into(),
            keyfile_path: Some(key_path),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };

    let cache_db = VaultProfileRegistry::load(&state)
        .unwrap()
        .get(&profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    let _guard = install_failpoint(
        Some(cache_db),
        CoreFailpoint::WalCheckpoint,
        FailpointAction::IoErrorAlways("synthetic post-commit WAL checkpoint failure"),
    );

    // Invoke `coyote add --type ssh-key --generate-ssh-key`: must succeed cleanly and output the
    // committed UUID despite the post-commit checkpoint failure so callers never retry and duplicate!
    let add_out = Command::new(binary())
        .arg("--state-dir")
        .arg(&state)
        .arg("--runtime-dir")
        .arg(&runtime)
        .args([
            "add",
            "--title",
            "CLI Checkpoint Resilient SSH Key",
            "--item-type",
            "ssh-key",
            "--generate-ssh-key",
        ])
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "coyote add must succeed after SQLite commit even when post-commit checkpoint warns: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let first_line = String::from_utf8_lossy(&add_out.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned();
    let created_id = uuid::Uuid::parse_str(&first_line).expect("expected printed item UUID");

    match client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].id, created_id);
        }
        _ => unreachable!(),
    }
    server.stop();
}

#[test]
fn cli_self_spawned_archive_worker_streams_1pux_attachments_via_symlink_without_coyoted() {
    let temp = TempDir::new().unwrap();
    let state = temp.path().join("state");
    let runtime = temp.path().join("runtime");
    let isolated_bin_dir = temp.path().join("isolated-cargo-bin");
    std::fs::create_dir_all(&isolated_bin_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&isolated_bin_dir, std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }

    let coyote_name = if cfg!(windows) {
        "coyote.exe"
    } else {
        "coyote"
    };
    let isolated_coyote = isolated_bin_dir.join(coyote_name);
    // Prefer `hard_link` so no `O_WRONLY` file descriptor is opened on the executable inode when
    // sibling `cli_flows` threads call `fork()` (avoiding Linux `ETXTBSY` / `os error 26`); fall
    // back to `copy` when `TMPDIR` sits on a separate filesystem (`EXDEV`).
    if std::fs::hard_link(binary(), &isolated_coyote).is_err() {
        std::fs::copy(binary(), &isolated_coyote).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&isolated_coyote, std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
    }

    #[cfg(unix)]
    let invoked_coyote = {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let symlink_dir = temp.path().join("usr-local-bin");
        std::fs::create_dir_all(&symlink_dir).unwrap();
        std::fs::set_permissions(&symlink_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = symlink_dir.join("coyote");
        symlink(&isolated_coyote, &link).unwrap();
        link
    };
    #[cfg(not(unix))]
    let invoked_coyote = isolated_coyote.clone();

    // Build a minimal valid `.1pux` ZIP archive in pure Rust (uncompressed stored ZIP entries with
    // standard IEEE CRC-32) containing one Login item and one raw binary attachment.
    fn crc32_ieee(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }
    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let local_offset = u32::try_from(out.len()).unwrap();
            let crc = crc32_ieee(data);
            let size = u32::try_from(data.len()).unwrap();
            let name_bytes = name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).unwrap();
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&name_len.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let cd_offset = u32::try_from(out.len()).unwrap();
        let cd_size = u32::try_from(central.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap();
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    let raw_attachment: Vec<u8> = vec![0x00, 0xff, 0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let attrs_json = br#"{"version":3}"#;
    let export_data = format!(
        r#"{{
  "accounts": [{{
    "attrs": {{ "name": "Standalone Account" }},
    "vaults": [{{
      "attrs": {{ "name": "Ops", "type": "P" }},
      "items": [{{
        "uuid": "itemuuid0001",
        "favIndex": 1,
        "createdAt": 1700000000,
        "updatedAt": 1700000100,
        "state": "active",
        "categoryUuid": "001",
        "overview": {{
          "title": "Self Worker Login",
          "url": "https://selfworker.example",
          "ainfo": "ops@selfworker.example"
        }},
        "details": {{
          "loginFields": [
            {{ "value": "ops@selfworker.example", "designation": "username", "fieldType": "T" }},
            {{ "value": "SelfWorkerSecret!42", "designation": "password", "fieldType": "P" }}
          ],
          "sections": [{{
            "title": "Files",
            "name": "sec_files",
            "fields": [{{
              "title": "badge",
              "id": "f1",
              "value": {{
                "file": {{
                  "fileName": "badge.bin",
                  "documentId": "doc1",
                  "decryptedSize": {}
                }}
              }}
            }}]
          }}]
        }}
      }}]
    }}]
  }}]
}}"#,
        raw_attachment.len()
    );
    let archive_path = temp.path().join("self-worker.1pux");
    let zip_bytes = build_stored_zip(&[
        ("export.attributes", attrs_json),
        ("export.data", export_data.as_bytes()),
        ("files/doc1__badge.bin", raw_attachment.as_slice()),
    ]);
    std::fs::write(&archive_path, zip_bytes).unwrap();

    // 1. Pre-unlock `--dry-run` via symlinked standalone `coyote` (zero `coyoted` in directory and
    //    `COYOTED_BIN` scrubbed) MUST canonicalize the symlink, self-spawn
    //    `coyote --internal-parse-archive 1pux`, and succeed headlessly!
    //    Retry transient Linux `ETXTBSY` (`os error 26`) if `TMPDIR` forced a cross-device `copy`
    //    while a sibling test thread was between `fork()` and `execve()`.
    let dry_out = {
        let mut attempt = 0u8;
        loop {
            let res = Command::new(&invoked_coyote)
                .env_remove("COYOTED_BIN")
                .arg("--state-dir")
                .arg(&state)
                .arg("--runtime-dir")
                .arg(&runtime)
                .arg("import-1pux")
                .arg(&archive_path)
                .arg("--dry-run")
                .output();
            match res {
                Err(err) if err.raw_os_error() == Some(26) && attempt < 25 => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                other => break other.unwrap(),
            }
        }
    };
    assert!(
        dry_out.status.success(),
        "standalone symlinked coyote --dry-run must self-spawn worker without coyoted: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );

    // 2. Spawn `coyote --internal-parse-archive 1pux` directly in non-dry-run mode via
    //    `parse_1pux_in_worker(Some(&isolated_coyote), ...)`, commit the streamed items + binary
    //    attachment into a headless `Vault`, and verify byte-for-byte fidelity.
    let (created_folders, entries, report) =
        coyote_vault_daemon::archive_worker::parse_1pux_in_worker(
            Some(&isolated_coyote),
            Vec::new(),
            archive_path,
            coyote_vault_daemon::import_1pux::OnePuxImportOptions {
                include_archived: true,
                include_trashed: true,
                create_vault_folders: true,
                dry_run: false,
            },
        )
        .unwrap();
    assert_eq!(report.imported_items, 1);
    assert_eq!(report.imported_attachments, 1);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].1.password, "SelfWorkerSecret!42");
    assert_eq!(entries[0].2.len(), 1);
    assert_eq!(entries[0].2[0].0, "badge.bin");
    assert_eq!(entries[0].2[0].1.as_slice(), raw_attachment.as_slice());

    let vault_db = temp.path().join("committed.vault");
    let device_key = coyote_vault_core::memory::LockedKey::generate().unwrap();
    let password = secrecy::SecretString::from("standalone-worker-passphrase!");
    let mut vault = coyote_vault_core::storage::Vault::init_with_enrollment(
        &vault_db,
        coyote_vault_core::storage::NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password,
            keyfile_factor: &device_key,
            yubikey: None,
            kdf_params: coyote_vault_core::crypto::KdfParams::new_for_testing().unwrap(),
        },
    )
    .unwrap();
    let _ = vault
        .import_prepared_entries_with_folders_and_summaries(&created_folders, &entries)
        .unwrap();
    let files = vault.list_files().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].filename, "badge.bin");
    let loaded_file = vault.get_file(&files[0].id).unwrap();
    assert_eq!(loaded_file.bytes.as_slice(), raw_attachment.as_slice());
}

#[test]
fn cli_emergency_recovery_end_to_end_ceremony_across_subprocesses() {
    use coyote_vault_core::envelope::ItemType;
    use coyote_vault_daemon::{
        DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
        biometrics::SimulatedBiometricProvider, keychain::SimulatedKeychainProvider,
        protocol::SensitiveString,
    };
    use std::io::Write;
    use std::process::Stdio;
    use std::sync::Arc;

    let temp = TempDir::new().unwrap();
    let owner_state = temp.path().join("owner-state");
    let owner_rt = temp.path().join("owner-rt");
    let owner_data = temp.path().join("owner-data");
    let owner_key = temp.path().join("owner.key");

    let c1_state = temp.path().join("c1-state");
    let c1_rt = temp.path().join("c1-rt");
    let c1_data = temp.path().join("c1-data");
    let c1_key = temp.path().join("c1.key");

    let rec_state = temp.path().join("rec-state");
    let rec_rt = temp.path().join("rec-rt");
    let rec_key = temp.path().join("recovered.key");
    let rec_kit = temp.path().join("recovered.cyq1");

    let exchange = temp.path().join("exchange");
    let invites_dir = exchange.join("invites");
    let challenges_dir = exchange.join("challenges");
    for d in [&owner_data, &c1_data, &invites_dir, &challenges_dir] {
        std::fs::create_dir_all(d).unwrap();
    }

    let start_daemon = |state: &std::path::Path, rt: &std::path::Path| -> DaemonServer {
        let mut cfg = ServerConfig::new(rt.to_path_buf(), state.to_path_buf()).unwrap();
        cfg.set_kdf_costs(19_456, 3, 4).unwrap();
        DaemonServer::start_with_all_providers(
            cfg,
            Arc::new(SimulatedBiometricProvider::new()),
            Arc::new(SimulatedKeychainProvider::new()),
            Arc::new(coyote_vault_daemon::hardware::SystemHardwareProviderFactory),
        )
        .unwrap()
    };

    let run_coyote = |state: &std::path::Path,
                      rt: &std::path::Path,
                      key: Option<&std::path::Path>,
                      args: &[&str],
                      stdin_data: &str|
     -> std::process::Output {
        let mut cmd = Command::new(binary());
        cmd.arg("--state-dir")
            .arg(state)
            .arg("--runtime-dir")
            .arg(rt);
        if let Some(kp) = key {
            cmd.arg("--key-file").arg(kp);
        }
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if !stdin_data.is_empty() {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(stdin_data.as_bytes())
                .unwrap();
        }
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    };

    let owner_pw = "Owner-CLI-Master-Passphrase-2026!";
    let c1_pw = "Contact1-CLI-Master-Passphrase-2026!";
    let rec_pw = "Recovered-CLI-Master-Passphrase-2026!";

    // 1. Start Owner and Contact #1 daemons (headless CI-safe without requiring a real PTY).
    let mut owner_srv = start_daemon(&owner_state, &owner_rt);
    let owner_client = DaemonClient::connect(&owner_rt).unwrap();
    owner_client
        .request(&DaemonRequest::CreateVault {
            display_name: "CLI Owner".into(),
            data_dir: owner_data.clone(),
            master_password: SensitiveString::new(owner_pw),
            label: "primary".into(),
            keyfile_path: Some(owner_key.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    let added_id = match owner_client
        .request(&DaemonRequest::AddItem {
            title: "CLI Emergency Login".into(),
            username: "cli-owner@example.com".into(),
            password: SensitiveString::new("CLI-Super-Secret-Item-Value!"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id.to_string(),
        _ => unreachable!(),
    };
    owner_client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();

    let mut c1_srv = start_daemon(&c1_state, &c1_rt);
    let c1_client = DaemonClient::connect(&c1_rt).unwrap();
    c1_client
        .request(&DaemonRequest::CreateVault {
            display_name: "CLI Contact 1".into(),
            data_dir: c1_data.clone(),
            master_password: SensitiveString::new(c1_pw),
            label: "primary".into(),
            keyfile_path: Some(c1_key.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();

    // 2. Contact #1 runs `coyote emergency export-contact`; Owner runs `coyote emergency setup` + `status`.
    let c1_card = exchange.join("c1.coyote-contact");
    let exp_card = run_coyote(
        &c1_state,
        &c1_rt,
        Some(&c1_key),
        &[
            "emergency",
            "export-contact",
            "--out",
            c1_card.to_str().unwrap(),
        ],
        "",
    );
    assert!(
        exp_card.status.success(),
        "export-contact failed: {}",
        String::from_utf8_lossy(&exp_card.stderr)
    );

    let contact_arg = format!("Partner={}", c1_card.display());
    let setup_out = run_coyote(
        &owner_state,
        &owner_rt,
        Some(&owner_key),
        &[
            "emergency",
            "setup",
            "--mode",
            "1-of-1",
            "--cooldown-hours",
            "0",
            "--question",
            "First dog name?",
            "--contact",
            &contact_arg,
            "--invite-dir",
            invites_dir.to_str().unwrap(),
            "--stdin",
        ],
        &format!("{owner_pw}\n"),
    );
    assert!(
        setup_out.status.success(),
        "emergency setup failed: {}",
        String::from_utf8_lossy(&setup_out.stderr)
    );
    let status_out = run_coyote(
        &owner_state,
        &owner_rt,
        Some(&owner_key),
        &["emergency", "status"],
        "",
    );
    assert!(status_out.status.success());
    assert!(String::from_utf8_lossy(&status_out.stdout).contains("ACTIVE (1 of 1 contacts"));

    owner_srv.stop();
    drop(owner_client);
    drop(owner_srv);

    let invite_file = std::fs::read_dir(&invites_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("coyote-guardian"))
        .expect("expected .coyote-guardian file in invite_dir");

    // 3. Contact #1 accepts invite and lists passes via CLI subprocesses.
    let accept_out = run_coyote(
        &c1_state,
        &c1_rt,
        Some(&c1_key),
        &["emergency", "accept-invite", invite_file.to_str().unwrap()],
        "",
    );
    assert!(
        accept_out.status.success(),
        "accept-invite failed: {}",
        String::from_utf8_lossy(&accept_out.stderr)
    );
    let passes_out = run_coyote(
        &c1_state,
        &c1_rt,
        Some(&c1_key),
        &["emergency", "passes"],
        "",
    );
    assert!(passes_out.status.success());
    let pass_id_str = String::from_utf8_lossy(&passes_out.stdout)
        .lines()
        .next()
        .unwrap()
        .split('|')
        .next()
        .unwrap()
        .trim()
        .to_owned();

    // 4. Delete Owner's `owner_state` + `.key`, start clean recovery daemon, and run `coyote emergency recover`!
    std::fs::remove_dir_all(&owner_state).unwrap();
    std::fs::remove_file(&owner_key).unwrap();

    let mut rec_srv = start_daemon(&rec_state, &rec_rt);
    let req_file = exchange.join("request.cyer1");
    let step1_out = run_coyote(
        &rec_state,
        &rec_rt,
        None,
        &[
            "emergency",
            "recover",
            "--data-dir",
            owner_data.to_str().unwrap(),
            "--note",
            "CLI laptop lost",
            "--request-out",
            req_file.to_str().unwrap(),
        ],
        "",
    );
    assert!(
        step1_out.status.success(),
        "recover step 1 failed: {}",
        String::from_utf8_lossy(&step1_out.stderr)
    );
    assert!(req_file.is_file());

    let inspect_out = run_coyote(
        &c1_state,
        &c1_rt,
        Some(&c1_key),
        &[
            "emergency",
            "inspect-request",
            "--pass-id",
            &pass_id_str,
            "--request-file",
            req_file.to_str().unwrap(),
        ],
        "",
    );
    assert!(inspect_out.status.success());
    assert!(String::from_utf8_lossy(&inspect_out.stdout).contains("First dog name?"));

    let loc_file = exchange.join("locator.cyel1");
    let loc_out = run_coyote(
        &c1_state,
        &c1_rt,
        Some(&c1_key),
        &[
            "emergency",
            "approve-locator",
            &pass_id_str,
            "--request-file",
            req_file.to_str().unwrap(),
            "--out",
            loc_file.to_str().unwrap(),
            "--stdin",
        ],
        &format!("{c1_pw}\n"),
    );
    assert!(
        loc_out.status.success(),
        "approve-locator failed: {}",
        String::from_utf8_lossy(&loc_out.stderr)
    );

    let step2_out = run_coyote(
        &rec_state,
        &rec_rt,
        None,
        &[
            "emergency",
            "recover",
            "--data-dir",
            owner_data.to_str().unwrap(),
            "--locator-file",
            loc_file.to_str().unwrap(),
            "--challenges-dir",
            challenges_dir.to_str().unwrap(),
        ],
        "",
    );
    assert!(
        step2_out.status.success(),
        "recover step 2 failed: {}",
        String::from_utf8_lossy(&step2_out.stderr)
    );
    let chal_file = challenges_dir.join("contact-1.cyec1");
    assert!(chal_file.is_file());

    let reply_file = exchange.join("reply-1.cyrs1");
    let share_out = run_coyote(
        &c1_state,
        &c1_rt,
        Some(&c1_key),
        &[
            "emergency",
            "approve-share",
            &pass_id_str,
            "--challenge-file",
            chal_file.to_str().unwrap(),
            "--out",
            reply_file.to_str().unwrap(),
            "--stdin",
        ],
        &format!("{c1_pw}\n"),
    );
    assert!(
        share_out.status.success(),
        "approve-share failed: {}",
        String::from_utf8_lossy(&share_out.stderr)
    );
    c1_srv.stop();
    drop(c1_client);
    drop(c1_srv);

    let step3_out = run_coyote(
        &rec_state,
        &rec_rt,
        None,
        &[
            "emergency",
            "recover",
            "--data-dir",
            owner_data.to_str().unwrap(),
            "--name",
            "CLI Recovered Owner",
            "--reply-file",
            reply_file.to_str().unwrap(),
            "--no-keychain",
            "--key-out",
            rec_key.to_str().unwrap(),
            "--save-kit",
            rec_kit.to_str().unwrap(),
            "--stdin",
        ],
        &format!("{rec_pw}\n"),
    );
    assert!(
        step3_out.status.success(),
        "recover step 3 failed: {}",
        String::from_utf8_lossy(&step3_out.stderr)
    );
    assert!(rec_key.is_file());
    assert!(rec_kit.is_file());

    // 5. Verify recovered item secret via `coyote daemon get --password-only` on the recovered session!
    let get_out = run_coyote(
        &rec_state,
        &rec_rt,
        Some(&rec_key),
        &["daemon", "get", &added_id, "--password-only"],
        "",
    );
    assert!(
        get_out.status.success(),
        "post-recovery get failed: {}",
        String::from_utf8_lossy(&get_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&get_out.stdout).trim(),
        "CLI-Super-Secret-Item-Value!"
    );

    rec_srv.stop();
}

#[test]
fn cli_run_and_inject_secret_injection_redacts_and_fails_closed() {
    use coyote_vault_core::{crypto::KdfParams, envelope::ItemType};
    use coyote_vault_daemon::{
        DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
        biometrics::SimulatedBiometricProvider, protocol::SensitiveString,
    };
    use std::sync::Arc;

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let runtime_dir = dir.path().join("runtime");
    let data_dir = dir.path().join("data");
    let key_path = dir.path().join("dev.key");
    fs::create_dir_all(&data_dir).unwrap();

    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.kdf_params = KdfParams::new_for_testing().unwrap();
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();
    client
        .request(&DaemonRequest::CreateVault {
            display_name: "Dev Vault".into(),
            data_dir,
            master_password: SensitiveString::new("DevInjectMaster!2026"),
            label: "primary".into(),
            keyfile_path: Some(key_path),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();

    let secret_pw = "CoyoteInjectSecret#987654!";
    let recursive_pw = "{{ coyote://current/ProdDB/password }}";
    let item1_id = match client
        .request(&DaemonRequest::AddItem {
            title: "ProdDB".into(),
            username: "db_admin".into(),
            password: SensitiveString::new(secret_pw),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://db.internal.example".into()),
            notes: Some(recursive_pw.into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id.to_string(),
        _ => unreachable!(),
    };

    // Add duplicate-titled items to verify fail-closed ambiguity rejection.
    for suffix in ["one", "two"] {
        client
            .request(&DaemonRequest::AddItem {
                title: "DuplicateTitle".into(),
                username: suffix.into(),
                password: SensitiveString::new("DupSecretValue123!"),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: None,
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap();
    }

    // 1. `coyote run` rejects forbidden loader override variables (`LD_PRELOAD`).
    let bad_env = Command::new(binary())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "run",
            "--env",
            "LD_PRELOAD=coyote://current/ProdDB/password",
            "--",
            "echo",
            "nope",
        ])
        .output()
        .unwrap();
    assert!(!bad_env.status.success());

    // 2. `coyote run` fails closed on ambiguous item title.
    let dup_out = Command::new(binary())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "run",
            "--env",
            "DUP=coyote://current/DuplicateTitle/password",
            "--",
            "echo",
            "nope",
        ])
        .output()
        .unwrap();
    assert!(!dup_out.status.success());
    assert!(
        String::from_utf8_lossy(&dup_out.stderr).contains("ambiguous"),
        "expected ambiguity error, got: {}",
        String::from_utf8_lossy(&dup_out.stderr)
    );

    // 3. `coyote run` delivers secrets into child env, redacts echoed secrets, and preserves exit code.
    #[cfg(unix)]
    {
        let run_out = Command::new(binary())
            .args([
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--runtime-dir",
                runtime_dir.to_str().unwrap(),
                "run",
                "--env",
                "DB_USER=coyote://current/ProdDB/username",
                "--env",
                &format!("DB_PASS=coyote://current/{item1_id}/password"),
                "--",
                "/bin/sh",
                "-c",
                "printf 'u=%s len=%d leak=%s\\n' \"$DB_USER\" \"${#DB_PASS}\" \"$DB_PASS\"; exit 7",
            ])
            .output()
            .unwrap();
        assert_eq!(run_out.status.code(), Some(7));
        let stdout_txt = String::from_utf8_lossy(&run_out.stdout);
        assert!(
            stdout_txt.contains(&format!("len={}", secret_pw.len())),
            "child did not receive full secret length: {stdout_txt}"
        );
        assert!(
            stdout_txt.contains("leak=[REDACTED BY COYOTE]"),
            "expected secret echo redaction: {stdout_txt}"
        );
        assert!(!stdout_txt.contains(secret_pw));
    }

    // 4. `coyote inject` performs single-pass non-recursive substitution and writes `0600`.
    let tmpl_path = dir.path().join("app.env.tmpl");
    let out_path = dir.path().join("app.env");
    fs::write(
        &tmpl_path,
        format!(
            "USER={{{{ coyote://current/ProdDB/username }}}}\nPASS={{{{ coyote://current/{item1_id}/password }}}}\nNOTE={{{{ coyote://current/ProdDB/notes }}}}\n"
        ),
    )
    .unwrap();

    // Missing both --out and --stdout must fail closed.
    let missing_dest = Command::new(binary())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "inject",
            "--in",
            tmpl_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!missing_dest.status.success());

    let inject_out = Command::new(binary())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "inject",
            "--in",
            tmpl_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        inject_out.status.success(),
        "inject failed: {}",
        String::from_utf8_lossy(&inject_out.stderr)
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&out_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let rendered = fs::read_to_string(&out_path).unwrap();
    assert_eq!(
        rendered,
        format!("USER=db_admin\nPASS={secret_pw}\nNOTE={recursive_pw}\n")
    );

    server.stop();
}
