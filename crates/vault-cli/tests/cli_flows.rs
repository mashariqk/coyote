// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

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
    assert!(String::from_utf8_lossy(&key_in_data_dir.stderr).contains("Vault Data Folder"));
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
