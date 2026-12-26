// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Isolated out-of-process `.1pux` and `.kdbx` archive parser worker.
//!
//! Runs untrusted third-party archive decompression, XML/JSON parsing, and external KDF opening
//! inside a short-lived `coyoted --internal-parse-archive <1pux|kdbx>` child process that holds
//! zero vault `DEK`s, session keys, or IPC keys. If a malformed archive triggers an abnormal abort,
//! panic, or timeout inside the worker, the parent `coyoted` daemon remains alive and unlocked.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{VaultError, envelope::VaultRecord, storage::PreparedImportEntry};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    import_1pux::{
        OnePuxImportOptions, OnePuxImportReport, PreparedOnePuxOutput, prepare_1pux_from_path,
    },
    import_kdbx::{
        KdbxImportOptions, KdbxImportReport, PreparedKdbxOutput, prepare_kdbx_from_path,
    },
    protocol::SensitiveString,
    subprocess::{ARCHIVE_WORKER_TIMEOUT, run_command_with_timeout_bounded},
};

/// Maximum `stderr` byte budget captured from `--internal-parse-archive` (`64 KiB`).
const MAX_ARCHIVE_WORKER_STDERR_BYTES: usize = 64 * 1024;

/// Maximum serialized IPC frame exchanged with `--internal-parse-archive` (`384 MiB`, accommodating
/// up to `256 MiB` of Base64-encoded attachments plus record metadata).
pub const MAX_ARCHIVE_WORKER_FRAME_BYTES: usize = 384 * 1024 * 1024;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct WireAttachment {
    filename: String,
    bytes_base64: SensitiveString,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePreparedEntry {
    id: Uuid,
    record: VaultRecord,
    attachments: Vec<WireAttachment>,
}

impl Drop for WirePreparedEntry {
    fn drop(&mut self) {
        self.record.zeroize();
        self.attachments.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case", deny_unknown_fields)]
enum ArchiveWorkerRequest {
    OnePux {
        existing_folders: Vec<(Uuid, String)>,
        input_path: PathBuf,
        options: OnePuxImportOptions,
    },
    Kdbx {
        existing_folders: Vec<(Uuid, String)>,
        input_path: PathBuf,
        kdbx_password: Option<SensitiveString>,
        keyfile_path: Option<PathBuf>,
        options: KdbxImportOptions,
    },
}

impl Drop for ArchiveWorkerRequest {
    fn drop(&mut self) {
        match self {
            Self::OnePux {
                existing_folders, ..
            } => {
                for (_, name) in existing_folders {
                    name.zeroize();
                }
            }
            Self::Kdbx {
                existing_folders,
                kdbx_password,
                ..
            } => {
                for (_, name) in existing_folders {
                    name.zeroize();
                }
                kdbx_password.zeroize();
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ArchiveWorkerResponse {
    OnePuxOk {
        created_folders: Vec<(Uuid, String)>,
        entries: Vec<WirePreparedEntry>,
        report: OnePuxImportReport,
    },
    KdbxOk {
        created_folders: Vec<(Uuid, String)>,
        entries: Vec<WirePreparedEntry>,
        report: KdbxImportReport,
    },
    Error {
        is_io: bool,
        message: String,
    },
}

impl Drop for ArchiveWorkerResponse {
    fn drop(&mut self) {
        match self {
            Self::OnePuxOk {
                created_folders,
                entries,
                ..
            }
            | Self::KdbxOk {
                created_folders,
                entries,
                ..
            } => {
                for (_, name) in created_folders {
                    name.zeroize();
                }
                entries.clear();
            }
            Self::Error { message, .. } => message.zeroize(),
        }
    }
}

fn encode_entries(entries: Vec<PreparedImportEntry>) -> Vec<WirePreparedEntry> {
    entries
        .into_iter()
        .map(|(id, record, attachments)| {
            let wire_attachments = attachments
                .into_iter()
                .map(|(filename, bytes)| WireAttachment {
                    filename,
                    bytes_base64: SensitiveString::new(STANDARD_NO_PAD.encode(bytes.as_slice())),
                })
                .collect();
            WirePreparedEntry {
                id,
                record,
                attachments: wire_attachments,
            }
        })
        .collect()
}

fn zeroize_prepared_entries(entries: &mut [PreparedImportEntry]) {
    for (_, record, attachments) in entries {
        record.zeroize();
        attachments.zeroize();
    }
}

struct ZeroizePreparedGuard(Vec<PreparedImportEntry>);

impl Drop for ZeroizePreparedGuard {
    fn drop(&mut self) {
        zeroize_prepared_entries(&mut self.0);
    }
}

fn decode_entries_into(
    mut entries: Vec<WirePreparedEntry>,
    out: &mut Vec<PreparedImportEntry>,
) -> Result<(), VaultError> {
    for entry in &mut entries {
        let mut record = std::mem::replace(
            &mut entry.record,
            VaultRecord {
                kind: coyote_vault_core::envelope::RecordKind::Tombstone,
                revision: 0,
                title: String::new(),
                username: String::new(),
                password: String::new(),
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: Default::default(),
                url: None,
                notes: None,
                updated_at_unix: 0,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                hlc: Default::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
            },
        );
        if let Err(error) = record.validate_real_payload() {
            record.zeroize();
            zeroize_prepared_entries(out);
            return Err(error);
        }
        let mut attachments = Vec::with_capacity(entry.attachments.len());
        for attachment in &entry.attachments {
            let raw = match STANDARD_NO_PAD.decode(attachment.bytes_base64.as_str()) {
                Ok(decoded) => Zeroizing::new(decoded),
                Err(_) => {
                    record.zeroize();
                    attachments.zeroize();
                    zeroize_prepared_entries(out);
                    return Err(VaultError::Serialization);
                }
            };
            attachments.push((attachment.filename.clone(), raw));
        }
        out.push((entry.id, record, attachments));
    }
    Ok(())
}

fn decode_entries(entries: Vec<WirePreparedEntry>) -> Result<Vec<PreparedImportEntry>, VaultError> {
    let mut guard = ZeroizePreparedGuard(Vec::with_capacity(entries.len()));
    decode_entries_into(entries, &mut guard.0)?;
    Ok(std::mem::take(&mut guard.0))
}

fn encode_worker_frame<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let payload = Zeroizing::new(serde_json::to_vec(value).map_err(|_| VaultError::Serialization)?);
    if payload.is_empty() || payload.len() > MAX_ARCHIVE_WORKER_FRAME_BYTES {
        return Err(VaultError::Crypto(
            "archive worker frame exceeds size limit",
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| VaultError::Serialization)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(payload.len().saturating_add(4)));
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(payload.as_slice());
    Ok(frame)
}

fn decode_worker_frame_bytes<T: DeserializeOwned>(raw: &[u8]) -> Result<T, VaultError> {
    let prefix: [u8; 4] = raw
        .get(..4)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(VaultError::Serialization)?;
    let len = u32::from_le_bytes(prefix) as usize;
    if len == 0 || len > MAX_ARCHIVE_WORKER_FRAME_BYTES {
        return Err(VaultError::Serialization);
    }
    let end = 4usize.checked_add(len).ok_or(VaultError::Serialization)?;
    let body = raw.get(4..end).ok_or(VaultError::Serialization)?;
    if end != raw.len() {
        return Err(VaultError::Serialization);
    }
    serde_json::from_slice(body).map_err(|_| VaultError::Serialization)
}

fn read_worker_frame_from_reader<T: DeserializeOwned>(
    reader: &mut impl Read,
) -> Result<T, VaultError> {
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix)?;
    let len = u32::from_le_bytes(prefix) as usize;
    if len == 0 || len > MAX_ARCHIVE_WORKER_FRAME_BYTES {
        return Err(VaultError::Serialization);
    }
    let mut payload = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(payload.as_mut_slice())?;
    serde_json::from_slice(payload.as_slice()).map_err(|_| VaultError::Serialization)
}

fn map_worker_error(error: VaultError) -> ArchiveWorkerResponse {
    match error {
        VaultError::Io(io_err) => ArchiveWorkerResponse::Error {
            is_io: true,
            message: io_err.to_string(),
        },
        other => ArchiveWorkerResponse::Error {
            is_io: false,
            message: other.to_string(),
        },
    }
}

fn restore_vault_error(is_io: bool, message: &str) -> VaultError {
    if is_io {
        return VaultError::Io(io::Error::other(message.to_owned()));
    }
    match message {
        "invalid or unsupported 1Password archive" => {
            VaultError::Crypto("invalid or unsupported 1Password archive")
        }
        "invalid 1PUX ZIP structure" => VaultError::Crypto("invalid 1PUX ZIP structure"),
        "invalid 1PUX JSON payload" => VaultError::Crypto("invalid 1PUX JSON payload"),
        "1PUX input must be a regular file" => {
            VaultError::Crypto("1PUX input must be a regular file")
        }
        "1PUX archive exceeds the size limit" => {
            VaultError::Crypto("1PUX archive exceeds the size limit")
        }
        "1PUX item limit exceeded" => VaultError::Crypto("1PUX item limit exceeded"),
        "decompressed entry exceeds its limit" => {
            VaultError::Crypto("decompressed entry exceeds its limit")
        }
        "attachment total exceeds its limit" => {
            VaultError::Crypto("attachment total exceeds its limit")
        }
        "KeePass (.kdbx) authentication or parsing failed — check the archive password and optional keyfile" => {
            VaultError::Crypto(
                "KeePass (.kdbx) authentication or parsing failed — check the archive password and optional keyfile",
            )
        }
        "KDBX Argon2 parameters exceed safe DoS ceilings" => {
            VaultError::Crypto("KDBX Argon2 parameters exceed safe DoS ceilings")
        }
        "KDBX AES-KDF transform rounds exceed the safety ceiling" => {
            VaultError::Crypto("KDBX AES-KDF transform rounds exceed the safety ceiling")
        }
        "KDBX AES-KDF rounds exceed the safety ceiling" => {
            VaultError::Crypto("KDBX AES-KDF rounds exceed the safety ceiling")
        }
        "KDBX group hierarchy exceeds maximum nesting depth" => {
            VaultError::Crypto("KDBX group hierarchy exceeds maximum nesting depth")
        }
        "KDBX database exceeds maximum importable entry count (131,072)" => {
            VaultError::Crypto("KDBX database exceeds maximum importable entry count (131,072)")
        }
        "KDBX attachments exceed the 256 MiB single-import safety limit" => {
            VaultError::Crypto("KDBX attachments exceed the 256 MiB single-import safety limit")
        }
        "KDBX input file is empty or exceeds the 256 MiB limit" => {
            VaultError::Crypto("KDBX input file is empty or exceeds the 256 MiB limit")
        }
        "KDBX input must be a regular non-symlink file" => {
            VaultError::Crypto("KDBX input must be a regular non-symlink file")
        }
        "KeePass (.kdbx) import is not enabled in this minimal build" => {
            VaultError::Crypto("KeePass (.kdbx) import is not enabled in this minimal build")
        }
        _ if message.contains("KDBX") || message.contains("KeePass") => VaultError::Crypto(
            "KeePass (.kdbx) authentication or parsing failed — check the archive password and optional keyfile",
        ),
        _ if message.contains("1PUX") || message.contains("1Password") => {
            VaultError::Crypto("invalid or unsupported 1Password archive")
        }
        _ => VaultError::Crypto("archive validation or parsing failed"),
    }
}

/// Entrypoint executed by `coyoted --internal-parse-archive <1pux|kdbx>`.
pub fn run_archive_worker_stdio(kind: &str) -> Result<(), String> {
    if !matches!(kind, "1pux" | "kdbx") {
        return Err("unsupported internal archive parser format".to_owned());
    }
    let mut stdin = io::stdin().lock();
    let request: ArchiveWorkerRequest =
        read_worker_frame_from_reader(&mut stdin).map_err(|_| "invalid worker input".to_owned())?;

    let response = match (kind, &request) {
        (
            "1pux",
            ArchiveWorkerRequest::OnePux {
                existing_folders,
                input_path,
                options,
            },
        ) => match prepare_1pux_from_path(existing_folders, input_path, *options) {
            Ok((created_folders, entries, report)) => ArchiveWorkerResponse::OnePuxOk {
                created_folders,
                entries: encode_entries(entries),
                report,
            },
            Err(error) => map_worker_error(error),
        },
        (
            "kdbx",
            ArchiveWorkerRequest::Kdbx {
                existing_folders,
                input_path,
                kdbx_password,
                keyfile_path,
                options,
            },
        ) => match prepare_kdbx_from_path(
            existing_folders,
            input_path,
            kdbx_password.as_ref().map(SensitiveString::as_str),
            keyfile_path.as_deref(),
            *options,
        ) {
            Ok((created_folders, entries, report)) => ArchiveWorkerResponse::KdbxOk {
                created_folders,
                entries: encode_entries(entries),
                report,
            },
            Err(error) => map_worker_error(error),
        },
        _ => ArchiveWorkerResponse::Error {
            is_io: false,
            message: "worker format mismatch".to_owned(),
        },
    };
    drop(request);

    let encoded =
        encode_worker_frame(&response).map_err(|_| "failed to encode worker output".to_owned())?;
    drop(response);

    let mut stdout = io::stdout().lock();
    stdout
        .write_all(encoded.as_slice())
        .and_then(|()| stdout.flush())
        .map_err(|_| "failed to write worker output".to_owned())
}

#[cfg(unix)]
fn current_unix_euid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(proc_self) = fs::metadata("/proc/self") {
        return Some(proc_self.uid());
    }
    static CACHED_EUID: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *CACHED_EUID.get_or_init(|| {
        for id_bin in ["/usr/bin/id", "/bin/id"] {
            if !Path::new(id_bin).is_file() {
                continue;
            }
            let mut cmd = Command::new(id_bin);
            cmd.arg("-u");
            if let Ok(output) = crate::subprocess::run_command_with_timeout(
                &mut cmd,
                None,
                crate::subprocess::PROBE_TIMEOUT,
            ) && output.status.success()
                && let Ok(text) = std::str::from_utf8(&output.stdout)
                && let Ok(uid) = text.trim_ascii().parse::<u32>()
            {
                return Some(uid);
            }
        }
        None
    })
}

pub(crate) fn is_trusted_worker_binary(path: &Path) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    let regular_file = metadata.is_file() && !metadata.file_type().is_symlink();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !regular_file {
            return false;
        }
        let Some(euid) = current_unix_euid() else {
            return false;
        };
        let file_owned = metadata.uid() == euid || metadata.uid() == 0;
        let file_mode_ok = metadata.permissions().mode() & 0o022 == 0;
        if !file_owned || !file_mode_ok {
            return false;
        }
        let Some(raw_parent) = path.parent() else {
            return false;
        };
        let parent = if raw_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            raw_parent
        };
        let Ok(parent_meta) = fs::symlink_metadata(parent) else {
            return false;
        };
        parent_meta.is_dir()
            && !parent_meta.file_type().is_symlink()
            && (parent_meta.uid() == euid || parent_meta.uid() == 0)
            && parent_meta.permissions().mode() & 0o022 == 0
    }
    #[cfg(not(unix))]
    {
        regular_file
    }
}

fn is_cargo_profile_dir(dir: &Path) -> bool {
    dir.join(".cargo-lock").is_file()
        || dir
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "target")
        || dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .is_some_and(|name| name == "target")
}

fn is_cargo_test_runner_path(exe: &Path) -> bool {
    let Some(parent) = exe.parent() else {
        return false;
    };
    let Some(parent_name) = parent.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if parent_name == "deps" {
        return parent.parent().is_some_and(is_cargo_profile_dir);
    }
    if parent_name == "out" {
        return parent
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .is_some_and(|dir| dir.file_name().is_some_and(|name| name == "build"));
    }
    false
}

/// Resolves the `coyoted` executable (or an explicit test override) used for isolated archive parsing.
pub fn locate_archive_worker(override_path: Option<&Path>) -> Result<PathBuf, VaultError> {
    if let Some(explicit) = override_path {
        return if is_trusted_worker_binary(explicit) {
            Ok(explicit.to_path_buf())
        } else {
            Err(VaultError::Crypto(
                "archive parser worker binary is not trusted",
            ))
        };
    }

    let bin_name = if cfg!(windows) {
        "coyoted.exe"
    } else {
        "coyoted"
    };
    let current = std::env::current_exe().map_err(VaultError::Io)?;
    if current
        .file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("coyoted"))
        && is_trusted_worker_binary(&current)
    {
        return Ok(current);
    }

    if let Some(parent) = current.parent() {
        let sibling = parent.join(bin_name);
        if is_trusted_worker_binary(&sibling) {
            return Ok(sibling);
        }
    }

    if cfg!(debug_assertions) || is_cargo_test_runner_path(&current) {
        for ancestor in current.ancestors().skip(1).take(7) {
            if is_cargo_profile_dir(ancestor) {
                let target_bin = ancestor.join(bin_name);
                if is_trusted_worker_binary(&target_bin) {
                    return Ok(target_bin);
                }
            }
        }
    }

    Err(VaultError::Crypto(
        "coyoted archive parser worker binary is unavailable",
    ))
}

fn invoke_archive_worker(
    override_path: Option<&Path>,
    kind: &'static str,
    request: &ArchiveWorkerRequest,
) -> Result<ArchiveWorkerResponse, VaultError> {
    let worker = locate_archive_worker(override_path)?;
    let frame = encode_worker_frame(request)?;
    let mut command = Command::new(worker);
    command.args(["--internal-parse-archive", kind]).env_clear();
    for var in ["SYSTEMROOT", "WINDIR", "PATH"] {
        if let Some(val) = std::env::var_os(var) {
            command.env(var, val);
        }
    }
    let output = run_command_with_timeout_bounded(
        &mut command,
        Some(frame.as_slice()),
        ARCHIVE_WORKER_TIMEOUT,
        MAX_ARCHIVE_WORKER_FRAME_BYTES.saturating_add(16),
        MAX_ARCHIVE_WORKER_STDERR_BYTES,
    )
    .map_err(|error| match error.kind() {
        io::ErrorKind::TimedOut => VaultError::Crypto("archive parser worker timed out"),
        io::ErrorKind::InvalidData => VaultError::Crypto("archive worker frame exceeds size limit"),
        _ => VaultError::Io(error),
    })?;
    if !output.status.success() {
        return Err(VaultError::Crypto(
            "archive parser worker terminated unexpectedly",
        ));
    }
    decode_worker_frame_bytes(output.stdout.as_slice())
        .map_err(|_| VaultError::Crypto("archive parser worker returned invalid output"))
}

/// Parses a `.1pux` archive inside an isolated `coyoted --internal-parse-archive 1pux` child process.
pub fn parse_1pux_in_worker(
    worker_override: Option<&Path>,
    existing_folders: Vec<(Uuid, String)>,
    input_path: PathBuf,
    options: OnePuxImportOptions,
) -> Result<PreparedOnePuxOutput, VaultError> {
    let request = ArchiveWorkerRequest::OnePux {
        existing_folders,
        input_path,
        options,
    };
    let mut response = invoke_archive_worker(worker_override, "1pux", &request)?;
    match response {
        ArchiveWorkerResponse::OnePuxOk {
            ref mut created_folders,
            ref mut entries,
            ref report,
        } => {
            let folders = std::mem::take(created_folders);
            let report_out = report.clone();
            if options.dry_run {
                Ok((folders, Vec::new(), report_out))
            } else {
                let raw_entries = std::mem::take(entries);
                drop(response);
                Ok((folders, decode_entries(raw_entries)?, report_out))
            }
        }
        ArchiveWorkerResponse::Error { is_io, ref message } => {
            Err(restore_vault_error(is_io, message))
        }
        ArchiveWorkerResponse::KdbxOk { .. } => Err(VaultError::Crypto(
            "archive parser worker returned mismatched format",
        )),
    }
}

/// Parses a `.kdbx` database inside an isolated `coyoted --internal-parse-archive kdbx` child process.
pub fn parse_kdbx_in_worker(
    worker_override: Option<&Path>,
    existing_folders: Vec<(Uuid, String)>,
    input_path: PathBuf,
    kdbx_password: Option<&str>,
    keyfile_path: Option<PathBuf>,
    options: KdbxImportOptions,
) -> Result<PreparedKdbxOutput, VaultError> {
    let request = ArchiveWorkerRequest::Kdbx {
        existing_folders,
        input_path,
        kdbx_password: kdbx_password.map(SensitiveString::new),
        keyfile_path,
        options,
    };
    let mut response = invoke_archive_worker(worker_override, "kdbx", &request)?;
    match response {
        ArchiveWorkerResponse::KdbxOk {
            ref mut created_folders,
            ref mut entries,
            ref report,
        } => {
            let folders = std::mem::take(created_folders);
            let report_out = *report;
            if options.dry_run {
                Ok((folders, Vec::new(), report_out))
            } else {
                let raw_entries = std::mem::take(entries);
                drop(response);
                Ok((folders, decode_entries(raw_entries)?, report_out))
            }
        }
        ArchiveWorkerResponse::Error { is_io, ref message } => {
            Err(restore_vault_error(is_io, message))
        }
        ArchiveWorkerResponse::OnePuxOk { .. } => Err(VaultError::Crypto(
            "archive parser worker returned mismatched format",
        )),
    }
}

#[cfg(test)]
mod tests {
    use coyote_vault_core::{
        envelope::{ItemType, MAX_ITEM_PASSWORD_BYTES, RecordKind, VaultRecord},
        sync::{FieldClocks, HlcTimestamp},
    };
    use uuid::Uuid;

    use super::{WirePreparedEntry, decode_entries, decode_entries_into, locate_archive_worker};

    fn sample_real_record(title: &str, secret: &str) -> VaultRecord {
        VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: title.to_owned(),
            username: "alice@example.org".to_owned(),
            password: secret.to_owned(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: Some("https://acme.example".to_owned()),
            notes: Some("sensitive archive note".to_owned()),
            updated_at_unix: 1_700_000_000,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            hlc: HlcTimestamp::default(),
            clocks: Some(FieldClocks::default()),
            shared_folder: None,
            file: None,
            integration_settings: None,
        }
    }

    #[test]
    fn archive_worker_rejects_world_writable_parent_and_zeroizes_on_partial_decode_error() {
        assert!(locate_archive_worker(Some(std::env::temp_dir().as_path())).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::TempDir::new().unwrap();
            let insecure_parent = dir.path().join("world-writable");
            std::fs::create_dir_all(&insecure_parent).unwrap();
            let worker_bin = insecure_parent.join("coyoted");
            std::fs::write(&worker_bin, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&worker_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

            // Trusted when parent is private `0700` and owned by current user.
            std::fs::set_permissions(&insecure_parent, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            assert_eq!(
                locate_archive_worker(Some(&worker_bin)).unwrap(),
                worker_bin
            );

            // Rejected when parent directory is world-writable (`0777`), even if binary itself is `0755`.
            std::fs::set_permissions(&insecure_parent, std::fs::Permissions::from_mode(0o777))
                .unwrap();
            assert!(locate_archive_worker(Some(&worker_bin)).is_err());
        }

        let valid_first = WirePreparedEntry {
            id: Uuid::new_v4(),
            record: sample_real_record("Entry One", "EntryOneTopSecretPassphrase!"),
            attachments: Vec::new(),
        };
        let invalid_second = WirePreparedEntry {
            id: Uuid::new_v4(),
            record: sample_real_record("Entry Two", &"X".repeat(MAX_ITEM_PASSWORD_BYTES + 1)),
            attachments: Vec::new(),
        };
        let mut staged = Vec::new();
        assert!(decode_entries_into(vec![valid_first, invalid_second], &mut staged).is_err());
        assert_eq!(staged.len(), 1);
        assert!(staged[0].1.title.is_empty());
        assert!(staged[0].1.username.is_empty());
        assert!(staged[0].1.password.is_empty());
        assert!(staged[0].1.url.is_none());
        assert!(staged[0].1.notes.is_none());

        let valid_again = WirePreparedEntry {
            id: Uuid::new_v4(),
            record: sample_real_record("Entry One", "EntryOneTopSecretPassphrase!"),
            attachments: Vec::new(),
        };
        let bad_again = WirePreparedEntry {
            id: Uuid::new_v4(),
            record: sample_real_record("Entry Two", &"Y".repeat(MAX_ITEM_PASSWORD_BYTES + 1)),
            attachments: Vec::new(),
        };
        assert!(decode_entries(vec![valid_again, bad_again]).is_err());
    }
}
