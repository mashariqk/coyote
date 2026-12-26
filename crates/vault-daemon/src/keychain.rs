// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use coyote_vault_core::{VaultError, keyfile::derive_keyfile_slices_factor, memory::LockedKey};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::subprocess::PROBE_TIMEOUT;
use crate::subprocess::{NON_INTERACTIVE_TIMEOUT, run_command_with_timeout};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::sync_transport::RELAY_TOKEN_SERVICE;
use crate::sync_transport::validate_relay_token;

#[cfg(target_os = "windows")]
use crate::{
    biometrics::{create_private_directory, zero_wipe_and_remove_file},
    ipc::write_new_private_file,
};

pub const KEYCHAIN_DIRECTORY: &str = "keychain";
pub const SLOT_KEY_SERVICE: &str = "coyote.vault.slot-key.v1";
pub const DISTRESS_PEPPER_SERVICE: &str = "coyote.vault.distress-pepper.v1";
pub(crate) mod provider_distress;

macro_rules! system_distress_methods {
    () => {
        fn store_distress_pepper(
            &self,
            locator_id: &str,
            pepper: &[u8; 32],
        ) -> Result<(), VaultError> {
            provider_distress::store_system(self, locator_id, pepper)
        }

        fn load_distress_pepper(
            &self,
            locator_id: &str,
        ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
            provider_distress::load_system(self, locator_id)
        }

        fn delete_distress_pepper(&self, locator_id: &str) -> Result<(), VaultError> {
            provider_distress::delete_system(self, locator_id)
        }
    };
}
#[cfg(target_os = "linux")]
const MISSING_SLOT: &str = "00000000-0000-0000-0000-000000000000";

pub trait KeychainProvider: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError>;
    fn has_slot_key(&self, slot_id: &Uuid) -> bool {
        self.try_has_slot_key(slot_id).unwrap_or(false)
    }
    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError>;
    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError>;
    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError>;
    fn store_relay_token(&self, token: &str) -> Result<(), VaultError>;
    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError>;
    fn delete_relay_token(&self) -> Result<(), VaultError>;
    fn store_distress_pepper(&self, locator_id: &str, pepper: &[u8; 32]) -> Result<(), VaultError>;
    fn load_distress_pepper(&self, locator_id: &str) -> Result<Zeroizing<[u8; 32]>, VaultError>;
    fn delete_distress_pepper(&self, locator_id: &str) -> Result<(), VaultError>;
}

pub fn keychain_directory(state_dir: &Path) -> PathBuf {
    state_dir.join(KEYCHAIN_DIRECTORY)
}

pub fn canonicalize_slot_key_material(
    keyfile_material: &str,
) -> Result<Zeroizing<String>, VaultError> {
    let trimmed = keyfile_material.trim_ascii();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed.is_ascii()
        || trimmed.chars().any(|character| {
            character.is_control() || character == '"' || character == '\'' || character == '\\'
        })
    {
        return Err(VaultError::InvalidKeyfile(
            "keychain device key must be canonical printable ASCII".into(),
        ));
    }
    let canonical = Zeroizing::new(format!("{trimmed}\n"));
    let _ = derive_keyfile_slices_factor(&[canonical.as_bytes()])?;
    Ok(canonical)
}

pub fn load_slot_locked_key(
    provider: &dyn KeychainProvider,
    slot_id: &Uuid,
) -> Result<(LockedKey, Zeroizing<String>), VaultError> {
    let material = provider.load_slot_key_material(slot_id)?;
    let factor = derive_keyfile_slices_factor(&[material.as_bytes()])?;
    Ok((factor, material))
}

pub struct SystemKeychainProvider {
    state_dir: PathBuf,
    #[cfg(target_os = "linux")]
    verified_available: AtomicBool,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    availability_cache: Mutex<Option<(std::time::Instant, bool)>>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const KEYCHAIN_AVAILABILITY_TTL: std::time::Duration = std::time::Duration::from_secs(60);

impl SystemKeychainProvider {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            #[cfg(target_os = "linux")]
            verified_available: AtomicBool::new(false),
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            availability_cache: Mutex::new(None),
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn cached_availability(&self, probe: impl FnOnce() -> bool) -> bool {
        let now = std::time::Instant::now();
        if let Ok(guard) = self.availability_cache.lock()
            && let Some((checked_at, cached)) = *guard
            && now.saturating_duration_since(checked_at) < KEYCHAIN_AVAILABILITY_TTL
        {
            return cached;
        }
        let available = probe();
        if let Ok(mut guard) = self.availability_cache.lock() {
            *guard = Some((now, available));
        }
        available
    }
}

fn command_output(
    command: &mut Command,
    input: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let output = run_command_with_timeout(command, input, NON_INTERACTIVE_TIMEOUT)
        .map_err(VaultError::Io)?;
    if !output.status.success() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain operation failed".into(),
        ));
    }
    Ok(output.stdout)
}

fn verify_stored_material(
    provider: &dyn KeychainProvider,
    slot_id: &Uuid,
    expected: &Zeroizing<String>,
) -> Result<(), VaultError> {
    let loaded = provider.load_slot_key_material(slot_id)?;
    if !bool::from(loaded.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "keychain read-back did not match the device key",
        )));
    }
    Ok(())
}

fn verify_stored_relay_token(
    provider: &dyn KeychainProvider,
    expected: &Zeroizing<String>,
) -> Result<(), VaultError> {
    let loaded = provider.load_relay_token()?;
    if !bool::from(loaded.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "keychain read-back did not match the relay token",
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
impl KeychainProvider for SystemKeychainProvider {
    system_distress_methods!();

    fn backend_name(&self) -> &'static str {
        "macos-keychain"
    }

    fn is_available(&self) -> bool {
        self.cached_availability(|| {
            let mut cmd = Command::new("/usr/bin/security");
            cmd.arg("default-keychain");
            run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT).is_ok_and(|output| {
                output.status.success() && !output.stdout.trim_ascii().is_empty()
            })
        })
    }

    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError> {
        let mut cmd = Command::new("/usr/bin/security");
        cmd.args(["find-generic-password", "-s", SLOT_KEY_SERVICE, "-a"])
            .arg(slot_id.to_string());
        let output = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(VaultError::Io)?;
        let status = output.status;
        if status.success() {
            Ok(true)
        } else if status.code() == Some(44) {
            // `errSecItemNotFound` (`44`) is the explicit macOS `security` exit code for absence.
            Ok(false)
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }

    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError> {
        let canonical = canonicalize_slot_key_material(keyfile_material)?;
        let command = Zeroizing::new(format!(
            "add-generic-password -U -s \"{SLOT_KEY_SERVICE}\" -a \"{slot_id}\" -l \"Coyote Vault Device Key\" -w \"{}\"\n",
            canonical.trim_ascii()
        ));
        let _ = command_output(
            Command::new("/usr/bin/security").arg("-i"),
            Some(command.as_bytes()),
        )?;
        verify_stored_material(self, slot_id, &canonical)
    }

    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError> {
        let output = command_output(
            Command::new("/usr/bin/security")
                .args(["find-generic-password", "-s", SLOT_KEY_SERVICE, "-a"])
                .arg(slot_id.to_string())
                .arg("-w"),
            None,
        )?;
        let text = std::str::from_utf8(output.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        canonicalize_slot_key_material(text)
    }

    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        if matches!(self.try_has_slot_key(slot_id), Ok(false)) {
            return Ok(());
        }
        let _ = command_output(
            Command::new("/usr/bin/security")
                .args(["delete-generic-password", "-s", SLOT_KEY_SERVICE, "-a"])
                .arg(slot_id.to_string()),
            None,
        )?;
        match self.try_has_slot_key(slot_id)? {
            false => Ok(()),
            true => Err(VaultError::InvalidKeyfile(
                "system keychain entry survived deletion".into(),
            )),
        }
    }

    fn store_relay_token(&self, token: &str) -> Result<(), VaultError> {
        let canonical = validate_relay_token(token)?;
        let command = Zeroizing::new(format!(
            "add-generic-password -U -s \"{RELAY_TOKEN_SERVICE}\" -a \"default\" -l \"Coyote Sync Relay Token\" -w \"{}\"\n",
            canonical.as_str()
        ));
        let _ = command_output(
            Command::new("/usr/bin/security").arg("-i"),
            Some(command.as_bytes()),
        )?;
        verify_stored_relay_token(self, &canonical)
    }

    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError> {
        let output = command_output(
            Command::new("/usr/bin/security").args([
                "find-generic-password",
                "-s",
                RELAY_TOKEN_SERVICE,
                "-a",
                "default",
                "-w",
            ]),
            None,
        )?;
        let text = std::str::from_utf8(output.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        validate_relay_token(text)
    }

    fn delete_relay_token(&self) -> Result<(), VaultError> {
        let mut find_cmd = Command::new("/usr/bin/security");
        find_cmd.args([
            "find-generic-password",
            "-s",
            RELAY_TOKEN_SERVICE,
            "-a",
            "default",
        ]);
        let exists = run_command_with_timeout(&mut find_cmd, None, NON_INTERACTIVE_TIMEOUT)
            .is_ok_and(|output| output.status.success());
        if !exists {
            return Ok(());
        }
        let _ = command_output(
            Command::new("/usr/bin/security").args([
                "delete-generic-password",
                "-s",
                RELAY_TOKEN_SERVICE,
                "-a",
                "default",
            ]),
            None,
        )?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn slot_blob_path(state_dir: &Path, slot_id: &Uuid) -> PathBuf {
    keychain_directory(state_dir).join(format!("{slot_id}.dpapi"))
}

#[cfg(target_os = "windows")]
fn relay_token_path(state_dir: &Path) -> PathBuf {
    keychain_directory(state_dir).join("relay-token.dpapi")
}

#[cfg(target_os = "windows")]
fn system_powershell_exe() -> Result<PathBuf, VaultError> {
    let root = std::env::var_os("SYSTEMROOT")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .ok_or_else(|| VaultError::InvalidKeyfile("Windows system root is unavailable".into()))?;
    let candidate = root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(VaultError::InvalidKeyfile(
            "Windows PowerShell executable is unavailable".into(),
        ))
    }
}

#[cfg(target_os = "windows")]
fn dpapi_protect(input: &[u8], entropy: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let script = r#"
Add-Type -AssemblyName System.Security;
$plain = [Console]::In.ReadToEnd();
$bytes = [Text.Encoding]::UTF8.GetBytes($plain);
$entropy = [Text.Encoding]::UTF8.GetBytes($env:COYOTE_SLOT_ENTROPY);
$protected = [Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser);
[Console]::Out.Write([Convert]::ToBase64String($protected));
[Array]::Clear($bytes, 0, $bytes.Length);
[Array]::Clear($protected, 0, $protected.Length);
"#;
    command_output(
        Command::new(system_powershell_exe()?)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("COYOTE_SLOT_ENTROPY", entropy),
        Some(input),
    )
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect(input: &[u8], entropy: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let script = r#"
Add-Type -AssemblyName System.Security;
$protected = [Convert]::FromBase64String([Console]::In.ReadToEnd());
$entropy = [Text.Encoding]::UTF8.GetBytes($env:COYOTE_SLOT_ENTROPY);
$bytes = [Security.Cryptography.ProtectedData]::Unprotect($protected, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser);
$stdout = [Console]::OpenStandardOutput();
$stdout.Write($bytes, 0, $bytes.Length);
[Array]::Clear($bytes, 0, $bytes.Length);
[Array]::Clear($protected, 0, $protected.Length);
"#;
    command_output(
        Command::new(system_powershell_exe()?)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("COYOTE_SLOT_ENTROPY", entropy),
        Some(input),
    )
}

#[cfg(target_os = "windows")]
impl KeychainProvider for SystemKeychainProvider {
    system_distress_methods!();

    fn backend_name(&self) -> &'static str {
        "windows-dpapi"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError> {
        let path = slot_blob_path(&self.state_dir, slot_id);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => Ok(true),
            Ok(_) => Err(VaultError::InvalidKeyfile(
                "keychain slot blob is not a regular file".into(),
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(VaultError::Io(error)),
        }
    }

    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError> {
        let canonical = canonicalize_slot_key_material(keyfile_material)?;
        create_private_directory(&keychain_directory(&self.state_dir))?;
        let entropy = format!("coyote:v1:cnsa2:slot-key-dpapi:{slot_id}");
        let protected = dpapi_protect(canonical.trim_ascii().as_bytes(), &entropy)?;
        let directory = keychain_directory(&self.state_dir);
        let temporary = directory.join(format!("{}.tmp", Uuid::new_v4()));
        write_new_private_file(&temporary, protected.as_slice())?;
        let destination = slot_blob_path(&self.state_dir, slot_id);
        if let Err(error) = crate::atomic_fs::replace_file(&temporary, &destination) {
            let _ = zero_wipe_and_remove_file(&temporary);
            return Err(VaultError::Io(error));
        }
        verify_stored_material(self, slot_id, &canonical)
    }

    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError> {
        let encrypted = Zeroizing::new(std::fs::read(slot_blob_path(&self.state_dir, slot_id))?);
        let entropy = format!("coyote:v1:cnsa2:slot-key-dpapi:{slot_id}");
        let plaintext = dpapi_unprotect(encrypted.as_slice(), &entropy)?;
        let text = std::str::from_utf8(plaintext.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        canonicalize_slot_key_material(text)
    }

    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        match zero_wipe_and_remove_file(&slot_blob_path(&self.state_dir, slot_id)) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(()) => {}
        }
        match self.try_has_slot_key(slot_id)? {
            false => Ok(()),
            true => Err(VaultError::InvalidKeyfile(
                "keychain slot blob survived deletion".into(),
            )),
        }
    }

    fn store_relay_token(&self, token: &str) -> Result<(), VaultError> {
        let canonical = validate_relay_token(token)?;
        create_private_directory(&keychain_directory(&self.state_dir))?;
        let protected =
            dpapi_protect(canonical.as_bytes(), "coyote:v1:cnsa2:relay-token-dpapi:v1")?;
        let directory = keychain_directory(&self.state_dir);
        let temporary = directory.join(format!("{}.tmp", Uuid::new_v4()));
        write_new_private_file(&temporary, protected.as_slice())?;
        let destination = relay_token_path(&self.state_dir);
        if let Err(error) = crate::atomic_fs::replace_file(&temporary, &destination) {
            let _ = zero_wipe_and_remove_file(&temporary);
            return Err(VaultError::Io(error));
        }
        verify_stored_relay_token(self, &canonical)
    }

    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError> {
        let encrypted = Zeroizing::new(std::fs::read(relay_token_path(&self.state_dir))?);
        let plaintext =
            dpapi_unprotect(encrypted.as_slice(), "coyote:v1:cnsa2:relay-token-dpapi:v1")?;
        let text = std::str::from_utf8(plaintext.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        validate_relay_token(text)
    }

    fn delete_relay_token(&self) -> Result<(), VaultError> {
        match zero_wipe_and_remove_file(&relay_token_path(&self.state_dir)) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_secret_tool_bin() -> Result<&'static str, VaultError> {
    use std::os::unix::fs::PermissionsExt;
    [
        "/usr/bin/secret-tool",
        "/bin/secret-tool",
        "/run/current-system/sw/bin/secret-tool",
    ]
    .into_iter()
    .find(|path| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| {
            if meta.is_file() && !meta.file_type().is_symlink() {
                return meta.permissions().mode() & 0o022 == 0;
            }
            if meta.file_type().is_symlink() && path.starts_with("/run/current-system/sw/bin/") {
                return std::fs::canonicalize(path).is_ok_and(|resolved| {
                    resolved.starts_with("/nix/store/")
                        && std::fs::symlink_metadata(&resolved).is_ok_and(|target_meta| {
                            target_meta.is_file()
                                && !target_meta.file_type().is_symlink()
                                && target_meta.permissions().mode() & 0o022 == 0
                        })
                });
            }
            false
        })
    })
    .ok_or_else(|| VaultError::InvalidKeyfile("secret-tool is unavailable".into()))
}

#[cfg(target_os = "linux")]
impl KeychainProvider for SystemKeychainProvider {
    system_distress_methods!();

    fn backend_name(&self) -> &'static str {
        "linux-secret-service"
    }

    fn is_available(&self) -> bool {
        if self.verified_available.load(Ordering::SeqCst) {
            return true;
        }
        self.cached_availability(|| {
            let Ok(secret_tool) = linux_secret_tool_bin() else {
                return false;
            };
            let bus_present =
                std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|value| !value.is_empty());
            let ok = bus_present && {
                let mut cmd = Command::new(secret_tool);
                cmd.args([
                    "lookup",
                    "service",
                    SLOT_KEY_SERVICE,
                    "slot_id",
                    MISSING_SLOT,
                ]);
                run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT).is_ok_and(|output| {
                    output.status.success() || output.stderr.trim_ascii().is_empty()
                })
            };
            if ok {
                self.verified_available.store(true, Ordering::SeqCst);
            }
            ok
        })
    }

    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError> {
        let mut cmd = Command::new(linux_secret_tool_bin()?);
        cmd.args(["lookup", "service", SLOT_KEY_SERVICE, "slot_id"])
            .arg(slot_id.to_string());
        let output = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(VaultError::Io)?;
        let status = output.status;
        let stdout_non_empty = !output.stdout.trim_ascii().is_empty();
        let stderr_empty = output.stderr.trim_ascii().is_empty();
        if status.success() || stdout_non_empty {
            Ok(true)
        } else if status.code().is_some() && stderr_empty {
            Ok(false)
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }

    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError> {
        let canonical = canonicalize_slot_key_material(keyfile_material)?;
        let _ = command_output(
            Command::new(linux_secret_tool_bin()?)
                .args([
                    "store",
                    "--label=Coyote Vault Device Key",
                    "service",
                    SLOT_KEY_SERVICE,
                    "slot_id",
                ])
                .arg(slot_id.to_string()),
            Some(canonical.trim_ascii().as_bytes()),
        )?;
        verify_stored_material(self, slot_id, &canonical)
    }

    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError> {
        let output = command_output(
            Command::new(linux_secret_tool_bin()?)
                .args(["lookup", "service", SLOT_KEY_SERVICE, "slot_id"])
                .arg(slot_id.to_string()),
            None,
        )?;
        let text = std::str::from_utf8(output.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        canonicalize_slot_key_material(text)
    }

    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        if matches!(self.try_has_slot_key(slot_id), Ok(false)) {
            return Ok(());
        }
        let _ = command_output(
            Command::new(linux_secret_tool_bin()?)
                .args(["clear", "service", SLOT_KEY_SERVICE, "slot_id"])
                .arg(slot_id.to_string()),
            None,
        )?;
        match self.try_has_slot_key(slot_id)? {
            false => Ok(()),
            true => Err(VaultError::InvalidKeyfile(
                "system keychain entry survived deletion".into(),
            )),
        }
    }

    fn store_relay_token(&self, token: &str) -> Result<(), VaultError> {
        let canonical = validate_relay_token(token)?;
        let _ = command_output(
            Command::new(linux_secret_tool_bin()?).args([
                "store",
                "--label=Coyote Sync Relay Token",
                "service",
                RELAY_TOKEN_SERVICE,
                "account",
                "default",
            ]),
            Some(canonical.as_bytes()),
        )?;
        verify_stored_relay_token(self, &canonical)
    }

    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError> {
        let output = command_output(
            Command::new(linux_secret_tool_bin()?).args([
                "lookup",
                "service",
                RELAY_TOKEN_SERVICE,
                "account",
                "default",
            ]),
            None,
        )?;
        let text = std::str::from_utf8(output.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        validate_relay_token(text)
    }

    fn delete_relay_token(&self) -> Result<(), VaultError> {
        if self.load_relay_token().is_err() {
            return Ok(());
        }
        let _ = command_output(
            Command::new(linux_secret_tool_bin()?).args([
                "clear",
                "service",
                RELAY_TOKEN_SERVICE,
                "account",
                "default",
            ]),
            None,
        )?;
        Ok(())
    }
}

pub struct SimulatedKeychainProvider {
    available: AtomicBool,
    /// Fault injection: when `false`, `delete_slot_key` fails and leaves the entry in place.
    slot_deletion_allowed: AtomicBool,
    /// Fault injection: when `false`, `try_has_slot_key` fails with an I/O lookup error.
    slot_lookup_allowed: AtomicBool,
    /// Fault injection: when `false`, `delete_distress_pepper` fails with an I/O deletion error.
    pepper_deletion_allowed: AtomicBool,
    slots: Mutex<BTreeMap<Uuid, Zeroizing<String>>>,
    relay_token: Mutex<Option<Zeroizing<String>>>,
    distress_peppers: Mutex<BTreeMap<String, Zeroizing<[u8; 32]>>>,
}

impl SimulatedKeychainProvider {
    pub fn new() -> Self {
        Self {
            available: AtomicBool::new(true),
            slot_deletion_allowed: AtomicBool::new(true),
            slot_lookup_allowed: AtomicBool::new(true),
            pepper_deletion_allowed: AtomicBool::new(true),
            slots: Mutex::new(BTreeMap::new()),
            relay_token: Mutex::new(None),
            distress_peppers: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    /// Simulates an OS keychain that refuses to delete entries (locked keyring, denied ACL).
    pub fn set_slot_deletion_allowed(&self, allowed: bool) {
        self.slot_deletion_allowed.store(allowed, Ordering::SeqCst);
    }

    /// Simulates an OS keychain that refuses to delete the Distress PIN pepper entry.
    pub fn set_pepper_deletion_allowed(&self, allowed: bool) {
        self.pepper_deletion_allowed
            .store(allowed, Ordering::SeqCst);
    }

    /// Simulates an OS keychain whose lookup/existence probe returns an error (e.g. D-Bus or `security` failure).
    pub fn set_slot_lookup_allowed(&self, allowed: bool) {
        self.slot_lookup_allowed.store(allowed, Ordering::SeqCst);
    }

    pub fn stored_count(&self) -> usize {
        self.slots.lock().map(|slots| slots.len()).unwrap_or(0)
    }

    pub fn stored_distress_pepper_count(&self) -> usize {
        self.distress_peppers
            .lock()
            .map(|peppers| peppers.len())
            .unwrap_or(0)
    }
}

impl Default for SimulatedKeychainProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl KeychainProvider for SimulatedKeychainProvider {
    fn store_distress_pepper(&self, locator_id: &str, pepper: &[u8; 32]) -> Result<(), VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        self.distress_peppers
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .insert(locator_id.to_owned(), Zeroizing::new(*pepper));
        Ok(())
    }

    fn load_distress_pepper(&self, locator_id: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        self.distress_peppers
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .get(locator_id)
            .map(|pepper| Zeroizing::new(**pepper))
            .ok_or(VaultError::AuthenticationFailed)
    }

    fn delete_distress_pepper(&self, locator_id: &str) -> Result<(), VaultError> {
        let mut peppers = self
            .distress_peppers
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?;
        if !peppers.contains_key(locator_id) {
            return Ok(());
        }
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        if !self.pepper_deletion_allowed.load(Ordering::SeqCst) {
            return Err(VaultError::Io(std::io::Error::other(
                "simulated keychain refused distress pepper deletion",
            )));
        }
        peppers.remove(locator_id);
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        "simulated-keychain"
    }

    fn is_available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }

    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        if !self.slot_lookup_allowed.load(Ordering::SeqCst) {
            return Err(VaultError::Io(std::io::Error::other(
                "simulated keychain lookup failed",
            )));
        }
        let slots = self
            .slots
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?;
        Ok(slots.contains_key(slot_id))
    }

    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        let canonical = canonicalize_slot_key_material(keyfile_material)?;
        let expected = Zeroizing::new(canonical.as_str().to_owned());
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?;
        slots.insert(*slot_id, canonical);
        drop(slots);
        verify_stored_material(self, slot_id, &expected)
    }

    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        let material = self
            .slots
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .get(slot_id)
            .map(|material| Zeroizing::new(material.as_str().to_owned()))
            .ok_or_else(|| VaultError::InvalidKeyfile("device key is not enrolled".into()))?;
        canonicalize_slot_key_material(&material)
    }

    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        if matches!(self.try_has_slot_key(slot_id), Ok(false)) {
            return Ok(());
        }
        if !self.slot_deletion_allowed.load(Ordering::SeqCst) {
            return Err(VaultError::Io(std::io::Error::other(
                "simulated keychain refused deletion",
            )));
        }
        self.slots
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .remove(slot_id);
        match self.try_has_slot_key(slot_id)? {
            false => Ok(()),
            true => Err(VaultError::InvalidKeyfile(
                "simulated keychain entry survived deletion".into(),
            )),
        }
    }

    fn store_relay_token(&self, token: &str) -> Result<(), VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        let canonical = validate_relay_token(token)?;
        let expected = Zeroizing::new(canonical.as_str().to_owned());
        *self.relay_token.lock().map_err(|_| {
            VaultError::Io(std::io::Error::other("simulated keychain lock failed"))
        })? = Some(canonical);
        verify_stored_relay_token(self, &expected)
    }

    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        self.relay_token
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .as_ref()
            .map(|token| Zeroizing::new(token.as_str().to_owned()))
            .ok_or_else(|| VaultError::InvalidKeyfile("relay token is not enrolled".into()))
    }

    fn delete_relay_token(&self) -> Result<(), VaultError> {
        *self.relay_token.lock().map_err(|_| {
            VaultError::Io(std::io::Error::other("simulated keychain lock failed"))
        })? = None;
        Ok(())
    }
}
