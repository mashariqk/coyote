// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use secrecy::SecretString;
use uuid::Uuid;
use vault_core::{
    VaultError,
    crypto::KdfParams,
    hardware::{HardwareKeyProvider, YubiKeyConfig},
    keyfile::{derive_keyfiles_factor, generate_keyfile_bytes},
    memory::LockedKey,
    storage::{NewSlotEnrollment, UnlockFactors, Vault},
};
use zeroize::Zeroizing;

const BIOMETRIC_DIRECTORY: &str = "biometrics";
const BIOMETRIC_SUFFIX: &str = "bio";

pub trait BiometricProvider: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn verify_presence(&self, reason: &str) -> Result<(), VaultError>;
    fn store_biometric_secret(&self, slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError>;
    fn load_biometric_secret(&self, slot_id: &Uuid, reason: &str) -> Result<LockedKey, VaultError>;
    fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError>;
}

pub struct SystemBiometricProvider {
    #[cfg(target_os = "windows")]
    state_dir: PathBuf,
}

impl SystemBiometricProvider {
    pub fn new(state_dir: PathBuf) -> Self {
        #[cfg(not(target_os = "windows"))]
        drop(state_dir);
        Self {
            #[cfg(target_os = "windows")]
            state_dir,
        }
    }
}

impl BiometricProvider for SystemBiometricProvider {
    fn backend_name(&self) -> &'static str {
        platform::backend_name()
    }

    fn is_available(&self) -> bool {
        platform::is_available()
    }

    fn verify_presence(&self, reason: &str) -> Result<(), VaultError> {
        platform::verify_presence(reason)
    }

    fn store_biometric_secret(&self, slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError> {
        #[cfg(target_os = "windows")]
        return platform::store_biometric_secret_at(&self.state_dir, slot_id, secret);
        #[cfg(not(target_os = "windows"))]
        platform::store_biometric_secret(slot_id, secret)
    }

    fn load_biometric_secret(&self, slot_id: &Uuid, reason: &str) -> Result<LockedKey, VaultError> {
        self.verify_presence(reason)?;
        #[cfg(target_os = "windows")]
        return platform::load_biometric_secret_at(&self.state_dir, slot_id);
        #[cfg(not(target_os = "windows"))]
        platform::load_biometric_secret(slot_id)
    }

    fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        #[cfg(target_os = "windows")]
        return platform::delete_biometric_secret(&self.state_dir, slot_id);
        #[cfg(not(target_os = "windows"))]
        platform::delete_biometric_secret(slot_id)
    }
}

pub struct SimulatedBiometricProvider {
    secrets: Mutex<BTreeMap<Uuid, LockedKey>>,
    available: AtomicBool,
    allowed: AtomicBool,
    presence_calls: AtomicUsize,
    successful_stores: AtomicUsize,
}

impl SimulatedBiometricProvider {
    pub fn new() -> Self {
        Self {
            secrets: Mutex::new(BTreeMap::new()),
            available: AtomicBool::new(true),
            allowed: AtomicBool::new(true),
            presence_calls: AtomicUsize::new(0),
            successful_stores: AtomicUsize::new(0),
        }
    }

    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    pub fn set_allowed(&self, allowed: bool) {
        self.allowed.store(allowed, Ordering::SeqCst);
    }

    pub fn presence_calls(&self) -> usize {
        self.presence_calls.load(Ordering::SeqCst)
    }

    pub fn successful_stores(&self) -> usize {
        self.successful_stores.load(Ordering::SeqCst)
    }

    pub fn stored_secret_count(&self) -> usize {
        self.secrets.lock().map_or(0, |secrets| secrets.len())
    }

    pub fn stores_only_device_secrets(&self, human_password: &str) -> bool {
        let human = human_password.as_bytes();
        self.secrets.lock().is_ok_and(|secrets| {
            secrets
                .values()
                .all(|secret| secret.expose().as_slice() != human)
        })
    }
}

impl Default for SimulatedBiometricProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl BiometricProvider for SimulatedBiometricProvider {
    fn backend_name(&self) -> &'static str {
        "simulated-biometric"
    }

    fn is_available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }

    fn verify_presence(&self, _reason: &str) -> Result<(), VaultError> {
        self.presence_calls.fetch_add(1, Ordering::SeqCst);
        if self.is_available() && self.allowed.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    fn store_biometric_secret(&self, slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError> {
        self.verify_presence("Store Coyote biometric device secret")?;
        let mut copied = Zeroizing::new(*secret);
        let key = LockedKey::from_mut_array(&mut copied)?;
        let mut secrets = self
            .secrets
            .lock()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        secrets.insert(*slot_id, key);
        self.successful_stores.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn load_biometric_secret(&self, slot_id: &Uuid, reason: &str) -> Result<LockedKey, VaultError> {
        self.verify_presence(reason)?;
        let secrets = self
            .secrets
            .lock()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let stored = secrets
            .get(slot_id)
            .ok_or(VaultError::AuthenticationFailed)?;
        let mut copied = Zeroizing::new(*stored.expose());
        LockedKey::from_mut_array(&mut copied)
    }

    fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        let mut secrets = self
            .secrets
            .lock()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        secrets
            .remove(slot_id)
            .map(|_| ())
            .ok_or(VaultError::AuthenticationFailed)
    }
}

pub fn biometric_directory(state_dir: &Path) -> PathBuf {
    state_dir.join(BIOMETRIC_DIRECTORY)
}

pub fn enroll_biometric_slot(
    vault: &mut Vault,
    current_factors: UnlockFactors<'_>,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    device_label: &str,
    yubikey: Option<(&YubiKeyConfig, &dyn HardwareKeyProvider)>,
    kdf_params: KdfParams,
) -> Result<Uuid, VaultError> {
    if device_label.is_empty()
        || device_label.chars().count() > 64
        || device_label.chars().any(char::is_control)
    {
        return Err(VaultError::Crypto("invalid biometric device label"));
    }
    biometric.verify_presence("Enroll Coyote biometric unlock")?;
    let directory = biometric_directory(state_dir);
    create_private_directory(&directory)?;
    let temporary_id = random_uuid()?;
    let temporary_path = directory.join(format!("{temporary_id}.{BIOMETRIC_SUFFIX}"));
    write_new_private_file(&temporary_path, generate_keyfile_bytes()?.as_bytes())?;
    let outcome = (|| {
        let keyfile_factor = derive_keyfiles_factor(&[&temporary_path])?;
        let bio_secret_os = LockedKey::generate()?;
        let master_password = SecretString::from(STANDARD_NO_PAD.encode(bio_secret_os.expose()));
        let current_copy = copy_factors(&current_factors);
        let slot_id = vault.add_slot(
            current_factors,
            NewSlotEnrollment {
                label: format!("biometric:{device_label}"),
                master_password: &master_password,
                keyfile_factor: Some(&keyfile_factor),
                yubikey,
                kdf_params,
            },
        )?;
        let final_path = biometric_file(state_dir, &slot_id);
        if final_path.symlink_metadata().is_ok() {
            rollback_slot(vault, current_copy, &slot_id);
            return Err(VaultError::AuthenticationFailed);
        }
        if let Err(error) = fs::rename(&temporary_path, &final_path) {
            rollback_slot(vault, current_copy, &slot_id);
            return Err(VaultError::Io(error));
        }
        if let Err(error) = biometric.store_biometric_secret(&slot_id, bio_secret_os.expose()) {
            rollback_slot(vault, current_copy, &slot_id);
            let _ = fs::remove_file(&final_path);
            return Err(error);
        }
        Ok(slot_id)
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    outcome
}

pub fn unlock_with_biometric_slot(
    vault_path: &Path,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    requested_slot: Option<Uuid>,
    hardware_provider: Option<&dyn HardwareKeyProvider>,
) -> Result<Vault, VaultError> {
    unlock_with_biometric_slot_for_session(
        vault_path,
        state_dir,
        biometric,
        requested_slot,
        hardware_provider,
    )
    .map(|(vault, password, keyfile)| {
        drop(password);
        drop(keyfile);
        vault
    })
}

pub(crate) fn unlock_with_biometric_slot_for_session(
    vault_path: &Path,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    requested_slot: Option<Uuid>,
    hardware_provider: Option<&dyn HardwareKeyProvider>,
) -> Result<(Vault, SecretString, LockedKey), VaultError> {
    let directory = biometric_directory(state_dir);
    let entries = fs::read_dir(directory).map_err(|_| VaultError::AuthenticationFailed)?;
    let mut candidates = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| VaultError::AuthenticationFailed)?;
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some(BIOMETRIC_SUFFIX) {
            continue;
        }
        let Some(slot_id) = path
            .file_stem()
            .and_then(|value| value.to_str())
            .and_then(|value| Uuid::parse_str(value).ok())
        else {
            continue;
        };
        if requested_slot.is_none_or(|requested| requested == slot_id) {
            candidates.push((slot_id, path));
        }
    }
    candidates.sort_by_key(|(slot_id, _)| *slot_id);
    for (slot_id, path) in candidates {
        let attempt = (|| {
            let keyfile_factor = derive_keyfiles_factor(&[&path])?;
            let secret = biometric.load_biometric_secret(&slot_id, "Unlock Coyote Vault")?;
            let password = SecretString::from(STANDARD_NO_PAD.encode(secret.expose()));
            Vault::open_with_factors(
                vault_path,
                UnlockFactors {
                    master_password: &password,
                    keyfile_factor: Some(&keyfile_factor),
                    hardware_provider,
                    target_slot_id: Some(slot_id),
                },
            )
            .map(|vault| (vault, password, keyfile_factor))
        })();
        if let Ok((vault, password, keyfile_factor)) = attempt {
            return Ok((vault, password, keyfile_factor));
        }
    }
    Err(VaultError::AuthenticationFailed)
}

pub fn revoke_biometric_slot(
    vault: &mut Vault,
    current_factors: UnlockFactors<'_>,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    slot_id: &Uuid,
) -> Result<(), VaultError> {
    vault.revoke_slot(current_factors, slot_id)?;
    biometric.delete_biometric_secret(slot_id)?;
    fs::remove_file(biometric_file(state_dir, slot_id))?;
    Ok(())
}

pub fn biometric_file(state_dir: &Path, slot_id: &Uuid) -> PathBuf {
    biometric_directory(state_dir).join(format!("{slot_id}.{BIOMETRIC_SUFFIX}"))
}

fn rollback_slot(vault: &mut Vault, factors: UnlockFactors<'_>, slot_id: &Uuid) {
    let _ = vault.revoke_slot(factors, slot_id);
}

fn copy_factors<'a>(factors: &UnlockFactors<'a>) -> UnlockFactors<'a> {
    UnlockFactors {
        master_password: factors.master_password,
        keyfile_factor: factors.keyfile_factor,
        hardware_provider: factors.hardware_provider,
        target_slot_id: factors.target_slot_id,
    }
}

fn random_uuid() -> Result<Uuid, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

fn create_private_directory(path: &Path) -> Result<(), VaultError> {
    if path.symlink_metadata().is_ok() && !path.is_dir() {
        return Err(VaultError::Crypto("biometric directory is not a directory"));
    }
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn decode_locked_key(encoded: &[u8]) -> Result<LockedKey, VaultError> {
    let text = Zeroizing::new(
        std::str::from_utf8(encoded)
            .map_err(|_| VaultError::AuthenticationFailed)?
            .trim_ascii()
            .to_owned(),
    );
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(text.as_bytes())
            .map_err(|_| VaultError::AuthenticationFailed)?,
    );
    let mut bytes = Zeroizing::new(
        <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| VaultError::AuthenticationFailed)?,
    );
    LockedKey::from_mut_array(&mut bytes)
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use uuid::Uuid;
    use vault_core::VaultError;
    use zeroize::Zeroizing;

    use super::{LockedKey, decode_locked_key};

    const SERVICE: &str = "coyote.vault.biometric.v1";

    pub fn backend_name() -> &'static str {
        "macos-touch-id"
    }

    pub fn is_available() -> bool {
        let script = r#"
ObjC.import('LocalAuthentication');
const context = $.LAContext.alloc.init;
const error = Ref();
console.log(context.canEvaluatePolicy_error(1, error) ? 'available' : 'unavailable');
"#;
        Command::new("/usr/bin/osascript")
            .args(["-l", "JavaScript", "-e", script])
            .output()
            .is_ok_and(|output| {
                output.status.success() && output.stdout.trim_ascii() == b"available"
            })
    }

    pub fn verify_presence(reason: &str) -> Result<(), VaultError> {
        let reason: String = reason
            .chars()
            .filter(|character| !char::is_control(*character))
            .take(120)
            .collect();
        let script = r#"
ObjC.import('LocalAuthentication');
const reason = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_BIO_REASON').js;
const context = $.LAContext.alloc.init;
let completed = false;
let accepted = false;
const deadline = Date.now() + 60000;
context.evaluatePolicy_localizedReason_reply(1, reason, function(success, _error) {
    accepted = success;
    completed = true;
});
while (!completed && Date.now() < deadline) {
    $.NSRunLoop.currentRunLoop.runMode_beforeDate(
        $.NSDefaultRunLoopMode,
        $.NSDate.dateWithTimeIntervalSinceNow(0.05)
    );
}
console.log(completed && accepted ? 'ok' : 'denied');
"#;
        let output = Command::new("/usr/bin/osascript")
            .args(["-l", "JavaScript", "-e", script])
            .env("COYOTE_BIO_REASON", reason)
            .output()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if output.status.success() && output.stdout.trim_ascii() == b"ok" {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    pub fn store_biometric_secret(slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError> {
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(secret));
        let command = Zeroizing::new(format!(
            "add-generic-password -U -s \"{SERVICE}\" -a \"{slot_id}\" -w \"{}\"\n",
            encoded.as_str()
        ));
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(VaultError::Io)?;
        let mut stdin = child.stdin.take().ok_or(VaultError::AuthenticationFailed)?;
        stdin.write_all(command.as_bytes())?;
        drop(stdin);
        let output = child.wait_with_output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    pub fn load_biometric_secret(slot_id: &Uuid) -> Result<LockedKey, VaultError> {
        let output = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", SERVICE, "-a"])
            .arg(slot_id.to_string())
            .arg("-w")
            .output()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !output.status.success() {
            return Err(VaultError::AuthenticationFailed);
        }
        decode_locked_key(&Zeroizing::new(output.stdout))
    }

    pub fn delete_biometric_secret(slot_id: &Uuid) -> Result<(), VaultError> {
        let status = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", SERVICE, "-a"])
            .arg(slot_id.to_string())
            .status()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if status.success() {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        path::{Path, PathBuf},
        process::{Command, Stdio},
    };

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use uuid::Uuid;
    use vault_core::VaultError;
    use zeroize::Zeroizing;

    use super::{LockedKey, decode_locked_key};

    pub fn backend_name() -> &'static str {
        "windows-hello"
    }

    fn powershell(script: &str, input: Option<&[u8]>) -> Result<Vec<u8>, VaultError> {
        let mut child = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if let Some(input) = input {
            let mut stdin = child.stdin.take().ok_or(VaultError::AuthenticationFailed)?;
            stdin.write_all(input)?;
        }
        let output = child.wait_with_output()?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    fn powershell_secret(
        script: &str,
        input: &[u8],
        environment_name: &str,
        environment_value: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env(environment_name, environment_value)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                let mut stdin = child.stdin.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
                stdin.write_all(input)?;
                drop(stdin);
                child.wait_with_output()
            })
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !output.status.success() {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(Zeroizing::new(output.stdout))
    }

    pub fn is_available() -> bool {
        let script = r#"
Add-Type -AssemblyName System.Runtime.WindowsRuntime;
$op = [Windows.Security.Credentials.KeyCredentialManager,Windows.Security.Credentials,ContentType=WindowsRuntime]::IsSupportedAsync();
$result = [System.WindowsRuntimeSystemExtensions]::AsTask($op).GetAwaiter().GetResult();
if ($result) { [Console]::Out.Write('available') } else { [Console]::Out.Write('unavailable') }
"#;
        powershell(script, None).is_ok_and(|output| output.trim_ascii() == b"available")
    }

    pub fn verify_presence(reason: &str) -> Result<(), VaultError> {
        let mut challenge = Zeroizing::new([0u8; 32]);
        getrandom::fill(challenge.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(challenge.as_slice()));
        let reason: String = reason
            .chars()
            .filter(|character| !char::is_control(*character))
            .take(120)
            .collect();
        let script = r#"
Add-Type -AssemblyName System.Runtime.WindowsRuntime;
Add-Type -AssemblyName System.Security;
$manager = [Windows.Security.Credentials.KeyCredentialManager,Windows.Security.Credentials,ContentType=WindowsRuntime];
$createOp = $manager::RequestCreateAsync('coyote.biometric.v1', 'OpenIfExists');
$credential = [System.WindowsRuntimeSystemExtensions]::AsTask($createOp).GetAwaiter().GetResult();
if ($credential.Status -ne 'Success') { exit 1; }
$challengeText = [Console]::In.ReadToEnd().Trim();
$buffer = [Windows.Security.Cryptography.CryptographicBuffer,Windows.Security.Cryptography,ContentType=WindowsRuntime]::DecodeFromBase64String($challengeText);
$signOp = $credential.Credential.RequestSignAsync($buffer);
$result = [System.WindowsRuntimeSystemExtensions]::AsTask($signOp).GetAwaiter().GetResult();
if ($result.Status -ne 'Success') { exit 1; }
$signature = [Windows.Security.Cryptography.CryptographicBuffer]::EncodeToBase64String($result.Result);
if ([string]::IsNullOrWhiteSpace($signature)) { exit 1; }
[Console]::Out.Write($signature);
"#;
        let output = powershell_secret(script, encoded.as_bytes(), "COYOTE_BIO_REASON", &reason)?;
        if output.is_empty() {
            Err(VaultError::AuthenticationFailed)
        } else {
            Ok(())
        }
    }

    fn blob_path(state_dir: &Path, slot_id: &Uuid) -> PathBuf {
        super::biometric_directory(state_dir).join(format!("{slot_id}.dpapi"))
    }

    pub fn store_biometric_secret_at(
        state_dir: &Path,
        slot_id: &Uuid,
        secret: &[u8; 32],
    ) -> Result<(), VaultError> {
        super::create_private_directory(&super::biometric_directory(state_dir))?;
        let entropy = format!("coyote:v1:cnsa2:winhello-dpapi:{slot_id}");
        let script = r#"
Add-Type -AssemblyName System.Security;
$inputText = [Console]::In.ReadToEnd().Trim();
$secretBytes = [Convert]::FromBase64String($inputText);
$entropyBytes = [Text.Encoding]::UTF8.GetBytes($env:COYOTE_DPAPI_ENTROPY);
$protectedBytes = [System.Security.Cryptography.ProtectedData]::Protect($secretBytes, $entropyBytes, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);
[Array]::Clear($secretBytes, 0, $secretBytes.Length);
[Console]::Out.Write([Convert]::ToBase64String($protectedBytes));
"#;
        let input = Zeroizing::new(STANDARD_NO_PAD.encode(secret));
        let output = powershell_secret(script, input.as_bytes(), "COYOTE_DPAPI_ENTROPY", &entropy)?;
        if output.is_empty() {
            return Err(VaultError::AuthenticationFailed);
        }
        super::write_new_private_file(&blob_path(state_dir, slot_id), &output)
    }

    pub fn load_biometric_secret_at(
        state_dir: &Path,
        slot_id: &Uuid,
    ) -> Result<LockedKey, VaultError> {
        let encrypted = Zeroizing::new(fs::read(blob_path(state_dir, slot_id))?);
        let entropy = format!("coyote:v1:cnsa2:winhello-dpapi:{slot_id}");
        let script = r#"
Add-Type -AssemblyName System.Security;
$protectedBytes = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());
$entropyBytes = [Text.Encoding]::UTF8.GetBytes($env:COYOTE_DPAPI_ENTROPY);
$secretBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($protectedBytes, $entropyBytes, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);
[Console]::Out.Write([Convert]::ToBase64String($secretBytes));
[Array]::Clear($secretBytes, 0, $secretBytes.Length);
"#;
        let output = powershell_secret(script, &encrypted, "COYOTE_DPAPI_ENTROPY", &entropy)?;
        decode_locked_key(&output)
    }

    pub fn delete_biometric_secret(state_dir: &Path, slot_id: &Uuid) -> Result<(), VaultError> {
        let path = blob_path(state_dir, slot_id);
        let length = fs::metadata(&path)?.len();
        if length > 16 * 1024 {
            return Err(VaultError::AuthenticationFailed);
        }
        let length = usize::try_from(length).map_err(|_| VaultError::AuthenticationFailed)?;
        let zeros = Zeroizing::new(vec![0u8; length]);
        let mut file = OpenOptions::new().write(true).open(&path)?;
        file.write_all(&zeros)?;
        file.sync_all()?;
        fs::remove_file(path)?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::{fs, io::Write, process::Command};

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use uuid::Uuid;
    use vault_core::VaultError;
    use zeroize::Zeroizing;

    use super::{LockedKey, decode_locked_key};

    const SERVICE: &str = "coyote.vault.biometric.v1";

    pub fn backend_name() -> &'static str {
        "linux-secret-service"
    }

    pub fn is_available() -> bool {
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|value| !value.is_empty())
            && Command::new("secret-tool")
                .arg("--version")
                .output()
                .is_ok_and(|output| output.status.success())
    }

    pub fn verify_presence(_reason: &str) -> Result<(), VaultError> {
        match Command::new("fprintd-verify").output() {
            Ok(output) if output.status.success() => return Ok(()),
            Ok(output) => {
                let diagnostic = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
                if !diagnostic.contains("enrol") && !diagnostic.contains("no device") {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(VaultError::AuthenticationFailed);
            }
            Err(_) => {}
        }
        let stat = fs::read_to_string("/proc/self/stat")?;
        let closing = stat.rfind(')').ok_or(VaultError::AuthenticationFailed)?;
        let remainder = stat
            .get(closing + 1..)
            .ok_or(VaultError::AuthenticationFailed)?;
        let start_time = remainder
            .split_whitespace()
            .nth(19)
            .ok_or(VaultError::AuthenticationFailed)?;
        use std::os::unix::fs::MetadataExt;
        let uid = fs::metadata("/proc/self")?.uid();
        let process = format!("{},{},{}", std::process::id(), start_time, uid);
        match Command::new("pkcheck")
            .args(["--action-id", "org.freedesktop.policykit.exec", "--process"])
            .arg(process)
            .arg("--allow-user-interaction")
            .output()
        {
            Ok(output) if output.status.success() => Ok(()),
            Ok(output) if output.status.code() == Some(2) && is_available() => Ok(()),
            Ok(_) => Err(VaultError::AuthenticationFailed),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && is_available() => Ok(()),
            Err(_) => Err(VaultError::AuthenticationFailed),
        }
    }

    pub fn store_biometric_secret(slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError> {
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(secret));
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label=Coyote Biometric Slot",
                "service",
                SERVICE,
                "slot_id",
            ])
            .arg(slot_id.to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let mut stdin = child.stdin.take().ok_or(VaultError::AuthenticationFailed)?;
        stdin.write_all(encoded.as_bytes())?;
        drop(stdin);
        if child.wait_with_output()?.status.success() {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    pub fn load_biometric_secret(slot_id: &Uuid) -> Result<LockedKey, VaultError> {
        let output = Command::new("secret-tool")
            .args(["lookup", "service", SERVICE, "slot_id"])
            .arg(slot_id.to_string())
            .output()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !output.status.success() {
            return Err(VaultError::AuthenticationFailed);
        }
        decode_locked_key(&Zeroizing::new(output.stdout))
    }

    pub fn delete_biometric_secret(slot_id: &Uuid) -> Result<(), VaultError> {
        let status = Command::new("secret-tool")
            .args(["clear", "service", SERVICE, "slot_id"])
            .arg(slot_id.to_string())
            .status()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if status.success() {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod platform {
    use uuid::Uuid;
    use vault_core::VaultError;

    use super::LockedKey;

    pub fn backend_name() -> &'static str {
        "unavailable"
    }
    pub fn is_available() -> bool {
        false
    }
    pub fn verify_presence(_reason: &str) -> Result<(), VaultError> {
        Err(VaultError::AuthenticationFailed)
    }
    pub fn store_biometric_secret(_slot_id: &Uuid, _secret: &[u8; 32]) -> Result<(), VaultError> {
        Err(VaultError::AuthenticationFailed)
    }
    pub fn load_biometric_secret(_slot_id: &Uuid) -> Result<LockedKey, VaultError> {
        Err(VaultError::AuthenticationFailed)
    }
    pub fn delete_biometric_secret(_slot_id: &Uuid) -> Result<(), VaultError> {
        Err(VaultError::AuthenticationFailed)
    }
}
