// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Concrete YubiKey OTP challenge-response (`ykman`) and FIDO2 `hmac-secret` hardware providers.
//!
//! Platform backends, trust boundaries, and security invariants:
//! - Hardware challenge-response is strictly additive to the human Master Password and permanent
//!   512-bit Device Key (`.key`) or enrolled biometric split-secret slot.
//! - Before invoking `ykman` (`ykman.exe` on Windows) for OTP Slot 1/2 HMAC-SHA1 challenges, Unix
//!   targets (macOS and Linux) verify an absolute executable file path free of world-write bits on
//!   both the binary and its parent directory; multi-key ambiguity fails closed unless a serial is
//!   pinned or explicitly selected.
//! - Behind the opt-in `fido2-hid` Cargo feature, native USB/HID CTAP2 `hmac-secret` credentials
//!   and assertions run in-process without spawning external helpers; FIDO2 PINs are read via
//!   echo-disabled TTY prompts or zeroizing IPC envelopes, never CLI arguments or environment
//!   variables, and cached PINs are cleared immediately on authentication failure.

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};

use coyote_vault_core::{
    VaultError,
    hardware::{HardwareKeyProvider, HardwareResponse, YubiKeyConfig, YubiKeyOtpSlot},
};
use rpassword as _;
use zeroize::Zeroizing;

use crate::subprocess::{
    HARDWARE_TOUCH_TIMEOUT, NON_INTERACTIVE_TIMEOUT, run_command_with_timeout,
};

/// Checks whether `path` resolves to an absolute, regular executable `ykman` binary owned by
/// `root` or the current `euid` with non-group/world-writable binary permissions (`0o022 == 0`)
/// and non-world-writable parent directories (`0o002 == 0`) on Unix (permitting package-manager
/// symlinks whose canonical target and parents satisfy ownership and permission checks), or an
/// absolute regular non-symlink file on non-Unix targets.
///
/// # Arguments
/// * `path` - Candidate filesystem path to the `ykman` (`ykman.exe`) executable.
///
/// # Returns
/// `true` when `path` satisfies all platform executable, ownership, and permission checks; `false`
/// otherwise.
fn is_trusted_ykman_binary(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let Some(euid) = crate::archive_worker::current_unix_euid() else {
            return false;
        };
        let Some(raw_parent) = path.parent() else {
            return false;
        };
        let Ok(raw_parent_meta) = std::fs::metadata(raw_parent) else {
            return false;
        };
        if !raw_parent_meta.is_dir()
            || !(raw_parent_meta.uid() == 0 || raw_parent_meta.uid() == euid)
            || raw_parent_meta.permissions().mode() & 0o002 != 0
        {
            return false;
        }
        let Ok(canonical) = std::fs::canonicalize(path) else {
            return false;
        };
        let Ok(target_meta) = std::fs::symlink_metadata(&canonical) else {
            return false;
        };
        if !target_meta.is_file()
            || target_meta.file_type().is_symlink()
            || !(target_meta.uid() == 0 || target_meta.uid() == euid)
            || target_meta.permissions().mode() & 0o111 == 0
            || target_meta.permissions().mode() & 0o022 != 0
        {
            return false;
        }
        canonical
            .parent()
            .and_then(|parent| std::fs::symlink_metadata(parent).ok())
            .is_some_and(|parent| {
                parent.is_dir()
                    && !parent.file_type().is_symlink()
                    && (parent.uid() == 0 || parent.uid() == euid)
                    && parent.permissions().mode() & 0o002 == 0
            })
    }
    #[cfg(not(unix))]
    {
        std::fs::symlink_metadata(path)
            .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
    }
}

/// Factory interface used by `coyoted` IPC handlers and tests to construct hardware challenge
/// providers and enroll FIDO2 `hmac-secret` credentials without TTY coupling.
pub trait HardwareProviderFactory: Send + Sync {
    /// Constructs a `HardwareKeyProvider` bound to an optional YubiKey serial override and optional
    /// pre-supplied FIDO2 PIN.
    ///
    /// # Arguments
    /// * `serial_override` - Optional YubiKey serial number restricting OTP device selection.
    /// * `pin` - Optional zeroizing FIDO2 PIN supplied over encrypted IPC.
    ///
    /// # Returns
    /// An `Arc<dyn HardwareKeyProvider>` ready to service OTP or FIDO2 challenge-response calls.
    fn create(
        &self,
        serial_override: Option<u32>,
        pin: Option<Zeroizing<String>>,
    ) -> Arc<dyn HardwareKeyProvider>;

    /// Enrolls a new FIDO2 `hmac-secret` credential for relying party `rp_id` and returns both the
    /// configured provider and the raw CTAP2 credential descriptor ID.
    ///
    /// # Arguments
    /// * `serial_override` - Optional YubiKey serial number override retained on the provider.
    /// * `pin` - Optional zeroizing FIDO2 PIN used to authorize CTAP2 `makeCredential`.
    /// * `rp_id` - Relying party identifier bound to the new FIDO2 credential.
    ///
    /// # Returns
    /// `Ok((Arc<dyn HardwareKeyProvider>, Vec<u8>))` containing the provider and credential ID
    /// bytes, or `VaultError::HardwareKey` / `VaultError::Rng` if FIDO2 enrollment fails.
    fn enroll_fido2(
        &self,
        serial_override: Option<u32>,
        pin: Option<Zeroizing<String>>,
        rp_id: &str,
    ) -> Result<(Arc<dyn HardwareKeyProvider>, Vec<u8>), VaultError>;
}

/// Production `HardwareProviderFactory` constructing headless `SystemHardwareProvider` instances
/// inside the `coyoted` background daemon.
pub struct SystemHardwareProviderFactory;

impl HardwareProviderFactory for SystemHardwareProviderFactory {
    /// Creates a headless `SystemHardwareProvider` configured with `serial_override` and `pin`.
    ///
    /// # Arguments
    /// * `serial_override` - Optional YubiKey serial number restricting OTP device selection.
    /// * `pin` - Optional zeroizing FIDO2 PIN supplied over encrypted IPC.
    ///
    /// # Returns
    /// An `Arc<dyn HardwareKeyProvider>` backed by `SystemHardwareProvider::headless`.
    fn create(
        &self,
        serial_override: Option<u32>,
        pin: Option<Zeroizing<String>>,
    ) -> Arc<dyn HardwareKeyProvider> {
        Arc::new(SystemHardwareProvider::headless(serial_override, pin))
    }

    /// Creates a headless `SystemHardwareProvider` and enrolls a new FIDO2 `hmac-secret`
    /// credential for `rp_id`.
    ///
    /// # Arguments
    /// * `serial_override` - Optional YubiKey serial number override retained on the provider.
    /// * `pin` - Optional zeroizing FIDO2 PIN authorizing CTAP2 credential creation.
    /// * `rp_id` - Relying party identifier bound to the enrolled credential.
    ///
    /// # Returns
    /// `Ok((Arc<dyn HardwareKeyProvider>, Vec<u8>))` with the provider and raw credential ID, or a
    /// `VaultError` if no FIDO2 device is available, `fido2-hid` is disabled, or enrollment fails.
    fn enroll_fido2(
        &self,
        serial_override: Option<u32>,
        pin: Option<Zeroizing<String>>,
        rp_id: &str,
    ) -> Result<(Arc<dyn HardwareKeyProvider>, Vec<u8>), VaultError> {
        let provider = Arc::new(SystemHardwareProvider::headless(serial_override, pin));
        let credential_id = provider.enroll_fido2_credential(rp_id)?;
        Ok((provider, credential_id))
    }
}

/// System hardware key provider driving `ykman` OTP HMAC-SHA1 challenges and optional USB/HID
/// CTAP2 FIDO2 `hmac-secret` operations.
pub struct SystemHardwareProvider {
    /// Optional YubiKey serial number pinned or selected by the caller.
    pub serial_override: Option<u32>,
    interactive_tty: bool,
    cached_otp_serials: Mutex<Option<Option<Vec<u32>>>>,
    #[cfg(feature = "fido2-hid")]
    caller_supplied_pin: bool,
    #[cfg(feature = "fido2-hid")]
    cached_fido2_pin: Mutex<Option<Zeroizing<String>>>,
}

impl SystemHardwareProvider {
    /// Creates an interactive TTY-enabled `SystemHardwareProvider` that can emit touch prompts to
    /// `stderr` and prompt for a FIDO2 PIN via `rpassword` when attached to a terminal.
    ///
    /// # Arguments
    /// * `serial_override` - Optional YubiKey serial number restricting OTP device selection.
    ///
    /// # Returns
    /// A new interactive `SystemHardwareProvider`.
    pub fn new(serial_override: Option<u32>) -> Self {
        Self {
            serial_override,
            interactive_tty: true,
            cached_otp_serials: Mutex::new(None),
            #[cfg(feature = "fido2-hid")]
            caller_supplied_pin: false,
            #[cfg(feature = "fido2-hid")]
            cached_fido2_pin: Mutex::new(None),
        }
    }

    /// Creates a non-interactive headless `SystemHardwareProvider` for background daemon sessions
    /// that never blocks on TTY prompts or writes interactive touch notices to `stderr`.
    ///
    /// # Arguments
    /// * `serial_override` - Optional YubiKey serial number restricting OTP device selection.
    /// * `pin` - Optional zeroizing FIDO2 PIN pre-supplied over encrypted IPC.
    ///
    /// # Returns
    /// A headless `SystemHardwareProvider` instance.
    pub fn headless(serial_override: Option<u32>, pin: Option<Zeroizing<String>>) -> Self {
        let provider = Self::with_fido2_pin(serial_override, pin);
        Self {
            interactive_tty: false,
            ..provider
        }
    }

    /// Creates an interactive `SystemHardwareProvider` pre-populated with an optional FIDO2 PIN
    /// (dropping `pin` immediately when built without the `fido2-hid` feature).
    ///
    /// # Arguments
    /// * `serial_override` - Optional YubiKey serial number restricting OTP device selection.
    /// * `pin` - Optional zeroizing FIDO2 PIN cached for CTAP2 operations.
    ///
    /// # Returns
    /// A `SystemHardwareProvider` holding the pre-supplied PIN when `fido2-hid` is enabled.
    pub fn with_fido2_pin(serial_override: Option<u32>, pin: Option<Zeroizing<String>>) -> Self {
        #[cfg(feature = "fido2-hid")]
        {
            let has_caller_pin = pin.is_some();
            let mut provider = Self::new(serial_override);
            provider.caller_supplied_pin = has_caller_pin;
            if let Ok(mut cached) = provider.cached_fido2_pin.lock() {
                *cached = pin;
            }
            provider
        }
        #[cfg(not(feature = "fido2-hid"))]
        {
            drop(pin);
            Self::new(serial_override)
        }
    }

    /// Searches well-known platform installation prefixes first and absolute `PATH` directories
    /// second for a trusted `ykman` (`ykman.exe` on Windows) executable passing
    /// `is_trusted_ykman_binary`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Some(PathBuf)` pointing to the first verified `ykman` binary, or `None` if unavailable.
    fn locate_trusted_ykman() -> Option<PathBuf> {
        #[cfg(unix)]
        let candidates = [
            "/opt/homebrew/bin/ykman",
            "/usr/local/bin/ykman",
            "/opt/local/bin/ykman",
            "/usr/bin/ykman",
            "/bin/ykman",
            "/snap/bin/ykman",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect::<Vec<_>>();
        #[cfg(windows)]
        let candidates = {
            let mut candidates = Vec::new();
            for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
                if let Some(base) = std::env::var_os(variable) {
                    for directory in ["YubiKey Manager", "YubiKey Manager CLI"] {
                        candidates.push(
                            PathBuf::from(&base)
                                .join("Yubico")
                                .join(directory)
                                .join("ykman.exe"),
                        );
                    }
                }
            }
            candidates
        };
        if let Some(path) = candidates
            .into_iter()
            .find(|path| is_trusted_ykman_binary(path))
        {
            return Some(path);
        }
        #[cfg(windows)]
        let binary_name = "ykman.exe";
        #[cfg(not(windows))]
        let binary_name = "ykman";
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join(binary_name))
            .find(|path| is_trusted_ykman_binary(path))
    }

    /// Enumerates and caches the serial numbers of currently connected YubiKeys reported by
    /// `ykman list --serials`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Some(Vec<u32>)` of connected YubiKey serial numbers when `ykman` succeeds, or `None` if
    /// `ykman` is absent or enumeration fails.
    fn connected_otp_serials(&self) -> Option<Vec<u32>> {
        let mut cached = self.cached_otp_serials.lock().ok()?;
        if let Some(serials) = cached.as_ref() {
            return serials.clone();
        }
        let ykman = Self::locate_trusted_ykman()?;
        let mut cmd = Command::new(ykman);
        cmd.args(["list", "--serials"]);
        let serials = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .ok()
            .and_then(|output| {
                if !output.status.success() {
                    return None;
                }
                let text = std::str::from_utf8(output.stdout.as_slice()).ok()?;
                Some(
                    text.lines()
                        .filter_map(|line| line.trim_ascii().parse().ok())
                        .collect(),
                )
            });
        *cached = Some(serials.clone());
        serials
    }

    /// Executes a 32-byte HMAC-SHA1 challenge-response against the specified YubiKey OTP slot via
    /// a trusted `ykman` subprocess, enforcing serial pinning and multi-key disambiguation.
    ///
    /// # Arguments
    /// * `slot` - Target YubiKey OTP slot (`Slot1` or `Slot2`).
    /// * `configured_serial` - Optional YubiKey serial number bound to the vault unlock slot.
    /// * `challenge` - 32-byte random challenge stored on the unlock slot.
    ///
    /// # Returns
    /// `Ok(HardwareResponse::OtpHmacSha1)` wrapping the zeroizing 20-byte HMAC-SHA1 digest, or
    /// `VaultError::AuthenticationFailed` / `VaultError::HardwareKey` on serial mismatch, missing
    /// or ambiguous YubiKeys, untrusted `ykman`, timeout, or malformed hex output.
    fn otp_challenge(
        &self,
        slot: YubiKeyOtpSlot,
        configured_serial: Option<u32>,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        if let (Some(expected), Some(override_serial)) = (configured_serial, self.serial_override)
            && expected != override_serial
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let effective_serial = configured_serial.or(self.serial_override);
        if let Some(serials) = self.connected_otp_serials() {
            if effective_serial.is_none() && serials.len() > 1 {
                return Err(VaultError::HardwareKey(
                    "multiple YubiKeys detected; unplug extra keys or select a serial".into(),
                ));
            }
            if serials.is_empty() {
                return Err(VaultError::HardwareKey(
                    "no YubiKey detected by ykman".into(),
                ));
            }
            if let Some(serial) = effective_serial
                && !serials.contains(&serial)
            {
                return Err(VaultError::HardwareKey(format!(
                    "YubiKey [serial {serial}] is not connected"
                )));
            }
        }
        let ykman = Self::locate_trusted_ykman().ok_or_else(|| {
            VaultError::HardwareKey(
                "ykman CLI not found in trusted system path (install yubikey-manager for OTP slot challenge-response)".into(),
            )
        })?;
        let mut command = Command::new(ykman);
        if let Some(serial) = effective_serial {
            command.arg("--device").arg(serial.to_string());
        }
        let encoded_challenge = Zeroizing::new(hex::encode(challenge));
        command
            .args(["otp", "calculate"])
            .arg(slot.number().to_string())
            .arg(encoded_challenge.as_str());
        if self.interactive_tty {
            eprintln!(
                "Touch your YubiKey{} (OTP slot {})...",
                effective_serial
                    .map(|serial| format!(" [serial {serial}]"))
                    .unwrap_or_default(),
                slot.number()
            );
        }
        let output =
            run_command_with_timeout(&mut command, None, HARDWARE_TOUCH_TIMEOUT).map_err(|_| {
                VaultError::HardwareKey("ykman OTP challenge failed or timed out".into())
            })?;
        if !output.status.success() {
            return Err(VaultError::HardwareKey(
                "ykman OTP challenge failed or timed out".into(),
            ));
        }
        let decoded = Zeroizing::new(
            hex::decode(output.stdout.as_slice().trim_ascii())
                .map_err(|_| VaultError::HardwareKey("invalid ykman response".into()))?,
        );
        if decoded.len() != 20 {
            return Err(VaultError::HardwareKey("invalid ykman response".into()));
        }
        let mut response = Zeroizing::new([0u8; 20]);
        response.copy_from_slice(&decoded);
        Ok(HardwareResponse::OtpHmacSha1(response))
    }

    /// Resolves the zeroizing FIDO2 PIN from the provider's in-memory cache, returns an empty PIN
    /// in headless mode when none was supplied, or prompts interactively via echo-disabled TTY
    /// input (`rpassword`).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the FIDO2 PIN (empty when no PIN is used), or
    /// `VaultError::HardwareKey` if the cache mutex is poisoned, `stdin` is not a TTY in
    /// interactive mode, or reading the prompt fails.
    #[cfg(feature = "fido2-hid")]
    fn fido2_pin(&self) -> Result<Zeroizing<String>, VaultError> {
        let mut cached = self
            .cached_fido2_pin
            .lock()
            .map_err(|_| VaultError::HardwareKey("FIDO2 PIN cache is unavailable".into()))?;
        if let Some(pin) = cached.as_ref() {
            return Ok(Zeroizing::new(pin.to_string()));
        }
        if !self.interactive_tty {
            return Ok(Zeroizing::new(String::new()));
        }
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return Err(VaultError::HardwareKey(
                "interactive TTY is required to prompt for FIDO2 PIN".into(),
            ));
        }
        let pin = Zeroizing::new(
            rpassword::prompt_password("YubiKey FIDO2 PIN (leave empty if none): ")
                .map_err(|_| VaultError::HardwareKey("failed to read FIDO2 PIN from TTY".into()))?,
        );
        *cached = Some(Zeroizing::new(pin.to_string()));
        Ok(pin)
    }

    /// Evaluates a CTAP2 `hmac-secret` assertion over USB/HID for `rp_id` and `credential_id`,
    /// invalidating any interactively cached FIDO2 PIN if the assertion fails.
    ///
    /// # Arguments
    /// * `rp_id` - Relying party identifier bound to the enrolled FIDO2 credential.
    /// * `credential_id` - Raw CTAP2 credential descriptor bytes.
    /// * `challenge` - 32-byte salt/challenge fed into the FIDO2 `hmac-secret` extension.
    ///
    /// # Returns
    /// `Ok(HardwareResponse::Fido2HmacSecret)` containing the zeroizing 32-byte secret, or
    /// `VaultError::HardwareKey` if the device is absent, assertion fails, or `hmac-secret` is
    /// omitted from the authenticator response.
    #[cfg(feature = "fido2-hid")]
    fn fido2_response(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        use ctap_hid_fido2::fidokey::AssertionExtension;

        let device = fido2_device()?;
        let pin = self.fido2_pin()?;
        let pin = if pin.is_empty() {
            None
        } else {
            Some(pin.as_str())
        };
        let extensions = vec![AssertionExtension::HmacSecret(Some(*challenge))];
        if self.interactive_tty {
            eprintln!("Touch your YubiKey to derive FIDO2 slot secret...");
        }
        let assertion = match device.get_assertion_with_extensions(
            rp_id,
            challenge,
            &[credential_id.to_vec()],
            pin,
            Some(&extensions),
        ) {
            Ok(assertion) => assertion,
            Err(_) => {
                if !self.caller_supplied_pin
                    && let Ok(mut cached) = self.cached_fido2_pin.lock()
                {
                    *cached = None;
                }
                return Err(VaultError::HardwareKey(
                    "FIDO2 hmac-secret challenge failed".into(),
                ));
            }
        };
        for extension in assertion.extensions {
            if let AssertionExtension::HmacSecret(Some(secret)) = extension {
                return Ok(HardwareResponse::Fido2HmacSecret(Zeroizing::new(secret)));
            }
        }
        Err(VaultError::HardwareKey(
            "FIDO2 response omitted hmac-secret".into(),
        ))
    }

    /// Returns a clear `VaultError::HardwareKey` diagnostic when FIDO2 `hmac-secret` unlock is
    /// requested on a build compiled without the `fido2-hid` feature.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Err(VaultError::HardwareKey)` explaining that `fido2-hid` is required for FIDO2 slots.
    #[cfg(not(feature = "fido2-hid"))]
    fn fido2_response(&self) -> Result<HardwareResponse, VaultError> {
        Err(VaultError::HardwareKey(
            "FIDO2 support requires a fido2-hid build; alternatively use an OTP slot".into(),
        ))
    }

    /// Creates a new CTAP2 credential with the `hmac-secret` extension enabled on a connected
    /// USB/HID FIDO2 security key and verifies that the authenticator confirmed `hmac-secret`.
    ///
    /// # Arguments
    /// * `rp_id` - Relying party identifier bound to the new FIDO2 credential.
    ///
    /// # Returns
    /// `Ok(Vec<u8>)` containing the raw CTAP2 credential descriptor ID, or
    /// `VaultError::HardwareKey` / `VaultError::Rng` if no FIDO2 device is reachable, CSPRNG
    /// fails, PIN verification fails, or `hmac-secret` is not enabled.
    #[cfg(feature = "fido2-hid")]
    pub fn enroll_fido2_credential(&self, rp_id: &str) -> Result<Vec<u8>, VaultError> {
        use ctap_hid_fido2::fidokey::CredentialExtension;

        let device = fido2_device()?;
        let pin = self.fido2_pin()?;
        let pin = if pin.is_empty() {
            None
        } else {
            Some(pin.as_str())
        };
        let mut challenge = Zeroizing::new([0u8; 32]);
        getrandom::fill(challenge.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        let extensions = vec![CredentialExtension::HmacSecret(Some(true))];
        if self.interactive_tty {
            eprintln!("Touch your YubiKey to create FIDO2 credential...");
        }
        let attestation = match device.make_credential_with_extensions(
            rp_id,
            challenge.as_slice(),
            pin,
            Some(&extensions),
        ) {
            Ok(attestation) => attestation,
            Err(_) => {
                if let Ok(mut cached) = self.cached_fido2_pin.lock() {
                    *cached = None;
                }
                return Err(VaultError::HardwareKey(
                    "FIDO2 credential enrollment failed".into(),
                ));
            }
        };
        if !attestation
            .extensions
            .iter()
            .any(|extension| matches!(extension, CredentialExtension::HmacSecret(Some(true))))
        {
            return Err(VaultError::HardwareKey(
                "FIDO2 credential did not enable hmac-secret".into(),
            ));
        }
        Ok(attestation.credential_descriptor.id)
    }

    /// Returns a `VaultError::HardwareKey` diagnostic when FIDO2 credential enrollment is invoked
    /// on a build compiled without the `fido2-hid` feature.
    ///
    /// # Arguments
    /// * `_rp_id` - Relying party identifier (unused without `fido2-hid`).
    ///
    /// # Returns
    /// `Err(VaultError::HardwareKey)` explaining that `fido2-hid` is required for FIDO2 enrollment.
    #[cfg(not(feature = "fido2-hid"))]
    pub fn enroll_fido2_credential(&self, _rp_id: &str) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::HardwareKey(
            "FIDO2 enrollment requires a fido2-hid build; alternatively use an OTP slot".into(),
        ))
    }
}

impl HardwareKeyProvider for SystemHardwareProvider {
    /// Validates `config` and dispatches the 32-byte hardware slot challenge to either `ykman` OTP
    /// HMAC-SHA1 or USB/HID CTAP2 FIDO2 `hmac-secret`.
    ///
    /// # Arguments
    /// * `config` - Slot-bound `YubiKeyConfig` specifying OTP slot/serial or FIDO2 `rp_id` and
    ///   credential ID.
    /// * `challenge` - 32-byte challenge bound to the vault unlock slot.
    ///
    /// # Returns
    /// `Ok(HardwareResponse)` containing the zeroizing OTP or FIDO2 secret bytes, or a `VaultError`
    /// if `config` is invalid or hardware interaction fails.
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        config.validate()?;
        match config {
            YubiKeyConfig::OtpHmacSha1 { slot, serial } => {
                self.otp_challenge(*slot, *serial, challenge)
            }
            YubiKeyConfig::Fido2HmacSecret {
                rp_id,
                credential_id,
            } => {
                #[cfg(feature = "fido2-hid")]
                {
                    self.fido2_response(rp_id, credential_id, challenge)
                }
                #[cfg(not(feature = "fido2-hid"))]
                {
                    let _ = (rp_id, credential_id);
                    self.fido2_response()
                }
            }
        }
    }
}

/// Opens a USB/HID connection to an attached CTAP2 FIDO2 security key.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(ctap_hid_fido2::FidoKeyHid)` handle to the connected authenticator, or
/// `VaultError::HardwareKey` if no FIDO2 device is detected or the HID interface is busy.
#[cfg(feature = "fido2-hid")]
fn fido2_device() -> Result<ctap_hid_fido2::FidoKeyHid, VaultError> {
    ctap_hid_fido2::FidoKeyHidFactory::create(&ctap_hid_fido2::LibCfg::init())
        .map_err(|_| VaultError::HardwareKey("FIDO2 YubiKey not found or busy".into()))
}

#[cfg(test)]
mod tests {
    use super::is_trusted_ykman_binary;

    #[test]
    fn trusted_ykman_rejects_relative_paths() {
        assert!(!is_trusted_ykman_binary(std::path::Path::new("ykman")));
    }

    #[cfg(unix)]
    #[test]
    fn trusted_ykman_checks_executable_file_and_parent_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::TempDir::new().unwrap();
        let path = directory.path().join("ykman");
        std::fs::write(&path, b"test executable").unwrap();
        for mode in [0o775, 0o700] {
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(mode))
                .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(is_trusted_ykman_binary(&path));
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!is_trusted_ykman_binary(&path));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!is_trusted_ykman_binary(&path));
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_trusted_ykman_binary(&path));
    }
}
