// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Tauri bridge commands for unlock slots, biometrics, Distress PIN, Trusted Contact recovery,
//! browser extension pairing, QR decoding, SSH keygen, Lookout, breach audits, and exports.
//!
//! Enforces explicit `StepUpAuth` and session-capability revocation across sensitive flows.

use super::*;

/// Lists all enrolled human, hardware-key, and biometric unlock slots from the active vault's
/// encrypted slots manifest.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Slots`), or `Err(String)` if the vault is locked.
#[tauri::command]
pub(super) async fn list_slots(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::ListSlots) })
}

/// Enrolls an OS biometric split-secret unlock slot (Touch ID, Windows Hello, or Linux Polkit)
/// after non-biometric human step-up re-authentication, optionally pairing an additive YubiKey
/// factor and enabling session soft-lock posture on success.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and soft-lock sync.
/// * `device_label` - Human-readable label (`1..=64` chars) for the biometric slot.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether existing human authentication uses an enrolled YubiKey.
/// * `yubikey_serial` - Optional USB serial of the currently enrolled YubiKey.
/// * `fido2_pin` - Optional FIDO2 PIN for the currently enrolled YubiKey.
/// * `yubikey_slot` - Optional OTP challenge-response slot (`1` or `2`) to pair with biometrics.
/// * `yubikey_fido2` - Whether to pair a FIDO2 `hmac-secret` hardware factor with biometrics.
/// * `new_yubikey_serial` - Optional USB serial of the YubiKey being paired.
/// * `new_fido2_pin` - Optional FIDO2 PIN for the YubiKey being paired.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::BiometricEnrolled`), or `Err(String)` if human step-up
///   or OS biometric enrollment fails.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn enroll_biometric(
    state: State<'_, DesktopState>,
    device_label: String,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let response = match send(
            &state,
            DaemonRequest::EnrollBiometricSlot {
                device_label: required_text(device_label, "device label", 64)?,
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                yubikey_slot,
                yubikey_fido2,
                new_yubikey_serial,
                new_fido2_pin: new_fido2_pin.map(|pin| secret(pin, true)).transpose()?,
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                scrub_if_session_ended(&state);
                return Err(error);
            }
        };
        if matches!(response, DaemonResponse::BiometricEnrolled { .. }) {
            state.apply_soft_lock_policy(true)?;
        }
        Ok(response)
    })
}

/// Enrolls an additional human/hardware unlock slot (such as an additive YubiKey OTP
/// challenge-response or FIDO2 `hmac-secret` key) layered on top of `Master Password + 512-bit
/// Device Key`.
///
/// Rejects any `new_keyfile_path` overlapping a Vault Data Folder (`data_dir`) and requires
/// non-biometric human step-up verification.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing `data_dir` isolation and active step-up auth.
/// * `label` - Human-readable label (`1..=64` chars) for the new unlock slot.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` paths authenticating the current slot.
/// * `use_yubikey` - Whether current slot authentication uses a YubiKey.
/// * `yubikey_serial` - Optional USB serial of the current YubiKey.
/// * `fido2_pin` - Optional FIDO2 PIN of the current YubiKey.
/// * `new_keyfile_path` - Optional path for a newly generated or existing external `.key` file.
/// * `generate_keyfile` - Whether `coyoted` should generate a fresh 64-byte `.key` at `new_keyfile_path`.
/// * `reuse_current_keyfiles` - Whether the new slot reuses the current 512-bit Device Key factor.
/// * `yubikey_slot` - Optional YubiKey HMAC-SHA1 challenge-response slot (`1` or `2`).
/// * `yubikey_fido2` - Whether the new slot requires FIDO2 `hmac-secret` hardware verification.
/// * `new_yubikey_serial` - Optional USB serial of the YubiKey being enrolled.
/// * `new_fido2_pin` - Optional FIDO2 PIN for the YubiKey being enrolled.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::SlotAdded`), or `Err(String)` on `data_dir` path
///   overlap, step-up failure, or hardware-key communication error.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn add_unlock_slot(
    state: State<'_, DesktopState>,
    label: String,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    new_keyfile_path: Option<PathBuf>,
    generate_keyfile: bool,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let new_keyfile_path = new_keyfile_path.map(path).transpose()?;
        if let Some(ref candidate) = new_keyfile_path {
            reject_path_inside_data_dirs(&state, candidate, None, "Device Key (.key)")?;
        }
        let result = send(
            &state,
            DaemonRequest::AddUnlockSlot {
                label: required_text(label, "slot label", 64)?,
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                new_keyfile_path: new_keyfile_path.clone(),
                generate_keyfile,
                reuse_current_keyfiles,
                yubikey_slot,
                yubikey_fido2,
                new_yubikey_serial,
                new_fido2_pin: new_fido2_pin.map(|pin| secret(pin, true)).transpose()?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        } else if let Some(ref kp) = new_keyfile_path {
            state.approve_reveal_path(kp);
        }
        result
    })
}

/// Rotates the Master Password across local human unlock slots and re-wraps the Vault Data
/// Folder's Setup Capsule (`sealed_capsule_box`) while preserving the user's printed 37-byte
/// `CYQ1` Recovery Kit unchanged.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `current_password` - Existing Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
/// * `new_password` - Non-empty replacement Master Password.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming password rotation and Setup Capsule re-wrap, or `Err(String)`
///   if step-up fails or `new_password` violates policy/Distress collision rules.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn rotate_master_password(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    new_password: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::RotateMasterPassword {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                new_password: secret(new_password, false)?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Enrolls or replaces the keychain-peppered Argon2id Emergency Distress PIN verifier after
/// non-biometric human/YubiKey step-up re-authentication.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
/// * `distress_pin` - New Emergency Distress PIN/passphrase distinct from the Master Password.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming Distress PIN enrollment, or `Err(String)` if step-up fails,
///   keychain pepper storage is unavailable, or `distress_pin` collides with the Master Password.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn set_distress_pin(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    distress_pin: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::SetDistressPin {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                distress_pin: secret(distress_pin, true)?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Non-destructively tests whether `candidate_pin` matches the enrolled Emergency Distress PIN on
/// an already unlocked session without triggering local credential destruction or locking the vault.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `candidate_pin` - Candidate PIN/passphrase entered in the Preferences verification modal.
///
/// # Returns
/// * `Ok(DaemonResponse)` reporting whether `candidate_pin` matched, or `Err(String)` if the
///   session is not unlocked or no Distress PIN is configured.
#[tauri::command]
pub(super) async fn verify_distress_pin(
    state: State<'_, DesktopState>,
    candidate_pin: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::VerifyDistressPin {
                candidate_pin: secret(candidate_pin, true)?,
            },
        )
    })
}

/// Removes any enrolled Emergency Distress PIN verifier and keychain pepper after non-biometric
/// human/YubiKey step-up re-authentication.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming Distress PIN removal, or `Err(String)` on step-up failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn clear_distress_pin(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::ClearDistressPin {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Revokes a human/hardware unlock slot or OS biometric slot `slot_id` after non-biometric human
/// step-up re-authentication, disabling soft-lock posture when a biometric slot is removed.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and soft-lock sync.
/// * `slot_id` - Target unlock slot [`Uuid`] to revoke.
/// * `allow_active` - Whether revoking the slot that unlocked the current session is permitted
///   (provided at least one human unlock slot remains).
/// * `biometric` - `true` to dispatch `RevokeBiometricSlot`; `false` for `RevokeSlot`.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming slot revocation, or `Err(String)` if step-up fails or
///   revocation would strand the vault without a human unlock slot.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn revoke_slot(
    state: State<'_, DesktopState>,
    slot_id: Uuid,
    allow_active: bool,
    biometric: bool,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let current = active_credentials(
            &state,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let request = if biometric {
            DaemonRequest::RevokeBiometricSlot {
                slot_id,
                allow_active,
                current,
            }
        } else {
            DaemonRequest::RevokeSlot {
                slot_id,
                allow_active,
                current,
            }
        };
        let response = match send(&state, request) {
            Ok(response) => response,
            Err(error) => {
                scrub_if_session_ended(&state);
                return Err(error);
            }
        };
        if biometric {
            let still_enrolled = match send(
                &state,
                DaemonRequest::InspectProfile {
                    profile_id: state.active_profile_id()?,
                },
            ) {
                Ok(DaemonResponse::VaultInspection { ref inspection }) => {
                    inspection.biometric_enrolled
                }
                _ => false,
            };
            state.apply_soft_lock_policy(still_enrolled)?;
        }
        Ok(response)
    })
}

/// Validates the format, version byte, and CRC32 checksum of a compact or grouped 37-byte `CYQ1`
/// Recovery Kit string via `coyoted` without attempting vault decryption.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `qr_code` - Candidate `CYQ1` Recovery Kit string entered, scanned, or decoded from an image.
///
/// # Returns
/// * `Ok(DaemonResponse)` reporting `CYQ1` structural validity and fingerprint metadata, or
///   `Err(String)` if empty, oversized, or malformed.
#[tauri::command]
pub(super) async fn inspect_recovery_qr(
    state: State<'_, DesktopState>,
    qr_code: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::InspectRecoveryQr {
                qr_code: secret(qr_code, false)?,
            },
        )
    })
}

/// Re-exports the active vault's immutable 37-byte `CYQ1` Recovery Kit (compact QR payload,
/// grouped backup string, and QR matrix modules) after non-biometric human step-up verification.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::RecoveryQr`), or `Err(String)` if step-up fails.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn generate_recovery_qr(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::GenerateRecoveryQr {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Validates an untrusted emergency token string (`CYGI1-`, `CYER1-`, `CYEL1-`, `CYEC1-`, or
/// `CYRS1-`), rejecting non-ASCII, non-whitespace control/BiDi characters, oversized payloads
/// (`> 24 KiB`), and non-Base64 bodies while stripping RFC 5322 / terminal ASCII whitespace wraps.
///
/// # Arguments
/// * `raw` - Raw pasted or file-loaded armored token text.
/// * `expected_prefixes` - Allowed `CY*1-` prefixes for this endpoint.
/// * `label` - Human-readable token label for error messages.
///
/// # Returns
/// * `Ok(SensitiveString)` containing the compacted canonical armored token, or `Err(String)` if
///   empty, oversized, containing control/BiDi characters, or malformed.
pub(super) fn validate_emergency_token_text(
    raw: &str,
    expected_prefixes: &[&str],
    label: &str,
) -> Result<SensitiveString, String> {
    let trimmed = raw.trim_ascii();
    if trimmed.is_empty() || trimmed.len() > 24 * 1024 {
        return Err(format!(
            "{label} is empty or exceeds the 24 KiB token limit"
        ));
    }
    if !trimmed.is_ascii()
        || trimmed
            .chars()
            .any(|ch| (ch.is_control() && !ch.is_ascii_whitespace()) || is_bidi_control(ch))
    {
        return Err(format!("{label} contains invalid control characters"));
    }
    let mut compact = Zeroizing::new(String::with_capacity(trimmed.len()));
    for ch in trimmed.chars() {
        if !ch.is_ascii_whitespace() {
            compact.push(ch);
        }
    }
    let matched_prefix = expected_prefixes
        .iter()
        .copied()
        .find(|prefix| compact.starts_with(prefix))
        .ok_or_else(|| {
            format!("{label} does not contain a valid Coyote emergency recovery token")
        })?;
    let body = compact.get(matched_prefix.len()..).unwrap_or("");
    if body.is_empty()
        || body.len() > 21_848
        || body.len() % 4 == 1
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(format!(
            "{label} does not contain valid armored Base64 data"
        ));
    }
    Ok(SensitiveString::new(compact.as_str()))
}

/// Queries the active unlocked vault's Trusted Contact Emergency Recovery policy posture
/// (`active`, `threshold`, `total_guardians`, `cooldown_hours`, `verification_question`, and
/// enrolled contact roster).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyRecoveryStatus`), or `Err(String)` if locked.
#[tauri::command]
pub(super) async fn get_emergency_recovery_status(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::GetEmergencyRecoveryStatus)
    })
}

/// Exports the active vault's post-quantum sharing/recovery public key as a `.coyote-contact` JSON
/// card outside protected state and Vault Data Folders (`data_dir`), authorizing Finder / Explorer
/// reveal on success.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing session and external write-path isolation.
/// * `out_path` - Requested destination `.coyote-contact` file path.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::PathWritten`), or `Err(String)` on locked session,
///   path overlap, existing file collision, or I/O failure.
#[tauri::command]
pub(super) async fn export_contact_card(
    state: State<'_, DesktopState>,
    out_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        require_unlocked_session(&state)?;
        let resolved_dest = validate_external_write_path(
            &state,
            ensure_expected_extension(path(out_path)?, Some("coyote-contact.coyote-contact")),
            false,
        )?;
        let response = send(
            &state,
            DaemonRequest::ExportContactCardToPath {
                out_path: resolved_dest.clone(),
            },
        )?;
        state.approve_reveal_path(&resolved_dest);
        Ok(response)
    })
}

/// Loads and validates a trusted contact's `.coyote-contact` (or `.json`) public-key card outside
/// protected state and `data_dir` via `coyoted`, returning its 32-hex fingerprint and hybrid key
/// bundle.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external read-path isolation.
/// * `input_path` - Filesystem path to the contact's `.coyote-contact` file.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::ContactCardLoaded`), or `Err(String)` on symlink,
///   protected path overlap, malformed key bundle, or locked vault.
#[tauri::command]
pub(super) async fn load_contact_card(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        require_unlocked_session(&state)?;
        let resolved = validate_external_read_path(&state, input_path, "contact card")?;
        send(
            &state,
            DaemonRequest::LoadContactCardFromPath {
                input_path: resolved,
            },
        )
    })
}

/// Configures or updates Trusted Contact Emergency Recovery (`2-of-3` default or `1-of-1` partner
/// mode, `0 | 24 | 48 | 72`-hour waiting timer, and optional live-call verification question)
/// after non-biometric human step-up verification, publishing `<0x07>.bin` to `data_dir` and
/// returning hybrid-KEM-sealed `CYGI1-...` Guardian Invite tokens.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `owner_display_name` - Optional human-readable vault/owner label (`<= 64` chars).
/// * `threshold` - Required share threshold (`1..=guardians.len()`).
/// * `cooldown_hours` - Mandatory waiting-timer duration in hours (`0`, `24`, `48`, or `72`).
/// * `verification_question` - Optional personal verification prompt (`<= 160` chars) for live calls.
/// * `guardians` - Enrolled trusted contacts (`1..=8` entries with labels and `RecipientKeyBundle`s).
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyRecoveryConfigured`), or `Err(String)` on
///   validation, self-enrollment/duplicate contact, or step-up failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn configure_emergency_recovery(
    state: State<'_, DesktopState>,
    owner_display_name: Option<String>,
    threshold: u8,
    cooldown_hours: u16,
    verification_question: Option<String>,
    guardians: Vec<GuardianEnrollmentInput>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let owner_display_name = match owner_display_name {
            Some(value) if !value.trim().is_empty() => Some(single_line_text(
                value.trim().to_owned(),
                "owner display name",
                64,
                false,
            )?),
            _ => None,
        };
        let verification_question = match verification_question {
            Some(value) if !value.trim().is_empty() => Some(single_line_text(
                value.trim().to_owned(),
                "verification question",
                160,
                false,
            )?),
            _ => None,
        };
        if guardians.is_empty() || guardians.len() > 8 {
            return Err("enroll between 1 and 8 trusted contacts".into());
        }
        let mut sanitized_guardians = Vec::with_capacity(guardians.len());
        for mut entry in guardians {
            entry.label = required_text(entry.label.trim().to_owned(), "contact name", 64)?;
            text_boundary(
                &entry.public_key.suite,
                "contact key suite",
                128,
                false,
                false,
            )?;
            text_boundary(
                &entry.public_key.x25519_public_key,
                "contact X25519 public key",
                256,
                false,
                false,
            )?;
            text_boundary(
                &entry.public_key.mlkem1024_public_key,
                "contact ML-KEM-1024 public key",
                4_096,
                false,
                false,
            )?;
            sanitized_guardians.push(entry);
        }
        let result = send(
            &state,
            DaemonRequest::ConfigureEmergencyRecovery {
                owner_display_name,
                threshold,
                cooldown_hours,
                verification_question,
                guardians: sanitized_guardians,
                invite_out_dir: None,
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Saves a sealed `CYGI1-...` Guardian Invite token to a new external `.coyote-guardian` file
/// outside protected state and every Vault Data Folder (`data_dir`), authorizing reveal on success.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing unlocked session and external write-path isolation.
/// * `invite_token` - Hybrid-KEM-sealed `CYGI1-...` Guardian Invite token.
/// * `out_path` - Requested destination `.coyote-guardian` path.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::PathWritten`), or `Err(String)` on invalid token,
///   path overlap, existing file collision, or locked session.
#[tauri::command]
pub(super) async fn save_guardian_invite(
    state: State<'_, DesktopState>,
    invite_token: SensitiveString,
    out_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        require_unlocked_session(&state)?;
        let invite_token =
            validate_emergency_token_text(invite_token.as_str(), &["CYGI1-"], "guardian invite")?;
        let resolved_dest = validate_external_write_path(
            &state,
            ensure_expected_extension(path(out_path)?, Some("guardian-pass.coyote-guardian")),
            false,
        )?;
        let response = send(
            &state,
            DaemonRequest::SaveGuardianInviteToPath {
                invite_token,
                out_path: resolved_dest.clone(),
            },
        )?;
        state.approve_reveal_path(&resolved_dest);
        Ok(response)
    })
}

/// Disables Trusted Contact Emergency Recovery on the active vault after non-biometric human
/// step-up verification, retiring the `0x07` Emergency Capsule into disposable blind-pool chaff.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyRecoveryStatus`), or `Err(String)` on step-up
///   or sync failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn disable_emergency_recovery(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::DisableEmergencyRecovery {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Accepts a pasted `CYGI1-...` Guardian Invite token into the active unlocked vault as an
/// encrypted `RecordKind::GuardianPass` entry.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `invite_token` - Pasted `CYGI1-...` Guardian Invite token sealed to this vault's public key.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::GuardianPassAccepted`), or `Err(String)` if locked,
///   tampered, or addressed to a different vault's public key.
#[tauri::command]
pub(super) async fn accept_guardian_invite(
    state: State<'_, DesktopState>,
    invite_token: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let invite_token =
            validate_emergency_token_text(invite_token.as_str(), &["CYGI1-"], "guardian invite")?;
        send(&state, DaemonRequest::AcceptGuardianInvite { invite_token })
    })
}

/// Imports and unseals a `.coyote-guardian` Guardian Invite file outside protected state and
/// `data_dir` into the active unlocked vault.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external read-path isolation.
/// * `input_path` - Filesystem path to the `.coyote-guardian` file.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::GuardianPassAccepted`), or `Err(String)` if locked,
///   path-rejected, tampered, or addressed to another recipient.
#[tauri::command]
pub(super) async fn accept_guardian_invite_from_path(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        require_unlocked_session(&state)?;
        let resolved = validate_external_read_path(&state, input_path, "guardian pass")?;
        send(
            &state,
            DaemonRequest::AcceptGuardianInviteFromPath {
                input_path: resolved,
            },
        )
    })
}

/// Lists all Trusted Contact Guardian Passes (`RecordKind::GuardianPass`) stored in the active
/// unlocked vault along with any active waiting-timer claim countdowns.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::GuardianPasses`), or `Err(String)` if locked.
#[tauri::command]
pub(super) async fn list_guardian_passes(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::ListGuardianPasses) })
}

/// Deletes a Trusted Contact Guardian Pass (`pass_id`) from the active unlocked vault.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `pass_id` - Target `RecordKind::GuardianPass` [`Uuid`] to remove.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Ack`), or `Err(String)` if missing or locked.
#[tauri::command]
pub(super) async fn delete_guardian_pass(
    state: State<'_, DesktopState>,
    pass_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::DeleteGuardianPass { pass_id })
    })
}

/// Parses and inspects a Step-1 `CYER1-...` recovery request token on a contact's unlocked vault,
/// computing the deterministic 4-word EFF Safety Phrase and matching Guardian Pass metadata without
/// starting or mutating any timer.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `pass_id` - Optional explicit Guardian Pass [`Uuid`] selected in the UI.
/// * `request_token` - Pasted or loaded `CYER1-...` recovery request token.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyRecoveryRequestInspected`), or `Err(String)`
///   if malformed or locked.
#[tauri::command]
pub(super) async fn inspect_emergency_recovery_request(
    state: State<'_, DesktopState>,
    pass_id: Option<Uuid>,
    request_token: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let request_token =
            validate_emergency_token_text(request_token.as_str(), &["CYER1-"], "recovery request")?;
        send(
            &state,
            DaemonRequest::InspectEmergencyRecoveryRequest {
                pass_id,
                request_token,
            },
        )
    })
}

/// Starts (or idempotently refreshes) the mandatory waiting timer for `request_token` (`CYER1-...`)
/// on Guardian Pass `pass_id` after non-biometric human step-up verification.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `pass_id` - Target Guardian Pass [`Uuid`].
/// * `request_token` - Verified `CYER1-...` recovery request token.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::GuardianPassUpdated`), or `Err(String)` on step-up
///   failure or invalid request key.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_guardian_recovery_claim(
    state: State<'_, DesktopState>,
    pass_id: Uuid,
    request_token: SensitiveString,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let request_token =
            validate_emergency_token_text(request_token.as_str(), &["CYER1-"], "recovery request")?;
        let result = send(
            &state,
            DaemonRequest::StartGuardianRecoveryClaim {
                pass_id,
                request_token,
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Seals and exports a Step-1 `CYEL1-...` Locator Reply token to the active claim's ephemeral
/// recovery public key once the waiting timer has elapsed and human step-up succeeds.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `pass_id` - Target Guardian Pass [`Uuid`].
/// * `request_token` - Matching `CYER1-...` recovery request token.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyTokenIssued` carrying `CYEL1-...`), or
///   `Err(String)` if the waiting period has not elapsed, clock rollback was detected, or step-up
///   fails.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn export_guardian_locator_token(
    state: State<'_, DesktopState>,
    pass_id: Uuid,
    request_token: SensitiveString,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let request_token =
            validate_emergency_token_text(request_token.as_str(), &["CYER1-"], "recovery request")?;
        let result = send(
            &state,
            DaemonRequest::ExportGuardianLocatorToken {
                pass_id,
                request_token,
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Unwraps the contact's Shamir share from a Step-2 `CYEC1-...` challenge ticket and re-seals it
/// to the active claim's ephemeral recovery public key (`CYRS1-...`) after waiting-timer and human
/// step-up verification (with zero second waiting timer).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `pass_id` - Target Guardian Pass [`Uuid`].
/// * `challenge_token` - Pasted or loaded `CYEC1-...` per-contact challenge ticket.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyTokenIssued` carrying `CYRS1-...`), or
///   `Err(String)` if the effective waiting period is incomplete, the ticket mismatches the active
///   claim, or step-up fails.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn approve_guardian_recovery_share(
    state: State<'_, DesktopState>,
    pass_id: Uuid,
    challenge_token: SensitiveString,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let challenge_token = validate_emergency_token_text(
            challenge_token.as_str(),
            &["CYEC1-"],
            "contact challenge ticket",
        )?;
        let result = send(
            &state,
            DaemonRequest::ApproveGuardianRecoveryShare {
                pass_id,
                challenge_token,
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Immediately cancels an active waiting-timer claim on Guardian Pass `pass_id` in one click
/// without requiring step-up re-authentication.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `pass_id` - Target Guardian Pass [`Uuid`] whose pending claim should be cleared.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::GuardianPassUpdated`), or `Err(String)` if locked.
#[tauri::command]
pub(super) async fn cancel_guardian_recovery_claim(
    state: State<'_, DesktopState>,
    pass_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::CancelGuardianRecoveryClaim { pass_id },
        )
    })
}

/// Structurally decodes a prefix-validated armored emergency token through `coyote_vault_daemon::protocol`
/// so malformed or spoofed Base64 bodies are rejected before external file read/write operations.
///
/// # Arguments
/// * `canonical_token` - Compact single-line armored `CY*1-...` token returned by [`validate_emergency_token_text`].
///
/// # Returns
/// * `Ok(())` when `canonical_token` parses and validates as a genuine v1 emergency token, or `Err(String)`.
pub(super) fn verify_emergency_token_structure(canonical_token: &str) -> Result<(), String> {
    if coyote_vault_daemon::protocol::is_structurally_valid_emergency_token(canonical_token) {
        Ok(())
    } else {
        Err("emergency token file does not contain a valid Coyote emergency recovery token".into())
    }
}

/// Queries whether `coyoted` is currently `SessionState::Unlocked`, revoking transient desktop
/// capabilities whenever locked, and returns any active recovery ceremony state (`active.bin`)
/// so unregistered ceremony `data_dir` boundaries are always enforced.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok((is_unlocked, Option<EmergencyCeremonyView>))` where the second tuple element is `Some`
///   whenever an unexpired emergency recovery ceremony is active on this device, or `Err(String)`.
pub(super) fn emergency_file_session_posture(
    state: &DesktopState,
) -> Result<
    (
        bool,
        Option<coyote_vault_daemon::protocol::EmergencyCeremonyView>,
    ),
    String,
> {
    let is_unlocked = matches!(
        send(state, DaemonRequest::Status)?,
        DaemonResponse::Status { ref status }
            if status.state == coyote_vault_daemon::protocol::SessionState::Unlocked
    );
    if !is_unlocked {
        set_onboarding_backup_keyfile(state, None);
        state.clear_approved_reveal_paths();
    }
    let active_ceremony = match send(state, DaemonRequest::ResumeEmergencyRecoveryCeremony)? {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } if ceremony.active => {
            Some((**ceremony).clone())
        }
        _ => None,
    };
    Ok((is_unlocked, active_ceremony))
}

/// Reads and validates an external armored emergency token file (`<= 24 KiB`) outside protected
/// state and every `data_dir` for the recovery wizard or guardian approval modal.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing session posture and external read-path isolation.
/// * `path` - Filesystem path to the external token text file.
///
/// # Returns
/// * `Ok(SensitiveString)` holding the trimmed armored token, or `Err(String)` on unauthorized
///   pre-auth invocation, symlink, protected path overlap, oversized file, or non-token contents.
#[tauri::command]
pub(super) async fn read_emergency_token_file(
    state: State<'_, DesktopState>,
    path: PathBuf,
) -> Result<SensitiveString, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let (is_unlocked, active_ceremony) = emergency_file_session_posture(&state)?;
        let allowed_prefixes: &[&str] = if is_unlocked {
            &["CYGI1-", "CYER1-", "CYEL1-", "CYEC1-", "CYRS1-"]
        } else if active_ceremony.is_some() {
            &["CYEL1-", "CYRS1-"]
        } else {
            return Err("Unlock your vault before performing this action.".into());
        };
        let ceremony_dir = active_ceremony.as_ref().and_then(|c| c.data_dir.as_deref());
        let candidate = self::path(path)?;
        reject_path_inside_data_dirs(&state, &candidate, ceremony_dir, "Emergency token file")?;
        let resolved = validate_external_read_path(&state, candidate, "emergency token file")?;
        reject_path_inside_data_dirs(&state, &resolved, ceremony_dir, "Emergency token file")?;
        let metadata = std::fs::symlink_metadata(&resolved).map_err(command_error)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 24 * 1024 {
            return Err(
                "emergency token file must be a regular text file no larger than 24 KiB".into(),
            );
        }
        let bytes = Zeroizing::new(std::fs::read(&resolved).map_err(command_error)?);
        let text = Zeroizing::new(
            std::str::from_utf8(&bytes)
                .map_err(|_| "emergency token file must contain UTF-8 text")?
                .to_owned(),
        );
        let validated =
            validate_emergency_token_text(text.as_str(), allowed_prefixes, "emergency token file")?;
        verify_emergency_token_structure(validated.as_str())?;
        Ok(validated)
    })
    .await
}

/// Writes an armored `CYGI1-`, `CYER1-`, `CYEL1-`, `CYEC1-`, or `CYRS1-` emergency token to a new
/// external `.txt` user file outside protected state and every `data_dir` using Zone-3 ACL handling.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing session posture and external write-path isolation.
/// * `token` - Armored emergency token (`<= 24 KiB`).
/// * `out_path` - Requested external `.txt` destination file path.
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized output path after durable write, or `Err(String)` on invalid
///   token, unauthorized pre-auth token, non-`.txt` extension, existing file collision, or I/O failure.
#[tauri::command]
pub(super) async fn save_emergency_token_file(
    state: State<'_, DesktopState>,
    token: SensitiveString,
    out_path: PathBuf,
) -> Result<PathBuf, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let (is_unlocked, active_ceremony) = emergency_file_session_posture(&state)?;
        let allowed_prefixes: &[&str] = if is_unlocked {
            &["CYGI1-", "CYER1-", "CYEL1-", "CYEC1-", "CYRS1-"]
        } else if active_ceremony.is_some() {
            &["CYER1-", "CYEC1-"]
        } else {
            return Err("Unlock your vault before performing this action.".into());
        };
        let validated =
            validate_emergency_token_text(token.as_str(), allowed_prefixes, "emergency token")?;
        verify_emergency_token_structure(validated.as_str())?;
        if !is_unlocked {
            let Some(ref ceremony) = active_ceremony else {
                return Err("Unlock your vault before performing this action.".into());
            };
            let matches_ceremony = if validated.as_str().starts_with("CYER1-") {
                ceremony
                    .request_token
                    .as_ref()
                    .is_some_and(|req| req.as_str() == validated.as_str())
            } else {
                ceremony
                    .challenges
                    .iter()
                    .any(|chal| chal.challenge_token.as_str() == validated.as_str())
            };
            if !matches_ceremony {
                return Err(
                    "emergency token does not match the active recovery ceremony on this device"
                        .into(),
                );
            }
        }
        let normalized_out =
            ensure_expected_extension(path(out_path)?, Some("coyote-emergency-token.txt"));
        if !normalized_out
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
        {
            return Err("emergency token files must use a .txt file extension".into());
        }
        let ceremony_dir = active_ceremony.as_ref().and_then(|c| c.data_dir.as_deref());
        reject_path_inside_data_dirs(&state, &normalized_out, ceremony_dir, "Output file")?;
        let resolved_dest = validate_external_write_path(&state, normalized_out, false)?;
        reject_path_inside_data_dirs(&state, &resolved_dest, ceremony_dir, "Output file")?;
        let mut formatted = Zeroizing::new(String::with_capacity(validated.as_str().len() + 1));
        formatted.push_str(validated.as_str());
        formatted.push('\n');
        coyote_vault_daemon::biometrics::create_new_external_user_file_sync(
            &resolved_dest,
            formatted.as_bytes(),
        )
        .map_err(command_error)?;
        if is_unlocked {
            state.approve_reveal_path(&resolved_dest);
        }
        Ok(resolved_dest)
    })
    .await
}

/// Starts a reboot-safe clean-device Trusted Contact Emergency Recovery ceremony against
/// `data_dir`, persisting the ephemeral post-quantum keypair in `<state_dir>/emergency-recovery/active.bin`
/// (`7`-day TTL) and returning the `CYER1-...` request token and 4-word Safety Phrase.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `data_dir` - Existing Vault Data Folder containing the `512 KiB` blind pool.
/// * `requester_note` - Optional short context note (`<= 80` chars) shown to trusted contacts.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyRecoveryCeremonyStatus`), or `Err(String)` on
///   invalid `data_dir` or daemon error.
#[tauri::command]
pub(super) async fn begin_emergency_recovery_ceremony(
    state: State<'_, DesktopState>,
    data_dir: PathBuf,
    requester_note: Option<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let data_dir = path(data_dir)?;
        let requester_note = match requester_note {
            Some(value) if !value.trim().is_empty() => Some(single_line_text(
                value.trim().to_owned(),
                "requester note",
                80,
                false,
            )?),
            _ => None,
        };
        send(
            &state,
            DaemonRequest::BeginEmergencyRecoveryCeremony {
                data_dir,
                requester_note,
            },
        )
    })
}

/// Queries `coyoted` for any active unexpired Trusted Contact Emergency Recovery ceremony saved in
/// `<state_dir>/emergency-recovery/active.bin` so the clean-device wizard resumes seamlessly across
/// app closes or computer restarts during a `24–72` hour waiting period.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyRecoveryCeremonyStatus`), or `Err(String)` on
///   IPC failure.
#[tauri::command]
pub(super) async fn resume_emergency_recovery_ceremony(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::ResumeEmergencyRecoveryCeremony)
    })
}

/// Applies a Step-1 `CYEL1-...` Locator Reply token from any 1 trusted contact, scanning the
/// ceremony's `data_dir` locally for the highest-epoch `0x07` Emergency Capsule, zeroizing `K_loc`,
/// and returning per-contact `CYEC1-...` challenge tickets.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `locator_token` - Pasted or loaded `CYEL1-...` Locator Reply token.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyRecoveryCeremonyStatus`), or `Err(String)` if
///   no active ceremony exists, the token is invalid, or no matching `0x07` capsule exists in
///   `data_dir`.
#[tauri::command]
pub(super) async fn apply_emergency_locator_token(
    state: State<'_, DesktopState>,
    locator_token: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let locator_token =
            validate_emergency_token_text(locator_token.as_str(), &["CYEL1-"], "locator token")?;
        send(
            &state,
            DaemonRequest::ApplyEmergencyLocatorToken { locator_token },
        )
    })
}

/// Submits a Step-2 `CYRS1-...` Share Reply token from a trusted contact into the active recovery
/// ceremony, deduplicating by `guardian_index` and reporting threshold progress (`k of t`).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `reply_token` - Pasted or loaded `CYRS1-...` Share Reply token.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyRecoveryCeremonyStatus`), or `Err(String)` on
///   invalid, tampered, or mismatched reply token.
#[tauri::command]
pub(super) async fn submit_emergency_share_reply(
    state: State<'_, DesktopState>,
    reply_token: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let reply_token =
            validate_emergency_token_text(reply_token.as_str(), &["CYRS1-"], "recovery code")?;
        send(
            &state,
            DaemonRequest::SubmitEmergencyShareReply { reply_token },
        )
    })
}

/// Completes a threshold-ready Trusted Contact Emergency Recovery ceremony: reconstructs `K_emg`,
/// ingests all personal, CAS file, and post-quantum `SharedFolder` items from `data_dir`, cuts over
/// immediately to a brand-new `CYQ1` Recovery Kit + `<new_channel>` + refreshed `0x07` capsule
/// (`policy_epoch + 1`) under `new_master_password`, adopts the unlocked session, and zero-wipes
/// `active.bin`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing path isolation, profile persistence, and policy sync.
/// * `display_name` - Optional profile display name (`<= 64` chars).
/// * `new_master_password` - Replacement Master Password for the recovered vault.
/// * `remember_in_keychain` - Whether to store the newly minted 512-bit Device Key in the OS Keychain.
/// * `keyfile_path` - Optional manual `.key` output path when `remember_in_keychain` is `false`.
/// * `enroll_biometric` - Whether to enroll an OS biometric split-secret slot immediately.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::EmergencyRecoveryCompleted` carrying the new `CYQ1`
///   kit for rotation finalization), or `Err(String)` on threshold shortfall, path overlap, or
///   Distress/I/O abort.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn complete_emergency_recovery(
    state: State<'_, DesktopState>,
    display_name: Option<String>,
    new_master_password: SensitiveString,
    remember_in_keychain: bool,
    keyfile_path: Option<PathBuf>,
    enroll_biometric: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let display_name = match display_name {
            Some(value) if !value.trim().is_empty() => {
                Some(required_text(value.trim().to_owned(), "profile name", 64)?)
            }
            _ => None,
        };
        let keyfile_path = if remember_in_keychain {
            None
        } else {
            let candidate = keyfile_path.map(path).transpose()?;
            if let Some(ref key_path) = candidate {
                reject_path_inside_data_dirs(&state, key_path, None, "Device Key (.key)")?;
            }
            candidate
        };
        let response = match send(
            &state,
            DaemonRequest::CompleteEmergencyRecovery {
                display_name,
                new_master_password: secret(new_master_password, false)?,
                remember_in_keychain,
                keyfile_path,
                enroll_biometric,
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                scrub_if_session_ended(&state);
                return Err(error);
            }
        };
        if let DaemonResponse::EmergencyRecoveryCompleted {
            profile,
            used_keychain,
            biometric_enrolled,
            keyfile_path,
            ..
        } = &response
        {
            let cadence_secs = state
                .preferences
                .lock()
                .map(|prefs| prefs.master_password_cadence_seconds)
                .unwrap_or(30 * 86_400);
            if cadence_secs == 7 * 86_400 {
                let _ = send(
                    &state,
                    DaemonRequest::SetMasterPasswordCadence {
                        cadence_secs,
                        current: None,
                    },
                );
            }
            state.clear_approved_reveal_paths();
            state.note_daemon_unlocked_state(true);
            remember_profile(&state, profile.profile_id, Some(profile.data_dir.clone()))?;
            set_active_keyfile(&state, keyfile_path.clone());
            set_onboarding_backup_keyfile(
                &state,
                if *used_keychain {
                    None
                } else {
                    keyfile_path.clone()
                },
            );
            state.apply_soft_lock_policy(*biometric_enrolled)?;
        }
        Ok(response)
    })
}

/// Cancels any active clean-device Trusted Contact Emergency Recovery ceremony, zero-wiping
/// `<state_dir>/emergency-recovery/active.bin` and deleting the ceremony keychain key.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Ack`), or `Err(String)` on IPC failure.
#[tauri::command]
pub(super) async fn cancel_emergency_recovery_ceremony(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::CancelEmergencyRecoveryCeremony)
    })
}

/// Issues a one-time 4-word EFF browser extension pairing code (`120s` TTL) while the active vault
/// session is unlocked.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] IPC handle.
/// * `label` - Human-readable browser label (`1..=64` printable characters).
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::BrowserPairingTicketIssued`), or `Err(String)`.
#[tauri::command]
pub(super) async fn begin_browser_pairing(
    state: State<'_, DesktopState>,
    label: String,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        require_unlocked_session(&state)?;
        send(&state, DaemonRequest::BeginBrowserPairing { label })
    })
}

/// Lists all paired Chrome and Firefox browser extensions enrolled with `coyoted` while unlocked.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] IPC handle.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::BrowserPairings`), or `Err(String)`.
#[tauri::command]
pub(super) async fn list_browser_pairings(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        require_unlocked_session(&state)?;
        send(&state, DaemonRequest::ListBrowserPairings)
    })
}

/// Revokes a paired browser extension by UUID while unlocked.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] IPC handle.
/// * `pairing_id` - Paired browser UUID string to revoke.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Ack`), or `Err(String)`.
#[tauri::command]
pub(super) async fn revoke_browser_pairing(
    state: State<'_, DesktopState>,
    pairing_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        require_unlocked_session(&state)?;
        send(&state, DaemonRequest::RevokeBrowserPairing { pairing_id })
    })
}

/// Installs per-user Chrome/Chromium/Brave/Edge and Firefox Native Messaging host manifests pointing
/// at `coyote-nm-host`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] IPC handle.
/// * `chrome_extension_id` - Optional comma- or whitespace-separated 32-character Chrome extension IDs.
/// * `firefox_extension_id` - Optional comma- or whitespace-separated Mozilla Gecko add-on IDs.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::BrowserNativeHostInstalled`), or `Err(String)`.
#[tauri::command]
pub(super) async fn install_browser_native_host(
    state: State<'_, DesktopState>,
    chrome_extension_id: Option<String>,
    firefox_extension_id: Option<String>,
) -> Result<DaemonResponse, String> {
    let chrome_extension_ids: Vec<String> = chrome_extension_id
        .as_deref()
        .into_iter()
        .flat_map(|raw| raw.split(|ch: char| ch == ',' || ch.is_whitespace()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let firefox_extension_ids: Vec<String> = firefox_extension_id
        .as_deref()
        .into_iter()
        .flat_map(|raw| raw.split(|ch: char| ch == ',' || ch.is_whitespace()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    desktop_command!(state, {
        require_unlocked_session(&state)?;
        send(
            &state,
            DaemonRequest::InstallBrowserNativeHost {
                chrome_extension_ids,
                firefox_extension_ids,
            },
        )
    })
}

/// Decodes a Base64-encoded `CYQ1` Recovery QR PNG (`<= 8 MiB`), verifies its 8-byte PNG magic
/// signature, and writes it to a brand-new `0600` `.png` file outside `state_dir`, `runtime_dir`,
/// and every Vault Data Folder (`data_dir`).
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] enforcing external write-path isolation.
/// * `out_path` - Requested destination `.png` path (auto-appending `.png` when extensionless).
/// * `png_base64` - Zeroizing [`SensitiveString`] holding Base64 PNG bytes rendered by the UI.
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized `.png` output path after `sync_all`, or `Err(String)` on existing
///   file collision, protected-directory overlap, invalid Base64/PNG header, or I/O failure.
pub(super) fn save_recovery_png_impl(
    state: &DesktopState,
    out_path: PathBuf,
    png_base64: SensitiveString,
) -> Result<PathBuf, String> {
    use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD};

    let out_path = validate_external_write_path(
        state,
        ensure_expected_extension(path(out_path)?, Some("coyote-recovery-qr.png")),
        false,
    )?;
    if out_path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("png"))
    {
        return Err("Recovery QR export must use the .png extension".into());
    }
    if png_base64.as_str().is_empty() || png_base64.as_str().len() > 8 * 1024 * 1024 {
        return Err("Recovery QR PNG exceeds the 8 MiB size boundary".into());
    }
    if path_overlaps_root(&out_path, &state.state_dir)
        || path_overlaps_root(&out_path, &state.runtime_dir)
    {
        return Err(
            "Store the Recovery QR image separately from this device's Coyote state directory."
                .into(),
        );
    }
    reject_path_inside_data_dirs(state, &out_path, None, "Recovery QR image")?;
    let bytes = Zeroizing::new(
        STANDARD
            .decode(png_base64.as_str())
            .map_err(|_| "Recovery QR image is not valid Base64".to_owned())?,
    );
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("Recovery QR export does not contain a PNG signature".into());
    }
    coyote_vault_daemon::biometrics::create_new_external_user_file_sync(
        &out_path,
        bytes.as_slice(),
    )
    .map_err(command_error)?;
    state.approve_reveal_path(&out_path);
    Ok(out_path)
}

/// Requires an active unlocked `coyoted` session before delegating `CYQ1` Recovery QR PNG saving
/// to [`save_recovery_png_impl`].
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] enforcing session and path isolation.
/// * `out_path` - Requested `.png` save location.
/// * `png_base64` - Base64-encoded PNG image payload wrapped in [`SensitiveString`].
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized `.png` file path, or `Err(String)` if locked or path/image
///   validation fails.
pub(super) fn save_recovery_png_authorized(
    state: &DesktopState,
    out_path: PathBuf,
    png_base64: SensitiveString,
) -> Result<PathBuf, String> {
    require_unlocked_session(state)?;
    save_recovery_png_impl(state, out_path, png_base64)
}

/// Tauri command wrapper saving a rendered `CYQ1` Recovery QR PNG image on a blocking worker
/// thread outside `state_dir` and `data_dir` while the vault session is unlocked.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing session state and path isolation.
/// * `out_path` - Requested `.png` save location.
/// * `png_base64` - Base64-encoded PNG image payload wrapped in [`SensitiveString`].
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized `.png` file path, or `Err(String)` if locked, path validation
///   fails, or writing fails.
#[tauri::command]
pub(super) async fn save_recovery_png(
    state: State<'_, DesktopState>,
    out_path: PathBuf,
    png_base64: SensitiveString,
) -> Result<PathBuf, String> {
    desktop_command!(state, {
        save_recovery_png_authorized(&state, out_path, png_base64)
    })
}

/// Detects whether a single path component matches a known consumer cloud-sync folder name
/// (`Mobile Documents`, `iCloud`, `Dropbox`, `OneDrive`, or `Google Drive`, optionally followed by
/// a space, hyphen, underscore, or parenthetical qualifier).
///
/// # Arguments
/// * `name` - Individual directory component string inspected along a candidate `.key` path.
///
/// # Returns
/// * `true` if `name` identifies a cloud-synced directory root; `false` otherwise.
pub(super) fn is_cloud_component(name: &str) -> bool {
    let normalized = name.to_lowercase();
    [
        "mobile documents",
        "icloud",
        "dropbox",
        "onedrive",
        "google drive",
    ]
    .iter()
    .any(|prefix| {
        normalized == *prefix
            || normalized.strip_prefix(prefix).is_some_and(|suffix| {
                suffix
                    .chars()
                    .next()
                    .is_some_and(|character| matches!(character, ' ' | '-' | '_' | '('))
            })
    })
}

/// Evaluates whether a candidate manual `.key` Device Key path is a symbolic link, overlaps a
/// Vault Data Folder (`data_dir`), or resides inside a known cloud-synced folder so the UI can
/// block or warn the user before saving.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing registered Vault Data Folders.
/// * `data_dir` - Optional newly selected Vault Data Folder not yet persisted in `profiles.json`.
/// * `keyfile_path` - Candidate `.key` path chosen by the user.
///
/// # Returns
/// * `Ok(Some(String))` containing an actionable warning/rejection message when risky or forbidden,
///   `Ok(None)` when the location is local and disjoint, or `Err(String)` on malformed path input.
#[tauri::command]
pub(super) async fn check_risky_keyfile_path(
    state: State<'_, DesktopState>,
    data_dir: Option<PathBuf>,
    keyfile_path: PathBuf,
) -> Result<Option<String>, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let keyfile_path = path(keyfile_path)?;
        if std::fs::symlink_metadata(&keyfile_path).is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return Ok(Some(
                "Device Key (.key) cannot be a symbolic link; select the regular .key file directly.".into(),
            ));
        }
        let data_dir = data_dir.map(path).transpose()?;
        if let Err(reason) = reject_path_inside_data_dirs(
            &state,
            &keyfile_path,
            data_dir.as_deref(),
            "Device Key (.key)",
        ) {
            return Ok(Some(reason));
        }
        if keyfile_path.components().any(|component| {
            component
                .as_os_str()
                .to_str()
                .is_some_and(is_cloud_component)
        }) {
            return Ok(Some(
                "This location appears to sync to cloud storage. A raw .key file there could be exposed by a cloud-account breach; choose a separate local folder or USB drive.".into(),
            ));
        }
        Ok(None)
    })
    .await
}

/// Runs a native macOS CoreImage or Linux `zbarimg` QR decoder subprocess under
/// [`QR_DECODER_TIMEOUT`] and returns its captured `stdout` inside a [`Zeroizing`] buffer.
///
/// # Arguments
/// * `command` - Configured QR decoder [`Command`].
/// * `input` - Optional Base64 image bytes piped over `stdin` (used for camera frames on macOS).
///
/// # Returns
/// * `Ok(Zeroizing<Vec<u8>>)` containing raw decoded QR bytes, or `Err(String)` if the decoder
///   exits non-zero, overflows `8 MiB`, or times out.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn command_stdout(
    command: Command,
    input: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let (status, stdout) = run_desktop_command_bounded(command, input, true, QR_DECODER_TIMEOUT)?;
    if !status.success() {
        return Err("the native QR decoder could not read this image".into());
    }
    Ok(stdout)
}

/// Extracts and CRC32-verifies a `CYQ1` Recovery Kit code embedded inside raw decoded QR or backup
/// text.
///
/// # Arguments
/// * `text` - Borrowed UTF-8 string decoded from a QR image or text file.
///
/// # Returns
/// * `Some(SensitiveString)` holding the canonical compact `CYQ1` code, or `None` if no valid
///   `CYQ1` payload is present.
pub(super) fn extracted_recovery_code(text: &str) -> Option<SensitiveString> {
    coyote_vault_daemon::extract_valid_recovery_qr(text)
}

/// Converts raw `stdout` bytes from a native QR decoder into a trimmed non-empty
/// `Zeroizing<String>`.
///
/// # Arguments
/// * `output` - Zeroizing byte buffer captured from [`command_stdout`].
///
/// # Returns
/// * `Ok(Zeroizing<String>)` with trimmed UTF-8 QR message text, or `Err(String)` if invalid UTF-8
///   or blank (no QR feature detected).
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn raw_qr_text(output: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, String> {
    let text = std::str::from_utf8(output.as_slice()).map_err(command_error)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("no QR code was found in this image".into());
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Parses native macOS CoreImage QR decoder output and extracts a verified non-empty `CYQ1`
/// Recovery Kit code.
///
/// # Arguments
/// * `output` - Zeroizing byte buffer captured from `osascript` running [`QR_MEMORY_SCRIPT`].
///
/// # Returns
/// * `Ok(SensitiveString)` containing the verified `CYQ1` code, or `Err(String)` if no QR code or
///   no valid `CYQ1` payload was found.
#[cfg(target_os = "macos")]
pub(super) fn decoded_output(output: Zeroizing<Vec<u8>>) -> Result<SensitiveString, String> {
    let text = raw_qr_text(output)?;
    extracted_recovery_code(text.as_str())
        .filter(|value| !value.as_str().is_empty())
        .ok_or_else(|| "no CYQ1 Recovery QR code was found in this image".into())
}

/// macOS JXA script invoking CoreImage `CIDetectorTypeQRCode` at high accuracy on an external
/// image file path passed via `COYOTE_QR_IMAGE_PATH`.
#[cfg(target_os = "macos")]
pub(super) const QR_FILE_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('CoreImage');
const raw = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_QR_IMAGE_PATH');
const path = ObjC.unwrap(raw);
const image = $.CIImage.imageWithContentsOfURL($.NSURL.fileURLWithPath(path));
if (image.isNil()) { ''; } else {
const detector = $.CIDetector.detectorOfTypeContextOptions($.CIDetectorTypeQRCode, $(), $.NSDictionary.dictionaryWithObjectForKey($.CIDetectorAccuracyHigh, $.CIDetectorAccuracy));
const features = detector.featuresInImage(image);
const messages = [];
for (let index = 0; index < Number(features.count); index += 1) {
    const value = features.objectAtIndex(index).messageString;
    if (!value.isNil()) messages.push(ObjC.unwrap(value));
}
messages.join('\n');
}
"#;

/// macOS JXA script invoking CoreImage `CIDetectorTypeQRCode` at high accuracy on Base64 PNG camera
/// frame bytes piped over `stdin` without touching disk.
#[cfg(target_os = "macos")]
pub(super) const QR_MEMORY_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('CoreImage');
const input = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFileAndReturnError($());
if (input.isNil() || !(Number(input.length) > 0)) { ''; } else {
const text = $.NSString.alloc.initWithDataEncoding(input, $.NSUTF8StringEncoding);
const data = $.NSData.alloc.initWithBase64EncodedStringOptions(text, 0);
const image = $.CIImage.imageWithData(data);
if (image.isNil()) { ''; } else {
const detector = $.CIDetector.detectorOfTypeContextOptions($.CIDetectorTypeQRCode, $(), $.NSDictionary.dictionaryWithObjectForKey($.CIDetectorAccuracyHigh, $.CIDetectorAccuracy));
const features = detector.featuresInImage(image);
const messages = [];
for (let index = 0; index < Number(features.count); index += 1) {
    const value = features.objectAtIndex(index).messageString;
    if (!value.isNil()) messages.push(ObjC.unwrap(value));
}
messages.join('\n');
}
}
"#;

/// Validates an external QR image file (`<= 16 MiB`, outside protected state and `data_dir`) and
/// decodes raw QR message text using macOS CoreImage or trusted Linux `zbarimg`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external read-path isolation.
/// * `image_path` - Path to the user-selected QR code image file.
///
/// # Returns
/// * `Ok(SensitiveString)` containing raw newline-joined QR payloads, or `Err(String)` when the
///   path is rejected, no QR code is detected, or native decoding is unsupported on the host OS
///   (signaling fallback to the WebView detector).
pub(super) async fn decode_raw_qr_image_file(
    state: State<'_, DesktopState>,
    image_path: PathBuf,
) -> Result<SensitiveString, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let image_path = validate_external_read_path(&state, image_path, "QR image input")?;
        let metadata = std::fs::metadata(&image_path).map_err(command_error)?;
        if metadata.len() == 0 || !metadata.is_file() || metadata.len() > 16 * 1024 * 1024 {
            return Err("QR image must be a non-empty regular file no larger than 16 MiB".into());
        }
        #[cfg(target_os = "macos")]
        {
            let mut command = Command::new("/usr/bin/osascript");
            command
                .args(["-l", "JavaScript", "-e", QR_FILE_SCRIPT])
                .env("COYOTE_QR_IMAGE_PATH", &image_path);
            raw_qr_text(command_stdout(command, None)?)
                .map(|text| SensitiveString::new(text.as_str()))
        }
        #[cfg(target_os = "linux")]
        {
            let zbar = resolve_trusted_linux_system_binary("zbarimg")
                .ok_or_else(|| "zbarimg is unavailable; falling back to WebView detector".to_owned())?;
            let mut command = Command::new(zbar);
            command.arg("--quiet").arg("--raw").arg(&image_path);
            raw_qr_text(command_stdout(command, None)?)
                .map(|text| SensitiveString::new(text.as_str()))
        }
        #[cfg(target_os = "windows")]
        {
            let _ = image_path;
            Err("native QR image decoding is unavailable on Windows; falling back to WebView detector".into())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = image_path;
            Err("Use the printed backup code on this platform.".into())
        }
    })
    .await
}

/// Decodes a `CYQ1` Emergency Recovery Kit QR image file (`<= 16 MiB`) using native OS vision
/// helpers and returns the CRC32-verified compact `CYQ1` code.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external read-path isolation.
/// * `image_path` - Filesystem path to the saved `CYQ1` Recovery QR image.
///
/// # Returns
/// * `Ok(SensitiveString)` containing the verified `CYQ1` recovery code, or `Err(String)` if
///   native decoding is unavailable or no valid `CYQ1` payload is present.
#[tauri::command]
pub(super) async fn decode_qr_image_file(
    state: State<'_, DesktopState>,
    image_path: PathBuf,
) -> Result<SensitiveString, String> {
    let decoded = decode_raw_qr_image_file(state, image_path).await?;
    extracted_recovery_code(decoded.as_str())
        .ok_or_else(|| "no CYQ1 Recovery QR code was found in this image".to_owned())
}

/// Lists all encrypted Personal Folders defined inside the unlocked vault.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::PersonalFolders`), or `Err(String)` if locked.
#[tauri::command]
pub(super) async fn list_personal_folders(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::ListPersonalFolders) })
}

/// Creates a new encrypted Personal Folder inside the active vault.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `name` - Display name for the new Personal Folder (validated by `coyoted`).
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::PersonalFolderCreated`), or `Err(String)` on duplicate,
///   invalid name, or locked vault.
#[tauri::command]
pub(super) async fn create_personal_folder(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::CreatePersonalFolder { name })
    })
}

/// Renames encrypted Personal Folder `folder_id` to `name`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `folder_id` - Target Personal Folder [`Uuid`].
/// * `name` - Replacement folder display name.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming the rename, or `Err(String)` if missing, duplicate, or locked.
#[tauri::command]
pub(super) async fn rename_personal_folder(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
    name: String,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::RenamePersonalFolder { folder_id, name },
        )
    })
}

/// Deletes encrypted Personal Folder `folder_id` while leaving items previously assigned to it
/// intact in `All Items`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `folder_id` - Target Personal Folder [`Uuid`] to remove.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming deletion, or `Err(String)` if missing or locked.
#[tauri::command]
pub(super) async fn delete_personal_folder(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::DeletePersonalFolder { folder_id })
    })
}

/// Generates a fresh OpenSSH keypair (`ed25519`, `ecdsa_p256`, or `ecdsa_p384`) inside `coyoted`
/// for populating an `SshKey` vault item.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `algorithm` - Optional algorithm identifier (`None` or `"ed25519"`, `"ecdsa_p256"`,
///   `"ecdsa_p384"`).
/// * `comment` - Optional OpenSSH public-key comment suffix.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::GeneratedSshKey` containing OpenSSH public key,
///   private key, SHA-256 fingerprint, and algorithm label), or `Err(String)` if `algorithm` is
///   unsupported or the vault is locked.
#[tauri::command]
pub(super) async fn generate_ssh_key(
    state: State<'_, DesktopState>,
    algorithm: Option<String>,
    comment: Option<String>,
) -> Result<DaemonResponse, String> {
    let parsed_algorithm = match algorithm.as_deref() {
        None | Some("ed25519") => coyote_vault_daemon::protocol::SshKeyAlgorithm::Ed25519,
        Some("ecdsa_p256") => coyote_vault_daemon::protocol::SshKeyAlgorithm::EcdsaP256,
        Some("ecdsa_p384") => coyote_vault_daemon::protocol::SshKeyAlgorithm::EcdsaP384,
        Some(_) => return Err("Unsupported SSH key algorithm.".into()),
    };
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::GenerateSshKey {
                algorithm: parsed_algorithm,
                comment,
            },
        )
    })
}

/// Parses an imported OpenSSH/PEM private or public key in `coyoted` to derive its canonical
/// OpenSSH public-key line, `SHA256:...` fingerprint, and key-type metadata.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `public_key` - Optional OpenSSH public-key text.
/// * `private_key` - Optional PEM or OpenSSH private-key text wrapped in [`SensitiveString`].
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::InspectedSshKey`), or `Err(String)` if key parsing
///   fails or the session is locked.
#[tauri::command]
pub(super) async fn inspect_ssh_key(
    state: State<'_, DesktopState>,
    public_key: Option<String>,
    private_key: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::InspectSshKey {
                public_key,
                private_key,
            },
        )
    })
}

/// Returns the current built-in zero-knowledge `ssh-agent` status and `SSH_AUTH_SOCK` endpoint.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`].
///
/// # Returns
/// `Ok(DaemonResponse::SshAgentStatus)` or `Err(String)` on IPC failure.
#[tauri::command]
pub(super) async fn get_ssh_agent_status(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::GetSshAgentStatus) })
}

/// Enables/disables the built-in `ssh-agent` and updates its per-signature confirmation policy.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`].
/// * `enabled` - Desired listener state.
/// * `confirm_every_sign` - Whether every signature requires Step-Up or biometric confirmation.
///
/// # Returns
/// `Ok(DaemonResponse::SshAgentStatus)` or `Err(String)` on IPC or listener bind failure.
#[tauri::command]
pub(super) async fn set_ssh_agent_config(
    state: State<'_, DesktopState>,
    enabled: bool,
    confirm_every_sign: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::SetSshAgentConfig {
                enabled,
                confirm_every_sign,
            },
        )
    })
}

/// Grants a `60s` `(profile_id, unlock_epoch, item_id)` Step-Up signing lease for an SSH key item.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`].
/// * `item_id` - Target SSH key item UUID string.
/// * `use_biometric` - Whether to verify via OS biometrics.
/// * `current_password` - Active Master Password when `use_biometric == false`.
/// * `keyfile_paths` - Optional explicit `.key` paths for human step-up.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` or `Err(String)` on verification failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn authorize_ssh_agent_key(
    state: State<'_, DesktopState>,
    item_id: Uuid,
    use_biometric: Option<bool>,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let step_up_auth = step_up_auth_from_args(
            &state,
            use_biometric.unwrap_or(false),
            current_password,
            keyfile_paths.unwrap_or_default(),
            use_yubikey.unwrap_or(false),
            yubikey_serial,
            fido2_pin,
        )?;
        send(
            &state,
            DaemonRequest::AuthorizeSshAgentKey {
                item_id,
                step_up_auth,
            },
        )
    })
}

/// Builds a [`coyote_vault_daemon::StepUpAuth`] payload for read/export operations (`Lookout`,
/// breach audits, and `.kdbx`/`.1pux`/`.csv` vault exports) that permit either cryptographic
/// re-derivation of an enrolled biometric split-secret slot or full human `Master Password +
/// Device Key` (+ active YubiKey) verification.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] resolving fallback `--no-keychain` `.key` paths.
/// * `use_biometric` - When `true`, constructs `StepUpAuth::Biometric`; otherwise constructs
///   `StepUpAuth::HumanCredentials`.
/// * `current_password` - Required Master Password when `use_biometric` is `false`.
/// * `keyfile_paths` - Explicit `.key` Device Key paths for human step-up.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled for human step-up.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(StepUpAuth)` ready for `coyoted` step-up verification, or `Err(String)` if
///   `current_password` is missing in human mode or `.key` paths fail validation.
pub(super) fn step_up_auth_from_args(
    state: &DesktopState,
    use_biometric: bool,
    current_password: Option<SensitiveString>,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<coyote_vault_daemon::StepUpAuth, String> {
    if use_biometric {
        return Ok(coyote_vault_daemon::StepUpAuth::Biometric {
            yubikey_serial,
            fido2_pin: fido2_pin.map(|pin| secret(pin, true)).transpose()?,
        });
    }
    let current_password = current_password
        .ok_or_else(|| "Master Password is required for step-up confirmation".to_owned())?;
    let default_keyfile = state.default_keyfile_path(None, &keyfile_paths);
    let credentials = credentials(
        state,
        current_password,
        keyfile_paths,
        default_keyfile,
        use_yubikey,
        yubikey_serial,
        fido2_pin,
    )?;
    Ok(coyote_vault_daemon::StepUpAuth::HumanCredentials { credentials })
}

/// Validates and canonicalizes the parent directory of a vault export destination (`.kdbx`,
/// `.1pux`, or `.csv`), enforcing non-overwrite ([`EXPORT_EXISTS_MESSAGE`]), format-matching
/// extensions, and strict disjointness from `data_dir`, `state_dir`, and `runtime_dir`.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] providing protected roots and known `data_dir` paths.
/// * `value` - User-selected export destination [`PathBuf`].
/// * `format` - Target [`coyote_vault_daemon::ExportFormat`] (`Kdbx`, `OnePux`, or `Csv`).
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized destination path guaranteed not to exist or overlap protected
///   directories, or `Err(String)` on collision, extension mismatch, or protected-root overlap.
pub(super) fn validate_export_write_path(
    state: &DesktopState,
    value: PathBuf,
    format: coyote_vault_daemon::ExportFormat,
) -> Result<PathBuf, String> {
    let mut candidate = path(value)?;
    if candidate.extension().is_none() {
        candidate =
            ensure_expected_extension(candidate, Some(&format!("export.{}", format.extension())));
    }
    if candidate.symlink_metadata().is_ok() {
        return Err(EXPORT_EXISTS_MESSAGE.into());
    }
    let file_name = candidate
        .file_name()
        .ok_or_else(|| "export path must include a file name".to_owned())?;
    let parent = candidate
        .parent()
        .ok_or_else(|| "export path must include a parent directory".to_owned())?;
    let canonical_parent = std::fs::canonicalize(parent).map_err(command_error)?;
    if !canonical_parent.is_dir() {
        return Err("export parent must be a directory".into());
    }
    let resolved = canonical_parent.join(file_name);
    if resolved.symlink_metadata().is_ok() {
        return Err(EXPORT_EXISTS_MESSAGE.into());
    }
    coyote_vault_daemon::export_vault::validate_export_extension(&resolved, format)
        .map_err(command_error)?;
    reject_path_inside_data_dirs(state, &candidate, None, "Vault export")?;
    reject_path_inside_data_dirs(state, &resolved, None, "Vault export")?;
    for root in [&state.runtime_dir, &state.state_dir] {
        if path_overlaps_root(&resolved, root) || path_overlaps_root(&candidate, root) {
            return Err("export destination overlaps protected daemon state".into());
        }
    }
    Ok(resolved)
}

/// Calm, actionable copy for the no-overwrite rule (native save panels may already have asked
/// "Replace?", but Coyote never overwrites an existing file with decrypted vault data).
pub(super) const EXPORT_EXISTS_MESSAGE: &str = "A file already exists at that location. Choose a new file name; Coyote never overwrites existing files with vault exports.";

/// Shown whenever the daemon blocked a burst of secret reads and locked the vault.
pub(super) const HARVEST_LOCKED_MESSAGE: &str = "Locked automatically due to rapid bulk secret access. Unlock with your Master Password to review which items were accessed.";

/// Checks after a failed step-up operation whether `coyoted` is still `SessionState::Unlocked`,
/// immediately scrubbing active clipboards, clearing remembered `.key` state, hiding auxiliary
/// windows, and emitting `coyote-tray-locked` if the session ended (e.g., via Distress PIN entry
/// or timeout).
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] providing daemon IPC, clipboard scrub, and `app_handle`.
///
/// # Returns
/// * `()` after conditionally scrubbing desktop secret state and notifying open windows.
pub(super) fn scrub_if_session_ended(state: &DesktopState) {
    let still_unlocked = matches!(
        send(state, DaemonRequest::Status),
        Ok(DaemonResponse::Status { ref status })
            if status.state == coyote_vault_daemon::protocol::SessionState::Unlocked
    );
    if !still_unlocked {
        state.scrub_active_clipboard();
        set_active_keyfile(state, None);
        set_onboarding_backup_keyfile(state, None);
        state.clear_approved_reveal_paths();
        if let Ok(guard) = state.app_handle.lock()
            && let Some(ref handle) = *guard
        {
            hide_auxiliary_windows(handle, true);
            let _ = handle.emit("coyote-tray-locked", ());
        }
    }
}

/// Runs the local zero-network `Lookout` vault health audit (weak, reused, expired, and missing-2FA
/// credentials across active non-trashed items) in `coyoted` after explicit biometric or human
/// `StepUpAuth`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing step-up assembly and post-failure scrub.
/// * `use_biometric` - `true` to authenticate via cryptographic biometric split-secret re-derivation.
/// * `current_password` - Optional Master Password when `use_biometric` is `false`.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::LookoutReport`), or `Err(String)` if step-up fails.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub(super) async fn audit_lookout(
    state: State<'_, DesktopState>,
    use_biometric: bool,
    current_password: Option<SensitiveString>,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let auth = step_up_auth_from_args(
            &state,
            use_biometric,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let result = send(&state, DaemonRequest::AuditLookout { auth });
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Snoozes the periodic `Lookout` overdue advisory banner for the active profile in `coyoted`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming nudge snooze, or `Err(String)` if locked.
#[tauri::command]
pub(super) async fn snooze_lookout_nudge(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::SnoozeLookoutNudge) })
}

/// Dismisses an Anti-Harvesting Velocity Guard incident banner (`incident_id`) after mandatory
/// non-biometric human `Master Password + Device Key` (+ YubiKey) step-up confirmation.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `incident_id` - [`Uuid`] of the recorded harvest-lock incident being acknowledged.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming incident acknowledgement, or `Err(String)` if step-up fails.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn acknowledge_harvest_incident(
    state: State<'_, DesktopState>,
    incident_id: Uuid,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let auth = coyote_vault_daemon::protocol::StepUpAuth::HumanCredentials {
            credentials: active_credentials(
                &state,
                current_password,
                keyfile_paths,
                use_yubikey,
                yubikey_serial,
                fido2_pin,
            )?,
        };
        let result = send(
            &state,
            DaemonRequest::AcknowledgeHarvestIncident { incident_id, auth },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Queries `coyoted` for the active profile's integration settings and provider capabilities
/// (SimpleLogin BYOK/Relay email aliases, HIBP `k`-anonymity password checks, account breach mode,
/// and offline raw-dump search readiness).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::IntegrationCapabilities`), or `Err(String)` if locked.
#[tauri::command]
pub(super) async fn get_integration_capabilities(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::GetIntegrationCapabilities)
    })
}

/// Validates and updates encrypted SimpleLogin email-alias and Have I Been Pwned (HIBP) breach
/// provider settings in `coyoted` without exposing stored API keys back to the WebView.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `simplelogin_mode` - Selected [`ProviderMode`] (`Disabled`, `Byok`, or `Relay`) for SimpleLogin.
/// * `simplelogin_api_key` - Optional new SimpleLogin BYOK API key (`None`/blank preserves existing).
/// * `clear_simplelogin_key` - When `true`, deletes any stored SimpleLogin API key.
/// * `simplelogin_base_url` - Optional SSRF-validated HTTPS SimpleLogin base URL (`<= 2048` chars).
/// * `simplelogin_default_mailbox_ids` - Default SimpleLogin mailbox IDs attached to new aliases.
/// * `simplelogin_share_hostname` - Whether item hostname hints may be sent when suggesting prefixes.
/// * `hibp_account_mode` - Selected [`ProviderMode`] for HIBP account/email breach checks.
/// * `hibp_api_key` - Optional new HIBP API key (`None`/blank preserves existing).
/// * `clear_hibp_key` - When `true`, deletes any stored HIBP API key.
/// * `hibp_rpm_limit` - Rate-limit ceiling in requests per minute for HIBP account queries.
/// * `hibp_raw_dump_path` - Optional path to a local sorted SHA-1 HIBP password dump file for
///   offline positioned-read searches.
/// * `clear_hibp_raw_dump_path` - When `true`, clears any configured offline HIBP dump file path.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::IntegrationCapabilities`), or `Err(String)` on SSRF,
///   path, or validation error.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub(super) async fn update_integration_settings(
    state: State<'_, DesktopState>,
    simplelogin_mode: ProviderMode,
    simplelogin_api_key: Option<SensitiveString>,
    clear_simplelogin_key: bool,
    simplelogin_base_url: Option<String>,
    simplelogin_default_mailbox_ids: Vec<u64>,
    simplelogin_share_hostname: bool,
    hibp_account_mode: ProviderMode,
    hibp_api_key: Option<SensitiveString>,
    clear_hibp_key: bool,
    hibp_rpm_limit: u16,
    hibp_raw_dump_path: Option<PathBuf>,
    clear_hibp_raw_dump_path: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let simplelogin_api_key = match simplelogin_api_key {
            Some(key) if !key.as_str().trim().is_empty() => Some(secret(key, false)?),
            _ => None,
        };
        let hibp_api_key = match hibp_api_key {
            Some(key) if !key.as_str().trim().is_empty() => Some(secret(key, false)?),
            _ => None,
        };
        let simplelogin_base_url = optional_single_line_text(simplelogin_base_url, 2048)?;
        let hibp_raw_dump_path = match hibp_raw_dump_path {
            Some(raw) if !raw.as_os_str().is_empty() => Some(path(raw)?),
            _ => None,
        };
        send(
            &state,
            DaemonRequest::UpdateIntegrationSettings {
                simplelogin_mode,
                simplelogin_api_key,
                clear_simplelogin_key,
                simplelogin_base_url,
                simplelogin_default_mailbox_ids,
                simplelogin_share_hostname,
                hibp_account_mode,
                hibp_api_key,
                clear_hibp_key,
                hibp_rpm_limit,
                hibp_raw_dump_path,
                clear_hibp_raw_dump_path,
            },
        )
    })
}

/// Fetches signed domain suffixes, mailboxes, and prefix suggestions from the configured email
/// alias provider via `coyoted`'s SSRF-guarded `rustls` client for the `#alias-popover` Alias Studio.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `url_or_host` - Optional item URL or hostname (`<= 2048` chars; redacted by `coyoted` unless
///   `simplelogin_share_hostname` is enabled).
/// * `title` - Optional item title (`<= 512` chars) used locally for prefix derivation.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::AliasOptions`), or `Err(String)` if unconfigured,
///   locked, or rejected by the provider.
#[tauri::command]
pub(super) async fn fetch_alias_options(
    state: State<'_, DesktopState>,
    url_or_host: Option<String>,
    title: Option<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let url_or_host = optional_single_line_text(url_or_host, 2048)?;
        let title = optional_single_line_text(title, 512)?;
        send(
            &state,
            DaemonRequest::FetchAliasOptions { url_or_host, title },
        )
    })
}

/// Mints a new random word- or UUID-based email alias via `coyoted`'s configured `EmailAliasProvider`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `kind` - [`RandomAliasKind`] (`Word` or `Uuid`).
/// * `note` - Optional single-line note (`<= 512` chars) stored with the alias provider.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::AliasCreated`), or `Err(String)` on network, quota, or
///   auth failure.
#[tauri::command]
pub(super) async fn create_random_alias(
    state: State<'_, DesktopState>,
    kind: RandomAliasKind,
    note: Option<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let note = optional_single_line_text(note, 512)?;
        send(&state, DaemonRequest::CreateRandomAlias { kind, note })
    })
}

/// Mints a custom prefix + signed-suffix email alias routed to `mailbox_ids` via `coyoted`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `alias_prefix` - Required single-line local-part prefix (`1..=64` chars).
/// * `signed_suffix` - Signed suffix token (`1..=4096` chars) returned by [`fetch_alias_options`].
/// * `mailbox_ids` - Target destination mailbox IDs on SimpleLogin.
/// * `note` - Optional single-line alias note (`<= 512` chars).
/// * `name` - Optional display sender name (`<= 128` chars).
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::AliasCreated`), or `Err(String)` on invalid prefix,
///   expired suffix signature, or provider error.
#[tauri::command]
pub(super) async fn create_custom_alias(
    state: State<'_, DesktopState>,
    alias_prefix: String,
    signed_suffix: String,
    mailbox_ids: Vec<u64>,
    note: Option<String>,
    name: Option<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let alias_prefix = single_line_text(alias_prefix, "alias prefix", 64, false)?;
        let signed_suffix = single_line_text(signed_suffix, "alias suffix", 4096, false)?;
        let note = optional_single_line_text(note, 512)?;
        let name = optional_single_line_text(name, 128)?;
        send(
            &state,
            DaemonRequest::CreateCustomAlias {
                alias_prefix,
                signed_suffix,
                mailbox_ids,
                note,
                name,
            },
        )
    })
}

/// Starts an asynchronous password (`k`-anonymity SHA-1 prefix or offline positioned-read raw dump)
/// and optional account breach audit in `coyoted` inside `Lookout`.
///
/// Supplies biometric or human `StepUpAuth` whenever `require_step_up` is `true`, and runs
/// [`scrub_if_session_ended`] if step-up fails.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing step-up assembly and daemon IPC.
/// * `require_step_up` - Whether fresh `StepUpAuth` credentials accompany this audit launch.
/// * `use_biometric` - `true` to use biometric split-secret re-derivation when `require_step_up` is set.
/// * `current_password` - Optional Master Password for human step-up.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
/// * `force_refresh` - When `true`, bypasses cached breach results and re-queries providers.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::BreachAuditStatus`), or `Err(String)` if step-up fails
///   or the vault is locked.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub(super) async fn start_breach_audit(
    state: State<'_, DesktopState>,
    require_step_up: bool,
    use_biometric: bool,
    current_password: Option<SensitiveString>,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    force_refresh: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let auth = if require_step_up {
            Some(step_up_auth_from_args(
                &state,
                use_biometric,
                current_password,
                keyfile_paths,
                use_yubikey,
                yubikey_serial,
                fido2_pin,
            )?)
        } else {
            None
        };
        let result = send(
            &state,
            DaemonRequest::StartBreachAudit {
                auth,
                force_refresh,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Polls progress and per-item breach findings of an active or completed breach audit in `coyoted`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::BreachAuditStatus`), or `Err(String)` if locked.
#[tauri::command]
pub(super) async fn get_breach_audit_status(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::GetBreachAuditStatus) })
}

/// Cancels any currently running background breach audit job in `coyoted`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::BreachAuditStatus`), or `Err(String)` if locked.
#[tauri::command]
pub(super) async fn cancel_breach_audit(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::CancelBreachAudit) })
}

/// Exports vault items and attachments to a brand-new external KeePass `.kdbx` (`4.x`), 1Password
/// `.1pux`, or `.csv` archive outside `data_dir` and `state_dir` after mandatory biometric or
/// human `StepUpAuth`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing export write-path isolation and step-up auth.
/// * `use_biometric` - `true` to authenticate via enrolled biometric split-secret re-derivation.
/// * `current_password` - Optional Master Password when `use_biometric` is `false`.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
/// * `format` - Target [`coyote_vault_daemon::ExportFormat`] (`Kdbx`, `OnePux`, or `Csv`).
/// * `out_path` - Destination archive path (must not exist or overlap `data_dir`/`state_dir`).
/// * `kdbx_password` - Required non-empty archive encryption password when `format` is `Kdbx`.
/// * `include_trashed` - Whether trashed items should be included in the exported archive.
///
/// # Returns
/// * `Ok(DaemonResponse)` reporting exported item/attachment counts, or `Err(String)` on existing
///   file collision, protected-path overlap, missing `.kdbx` password, or failed step-up auth.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub(super) async fn export_vault(
    state: State<'_, DesktopState>,
    use_biometric: bool,
    current_password: Option<SensitiveString>,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    format: coyote_vault_daemon::ExportFormat,
    out_path: PathBuf,
    kdbx_password: Option<SensitiveString>,
    include_trashed: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let out_path = validate_export_write_path(&state, out_path, format)?;
        let kdbx_password = match format {
            coyote_vault_daemon::ExportFormat::Kdbx => {
                let password = kdbx_password.ok_or_else(|| {
                    "KeePass (.kdbx) export requires an archive password".to_owned()
                })?;
                Some(secret(password, false)?)
            }
            coyote_vault_daemon::ExportFormat::CxfEncrypted => {
                let password = kdbx_password.ok_or_else(|| {
                    "Encrypted FIDO CXF (.coyote-cxf) export requires an export passphrase"
                        .to_owned()
                })?;
                Some(secret(password, false)?)
            }
            _ => None,
        };
        let auth = step_up_auth_from_args(
            &state,
            use_biometric,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let result = send(
            &state,
            DaemonRequest::ExportVaultToPath {
                auth,
                format,
                out_path: out_path.clone(),
                kdbx_password,
                include_trashed,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        } else {
            state.approve_reveal_path(&out_path);
        }
        result
    })
}

/// Reads an external PEM or OpenSSH private-key file (`<= 128 KiB`, non-symlink, outside protected
/// state and `data_dir`), normalizes `\r\n`/`\r` line endings to `\n` inside [`Zeroizing`]
/// buffers, verifies a `-----BEGIN ` header, and returns a [`SensitiveString`].
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external private-key read-path isolation.
/// * `key_path` - Filesystem path to the PEM/OpenSSH private-key file.
///
/// # Returns
/// * `Ok(SensitiveString)` containing normalized UTF-8 private-key text, or `Err(String)` on
///   symlink, protected extension/root, invalid UTF-8, control characters, or missing PEM header.
#[tauri::command]
pub(super) async fn read_private_key_file(
    state: State<'_, DesktopState>,
    key_path: PathBuf,
) -> Result<SensitiveString, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        require_unlocked_session(&state)?;
        let key_path = validate_private_key_path(&state, key_path)?;
        let metadata = std::fs::metadata(&key_path).map_err(command_error)?;
        if metadata.len() == 0 || !metadata.is_file() || metadata.len() > 131_072 {
            return Err(
                "private key must be a non-empty regular UTF-8 file no larger than 128 KiB".into(),
            );
        }
        let bytes = Zeroizing::new(std::fs::read(&key_path).map_err(command_error)?);
        let text = Zeroizing::new(
            std::str::from_utf8(bytes.as_slice())
                .map_err(|_| "private key must contain UTF-8 text")?
                .to_owned(),
        );
        let mut normalized = Zeroizing::new(String::with_capacity(text.len()));
        let mut characters = text.chars().peekable();
        while let Some(character) = characters.next() {
            if character == '\r' {
                if characters.peek() == Some(&'\n') {
                    characters.next();
                }
                normalized.push('\n');
            } else {
                normalized.push(character);
            }
        }
        text_boundary(&normalized, "private key", 131_072, true, true)?;
        if !normalized.contains("-----BEGIN ") {
            return Err(
                "private key file does not contain a PEM / OpenSSH -----BEGIN header".into(),
            );
        }
        Ok(SensitiveString::new(normalized.as_str()))
    })
    .await
}

/// Decodes an authenticator `otpauth://totp/...` URI from an external QR code image file using
/// native OS QR decoders.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external read-path isolation.
/// * `image_path` - Filesystem path to the TOTP QR code image (`<= 16 MiB`).
///
/// # Returns
/// * `Ok(SensitiveString)` holding the `otpauth://totp` URI, or `Err(String)` if native decoding
///   is unavailable or no TOTP URI was found in the image.
#[tauri::command]
pub(super) async fn decode_totp_qr_image_file(
    state: State<'_, DesktopState>,
    image_path: PathBuf,
) -> Result<SensitiveString, String> {
    {
        let inner_state = state.inner().clone();
        run_blocking(move || require_unlocked_session(&inner_state)).await?;
    }
    let decoded = decode_raw_qr_image_file(state, image_path).await?;
    decoded
        .as_str()
        .lines()
        .map(str::trim)
        .find(|line| {
            line.get(..14)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://totp"))
        })
        .map(SensitiveString::new)
        .ok_or_else(|| "no TOTP authenticator URI was found in this image".into())
}

/// Reads an external PNG, JPEG, or WebP QR image file (`<= 8 MiB`) outside protected directories
/// into a zeroizing `data:<mime>;base64,...` URL for in-WebView `BarcodeDetector` fallback.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external read-path isolation.
/// * `image_path` - Filesystem path to the PNG, JPEG, or WebP image file.
///
/// # Returns
/// * `Ok(SensitiveString)` containing the Base64 data URL, or `Err(String)` on unsupported image
///   extension, size overflow, or protected-directory overlap.
#[tauri::command]
pub(super) async fn read_qr_image_data_url(
    state: State<'_, DesktopState>,
    image_path: PathBuf,
) -> Result<SensitiveString, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let image_path = validate_external_read_path(&state, image_path, "QR image input")?;
        let metadata = std::fs::metadata(&image_path).map_err(command_error)?;
        let extension = image_path
            .extension()
            .and_then(|extension| extension.to_str())
            .map(str::to_ascii_lowercase);
        let mime = match extension.as_deref() {
            Some("png") => "image/png",
            Some("jpg" | "jpeg") => "image/jpeg",
            Some("webp") => "image/webp",
            _ => return Err("choose a PNG, JPEG, or WebP QR image".into()),
        };
        if metadata.len() == 0 || !metadata.is_file() || metadata.len() > 8 * 1024 * 1024 {
            return Err("QR image must be a non-empty regular file no larger than 8 MiB".into());
        }
        let bytes = Zeroizing::new(std::fs::read(&image_path).map_err(command_error)?);
        use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD};
        Ok(SensitiveString::new(format!(
            "data:{mime};base64,{}",
            STANDARD.encode(bytes.as_slice())
        )))
    })
    .await
}

/// Decodes a live camera PNG frame (`<= 4 MiB` Base64) in memory via macOS CoreImage
/// `QR_MEMORY_SCRIPT` without writing temporary files to disk, extracting any valid `CYQ1`
/// Recovery Kit code.
///
/// # Arguments
/// * `png_base64` - Base64-encoded PNG camera frame wrapped in [`SensitiveString`].
///
/// # Returns
/// * `Ok(Some(SensitiveString))` when a valid `CYQ1` QR code is detected on macOS, `Ok(None)` when
///   no `CYQ1` code is present in the frame (or on non-macOS targets using WebView detection), or
///   `Err(String)` if the frame exceeds `4 MiB` or the decoder times out.
#[tauri::command]
pub(super) async fn decode_qr_png_base64(
    png_base64: SensitiveString,
) -> Result<Option<SensitiveString>, String> {
    run_blocking(move || {
        if png_base64.as_str().len() > 4 * 1024 * 1024 {
            return Err("camera QR frame exceeds the 4 MiB boundary".into());
        }
        #[cfg(target_os = "macos")]
        {
            let mut command = Command::new("/usr/bin/osascript");
            command.args(["-l", "JavaScript", "-e", QR_MEMORY_SCRIPT]);
            let output = command_stdout(command, Some(png_base64.as_str().as_bytes()))?;
            Ok(decoded_output(output).ok())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = png_base64;
            Ok(None)
        }
    })
    .await
}

/// Normalizes and validates an item website URL into a safe `http://` or `https://` browser target.
///
/// Rejects non-HTTP(S) schemes (`javascript:`, `file:`, `data:`, custom schemes), embedded
/// `user:pass@` authority credentials, CLI flag-injection leading hyphens, quotes/whitespace/bidi
/// controls, invalid ports, and malformed hostnames or IPv6 literals, defaulting bare domains
/// (and `localhost:port`) to `https://`.
///
/// # Arguments
/// * `raw` - Raw stored website URL string from a vault item.
///
/// # Returns
/// * `Ok(String)` normalized `http://` or `https://` URL safe to pass to OS browser launchers, or
///   `Err(String)` if empty, oversized (`> 2048` bytes), or unsafe.
pub(super) fn normalize_browser_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("this item does not have a valid website URL".into());
    }
    if trimmed.chars().any(|character| {
        character.is_control()
            || character.is_whitespace()
            || is_bidi_control(character)
            || matches!(character, '"' | '\'' | '<' | '>' | '`' | '\\')
    }) {
        return Err("website URL contains unsupported characters".into());
    }

    let (had_explicit_scheme, normalized) = if let Some((scheme, rest)) = trimmed.split_once("://")
    {
        let lower_scheme = scheme.to_ascii_lowercase();
        if lower_scheme != "https" && lower_scheme != "http" {
            return Err("only http and https website URLs can be opened in a browser".into());
        }
        (true, format!("{lower_scheme}://{rest}"))
    } else {
        if let Some((prefix, rest)) = trimmed.split_once(':') {
            let authority_tail = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let valid_host_port = !prefix.is_empty()
                && !authority_tail.is_empty()
                && authority_tail
                    .parse::<u16>()
                    .is_ok_and(|port_num| port_num > 0);
            let looks_like_uri_scheme = prefix
                .chars()
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic())
                && prefix
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'));
            if looks_like_uri_scheme && !valid_host_port {
                return Err("only http and https website URLs can be opened in a browser".into());
            }
        }
        (false, format!("https://{trimmed}"))
    };

    let after_scheme = normalized
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or_default();
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err("website URL must include a valid host without embedded credentials".into());
    }

    let (host, port, is_ipv6) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip, remainder) = bracketed
            .split_once(']')
            .ok_or_else(|| "website URL has an invalid IPv6 host".to_owned())?;
        let port = if remainder.is_empty() {
            None
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            Some(port_str)
        } else {
            return Err("website URL has invalid trailing authority characters".into());
        };
        (ip, port, true)
    } else if let Some((host_part, port_part)) = authority.split_once(':') {
        (host_part, Some(port_part), false)
    } else {
        (authority, None, false)
    };

    if let Some(port_str) = port
        && !port_str.parse::<u16>().is_ok_and(|port_num| port_num > 0)
    {
        return Err("website URL has an invalid port or unsupported URI scheme".into());
    }

    if is_ipv6 {
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("website URL has an invalid IPv6 address".into());
        }
    } else {
        let first = host
            .chars()
            .next()
            .ok_or_else(|| "website URL must include a hostname".to_owned())?;
        if !first.is_ascii_alphanumeric()
            || host.ends_with('-')
            || host.contains("..")
            || !host
                .chars()
                .all(|ch| ch.is_alphanumeric() || ch == '.' || ch == '-')
        {
            return Err("website URL has an invalid hostname".into());
        }
        if !had_explicit_scheme && !host.contains('.') && !host.eq_ignore_ascii_case("localhost") {
            return Err("website URL must include a domain name (for example example.com)".into());
        }
    }
    Ok(normalized)
}

/// Launches the host operating system's default web browser for an already-normalized `http://` or
/// `https://` URL using a trusted system binary (`/usr/bin/open` on macOS, `System32\rundll32.exe`
/// on Windows, or trusted-directory `xdg-open` on Linux).
///
/// # Arguments
/// * `url` - Validated `http://` or `https://` URL produced by [`normalize_browser_url`].
///
/// # Returns
/// * `Ok(())` when the OS launcher succeeds within [`CLIPBOARD_HELPER_TIMEOUT`], or `Err(String)`
///   if the launcher binary is unavailable or fails.
pub(super) fn open_validated_browser_url(url: &str) -> Result<(), String> {
    let mut command;
    #[cfg(target_os = "macos")]
    {
        command = Command::new("/usr/bin/open");
        command.arg(url);
    }
    #[cfg(target_os = "windows")]
    {
        let rundll32 = windows_system_binary(r"System32\rundll32.exe")?;
        command = Command::new(rundll32);
        command.arg("url.dll,FileProtocolHandler").arg(url);
    }
    #[cfg(target_os = "linux")]
    {
        let xdg_open = resolve_trusted_linux_system_binary("xdg-open")
            .ok_or_else(|| "trusted xdg-open binary is unavailable".to_owned())?;
        command = Command::new(xdg_open);
        command.arg(url);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = url;
        return Err("opening websites is unsupported on this platform".into());
    }
    let (status, _) = run_desktop_command_bounded(command, None, false, CLIPBOARD_HELPER_TIMEOUT)?;
    if status.success() {
        Ok(())
    } else {
        Err("the operating system could not open this website in your default browser".into())
    }
}

/// Fetches vault item `id`'s non-secret metadata from `coyoted`, validates its stored website URL
/// through [`normalize_browser_url`], and opens it in the user's default system browser without
/// exposing `http://` or `https://` literals in WebView frontend code.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - [`Uuid`] of the vault item whose website URL should be opened.
///
/// # Returns
/// * `Ok(())` once the browser launcher succeeds, or `Err(String)` if locked, missing a URL,
///   failing URL validation, or rejected by the OS launcher.
#[tauri::command]
pub(super) async fn open_item_url(state: State<'_, DesktopState>, id: Uuid) -> Result<(), String> {
    desktop_command!(state, {
        let response = send(
            &state,
            DaemonRequest::GetItem {
                id,
                reveal: false,
                step_up_auth: None,
            },
        )?;
        let raw_url = match &response {
            DaemonResponse::Item { item } => item
                .url
                .as_deref()
                .ok_or_else(|| "this item does not have a website URL".to_owned())?,
            _ => return Err("unexpected daemon response when reading item URL".into()),
        };
        let validated = normalize_browser_url(raw_url)?;
        open_validated_browser_url(&validated)
    })
}
