// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! `#![forbid(unsafe_code)]` handle-based `UniFFI` mobile controller ([`CoyoteMobileVault`])
//! orchestrating `coyote-vault-core` and `coyote-vault-integrations` for iOS and Android.
//!
//! Security & performance invariants:
//! - Holds decrypted `Vault` and `ZeroizeOnDrop` `ItemSummary` projections strictly in Rust memory
//!   while unlocked; `lock()` immediately drops and zeroizes all vault keys and summaries.
//! - Enforces the `10-in-10s` Anti-Harvesting Velocity Guard across every secret-bearing mobile
//!   operation (`get_login_detail`, `get_item_secret`, `generate_totp`, `autofill_fill_credential`),
//!   persisting `<state_dir>/harvest-lock.flag` (`0600`) and cold-locking before releasing target `#10`.
//! - Screens password submissions pre-slot via [`verify_mobile_distress_candidate`], quiescing all
//!   in-memory SQLite WAL handles (`guard.unlocked = None`) **before** [`execute_verified_mobile_distress`]
//!   neutralizes local credentials and SQLite headers while returning opaque [`MobileVaultError::AuthenticationFailed`].

#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{
    VaultError,
    autofill::{
        AutofillMatchRank, ParsedAutofillOrigin, PassphraseGeneratorSpec, PasswordGeneratorSpec,
        generate_eff_passphrase, generate_random_password, match_stored_url_against_origin,
        record_matches_autofill_origin,
    },
    crypto::{DerivedAeadEnvelope, KdfParams, aead_open_with_subkey, aead_seal_with_subkey},
    emergency::{
        EmergencyCapsuleBody, EmergencyCapsuleParams, EmergencyLocatorReply,
        EmergencyRecoveryRequest, EmergencyShareChallenge, EmergencyShareReply,
        GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS, PendingGuardianClaim, compute_emergency_request_id,
        shamir_combine_key, unseal_emergency_bootstrap,
    },
    envelope::{
        CustomField, CustomFieldKind, ItemDetails, ItemType, ProviderMode, RecordKind, VaultRecord,
    },
    keyfile::{derive_keyfile_slices_factor, generate_keyfile_bytes},
    memory::{LockedHybridSeed, LockedKey},
    pqc::{HybridPublicKey, RecipientKeyBundle, derive_public_key_from_seed},
    recovery_qr::{open_recovery_qr, seal_recovery_seed},
    sharing::FolderInviteEnvelope,
    ssh::generate_openssh_keypair,
    storage::{
        BootstrapOptions, EmergencyPolicySpec, GuardianEnrollmentInput, ItemSummary,
        NewSlotEnrollment, UnlockFactors, Vault,
    },
    sync::{
        BootstrapKdfProfile, HlcTimestamp, SYNC_OBJECT_BYTES_V1, blind_channel_id_hex,
        derive_sync_root_key, hex_lower,
    },
    totp::TotpConfig,
};
use coyote_vault_integrations::{ProviderRegistry, RandomAliasKind};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    keystore::{
        MAX_MOBILE_PASSWORD_BYTES, MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE,
        PRIMARY_DEVICE_KEY_ACCOUNT, PRIMARY_EMERGENCY_CEREMONY_ACCOUNT, clear_harvest_lock_flag,
        clear_mobile_distress_pin, create_and_seal_device_key, create_private_dir,
        enroll_mobile_distress_pin, enrolled_biometric_slot_ids, execute_verified_mobile_distress,
        has_enrolled_biometric_slot, has_harvest_lock_flag, load_biometric_split_halves,
        load_device_key_factor, persist_biometric_split_halves, persist_harvest_lock_flag,
        seal_device_key_material, verify_mobile_distress_candidate, wipe_biometric_directory,
        wipe_mobile_emergency_ceremony_artifacts, write_private_file_atomic, zero_wipe_and_unlink,
    },
    mobile_sync::{
        DirectoryBlindPoolTransport, find_bootstrap_capsule_frame,
        find_latest_emergency_capsule_on_transport, flush_capsules_and_quantize,
        ingest_old_channel_for_emergency_cutover, list_bounded_channel_ids,
        publish_emergency_cutover_channel, sync_vault_with_transport,
    },
    models::{
        MobileAutofillCandidate, MobileAutofillCredential, MobileBlindPoolTransport,
        MobileCustomField, MobileEmergencyCeremonyStatus, MobileEmergencyChallenge,
        MobileEmergencyInvite, MobileEmergencyRequestInspection, MobileEmergencyStatus,
        MobileGuardianInput, MobileGuardianPassView, MobileItemSummary, MobileItemType,
        MobileLoginDetail, MobileSecretField, MobileSecureStore, MobileSshKeyAlgorithm,
        MobileSshKeypair, MobileSyncReport, MobileTotpCode, MobileVaultCreated, MobileVaultError,
        MobileVaultStatus,
    },
};

/// Sliding window (`10` seconds) for the mobile Anti-Harvesting Velocity Guard.
const MOBILE_HARVEST_WINDOW: Duration = Duration::from_secs(10);
/// Distinct secret-bearing target threshold (`10` items) triggering immediate cold-lock.
const MOBILE_HARVEST_MAX_TARGETS: usize = 10;
/// OWASP RFC 9106 Argon2id floor (`19,456 KiB` = `19 MiB`) used exclusively for 256-bit+512-bit
/// high-entropy biometric split-secret slots so iOS AutoFill extensions stay `< 20 MB` Jetsam RAM.
const BIOMETRIC_AUTOFILL_M_COST_KIB: u32 = 19_456;
/// Time-to-live (`7` days) for an in-progress Trusted Contact Emergency Recovery ceremony.
const MOBILE_EMERGENCY_CEREMONY_TTL_SECS: i64 = 7 * 24 * 3600;
/// Maximum encrypted `<state_dir>/emergency-recovery/active.bin` byte size (`256 KiB`).
const MAX_MOBILE_CEREMONY_FILE_BYTES: u64 = 256 * 1024;
/// Subkey label sealing `<state_dir>/emergency-recovery/active.bin`.
const MOBILE_CEREMONY_STATE_SUBKEY: &[u8] = b"coyote:v1:cnsa2:mobile-emergency-ceremony-subkey";
/// Associated Data authenticating `<state_dir>/emergency-recovery/active.bin`.
const MOBILE_CEREMONY_STATE_AAD: &[u8] = b"coyote:v1:cnsa2:mobile-emergency-ceremony-aad:v1";

/// JSON contact card format matching Desktop/CLI `.coyote-contact` exports.
#[derive(Serialize, Deserialize)]
struct PortableContactCard {
    version: u8,
    label_hint: Option<String>,
    fingerprint: String,
    public_key: RecipientKeyBundle,
}

/// Discovered `0x07` Emergency Capsule stored inside [`PersistedMobileEmergencyCeremony`].
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct DiscoveredMobileEmergencyCapsule {
    channel_hex: String,
    capsule_object_id: [u8; 16],
    capsule_body: EmergencyCapsuleBody,
}

/// Sealed pre-auth Trusted Contact Emergency Recovery state persisted at
/// `<state_dir>/emergency-recovery/active.bin`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PersistedMobileEmergencyCeremony {
    #[zeroize(skip)]
    format_version: u8,
    requester_note: Option<String>,
    #[zeroize(skip)]
    created_at_unix: i64,
    #[zeroize(skip)]
    expires_at_unix: i64,
    recovery_seed_base64: String,
    discovered: Option<DiscoveredMobileEmergencyCapsule>,
    collected_shares: Vec<(u8, [u8; 32])>,
}

/// Unlocked in-memory session state inside [`CoyoteMobileVault`].
struct UnlockedMobileState {
    vault: Vault,
    summaries: Vec<ItemSummary>,
    summary_epoch: u64,
    recent_secret_accesses: VecDeque<(Instant, Uuid)>,
}

/// Internal mutex-protected state of [`CoyoteMobileVault`].
struct MobileControllerInner {
    state_dir: PathBuf,
    vault_path: PathBuf,
    store: Arc<dyn MobileSecureStore>,
    providers: ProviderRegistry,
    use_testing_kdf: bool,
    locked_by_harvest_guard: bool,
    guardian_claim_timers: HashMap<(Uuid, [u8; 32]), (i64, Instant)>,
    unlocked: Option<UnlockedMobileState>,
}

/// Opaque, thread-safe `UniFFI` vault controller shared by Coyote iOS and Coyote Android.
#[derive(uniffi::Object)]
pub struct CoyoteMobileVault {
    inner: Mutex<MobileControllerInner>,
}

#[uniffi::export]
impl CoyoteMobileVault {
    /// Constructs a [`CoyoteMobileVault`] rooted at `state_dir` (e.g., iOS App Group
    /// `group.com.coyote.vault` container or Android `context.noBackupFilesDir`) backed by `store`.
    ///
    /// # Arguments
    /// * `state_dir` - Private app/group directory where `vaults/primary.vault` resides.
    /// * `store` - Platform [`MobileSecureStore`] callback bridge.
    ///
    /// # Returns
    /// * `Ok(Arc<CoyoteMobileVault>)` or `Err(MobileVaultError)`.
    #[uniffi::constructor]
    pub fn new(
        state_dir: String,
        store: Box<dyn MobileSecureStore>,
    ) -> Result<Arc<Self>, MobileVaultError> {
        Self::build_internal(PathBuf::from(state_dir), Arc::from(store), false)
    }

    /// Returns the current non-secret lock, item-count, biometric, sync, and emergency posture.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MobileVaultStatus)` or `Err(MobileVaultError)`.
    pub fn status(&self) -> Result<MobileVaultStatus, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        if has_harvest_lock_flag(&guard.state_dir) {
            guard.unlocked = None;
            guard.locked_by_harvest_guard = true;
        }
        let vault_exists = is_nonempty_regular_file(&guard.vault_path);
        let locked_by_harvest = guard.locked_by_harvest_guard;
        let bio_enrolled =
            vault_exists && !locked_by_harvest && has_enrolled_biometric_slot(&guard.state_dir);

        if let Some(ref mut active) = guard.unlocked {
            refresh_summaries_if_needed(active)?;
            let active_count = u32::try_from(
                active
                    .summaries
                    .iter()
                    .filter(|s| s.trashed_at_unix.is_none())
                    .count(),
            )
            .unwrap_or(u32::MAX);
            let channel = active.vault.sync_channel_id_hex().ok();
            let fp = Some(active.vault.public_key().short_fingerprint());
            let sl_configured = active
                .vault
                .integration_settings()
                .map(|s| {
                    s.simplelogin_mode == ProviderMode::Byok
                        && s.simplelogin_api_key
                            .as_deref()
                            .is_some_and(|k| !k.trim().is_empty())
                })
                .unwrap_or(false);
            let emg_active = active
                .vault
                .emergency_policy()
                .ok()
                .flatten()
                .is_some_and(|p| p.active);
            return Ok(MobileVaultStatus {
                vault_exists,
                unlocked: true,
                biometric_enrolled: bio_enrolled,
                locked_by_harvest_guard: locked_by_harvest,
                active_item_count: active_count,
                blind_channel_id: channel,
                public_key_fingerprint: fp,
                simplelogin_configured: sl_configured,
                emergency_recovery_active: emg_active,
            });
        }

        Ok(MobileVaultStatus {
            vault_exists,
            unlocked: false,
            biometric_enrolled: bio_enrolled,
            locked_by_harvest_guard: locked_by_harvest,
            active_item_count: 0,
            blind_channel_id: None,
            public_key_fingerprint: None,
            simplelogin_configured: false,
            emergency_recovery_active: false,
        })
    }

    /// Initializes a brand-new encrypted vault, seals its 512-bit Device Key inside
    /// [`MobileSecureStore`], optionally enrolls biometric AutoFill, publishes the initial `512 KiB`
    /// blind pool (`Quantum: 8`, `>= 3` decoys) when `initial_transport` is provided, and returns
    /// the immutable 37-byte `CYQ1` Recovery Kit.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `master_password` - User's chosen Master Password.
    /// * `device_label` - Human-readable mobile device label (e.g., `"iPhone"` or `"Pixel"`).
    /// * `enroll_biometric` - Whether to immediately enroll a hardware-biometric AutoFill slot.
    /// * `initial_transport` - Optional [`MobileBlindPoolTransport`] to seed the Vault Data Folder.
    ///
    /// # Returns
    /// * `Ok(MobileVaultCreated)` carrying the `CYQ1` QR matrix and grouped code, or `Err(MobileVaultError)`.
    pub fn create_vault(
        &self,
        master_password: String,
        device_label: String,
        enroll_biometric: bool,
        initial_transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<MobileVaultCreated, MobileVaultError> {
        let pw_zero = Zeroizing::new(master_password);
        validate_password_input(&pw_zero)?;
        let clean_label = sanitize_label(&device_label, "Mobile Device");

        let mut guard = self.lock_inner()?;
        guard.unlocked = None;
        if is_nonempty_regular_file(&guard.vault_path) {
            return Err(MobileVaultError::InvalidInput {
                reason: "A local vault cache already exists in this container.".to_owned(),
            });
        }
        remove_sqlite_and_sidecars(&guard.vault_path);
        if let Some(parent) = guard.vault_path.parent() {
            create_private_dir(parent)?;
        }

        let keyfile_factor =
            create_and_seal_device_key(guard.store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let kdf_params = make_human_kdf(guard.use_testing_kdf)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());

        let mut vault = match Vault::init_with_enrollment(
            &guard.vault_path,
            NewSlotEnrollment {
                label: clean_label.clone(),
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                yubikey: None,
                kdf_params,
            },
        ) {
            Ok(v) => v,
            Err(err) => {
                let _ = guard.store.delete_secret(
                    crate::keystore::MOBILE_SLOT_KEY_SERVICE.to_owned(),
                    PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
                );
                remove_sqlite_and_sidecars(&guard.vault_path);
                return Err(err.into());
            }
        };

        let mut bio_ok = false;
        if enroll_biometric {
            bio_ok = enroll_biometric_internal(
                &mut vault,
                &guard.state_dir,
                guard.store.as_ref(),
                &secret_pw,
                &keyfile_factor,
                &clean_label,
            )
            .is_ok();
        }

        if let Some(ref transport) = initial_transport {
            let _ = sync_vault_with_transport(&mut vault, transport.as_ref())?;
        }

        let seed = vault.recovery_seed()?;
        let qr = seal_recovery_seed(&seed)?;
        let channel_id = vault.sync_channel_id_hex()?;
        let fp = vault.public_key().short_fingerprint();
        let summaries = vault.list_summaries()?;
        let epoch = vault.items_mutation_epoch();

        let _ = clear_harvest_lock_flag(&guard.state_dir);
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(UnlockedMobileState {
            vault,
            summaries,
            summary_epoch: epoch,
            recent_secret_accesses: VecDeque::new(),
        });

        Ok(MobileVaultCreated {
            blind_channel_id: channel_id,
            recovery_compact_code: qr.compact_code.clone(),
            recovery_grouped_code: qr.grouped_code.clone(),
            recovery_qr_size: u32::try_from(qr.qr_size).unwrap_or(41),
            recovery_qr_modules: qr.qr_modules.clone(),
            public_key_fingerprint: fp,
            biometric_enrolled: bio_ok,
        })
    }

    /// Connects this mobile device to an existing synced Vault Data Folder using the user's
    /// immutable 37-byte `CYQ1` Recovery Kit and current Master Password, staging into a temporary
    /// `.vault` cache first and refusing unauthenticated overwrite when `primary.vault` already exists.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - [`MobileBlindPoolTransport`] pointing at the user's Vault Data Folder.
    /// * `recovery_qr_code` - Scanned or pasted `CYQ1` Recovery Kit code.
    /// * `master_password` - Current Master Password authenticating the Setup Capsule.
    /// * `enroll_biometric` - Whether to immediately enroll a hardware-biometric AutoFill slot.
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` once bootstrapped and synchronized, or `Err(MobileVaultError)`.
    pub fn connect_vault_with_cyq1(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        recovery_qr_code: String,
        master_password: String,
        enroll_biometric: bool,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let qr_zero = Zeroizing::new(recovery_qr_code);
        let pw_zero = Zeroizing::new(master_password);
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        // Refuse unauthenticated overwrite before reading or writing any state!
        let (vaults_dir, use_testing_kdf) = {
            let guard = self.lock_inner()?;
            if is_nonempty_regular_file(&guard.vault_path) {
                return Err(MobileVaultError::InvalidInput {
                    reason: "A local vault already exists on this device. Reset the existing vault after authenticating before pairing another folder.".to_owned(),
                });
            }
            let dir = guard
                .vault_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| guard.state_dir.join("vaults"));
            (dir, guard.use_testing_kdf)
        };
        create_private_dir(&vaults_dir)?;

        let recovery_seed =
            open_recovery_qr(qr_zero.trim()).map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let sync_root = derive_sync_root_key(recovery_seed.expose())?;
        let channel_hex = blind_channel_id_hex(&sync_root, SYNC_OBJECT_BYTES_V1)?;
        let capsule_frame = find_bootstrap_capsule_frame(
            transport.as_ref(),
            &channel_hex,
            &sync_root,
            pw_zero.as_bytes(),
        )?;

        let device_key_material = generate_keyfile_bytes()?;
        let staged_trimmed = Zeroizing::new(device_key_material.trim_ascii().to_owned());
        let staged_canonical = Zeroizing::new(format!("{}\n", staged_trimmed.as_str()));
        let staged_factor = derive_keyfile_slices_factor(&[staged_canonical.as_bytes()])?;
        let kdf_params = make_human_kdf(use_testing_kdf)?;
        let staging_path = vaults_dir.join(format!(".bootstrap-{}.vault", Uuid::new_v4()));

        let report = {
            let mut staged_vault = match Vault::create_from_bootstrap_capsule(
                &staging_path,
                pw_zero.as_bytes(),
                &recovery_seed,
                &capsule_frame,
                kdf_params,
                &staged_factor,
            ) {
                Ok(v) => v,
                Err(err) => {
                    remove_sqlite_and_sidecars(&staging_path);
                    return Err(err.into());
                }
            };
            match sync_vault_with_transport(&mut staged_vault, transport.as_ref()) {
                Ok(rep) => rep,
                Err(err) => {
                    drop(staged_vault);
                    remove_sqlite_and_sidecars(&staging_path);
                    return Err(err);
                }
            }
            // `staged_vault` drops here so zero SQLite WAL handles remain open before `fs::rename`!
        };
        remove_sidecars_only(&staging_path);
        drop(staged_factor);

        let mut guard = self.lock_inner()?;
        if is_nonempty_regular_file(&guard.vault_path) {
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::InvalidInput {
                reason: "A local vault already exists on this device. Reset the existing vault after authenticating before pairing another folder.".to_owned(),
            });
        }
        guard.unlocked = None;
        remove_sqlite_and_sidecars(&guard.vault_path);
        wipe_biometric_directory(&guard.state_dir, guard.store.as_ref());
        let _ =
            clear_mobile_distress_pin(&guard.state_dir, guard.store.as_ref(), &guard.vault_path);

        if let Err(err) = fs::rename(&staging_path, &guard.vault_path) {
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }

        let keyfile_factor = match seal_device_key_material(
            guard.store.as_ref(),
            PRIMARY_DEVICE_KEY_ACCOUNT,
            device_key_material.as_str(),
        ) {
            Ok(f) => f,
            Err(err) => {
                remove_sqlite_and_sidecars(&guard.vault_path);
                return Err(err);
            }
        };

        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let mut vault = Vault::open_with_factors(
            &guard.vault_path,
            UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .map_err(|err| {
            remove_sqlite_and_sidecars(&guard.vault_path);
            let _ = guard.store.delete_secret(
                crate::keystore::MOBILE_SLOT_KEY_SERVICE.to_owned(),
                PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
            );
            MobileVaultError::from(err)
        })?;

        if enroll_biometric {
            let _ = enroll_biometric_internal(
                &mut vault,
                &guard.state_dir,
                guard.store.as_ref(),
                &secret_pw,
                &keyfile_factor,
                "Mobile Biometrics",
            );
        }

        let summaries = vault.list_summaries()?;
        let epoch = vault.items_mutation_epoch();
        let _ = clear_harvest_lock_flag(&guard.state_dir);
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(UnlockedMobileState {
            vault,
            summaries,
            summary_epoch: epoch,
            recent_secret_accesses: VecDeque::new(),
        });
        Ok(report)
    }

    /// Convenience wrapper around [`Self::connect_vault_with_cyq1`] accepting a local POSIX
    /// directory path (for security-scoped folder mounts and tests).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Local Vault Data Folder path.
    /// * `recovery_qr_code` - Scanned or pasted `CYQ1` code.
    /// * `master_password` - Current Master Password.
    /// * `enroll_biometric` - Whether to enroll biometric AutoFill.
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub fn connect_vault_directory_with_cyq1(
        &self,
        data_dir_path: String,
        recovery_qr_code: String,
        master_password: String,
        enroll_biometric: bool,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.connect_vault_with_cyq1(
            Box::new(transport),
            recovery_qr_code,
            master_password,
            enroll_biometric,
        )
    }

    /// Authenticates `current_master_password` + 512-bit Device Key (screening pre-slot for any
    /// enrolled Distress PIN first) and resets the local mobile vault cache without touching `data_dir`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` once local credentials and `primary.vault` are removed, or `Err(MobileVaultError)`.
    pub fn reset_local_vault(
        &self,
        current_master_password: String,
    ) -> Result<(), MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        if !is_nonempty_regular_file(&guard.vault_path) {
            guard.unlocked = None;
            remove_sqlite_and_sidecars(&guard.vault_path);
            return Ok(());
        }
        screen_distress_quiescing_guard(&mut guard, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let keyfile_factor =
            load_device_key_factor(guard.store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        if let Some(ref active) = guard.unlocked {
            active
                .vault
                .verify_slot(UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                })
                .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        } else {
            let _ = Vault::open_with_factors(
                &guard.vault_path,
                UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        }

        guard.unlocked = None;
        guard.locked_by_harvest_guard = false;
        guard.guardian_claim_timers.clear();
        let _ =
            clear_mobile_distress_pin(&guard.state_dir, guard.store.as_ref(), &guard.vault_path);
        wipe_biometric_directory(&guard.state_dir, guard.store.as_ref());
        let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
        let _ = clear_harvest_lock_flag(&guard.state_dir);
        let _ = guard.store.delete_secret(
            crate::keystore::MOBILE_SLOT_KEY_SERVICE.to_owned(),
            PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
        );
        remove_sqlite_and_sidecars(&guard.vault_path);
        Ok(())
    }

    /// Unlocks the local mobile vault using the user's Master Password + OS-sealed 512-bit Device
    /// Key, screening pre-slot for any enrolled Emergency Distress PIN first.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `master_password` - Submitted Master Password (or Distress PIN under coercion).
    ///
    /// # Returns
    /// * `Ok(MobileVaultStatus)` on unlock, or opaque `Err(MobileVaultError::AuthenticationFailed)`.
    pub fn unlock_with_password(
        &self,
        master_password: String,
    ) -> Result<MobileVaultStatus, MobileVaultError> {
        let pw_zero = Zeroizing::new(master_password);
        let mut guard = self.lock_inner()?;
        // Drop any open SQLite handle prior to pre-slot Distress check so header shredding cannot block.
        guard.unlocked = None;
        if !is_nonempty_regular_file(&guard.vault_path) {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        screen_distress_quiescing_guard(&mut guard, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let keyfile_factor =
            load_device_key_factor(guard.store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let vault = Vault::open_with_factors(
            &guard.vault_path,
            UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .map_err(|_| MobileVaultError::AuthenticationFailed)?;

        let summaries = vault.list_summaries()?;
        let epoch = vault.items_mutation_epoch();
        let _ = clear_harvest_lock_flag(&guard.state_dir);
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(UnlockedMobileState {
            vault,
            summaries,
            summary_epoch: epoch,
            recent_secret_accesses: VecDeque::new(),
        });
        drop(guard);
        self.status()
    }

    /// Enrolls a `< 20 MB` RAM hardware-biometric split-secret AutoFill slot after re-verifying
    /// the human Master Password + 512-bit Device Key (revoking any previously enrolled biometric slot).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `device_label` - Human-readable biometric slot label.
    ///
    /// # Returns
    /// * `Ok(())` once enrolled, or `Err(MobileVaultError)`.
    pub fn enroll_biometric_autofill(
        &self,
        current_master_password: String,
        device_label: String,
    ) -> Result<(), MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        screen_distress_quiescing_guard(&mut guard, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let state_dir = guard.state_dir.clone();
        let store = Arc::clone(&guard.store);
        let keyfile_factor = load_device_key_factor(store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let label = sanitize_label(&device_label, "Mobile Biometrics");
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        enroll_biometric_internal(
            &mut active.vault,
            &state_dir,
            store.as_ref(),
            &secret_pw,
            &keyfile_factor,
            &label,
        )
    }

    /// Unlocks the vault via the hardware-biometric split-secret slot (`19 MiB` RFC 9106 Argon2id
    /// floor, `< 20 MB` Jetsam RAM for iOS `ASCredentialProviderViewController` and Android
    /// `CoyoteAutofillService`), failing closed if the persistent `harvest-lock.flag` requires a
    /// human Master Password unlock.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `prompt` - Localized OS biometric prompt string.
    ///
    /// # Returns
    /// * `Ok(MobileVaultStatus)` on unlock, or `Err(MobileVaultError)`.
    pub fn unlock_with_biometric_fast(
        &self,
        prompt: String,
    ) -> Result<MobileVaultStatus, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        if guard.locked_by_harvest_guard || has_harvest_lock_flag(&guard.state_dir) {
            guard.unlocked = None;
            guard.locked_by_harvest_guard = true;
            return Err(MobileVaultError::HarvestLocked);
        }
        guard.unlocked = None;
        if !is_nonempty_regular_file(&guard.vault_path) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let (slot_id, os_half, file_factor) =
            load_biometric_split_halves(&guard.state_dir, guard.store.as_ref(), &prompt)?;
        let vault = Vault::open_with_factors(
            &guard.vault_path,
            UnlockFactors {
                master_password: &os_half,
                keyfile_factor: &file_factor,
                hardware_provider: None,
                target_slot_id: Some(slot_id),
            },
        )
        .map_err(|_| MobileVaultError::AuthenticationFailed)?;

        let summaries = vault.list_summaries()?;
        let epoch = vault.items_mutation_epoch();
        guard.unlocked = Some(UnlockedMobileState {
            vault,
            summaries,
            summary_epoch: epoch,
            recent_secret_accesses: VecDeque::new(),
        });
        drop(guard);
        self.status()
    }

    /// Immediately locks the vault, dropping and zeroizing all in-memory `DEK`s, subkeys, and
    /// cached item summaries.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `()`.
    pub fn lock(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.unlocked = None;
        }
    }

    /// Enrolls an Emergency Distress PIN after re-verifying the current Master Password + Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `distress_pin` - New Emergency Distress PIN (`>= 8` chars, distinct from Master Password).
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn set_distress_pin(
        &self,
        current_master_password: String,
        distress_pin: String,
    ) -> Result<(), MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let pin_zero = Zeroizing::new(distress_pin);
        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        screen_distress_quiescing_guard(&mut guard, &cur_zero)?;
        if cur_zero.is_empty() || cur_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        let use_test_kdf = guard.use_testing_kdf;

        let keyfile_factor = load_device_key_factor(store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(cur_zero.as_str().to_owned());
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        active.vault.verify_slot(UnlockFactors {
            master_password: &secret_pw,
            keyfile_factor: &keyfile_factor,
            hardware_provider: None,
            target_slot_id: None,
        })?;
        let kdf = make_human_kdf(use_test_kdf)?;
        enroll_mobile_distress_pin(
            &state_dir,
            store.as_ref(),
            &vault_path,
            cur_zero.as_str(),
            pin_zero.as_str(),
            kdf,
        )
    }

    /// Clears any enrolled Emergency Distress PIN after re-verifying the current Master Password.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn clear_distress_pin(
        &self,
        current_master_password: String,
    ) -> Result<(), MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        screen_distress_quiescing_guard(&mut guard, &cur_zero)?;
        if cur_zero.is_empty() || cur_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        let keyfile_factor = load_device_key_factor(store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(cur_zero.as_str().to_owned());
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        active.vault.verify_slot(UnlockFactors {
            master_password: &secret_pw,
            keyfile_factor: &keyfile_factor,
            hardware_provider: None,
            target_slot_id: None,
        })?;
        clear_mobile_distress_pin(&state_dir, store.as_ref(), &vault_path)
    }

    /// Queries paginated, non-secret item summaries from unlocked RAM (`0` SQLite decrypts on warm hits).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `search_query` - Optional case-insensitive conjunctive search query.
    /// * `category` - Optional [`MobileItemType`] filter.
    /// * `favorites_only` - Restrict results to favorited items.
    /// * `include_trashed` - When `true`, returns only Trash items; when `false`, active items only.
    /// * `offset` - Zero-based pagination offset.
    /// * `limit` - Maximum items returned (`1..=200`).
    ///
    /// # Returns
    /// * `Ok(Vec<MobileItemSummary>)` or `Err(MobileVaultError)`.
    pub fn query_items(
        &self,
        search_query: Option<String>,
        category: Option<MobileItemType>,
        favorites_only: bool,
        include_trashed: bool,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<MobileItemSummary>, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        refresh_summaries_if_needed(active)?;
        let tokens: Vec<String> = search_query
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .take(16)
            .map(str::to_lowercase)
            .collect();
        let target_type = category.map(ItemType::from);
        let capped_limit = (limit as usize).clamp(1, 200);
        let skip_n = offset as usize;

        let mut matched: Vec<&ItemSummary> = active
            .summaries
            .iter()
            .filter(|s| {
                if s.trashed_at_unix.is_some() != include_trashed {
                    return false;
                }
                if favorites_only && !s.favorite {
                    return false;
                }
                if let Some(kind) = target_type
                    && s.item_type != kind
                {
                    return false;
                }
                if !tokens.is_empty() {
                    let hay = format!(
                        "{} {} {} {} {}",
                        s.title.to_lowercase(),
                        s.username.to_lowercase(),
                        s.subtitle.to_lowercase(),
                        s.url.as_deref().unwrap_or("").to_lowercase(),
                        s.tags.join(" ").to_lowercase()
                    );
                    if !tokens.iter().all(|tok| hay.contains(tok)) {
                        return false;
                    }
                }
                true
            })
            .collect();

        matched.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
        });

        Ok(matched
            .into_iter()
            .skip(skip_n)
            .take(capped_limit)
            .map(summary_to_mobile)
            .collect())
    }

    /// Ranks non-secret login autofill candidates for a validated `https://`, loopback `http://`,
    /// or signed Android APK `android://<64-hex-sha256>@<package>` origin in `0` SQLite decrypts.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_origin` - Web URL/origin or `android://<cert_sha256>@<package>` identifier.
    /// * `search_query` - Optional user filter string.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileAutofillCandidate>)` or `Err(MobileVaultError)`.
    pub fn autofill_candidates_for_origin(
        &self,
        request_origin: String,
        search_query: Option<String>,
    ) -> Result<Vec<MobileAutofillCandidate>, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let needle = search_query
            .map(|q| q.trim().to_lowercase())
            .filter(|q| !q.is_empty());
        let now_unix = current_unix_secs();

        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        refresh_summaries_if_needed(active)?;

        let mut ranked: Vec<(AutofillMatchRank, &ItemSummary)> = Vec::new();
        for s in &active.summaries {
            if s.item_type != ItemType::Login
                || s.trashed_at_unix.is_some()
                || s.expires_at_unix.is_some_and(|exp| exp <= now_unix)
            {
                continue;
            }
            let Some(url) = s.url.as_deref() else {
                continue;
            };
            let Some(rank) = match_stored_url_against_origin(url, &parsed_origin) else {
                continue;
            };
            if let Some(ref q) = needle {
                let hit = s.title.to_lowercase().contains(q)
                    || s.username.to_lowercase().contains(q)
                    || url.to_lowercase().contains(q);
                if !hit {
                    continue;
                }
            }
            ranked.push((rank, s));
        }

        ranked.sort_by(|(ra, sa), (rb, sb)| {
            rb.cmp(ra)
                .then_with(|| sb.favorite.cmp(&sa.favorite))
                .then_with(|| sb.updated_at_unix.cmp(&sa.updated_at_unix))
                .then_with(|| sa.title.cmp(&sb.title))
        });

        Ok(ranked
            .into_iter()
            .take(64)
            .map(|(rank, s)| MobileAutofillCandidate {
                item_id: s.id.to_string(),
                title: s.title.clone(),
                username: s.username.clone(),
                url: s.url.clone(),
                has_totp: s.has_totp,
                favorite: s.favorite,
                match_rank: match rank {
                    AutofillMatchRank::ExactOrigin => "exact_origin".to_owned(),
                    AutofillMatchRank::Subdomain => "subdomain".to_owned(),
                    AutofillMatchRank::RegistrableDomain => "registrable_domain".to_owned(),
                },
            })
            .collect())
    }

    /// Decrypts a single login credential for iOS/Android OS AutoFill strictly after enforcing the
    /// `10-in-10s` Velocity Guard and re-verifying `record_matches_autofill_origin` in Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_origin` - Validated `https://`, loopback `http://`, or `android://<sha256>@<pkg>` origin.
    /// * `item_id` - Requested login item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileAutofillCredential)` or `Err(MobileVaultError)` (`HarvestLocked` on 10th burst target).
    pub fn autofill_fill_credential(
        &self,
        request_origin: String,
        item_id: String,
    ) -> Result<MobileAutofillCredential, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let uuid = parse_uuid(&item_id)?;
        let now_unix = current_unix_secs();

        let mut guard = self.lock_inner()?;
        check_and_record_velocity_guard(&mut guard, uuid)?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        if record.item_type != ItemType::Login
            || record.trashed_at_unix.is_some()
            || record_matches_autofill_origin(&record, &parsed_origin).is_none()
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let totp_code = record
            .totp
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .and_then(|raw| TotpConfig::parse(raw).ok())
            .and_then(|cfg| cfg.generate_at(u64::try_from(now_unix).unwrap_or(0)).ok())
            .map(|snap| snap.code.as_str().to_owned());

        Ok(MobileAutofillCredential {
            item_id: uuid.to_string(),
            title: record.title.clone(),
            username: record.username.clone(),
            password: record.password.clone(),
            totp_code,
        })
    }

    /// Decrypts a single item's full detail view under the `10-in-10s` Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileLoginDetail)` or `Err(MobileVaultError)`.
    pub fn get_login_detail(&self, item_id: String) -> Result<MobileLoginDetail, MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        check_and_record_velocity_guard(&mut guard, uuid)?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        let custom_fields = record
            .custom_fields
            .iter()
            .map(|cf| MobileCustomField {
                label: cf.label.clone(),
                kind: match cf.kind {
                    CustomFieldKind::Text => "text".to_owned(),
                    CustomFieldKind::Hidden => "hidden".to_owned(),
                    CustomFieldKind::Url => "url".to_owned(),
                    CustomFieldKind::ItemLink => "item_link".to_owned(),
                },
                value: cf.value.clone(),
            })
            .collect();
        Ok(MobileLoginDetail {
            item_id: uuid.to_string(),
            revision: record.revision,
            title: record.title.clone(),
            username: record.username.clone(),
            password: record.password.clone(),
            url: record.url.clone(),
            notes: record.notes.clone(),
            has_totp: record.totp.is_some(),
            favorite: record.favorite,
            tags: record.tags.clone(),
            custom_fields,
        })
    }

    /// Decrypts a single secret field for concealed/expiring clipboard copy under the `10-in-10s`
    /// Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    /// * `field` - Requested [`MobileSecretField`].
    ///
    /// # Returns
    /// * `Ok(String)` decrypted secret value, or `Err(MobileVaultError)`.
    pub fn get_item_secret(
        &self,
        item_id: String,
        field: MobileSecretField,
    ) -> Result<String, MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        check_and_record_velocity_guard(&mut guard, uuid)?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        let value = match field {
            MobileSecretField::PasswordOrPrimary => match record.item_type {
                ItemType::SecureNote => record.notes.clone().unwrap_or_default(),
                ItemType::PaymentCard => match &record.details {
                    Some(ItemDetails::PaymentCard(c)) => c.card_number.clone(),
                    _ => String::new(),
                },
                ItemType::SshKey => match &record.details {
                    Some(ItemDetails::SshKey(s)) => s.private_key.clone(),
                    _ => String::new(),
                },
                _ => record.password.clone(),
            },
            MobileSecretField::Notes => record.notes.clone().unwrap_or_default(),
            MobileSecretField::CardCvv => match &record.details {
                Some(ItemDetails::PaymentCard(c)) => c.cvv.clone().unwrap_or_default(),
                _ => String::new(),
            },
            MobileSecretField::CardPin => match &record.details {
                Some(ItemDetails::PaymentCard(c)) => c.pin.clone().unwrap_or_default(),
                _ => String::new(),
            },
            MobileSecretField::CustomField { index } => record
                .custom_fields
                .get(index as usize)
                .map(|f| f.value.clone())
                .unwrap_or_default(),
        };
        if value.is_empty() {
            return Err(MobileVaultError::NotFound);
        }
        Ok(value)
    }

    /// Generates the current live TOTP verification code for `item_id` under the `10-in-10s` Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileTotpCode)` or `Err(MobileVaultError)`.
    pub fn generate_totp(&self, item_id: String) -> Result<MobileTotpCode, MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        check_and_record_velocity_guard(&mut guard, uuid)?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        let raw_totp = record
            .totp
            .as_deref()
            .ok_or_else(|| MobileVaultError::InvalidInput {
                reason: "Item has no 2FA secret configured.".to_owned(),
            })?;
        let snap = TotpConfig::parse(raw_totp)?.generate_now()?;
        Ok(MobileTotpCode {
            code: snap.code.as_str().to_owned(),
            period: snap.period,
            seconds_remaining: snap.seconds_remaining,
            digits: snap.digits,
        })
    }

    /// Creates or updates a login item (`item_id = None` creates a new item; `Some(uuid)` updates
    /// an existing [`ItemType::Login`] record, rejecting non-Login item types), wrapping transient
    /// secrets in `Zeroizing` and updating the in-memory summary cache in `O(1)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Optional existing Login item UUID string to update.
    /// * `title` - Login title (`1..=256` chars).
    /// * `username` - Login username or email.
    /// * `password` - Login password.
    /// * `url` - Optional website URL or `android://<sha256>@<pkg>` URI.
    /// * `totp_uri` - Optional `otpauth://` or Base32 TOTP seed.
    /// * `preserve_existing_totp` - Keep existing TOTP seed when `totp_uri` is `None`.
    /// * `notes` - Optional encrypted notes.
    /// * `favorite` - Favorite flag.
    /// * `tags` - Tag list.
    ///
    /// # Returns
    /// * `Ok(String)` committed item UUID string, or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn save_login(
        &self,
        item_id: Option<String>,
        title: String,
        username: String,
        password: String,
        url: Option<String>,
        totp_uri: Option<String>,
        preserve_existing_totp: bool,
        notes: Option<String>,
        favorite: bool,
        tags: Vec<String>,
    ) -> Result<String, MobileVaultError> {
        let pw_zero = Zeroizing::new(password);
        let totp_zero = totp_uri.map(Zeroizing::new);
        let notes_zero = notes.map(Zeroizing::new);
        let clean_title = title.trim();
        if clean_title.is_empty() {
            return Err(MobileVaultError::InvalidInput {
                reason: "Item title cannot be empty.".to_owned(),
            });
        }
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };

        let target_id = match item_id {
            Some(ref raw) if !raw.trim().is_empty() => Some(parse_uuid(raw)?),
            _ => None,
        };

        let mut record = if let Some(existing_id) = target_id {
            let loaded = active.vault.get_item(&existing_id)?;
            if loaded.kind != RecordKind::Real || loaded.item_type != ItemType::Login {
                return Err(MobileVaultError::InvalidInput {
                    reason: "save_login can only update Login items.".to_owned(),
                });
            }
            loaded
        } else {
            VaultRecord {
                kind: RecordKind::Real,
                revision: 1,
                title: clean_title.to_owned(),
                username: username.trim().to_owned(),
                password: String::new(),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: None,
                notes: None,
                updated_at_unix: current_unix_secs(),
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                hlc: HlcTimestamp::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
            }
        };

        record.title = clean_title.to_owned();
        record.username = username.trim().to_owned();
        record.password = pw_zero.as_str().to_owned();
        record.url = url.map(|u| u.trim().to_owned()).filter(|u| !u.is_empty());
        record.notes = notes_zero
            .as_ref()
            .filter(|n| !n.is_empty())
            .map(|n| n.as_str().to_owned());
        if let Some(ref new_totp) = totp_zero {
            let trimmed = new_totp.trim();
            record.totp = if trimmed.is_empty() {
                None
            } else {
                let _ = TotpConfig::parse(trimmed)?;
                Some(trimmed.to_owned())
            };
        } else if !preserve_existing_totp {
            record.totp = None;
        }
        record.favorite = favorite;
        record.tags = tags
            .into_iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();
        let _: &[CustomField] = &record.custom_fields;

        let commit_res = if let Some(id) = target_id {
            active.vault.update_item(&id, &record).map(|_| id)
        } else {
            active.vault.add_item(&record)
        };
        record.zeroize();
        let committed_id = commit_res?;

        upsert_cached_summary(active, &committed_id)?;
        Ok(committed_id.to_string())
    }

    /// Moves `item_id` into encrypted Trash (or restores it when `trashed == false`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Target item UUID string.
    /// * `trashed` - `true` to move to Trash; `false` to restore.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn set_item_trashed(&self, item_id: String, trashed: bool) -> Result<(), MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        if trashed {
            let _ = active.vault.trash_item_with_summary(&uuid)?;
        } else {
            let _ = active.vault.restore_item_with_summary(&uuid)?;
        }
        upsert_cached_summary(active, &uuid)?;
        Ok(())
    }

    /// Creates a new owner-managed post-quantum Shared Folder (`RecordKind::SharedFolder`) so
    /// mobile devices can collaborate over `<data_dir>/<shared_channel>/` `0x05`/`0x06` pools.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_name` - Shared folder title (`1..=256` chars).
    ///
    /// # Returns
    /// * `Ok(String)` created shared folder UUID string, or `Err(MobileVaultError)`.
    pub fn create_shared_folder(&self, folder_name: String) -> Result<String, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let folder_id = active.vault.create_shared_folder(folder_name.trim())?;
        Ok(folder_id.to_string())
    }

    /// Invites a recipient `.coyote-contact` JSON card to owner-managed Shared Folder `folder_id`
    /// and returns the serialized [`FolderInviteEnvelope`] JSON.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_id` - Shared folder UUID string.
    /// * `member_label` - Human-readable member label (`1..=64` chars).
    /// * `contact_card_json` - Recipient's `.coyote-contact` JSON card.
    ///
    /// # Returns
    /// * `Ok(String)` serialized [`FolderInviteEnvelope`] JSON, or `Err(MobileVaultError)`.
    pub fn invite_shared_folder_member_json(
        &self,
        folder_id: String,
        member_label: String,
        contact_card_json: String,
    ) -> Result<String, MobileVaultError> {
        let fid = parse_uuid(&folder_id)?;
        let card: PortableContactCard = serde_json::from_str(&contact_card_json).map_err(|_| {
            MobileVaultError::InvalidInput {
                reason: "Invalid .coyote-contact JSON.".to_owned(),
            }
        })?;
        let pk = card.public_key.to_public_key()?;
        if pk.short_fingerprint() != card.fingerprint.trim().to_ascii_lowercase() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let envelope = active.vault.invite_folder_member(
            &fid,
            &sanitize_label(&member_label, "Member"),
            &card.public_key,
        )?;
        serde_json::to_string(&envelope).map_err(|_| MobileVaultError::InvalidInput {
            reason: "Failed to serialize shared-folder invite.".to_owned(),
        })
    }

    /// Accepts a serialized [`FolderInviteEnvelope`] JSON into this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `invite_json` - Serialized [`FolderInviteEnvelope`] JSON from the folder owner.
    ///
    /// # Returns
    /// * `Ok(String)` accepted shared folder UUID string, or `Err(MobileVaultError)`.
    pub fn accept_shared_folder_invite_json(
        &self,
        invite_json: String,
    ) -> Result<String, MobileVaultError> {
        let inv_zero = Zeroizing::new(invite_json);
        let envelope: FolderInviteEnvelope = serde_json::from_str(inv_zero.trim())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let folder_id = active.vault.accept_folder_invite(&envelope)?;
        Ok(folder_id.to_string())
    }

    /// Assigns `item_id` into Shared Folder `folder_id` (or removes it when `folder_id` is `None`)
    /// after verifying non-biometric human Step-Up credentials (`Master Password + Device Key`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `item_id` - Item UUID string.
    /// * `folder_id` - Optional target Shared Folder UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once updated, or `Err(MobileVaultError)`.
    pub fn assign_item_to_shared_folder(
        &self,
        current_master_password: String,
        item_id: String,
        folder_id: Option<String>,
    ) -> Result<(), MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let iid = parse_uuid(&item_id)?;
        let target_fid = match folder_id {
            Some(ref raw) if !raw.trim().is_empty() => Some(parse_uuid(raw)?),
            _ => None,
        };

        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        screen_distress_quiescing_guard(&mut guard, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let store = Arc::clone(&guard.store);
        let keyfile_factor = load_device_key_factor(store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        active.vault.verify_slot(UnlockFactors {
            master_password: &secret_pw,
            keyfile_factor: &keyfile_factor,
            hardware_provider: None,
            target_slot_id: None,
        })?;
        let mut record = active.vault.get_item(&iid)?;
        record.folder_id = target_fid;
        if target_fid.is_some() {
            record.personal_folder_id = None;
        }
        let update_res = active.vault.update_item(&iid, &record);
        record.zeroize();
        let _ = update_res?;
        upsert_cached_summary(active, &iid)?;
        Ok(())
    }

    /// Generates an unbiased CSPRNG random password in Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `length` - Password length (`12..=128`).
    /// * `uppercase` - Include `A..=Z`.
    /// * `digits` - Include `2..=9`.
    /// * `symbols` - Include ASCII symbols.
    ///
    /// # Returns
    /// * `Ok(String)` generated password, or `Err(MobileVaultError)`.
    pub fn generate_password(
        &self,
        length: u8,
        uppercase: bool,
        digits: bool,
        symbols: bool,
    ) -> Result<String, MobileVaultError> {
        let out = generate_random_password(&PasswordGeneratorSpec {
            length: usize::from(length),
            lowercase: true,
            uppercase,
            digits,
            symbols,
        })?;
        Ok(out.as_str().to_owned())
    }

    /// Generates an unbiased CSPRNG EFF Short Wordlist #2 passphrase in Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `words` - Number of words (`4..=12`).
    /// * `capitalize` - Title-case each word.
    /// * `include_number` - Append a random digit.
    ///
    /// # Returns
    /// * `Ok(String)` generated passphrase, or `Err(MobileVaultError)`.
    pub fn generate_passphrase(
        &self,
        words: u8,
        capitalize: bool,
        include_number: bool,
    ) -> Result<String, MobileVaultError> {
        let out = generate_eff_passphrase(&PassphraseGeneratorSpec {
            words: usize::from(words),
            separator: '-',
            capitalize,
            include_number,
        })?;
        Ok(out.as_str().to_owned())
    }

    /// Generates an OpenSSH (`Ed25519`, `ECDSA-P256`, or `ECDSA-P384`) keypair in pure Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `algorithm` - Requested [`MobileSshKeyAlgorithm`].
    /// * `comment` - Optional OpenSSH key comment.
    ///
    /// # Returns
    /// * `Ok(MobileSshKeypair)` or `Err(MobileVaultError)`.
    pub fn generate_ssh_keypair(
        &self,
        algorithm: MobileSshKeyAlgorithm,
        comment: Option<String>,
    ) -> Result<MobileSshKeypair, MobileVaultError> {
        let generated = generate_openssh_keypair(algorithm.into(), comment.as_deref())?;
        Ok(MobileSshKeypair {
            key_type: generated.key_type,
            public_key: generated.public_key,
            private_key: generated.private_key.as_str().to_owned(),
            fingerprint: generated.fingerprint,
        })
    }

    /// Stores or clears a synced BYOK SimpleLogin API key inside `system:integrations:v1`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `api_key` - Optional SimpleLogin API key (`None` or empty disables BYOK SimpleLogin).
    /// * `custom_base_url` - Optional custom SimpleLogin HTTPS host.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn configure_simplelogin(
        &self,
        api_key: Option<String>,
        custom_base_url: Option<String>,
    ) -> Result<(), MobileVaultError> {
        let key_zero = api_key.map(Zeroizing::new);
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let mut settings = active.vault.integration_settings()?;
        match key_zero
            .as_ref()
            .map(|k| Zeroizing::new(k.trim().to_owned()))
            .filter(|k| !k.is_empty())
        {
            Some(clean_key) => {
                settings.simplelogin_mode = ProviderMode::Byok;
                settings.simplelogin_api_key = Some(clean_key);
                settings.simplelogin_base_url = custom_base_url
                    .map(|u| u.trim().to_owned())
                    .filter(|u| !u.is_empty());
            }
            None => {
                settings.simplelogin_mode = ProviderMode::Disabled;
                settings.simplelogin_api_key = None;
            }
        }
        let _ = active.vault.set_integration_settings(settings)?;
        Ok(())
    }

    /// Mints a random SimpleLogin email alias using the SSRF-hardened `rustls` integration client.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `note` - Optional domain/context note attached to the alias.
    ///
    /// # Returns
    /// * `Ok(String)` created email alias address, or `Err(MobileVaultError)`.
    pub fn create_simplelogin_alias(
        &self,
        note: Option<String>,
    ) -> Result<String, MobileVaultError> {
        let (settings, registry_settings) = {
            let guard = self.lock_inner()?;
            let Some(ref active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let s = active.vault.integration_settings()?;
            let provider =
                guard
                    .providers
                    .alias_provider(&s)
                    .map_err(|e| MobileVaultError::Network {
                        reason: e.to_string(),
                    })?;
            (s, provider)
        };
        drop(settings);
        let created = registry_settings
            .create_random(RandomAliasKind::Word, note.as_deref())
            .map_err(|e| MobileVaultError::Network {
                reason: e.to_string(),
            })?;
        Ok(created.alias.clone())
    }

    /// Synchronizes the unlocked mobile vault against a callback [`MobileBlindPoolTransport`]
    /// (used for iOS `NSFileCoordinator` iCloud folders and Android SAF `DocumentFile` trees).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - Platform [`MobileBlindPoolTransport`].
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub fn sync_with_transport(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let report = sync_vault_with_transport(&mut active.vault, transport.as_ref())?;
        refresh_summaries_if_needed(active)?;
        Ok(report)
    }

    /// Synchronizes the unlocked mobile vault against a local POSIX directory.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Path to the Vault Data Folder.
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub fn sync_directory(
        &self,
        data_dir_path: String,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.sync_with_transport(Box::new(transport))
    }

    /// Exports this vault's authenticated post-quantum `.coyote-contact` public-key card as JSON
    /// so another Coyote user can enroll this mobile vault as a Trusted Contact.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `label_hint` - Optional human-readable display name hint.
    ///
    /// # Returns
    /// * `Ok(String)` serialized `.coyote-contact` JSON, or `Err(MobileVaultError)`.
    pub fn export_contact_card_json(
        &self,
        label_hint: Option<String>,
    ) -> Result<String, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let pk = active.vault.public_key();
        let card = PortableContactCard {
            version: 1,
            label_hint: label_hint
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            fingerprint: pk.short_fingerprint(),
            public_key: RecipientKeyBundle::from_public_key(pk),
        };
        serde_json::to_string_pretty(&card).map_err(|_| MobileVaultError::InvalidInput {
            reason: "Failed to serialize contact card.".to_owned(),
        })
    }

    /// Configures `ADR-036` Trusted Contact Emergency Recovery (`2-of-3`, `1-of-1`, up to `8`
    /// contacts) after re-verifying the human Master Password + Device Key, immediately flushing
    /// the `0x07` Emergency Capsule and Quantum-8 decoys when `transport` is provided.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `owner_display_name` - Owner name displayed on contacts' Guardian Passes.
    /// * `threshold` - Quorum `M` (`1..=guardians.len()`).
    /// * `cooldown_hours` - Waiting timer (`0 | 24 | 48 | 72`).
    /// * `verification_question` - Optional personal live-call prompt.
    /// * `guardians` - Enrolled contacts (`1..=8`) with their `.coyote-contact` JSON cards.
    /// * `transport` - Optional [`MobileBlindPoolTransport`] flushing `0x07` immediately when configured.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileEmergencyInvite>)` containing `CYGI1-...` tokens, or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn configure_emergency_recovery(
        &self,
        current_master_password: String,
        owner_display_name: String,
        threshold: u8,
        cooldown_hours: u16,
        verification_question: Option<String>,
        guardians: Vec<MobileGuardianInput>,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<Vec<MobileEmergencyInvite>, MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut parsed_guardians = Vec::with_capacity(guardians.len());
        for g in guardians {
            let card: PortableContactCard =
                serde_json::from_str(&g.contact_card_json).map_err(|_| {
                    MobileVaultError::InvalidInput {
                        reason: format!("Invalid .coyote-contact JSON for '{}'.", g.label),
                    }
                })?;
            let pk = card.public_key.to_public_key()?;
            if pk.short_fingerprint() != card.fingerprint.trim().to_ascii_lowercase() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            parsed_guardians.push(GuardianEnrollmentInput {
                label: g.label,
                public_key_bundle: card.public_key,
            });
        }

        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        screen_distress_quiescing_guard(&mut guard, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let store = Arc::clone(&guard.store);
        let keyfile_factor = load_device_key_factor(store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };

        let configured = active.vault.configure_emergency_recovery(
            UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
            EmergencyPolicySpec {
                owner_display_name,
                threshold,
                cooldown_hours,
                verification_question,
                guardians: parsed_guardians,
            },
            current_unix_secs(),
        )?;

        if let Some(ref pool_transport) = transport {
            let _ = flush_capsules_and_quantize(&mut active.vault, pool_transport.as_ref())?;
        }

        Ok(configured
            .invites
            .into_iter()
            .map(|(meta, token)| MobileEmergencyInvite {
                guardian_index: meta.guardian_index,
                label: meta.label.clone(),
                fingerprint: meta.fingerprint.clone(),
                invite_token: token,
            })
            .collect())
    }

    /// Returns the owner's current Trusted Contact Emergency Recovery policy status.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyStatus)` or `Err(MobileVaultError)`.
    pub fn emergency_recovery_status(&self) -> Result<MobileEmergencyStatus, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        match active.vault.emergency_policy()? {
            Some(policy) if policy.active => Ok(MobileEmergencyStatus {
                active: true,
                policy_epoch: policy.policy_epoch,
                threshold: policy.threshold,
                total_guardians: u8::try_from(policy.guardians.len()).unwrap_or(0),
                cooldown_hours: policy.cooldown_hours,
                verification_question: policy.verification_question.clone(),
                guardian_labels: policy.guardians.iter().map(|g| g.label.clone()).collect(),
            }),
            _ => Ok(MobileEmergencyStatus {
                active: false,
                policy_epoch: 0,
                threshold: 0,
                total_guardians: 0,
                cooldown_hours: 0,
                verification_question: None,
                guardian_labels: Vec::new(),
            }),
        }
    }

    /// Starts a pre-auth Trusted Contact Emergency Recovery ceremony on a recovering mobile device,
    /// generating a fresh 96-byte hybrid `SK_rec` seed sealed in [`MobileSecureStore`] +
    /// `<state_dir>/emergency-recovery/active.bin` and returning the `CYER1-...` request token +
    /// 4-Word Safety Phrase.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `requester_note` - Optional short context note (`<= 80` chars) displayed to contacts.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` carrying `CYER1-...` and SAS words, or `Err(MobileVaultError)`.
    pub fn begin_emergency_recovery(
        &self,
        requester_note: Option<String>,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let sk_rec = LockedHybridSeed::generate()?;
        let pk_rec = derive_public_key_from_seed(&sk_rec);
        let req = EmergencyRecoveryRequest::new(&pk_rec, None, requester_note)?;
        let now_unix = current_unix_secs();
        let expires_at_unix = now_unix
            .checked_add(MOBILE_EMERGENCY_CEREMONY_TTL_SECS)
            .ok_or_else(|| MobileVaultError::InvalidInput {
                reason: "Ceremony expiry timestamp overflow.".to_owned(),
            })?;
        let ceremony = PersistedMobileEmergencyCeremony {
            format_version: 1,
            requester_note: req.requester_note.clone(),
            created_at_unix: now_unix,
            expires_at_unix,
            recovery_seed_base64: STANDARD_NO_PAD.encode(sk_rec.expose()),
            discovered: None,
            collected_shares: Vec::new(),
        };

        let guard = self.lock_inner()?;
        save_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref(), &ceremony, true)?;
        project_mobile_ceremony_status(Some(&ceremony))
    }

    /// Returns the status of any unexpired Trusted Contact Emergency Recovery ceremony on this device.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` (`active = false` if none exists), or `Err(MobileVaultError)`.
    pub fn emergency_recovery_ceremony_status(
        &self,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let guard = self.lock_inner()?;
        let loaded = load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?;
        project_mobile_ceremony_status(loaded.as_ref())
    }

    /// Cancels any active Trusted Contact Emergency Recovery ceremony and zero-wipes `active.bin`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(())`.
    pub fn cancel_emergency_recovery(&self) -> Result<(), MobileVaultError> {
        let guard = self.lock_inner()?;
        let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
        Ok(())
    }

    /// Applies a contact's Step-1 `CYEL1-...` Locator Token to the active mobile recovery ceremony,
    /// decapsulating $K_{\text{loc}}$, scanning `transport` for the highest-`policy_epoch`
    /// authenticated `0x07` Emergency Capsule, and staging its per-contact challenge grants.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - [`MobileBlindPoolTransport`] pointing at the user's Vault Data Folder.
    /// * `locator_token` - Armored `CYEL1-...` Locator Reply from any `1` contact.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` with `locator_applied = true`, or `Err(MobileVaultError)`.
    pub fn apply_emergency_locator(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        locator_token: String,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let tok_zero = Zeroizing::new(locator_token);
        let reply = EmergencyLocatorReply::decode_token(tok_zero.trim())?;

        let (expected_req_id, reply_relationship_id, mut locator_key) = {
            let guard = self.lock_inner()?;
            let Some(ceremony) =
                load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
            else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Begin an emergency recovery ceremony first.".to_owned(),
                });
            };
            let (sk_rec, pk_rec) = mobile_ceremony_keypair(&ceremony)?;
            let req_id = compute_emergency_request_id(&pk_rec);
            let (rel_id, loc_key) = reply.open(&sk_rec, &pk_rec)?;
            (req_id, rel_id, loc_key)
        };

        let found_res =
            find_latest_emergency_capsule_on_transport(transport.as_ref(), &locator_key);
        locator_key.zeroize();
        let (channel_hex, capsule_object_id, body) = found_res?;
        if body.relationship_id != reply_relationship_id {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let guard = self.lock_inner()?;
        let Some(mut ceremony) =
            load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
        else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Emergency recovery ceremony is no longer active.".to_owned(),
            });
        };
        let (_sk_after, pk_after) = mobile_ceremony_keypair(&ceremony)?;
        let after_req_id = compute_emergency_request_id(&pk_after);
        if !bool::from(after_req_id.ct_eq(&expected_req_id)) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let preserve_shares = ceremony.discovered.as_ref().is_some_and(|prev| {
            prev.capsule_object_id == capsule_object_id
                && prev.capsule_body.policy_epoch == body.policy_epoch
                && prev.capsule_body.relationship_id == body.relationship_id
        });
        ceremony.discovered = Some(DiscoveredMobileEmergencyCapsule {
            channel_hex,
            capsule_object_id,
            capsule_body: body,
        });
        if !preserve_shares {
            ceremony.collected_shares.zeroize();
            ceremony.collected_shares.clear();
        }
        save_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref(), &ceremony, false)?;
        project_mobile_ceremony_status(Some(&ceremony))
    }

    /// Convenience wrapper around [`Self::apply_emergency_locator`] accepting a local POSIX
    /// directory path.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Local Vault Data Folder path.
    /// * `locator_token` - Armored `CYEL1-...` Locator Reply.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` or `Err(MobileVaultError)`.
    pub fn apply_emergency_locator_directory(
        &self,
        data_dir_path: String,
        locator_token: String,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.apply_emergency_locator(Box::new(transport), locator_token)
    }

    /// Issues all per-contact Step-2 `CYEC1-...` Share Challenge Tickets extracted from the
    /// discovered `0x07` Emergency Capsule without exposing `sealed_bootstrap_box`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileEmergencyChallenge>)` (`1..=total_guardians`), or `Err(MobileVaultError)`.
    pub fn issue_emergency_share_challenges(
        &self,
    ) -> Result<Vec<MobileEmergencyChallenge>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ceremony) =
            load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
        else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Begin an emergency recovery ceremony first.".to_owned(),
            });
        };
        let Some(ref disc) = ceremony.discovered else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Apply a contact Locator Token (CYEL1) before issuing share challenges."
                    .to_owned(),
            });
        };
        let (_sk_rec, pk_rec) = mobile_ceremony_keypair(&ceremony)?;
        let challenges =
            EmergencyShareChallenge::extract_all_from_capsule(&disc.capsule_body, &pk_rec)?;
        let mut out = Vec::with_capacity(challenges.len());
        for challenge in challenges {
            let received = ceremony
                .collected_shares
                .iter()
                .any(|(idx, _)| *idx == challenge.grant.guardian_index);
            out.push(MobileEmergencyChallenge {
                guardian_index: challenge.grant.guardian_index,
                recipient_fingerprint: hex_lower(&challenge.grant.recipient_fingerprint),
                cooldown_hours: challenge.grant.policy_cooldown_hours,
                challenge_token: challenge.encode_token()?,
                reply_received: received,
            });
        }
        Ok(out)
    }

    /// Collects and authenticates a contact's Step-2 `CYRS1-...` Share Reply into the active mobile
    /// recovery ceremony, deduplicating by `guardian_index` and reporting quorum readiness.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `share_reply_token` - Armored `CYRS1-...` Share Reply from a contact.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` with updated `ready_to_complete`, or `Err(MobileVaultError)`.
    pub fn collect_emergency_share(
        &self,
        share_reply_token: String,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let tok_zero = Zeroizing::new(share_reply_token);
        let reply = EmergencyShareReply::decode_token(tok_zero.trim())?;

        let guard = self.lock_inner()?;
        let Some(mut ceremony) =
            load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
        else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Begin an emergency recovery ceremony first.".to_owned(),
            });
        };
        let (sk_rec, pk_rec) = mobile_ceremony_keypair(&ceremony)?;
        let expected_req_id = compute_emergency_request_id(&pk_rec);
        if !bool::from(reply.request_id.ct_eq(&expected_req_id)) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref disc) = ceremony.discovered else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Apply a contact Locator Token (CYEL1) before collecting share replies."
                    .to_owned(),
            });
        };
        if reply.relationship_id != disc.capsule_body.relationship_id
            || reply.policy_epoch != disc.capsule_body.policy_epoch
            || !disc
                .capsule_body
                .guardian_grants
                .iter()
                .any(|g| g.guardian_index == reply.guardian_index)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let expected_params = EmergencyCapsuleParams {
            relationship_id: disc.capsule_body.relationship_id,
            policy_epoch: disc.capsule_body.policy_epoch,
            threshold: disc.capsule_body.threshold,
            total_guardians: disc.capsule_body.total_guardians,
            cooldown_hours: disc.capsule_body.cooldown_hours,
            blind_channel_id: disc.capsule_body.blind_channel_id,
            object_bytes: disc.capsule_body.object_bytes,
        };
        let (guardian_index, share_bytes) = reply.open(&expected_params, &sk_rec, &pk_rec)?;
        if let Some(existing) = ceremony
            .collected_shares
            .iter_mut()
            .find(|(idx, _)| *idx == guardian_index)
        {
            existing.1 = *share_bytes;
        } else {
            ceremony
                .collected_shares
                .push((guardian_index, *share_bytes));
            ceremony.collected_shares.sort_by_key(|(idx, _)| *idx);
        }
        save_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref(), &ceremony, false)?;
        project_mobile_ceremony_status(Some(&ceremony))
    }

    /// Completes a quorum-satisfied Trusted Contact Emergency Recovery ceremony: reconstructs
    /// $K_{\text{emg}}$ via `GF(256)` Shamir interpolation, unseals `BootstrapPayload`, ingests all
    /// personal, CAS, and Shared Folder frames from `<old_channel>`, executes an immediate
    /// `RotateRecoveryKit` cutover enforcing `recovered_policy_epoch` (`policy_epoch + 1`), uploads
    /// the rotated `0x01` Setup Capsule + `0x03` checkpoint + refreshed `0x07` + Quantum-8 decoys
    /// via `transport`, seals a fresh 512-bit Device Key in [`MobileSecureStore`], and returns the
    /// brand-new `CYQ1` Recovery Kit.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - [`MobileBlindPoolTransport`] pointing at the user's Vault Data Folder.
    /// * `new_master_password` - Newly chosen Master Password.
    /// * `device_label` - Human-readable mobile device label.
    /// * `enroll_biometric` - Whether to enroll a hardware-biometric AutoFill slot.
    ///
    /// # Returns
    /// * `Ok(MobileVaultCreated)` carrying the rotated `CYQ1` kit and `<new_channel_id>`, or `Err(MobileVaultError)`.
    pub fn complete_emergency_recovery(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        new_master_password: String,
        device_label: String,
        enroll_biometric: bool,
    ) -> Result<MobileVaultCreated, MobileVaultError> {
        let pw_zero = Zeroizing::new(new_master_password);
        validate_password_input(&pw_zero)?;
        let clean_label = sanitize_label(&device_label, "Recovered Mobile Device");

        let (vaults_dir, use_testing_kdf, old_channel_hex, capsule_object_id, capsule_body, shares) = {
            let guard = self.lock_inner()?;
            let Some(ceremony) =
                load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
            else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "No active emergency recovery ceremony on this device.".to_owned(),
                });
            };
            let Some(ref disc) = ceremony.discovered else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Apply a contact Locator Token (CYEL1) first.".to_owned(),
                });
            };
            if ceremony.collected_shares.len() < usize::from(disc.capsule_body.threshold) {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Insufficient Trusted Contact recovery shares collected for quorum."
                        .to_owned(),
                });
            }
            let dir = guard
                .vault_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| guard.state_dir.join("vaults"));
            (
                dir,
                guard.use_testing_kdf,
                disc.channel_hex.clone(),
                disc.capsule_object_id,
                disc.capsule_body.clone(),
                Zeroizing::new(ceremony.collected_shares.clone()),
            )
        };
        create_private_dir(&vaults_dir)?;

        let k_emg = shamir_combine_key(shares.as_slice(), capsule_body.threshold)?;
        let bootstrap_payload = unseal_emergency_bootstrap(&capsule_body, &k_emg)?;
        drop(k_emg);

        // Confirm the consumed `0x07` capsule object still exists in `<old_channel_hex>`.
        let old_ids = list_bounded_channel_ids(transport.as_ref(), &old_channel_hex)?;
        if old_ids.binary_search(&capsule_object_id).is_err() {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let device_key_material = generate_keyfile_bytes()?;
        let staged_trimmed = Zeroizing::new(device_key_material.trim_ascii().to_owned());
        let staged_canonical = Zeroizing::new(format!("{}\n", staged_trimmed.as_str()));
        let staged_factor = derive_keyfile_slices_factor(&[staged_canonical.as_bytes()])?;
        let kdf_params = make_human_kdf(use_testing_kdf)?;
        let cutover_profile = if use_testing_kdf {
            BootstrapKdfProfile::Testing
        } else {
            BootstrapKdfProfile::Production
        };
        let secret_new_pw = SecretString::from(pw_zero.as_str().to_owned());
        let staging_path = vaults_dir.join(format!(".recovery-{}.vault", Uuid::new_v4()));

        let qr_bundle = {
            let mut staged_vault = Vault::create_from_emergency_bootstrap(
                &staging_path,
                pw_zero.as_bytes(),
                &bootstrap_payload,
                BootstrapOptions {
                    kdf_params,
                    keyfile_factor: &staged_factor,
                    profile: cutover_profile,
                },
            )?;

            let cutover_step = (|| -> Result<
                coyote_vault_core::recovery_qr::RecoveryQrBundle,
                MobileVaultError,
            > {
                ingest_old_channel_for_emergency_cutover(&mut staged_vault, transport.as_ref())?;
                let _ = staged_vault.clear_unmaterialized_pending_files_for_emergency_cutover()?;
                let _ = capsule_body.policy_epoch.checked_add(1).ok_or_else(|| {
                    MobileVaultError::InvalidInput {
                        reason: "Emergency policy epoch overflow.".to_owned(),
                    }
                })?;
                let slot_id = staged_vault.unlocked_via_slot_id();
                let prepared = staged_vault.prepare_recovery_kit_rotation_for_cutover(
                    UnlockFactors {
                        master_password: &secret_new_pw,
                        keyfile_factor: &staged_factor,
                        hardware_provider: None,
                        target_slot_id: Some(slot_id),
                    },
                    cutover_profile,
                    Some((capsule_body.relationship_id, capsule_body.policy_epoch)),
                )?;
                let minted_chaff =
                    publish_emergency_cutover_channel(transport.as_ref(), &prepared)?;
                Ok(staged_vault.commit_recovery_kit_rotation(prepared, &minted_chaff)?)
            })();

            match cutover_step {
                Ok(qr) => qr,
                Err(err) => {
                    drop(staged_vault);
                    remove_sqlite_and_sidecars(&staging_path);
                    return Err(err);
                }
            }
            // `staged_vault` drops here so zero SQLite WAL handles remain open before `fs::rename`!
        };
        remove_sidecars_only(&staging_path);
        drop(staged_factor);

        let mut guard = self.lock_inner()?;
        guard.unlocked = None;
        guard.guardian_claim_timers.clear();
        let _ =
            clear_mobile_distress_pin(&guard.state_dir, guard.store.as_ref(), &guard.vault_path);
        wipe_biometric_directory(&guard.state_dir, guard.store.as_ref());
        remove_sqlite_and_sidecars(&guard.vault_path);

        if let Err(err) = fs::rename(&staging_path, &guard.vault_path) {
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }

        let keyfile_factor = seal_device_key_material(
            guard.store.as_ref(),
            PRIMARY_DEVICE_KEY_ACCOUNT,
            device_key_material.as_str(),
        )?;

        let mut vault = Vault::open_with_factors(
            &guard.vault_path,
            UnlockFactors {
                master_password: &secret_new_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )?;

        let mut bio_ok = false;
        if enroll_biometric {
            bio_ok = enroll_biometric_internal(
                &mut vault,
                &guard.state_dir,
                guard.store.as_ref(),
                &secret_new_pw,
                &keyfile_factor,
                &clean_label,
            )
            .is_ok();
        }

        let channel_id = vault.sync_channel_id_hex()?;
        let fp = vault.public_key().short_fingerprint();
        let summaries = vault.list_summaries()?;
        let epoch = vault.items_mutation_epoch();

        let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
        let _ = clear_harvest_lock_flag(&guard.state_dir);
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(UnlockedMobileState {
            vault,
            summaries,
            summary_epoch: epoch,
            recent_secret_accesses: VecDeque::new(),
        });

        Ok(MobileVaultCreated {
            blind_channel_id: channel_id,
            recovery_compact_code: qr_bundle.compact_code.clone(),
            recovery_grouped_code: qr_bundle.grouped_code.clone(),
            recovery_qr_size: u32::try_from(qr_bundle.qr_size).unwrap_or(41),
            recovery_qr_modules: qr_bundle.qr_modules.clone(),
            public_key_fingerprint: fp,
            biometric_enrolled: bio_ok,
        })
    }

    /// Convenience wrapper around [`Self::complete_emergency_recovery`] accepting a local POSIX
    /// directory path.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Local Vault Data Folder path.
    /// * `new_master_password` - Newly chosen Master Password.
    /// * `device_label` - Human-readable mobile device label.
    /// * `enroll_biometric` - Whether to enroll biometric AutoFill.
    ///
    /// # Returns
    /// * `Ok(MobileVaultCreated)` or `Err(MobileVaultError)`.
    pub fn complete_emergency_recovery_directory(
        &self,
        data_dir_path: String,
        new_master_password: String,
        device_label: String,
        enroll_biometric: bool,
    ) -> Result<MobileVaultCreated, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.complete_emergency_recovery(
            Box::new(transport),
            new_master_password,
            device_label,
            enroll_biometric,
        )
    }

    /// Accepts a `CYGI1-...` Trusted Contact Pass into this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `invite_token` - Armored `CYGI1-...` invite token.
    ///
    /// # Returns
    /// * `Ok(MobileGuardianPassView)` or `Err(MobileVaultError)`.
    pub fn accept_guardian_invite(
        &self,
        invite_token: String,
    ) -> Result<MobileGuardianPassView, MobileVaultError> {
        let tok_zero = Zeroizing::new(invite_token);
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let (pass_id, meta) = active
            .vault
            .accept_guardian_invite(tok_zero.trim(), current_unix_secs())?;
        Ok(guardian_pass_to_mobile(pass_id, &meta))
    }

    /// Lists all Trusted Contact Passes (`GuardianPass`) stored in this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileGuardianPassView>)` or `Err(MobileVaultError)`.
    pub fn list_guardian_passes(&self) -> Result<Vec<MobileGuardianPassView>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let passes = active.vault.list_guardian_passes()?;
        Ok(passes
            .into_iter()
            .map(|(id, meta)| guardian_pass_to_mobile(id, &meta))
            .collect())
    }

    /// Inspects an incoming `CYER1-...` Emergency Recovery Request and computes its 4-Word Safety
    /// Phrase for live voice/video verification.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_token` - Armored `CYER1-...` token from the recovering vault owner.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyRequestInspection)` or `Err(MobileVaultError)`.
    pub fn inspect_emergency_request(
        &self,
        request_token: String,
    ) -> Result<MobileEmergencyRequestInspection, MobileVaultError> {
        let tok_zero = Zeroizing::new(request_token);
        let (req, pk) = EmergencyRecoveryRequest::decode_token(tok_zero.trim())?;
        let words = req.sas_words(&pk);
        Ok(MobileEmergencyRequestInspection {
            requester_note: req.requester_note.clone(),
            sas_phrase: words.join(" - "),
            recovery_fingerprint: pk.short_fingerprint(),
        })
    }

    /// Starts the mandatory waiting timer (or exports the `CYEL1-...` Step-1 Locator Token once
    /// both wall-clock and monotonic waiting periods have elapsed) after re-verifying the contact's
    /// Master Password + Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    /// * `request_token` - Armored `CYER1-...` request token.
    /// * `current_master_password` - Contact's Master Password.
    ///
    /// # Returns
    /// * `Ok(Option<String>)` containing `Some("CYEL1-...")` when `now >= unlock_at_unix` and the
    ///   in-session monotonic anchor elapsed, or `None` when the waiting timer is still counting down.
    pub fn start_or_approve_guardian_locator(
        &self,
        pass_id: String,
        request_token: String,
        current_master_password: String,
    ) -> Result<Option<String>, MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let req_zero = Zeroizing::new(request_token);
        let pw_zero = Zeroizing::new(current_master_password);
        let (req, recovery_pk) = EmergencyRecoveryRequest::decode_token(req_zero.trim())?;
        let req_id = compute_emergency_request_id(&recovery_pk);
        let req_key = request_anchor_key(&req_id);
        let now_unix = current_unix_secs();

        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        screen_distress_quiescing_guard(&mut guard, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let store = Arc::clone(&guard.store);
        let keyfile_factor = load_device_key_factor(store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let existing_anchor = guard.guardian_claim_timers.get(&(pid, req_key)).copied();

        let (active_claim, next_anchor, mono_ready, token_opt) = {
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            active.vault.verify_slot(UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            })?;
            if recovery_pk == *active.vault.public_key() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Recovery request public key cannot match the guardian vault identity."
                        .to_owned(),
                });
            }
            let (pass, causal_floor) = active.vault.get_guardian_pass_with_floor(&pid)?;
            if req
                .relationship_id
                .is_some_and(|rid| rid != pass.relationship_id)
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS) < causal_floor {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Device clock moved backward during waiting period.".to_owned(),
                });
            }

            let cooldown_secs = i64::from(pass.cooldown_hours).saturating_mul(3600);
            let (claim, anchor_to_set, ready) = match pass.active_claim {
                Some(ref existing) if bool::from(existing.request_id.ct_eq(&req_id)) => {
                    if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                        < existing.last_observed_unix
                    {
                        return Err(MobileVaultError::InvalidInput {
                            reason: "Device clock moved backward during waiting period.".to_owned(),
                        });
                    }
                    let required_unlock = existing
                        .started_at_unix
                        .checked_add(cooldown_secs)
                        .ok_or_else(|| MobileVaultError::InvalidInput {
                            reason: "Waiting timer timestamp overflow.".to_owned(),
                        })?
                        .max(existing.unlocks_at_unix);

                    let (bounded_now, anchor_pair, is_mono_ready) = evaluate_monotonic_claim_window(
                        now_unix,
                        existing.started_at_unix,
                        existing.last_observed_unix,
                        causal_floor,
                        required_unlock,
                        existing_anchor,
                    );
                    let mut refreshed = existing.clone();
                    if bounded_now > refreshed.last_observed_unix {
                        refreshed.last_observed_unix = bounded_now;
                        let _ = active.vault.update_guardian_pass_claim(
                            &pid,
                            Some(refreshed.clone()),
                            bounded_now,
                        )?;
                    }
                    (refreshed, anchor_pair, is_mono_ready)
                }
                _ => {
                    let effective_start = now_unix.max(causal_floor);
                    let unlock_at =
                        effective_start.checked_add(cooldown_secs).ok_or_else(|| {
                            MobileVaultError::InvalidInput {
                                reason: "Waiting timer timestamp overflow.".to_owned(),
                            }
                        })?;
                    let sas_words = req.sas_words(&recovery_pk).map(str::to_owned);
                    let new_claim = PendingGuardianClaim {
                        request_id: req_id,
                        recovery_public_key: req.recovery_public_key.clone(),
                        sas_words,
                        requester_note: req.requester_note.clone(),
                        started_at_unix: effective_start,
                        last_observed_unix: effective_start,
                        unlocks_at_unix: unlock_at,
                    };
                    let _ = active.vault.update_guardian_pass_claim(
                        &pid,
                        Some(new_claim.clone()),
                        effective_start,
                    )?;
                    let anchor_pair = (effective_start, Instant::now());
                    let is_ready = cooldown_secs == 0 && now_unix >= unlock_at;
                    (new_claim, anchor_pair, is_ready)
                }
            };

            let maybe_token = if ready && now_unix >= claim.unlocks_at_unix {
                let claim_pk = claim
                    .recovery_public_key
                    .to_public_key()
                    .map_err(|_| MobileVaultError::AuthenticationFailed)?;
                Some(active.vault.seal_guardian_locator_reply(&pid, &claim_pk)?)
            } else {
                None
            };
            (claim, anchor_to_set, ready, maybe_token)
        };

        let _ = (active_claim, mono_ready);
        guard
            .guardian_claim_timers
            .insert((pid, req_key), next_anchor);
        Ok(token_opt)
    }

    /// Approves a Step-2 `CYEC1-...` Contact Challenge Ticket and returns the `CYRS1-...` Share
    /// Reply once `effective_cooldown_hours = max(pass, grant)` has elapsed against both
    /// `claim.started_at_unix` and the monotonic `Instant` anchor, after re-verifying the contact's
    /// Master Password + Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    /// * `challenge_token` - Armored `CYEC1-...` challenge token.
    /// * `current_master_password` - Contact's Master Password.
    ///
    /// # Returns
    /// * `Ok(String)` containing the `CYRS1-...` share reply token, or `Err(MobileVaultError)`.
    pub fn approve_guardian_share(
        &self,
        pass_id: String,
        challenge_token: String,
        current_master_password: String,
    ) -> Result<String, MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let chal_zero = Zeroizing::new(challenge_token);
        let pw_zero = Zeroizing::new(current_master_password);
        let now_unix = current_unix_secs();

        let (challenge, params, recovery_pk) =
            EmergencyShareChallenge::decode_token(chal_zero.trim())?;
        let expected_req_id = compute_emergency_request_id(&recovery_pk);
        let req_key = request_anchor_key(&expected_req_id);

        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        screen_distress_quiescing_guard(&mut guard, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let store = Arc::clone(&guard.store);
        let keyfile_factor = load_device_key_factor(store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let existing_anchor = guard.guardian_claim_timers.get(&(pid, req_key)).copied();

        let (reply_token, next_anchor) = {
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            active.vault.verify_slot(UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            })?;
            if recovery_pk == *active.vault.public_key() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Recovery request public key cannot match the guardian vault identity."
                        .to_owned(),
                });
            }

            let (pass, causal_floor) = active.vault.get_guardian_pass_with_floor(&pid)?;
            if challenge.relationship_id != pass.relationship_id
                || challenge.grant.guardian_index != pass.guardian_index
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS) < causal_floor {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Device clock moved backward during waiting period.".to_owned(),
                });
            }
            let Some(mut claim) = pass.active_claim.clone() else {
                return Err(MobileVaultError::InvalidInput {
                    reason:
                        "Start and complete the recovery waiting period before approving a share."
                            .to_owned(),
                });
            };
            let claim_pk = claim
                .recovery_public_key
                .to_public_key()
                .map_err(|_| MobileVaultError::AuthenticationFailed)?;
            if !bool::from(claim.request_id.ct_eq(&expected_req_id)) || claim_pk != recovery_pk {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                < claim.last_observed_unix
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Device clock moved backward during waiting period.".to_owned(),
                });
            }

            let effective_cooldown_hours = pass
                .cooldown_hours
                .max(challenge.grant.policy_cooldown_hours);
            let effective_unlock_at = claim
                .started_at_unix
                .checked_add(i64::from(effective_cooldown_hours).saturating_mul(3600))
                .ok_or_else(|| MobileVaultError::InvalidInput {
                    reason: "Waiting timer timestamp overflow.".to_owned(),
                })?
                .max(claim.unlocks_at_unix);

            let (bounded_now, anchor_pair, mono_ready) = evaluate_monotonic_claim_window(
                now_unix,
                claim.started_at_unix,
                claim.last_observed_unix,
                causal_floor,
                effective_unlock_at,
                existing_anchor,
            );
            if now_unix < effective_unlock_at || !mono_ready {
                guard
                    .guardian_claim_timers
                    .insert((pid, req_key), anchor_pair);
                return Err(MobileVaultError::InvalidInput {
                    reason: "Mandatory waiting period has not elapsed yet.".to_owned(),
                });
            }
            if bounded_now > claim.last_observed_unix {
                claim.last_observed_unix = bounded_now;
                let _ = active
                    .vault
                    .update_guardian_pass_claim(&pid, Some(claim), bounded_now)?;
            }

            let token = active
                .vault
                .approve_guardian_share_challenge(&pid, &challenge, &params, &claim_pk)?;
            (token, anchor_pair)
        };

        guard
            .guardian_claim_timers
            .insert((pid, req_key), next_anchor);
        Ok(reply_token)
    }
}

impl CoyoteMobileVault {
    /// Rust-only test constructor enabling OWASP-floor `19 MiB` Argon2id parameters on human slots
    /// so integration tests run deterministically without exposing weakened KDF costs over `UniFFI`.
    ///
    /// # Arguments
    /// * `state_dir` - Private app/group directory.
    /// * `store` - Platform [`MobileSecureStore`] callback bridge.
    ///
    /// # Returns
    /// * `Ok(Arc<CoyoteMobileVault>)` or `Err(MobileVaultError)`.
    pub fn new_for_testing(
        state_dir: String,
        store: Box<dyn MobileSecureStore>,
    ) -> Result<Arc<Self>, MobileVaultError> {
        Self::build_internal(PathBuf::from(state_dir), Arc::from(store), true)
    }

    /// Internal builder shared by [`Self::new`] and [`Self::new_for_testing`].
    ///
    /// # Arguments
    /// * `state_dir` - Root private directory.
    /// * `store` - Platform [`MobileSecureStore`].
    /// * `use_testing_kdf` - Whether to use `19 MiB` test Argon2id parameters on human slots.
    ///
    /// # Returns
    /// * `Ok(Arc<Self>)` or `Err(MobileVaultError)`.
    fn build_internal(
        state_dir: PathBuf,
        store: Arc<dyn MobileSecureStore>,
        use_testing_kdf: bool,
    ) -> Result<Arc<Self>, MobileVaultError> {
        create_private_dir(&state_dir)?;
        let vaults_dir = state_dir.join("vaults");
        create_private_dir(&vaults_dir)?;
        let vault_path = vaults_dir.join("primary.vault");
        let harvest_locked = has_harvest_lock_flag(&state_dir);
        Ok(Arc::new(Self {
            inner: Mutex::new(MobileControllerInner {
                state_dir,
                vault_path,
                store,
                providers: ProviderRegistry::open_source_defaults(),
                use_testing_kdf,
                locked_by_harvest_guard: harvest_locked,
                guardian_claim_timers: HashMap::new(),
                unlocked: None,
            }),
        }))
    }

    /// Locks the internal controller mutex without panicking.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MutexGuard<'_, MobileControllerInner>)` or `Err(MobileVaultError::AuthenticationFailed)`.
    fn lock_inner(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, MobileControllerInner>, MobileVaultError> {
        self.inner
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)
    }
}

/// Screens `candidate_pw` against any enrolled Emergency Distress PIN. On match, drops
/// `guard.unlocked = None`, clears `guard.locked_by_harvest_guard = false`, and clears
/// `guard.guardian_claim_timers` **before** invoking [`execute_verified_mobile_distress`] so zero
/// open SQLite WAL connections block two-stage header shredding.
///
/// # Arguments
/// * `guard` - Mutable mutex guard over [`MobileControllerInner`].
/// * `candidate_pw` - Candidate password or PIN string.
///
/// # Returns
/// * `Ok(())` if `candidate_pw` did not match an enrolled Distress PIN, or
///   `Err(MobileVaultError::AuthenticationFailed)` after executing verified Distress destruction.
fn screen_distress_quiescing_guard(
    guard: &mut MobileControllerInner,
    candidate_pw: &str,
) -> Result<(), MobileVaultError> {
    if let Some(locator) = verify_mobile_distress_candidate(
        &guard.state_dir,
        guard.store.as_ref(),
        &guard.vault_path,
        candidate_pw,
    )? {
        guard.unlocked = None;
        guard.locked_by_harvest_guard = false;
        guard.guardian_claim_timers.clear();
        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        return Err(execute_verified_mobile_distress(
            &state_dir,
            store.as_ref(),
            &vault_path,
            &locator,
        ));
    }
    Ok(())
}

/// Enrolls a `19 MiB` RFC 9106 Argon2id split-secret biometric slot on `vault`, revoking any prior
/// biometric `vault_key_slots` entries before wiping `<state_dir>/biometrics/`.
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`].
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `current_pw` - Verified human Master Password.
/// * `current_keyfile` - Verified human 512-bit Device Key factor.
/// * `label` - Device label for the biometric slot.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn enroll_biometric_internal(
    vault: &mut Vault,
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    current_pw: &SecretString,
    current_keyfile: &LockedKey,
    label: &str,
) -> Result<(), MobileVaultError> {
    let mut os_secret_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(os_secret_bytes.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let os_half_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(os_secret_bytes.as_slice()));
    let os_secret_str = SecretString::from(os_half_b64.as_str().to_owned());

    let file_half_material = generate_keyfile_bytes()?;
    let file_factor = derive_keyfile_slices_factor(&[file_half_material.as_bytes()])?;
    let bio_kdf = KdfParams::with_costs(BIOMETRIC_AUTOFILL_M_COST_KIB, 1, 1)?;

    // Revoke any prior biometric slot IDs in SQLite BEFORE wiping the biometrics directory!
    for prior_slot_id in enrolled_biometric_slot_ids(state_dir) {
        let _ = vault.revoke_slot(
            UnlockFactors {
                master_password: current_pw,
                keyfile_factor: current_keyfile,
                hardware_provider: None,
                target_slot_id: None,
            },
            &prior_slot_id,
        );
    }
    wipe_biometric_directory(state_dir, store);

    let slot_id = vault.add_slot(
        UnlockFactors {
            master_password: current_pw,
            keyfile_factor: current_keyfile,
            hardware_provider: None,
            target_slot_id: None,
        },
        NewSlotEnrollment {
            label: format!("biometric:{label}"),
            master_password: &os_secret_str,
            keyfile_factor: &file_factor,
            yubikey: None,
            kdf_params: bio_kdf,
        },
    )?;

    if let Err(err) = persist_biometric_split_halves(
        state_dir,
        store,
        slot_id,
        os_half_b64.as_str(),
        file_half_material.as_str(),
    ) {
        let _ = vault.revoke_slot(
            UnlockFactors {
                master_password: current_pw,
                keyfile_factor: current_keyfile,
                hardware_provider: None,
                target_slot_id: None,
            },
            &slot_id,
        );
        return Err(err);
    }
    Ok(())
}

/// Enforces the `10` distinct secret-bearing targets in `10s` Anti-Harvesting Velocity Guard
/// **before** decrypting target `#10`, cold-locking the session and persisting
/// `<state_dir>/harvest-lock.flag` (`0600`) when tripped.
///
/// # Arguments
/// * `inner` - Mutable [`MobileControllerInner`].
/// * `target_id` - Item UUID about to have its secret decrypted.
///
/// # Returns
/// * `Ok(())` when within velocity limits, or `Err(MobileVaultError::HarvestLocked)` after cold-lock.
fn check_and_record_velocity_guard(
    inner: &mut MobileControllerInner,
    target_id: Uuid,
) -> Result<(), MobileVaultError> {
    if has_harvest_lock_flag(&inner.state_dir) {
        inner.unlocked = None;
        inner.locked_by_harvest_guard = true;
        return Err(MobileVaultError::HarvestLocked);
    }
    let now = Instant::now();
    let Some(ref mut active) = inner.unlocked else {
        return Err(MobileVaultError::AuthenticationFailed);
    };
    while let Some((ts, _)) = active.recent_secret_accesses.front() {
        if now.saturating_duration_since(*ts) > MOBILE_HARVEST_WINDOW {
            active.recent_secret_accesses.pop_front();
        } else {
            break;
        }
    }
    let already_counted = active
        .recent_secret_accesses
        .iter()
        .any(|(_, seen_id)| *seen_id == target_id);
    if !already_counted {
        let distinct_count = active.recent_secret_accesses.len();
        if distinct_count.saturating_add(1) >= MOBILE_HARVEST_MAX_TARGETS {
            // Target #10 trips immediate cold-lock BEFORE decrypting target #10!
            inner.unlocked = None;
            inner.locked_by_harvest_guard = true;
            let _ = persist_harvest_lock_flag(&inner.state_dir);
            return Err(MobileVaultError::HarvestLocked);
        }
        active.recent_secret_accesses.push_back((now, target_id));
    }
    Ok(())
}

/// Extracts the 32-byte `SHA-384/256` prefix from a 48-byte emergency request identifier for
/// indexing in `guardian_claim_timers`.
///
/// # Arguments
/// * `request_id` - 48-byte `SHA-384` request ID from [`compute_emergency_request_id`].
///
/// # Returns
/// * 32-byte prefix array (`[u8; 32]`).
fn request_anchor_key(request_id: &[u8; 48]) -> [u8; 32] {
    let mut key = [0u8; 32];
    if let Some(prefix) = request_id.get(..32) {
        key.copy_from_slice(prefix);
    }
    key
}

/// Evaluates an active guardian recovery claim against both the wall-clock `required_unlock_unix`
/// and the in-session monotonic `(anchor_unix, anchor_instant)` tuple so forward wall-clock jumps
/// cannot fast-forward the waiting timer or poison `last_observed_unix`.
///
/// # Arguments
/// * `now_unix` - Current wall-clock UTC Unix seconds.
/// * `started_at_unix` - Claim start Unix timestamp.
/// * `last_observed_unix` - Ratcheted last-observed Unix timestamp.
/// * `causal_floor` - Persisted guardian-pass causal floor.
/// * `required_unlock_unix` - Required wall-clock unlock timestamp (`started_at + effective_cooldown`).
/// * `existing_anchor` - Optional existing in-session `(anchor_unix, Instant)` tuple.
///
/// # Returns
/// * `(bounded_now_unix, updated_anchor, monotonic_ready)`.
fn evaluate_monotonic_claim_window(
    now_unix: i64,
    started_at_unix: i64,
    last_observed_unix: i64,
    causal_floor: i64,
    required_unlock_unix: i64,
    existing_anchor: Option<(i64, Instant)>,
) -> (i64, (i64, Instant), bool) {
    let min_valid_anchor = started_at_unix.max(causal_floor);
    if let Some((anchor_unix, anchor_inst)) = existing_anchor
        && anchor_unix >= min_valid_anchor
    {
        let mono_elapsed = i64::try_from(anchor_inst.elapsed().as_secs()).unwrap_or(0);
        let mono_now = anchor_unix.saturating_add(mono_elapsed);
        let bounded_now = now_unix
            .min(mono_now.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS))
            .max(last_observed_unix)
            .max(causal_floor);
        let mono_ready = mono_now >= required_unlock_unix && now_unix >= required_unlock_unix;
        (bounded_now, (anchor_unix, anchor_inst), mono_ready)
    } else {
        let fresh_anchor_unix = now_unix.max(last_observed_unix).max(min_valid_anchor);
        let mono_ready =
            fresh_anchor_unix >= required_unlock_unix && now_unix >= required_unlock_unix;
        (
            fresh_anchor_unix,
            (fresh_anchor_unix, Instant::now()),
            mono_ready,
        )
    }
}

/// Seals and persists [`PersistedMobileEmergencyCeremony`] into `<state_dir>/emergency-recovery/active.bin`
/// under a 256-bit key stored in [`MobileSecureStore`].
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `ceremony` - Ceremony state to encrypt and persist.
/// * `rotate_key` - When `true`, generates and seals a fresh 256-bit ceremony key.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn save_mobile_emergency_ceremony(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    ceremony: &PersistedMobileEmergencyCeremony,
    rotate_key: bool,
) -> Result<(), MobileVaultError> {
    let sealing_key = if rotate_key {
        let fresh = LockedKey::generate()?;
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(fresh.expose()));
        store.store_secret(
            MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE.to_owned(),
            PRIMARY_EMERGENCY_CEREMONY_ACCOUNT.to_owned(),
            encoded.as_str().to_owned(),
            false,
        )?;
        fresh
    } else {
        load_mobile_ceremony_sealing_key(store)?
    };
    let dir = state_dir.join("emergency-recovery");
    create_private_dir(&dir)?;
    let dest = dir.join("active.bin");
    let plaintext =
        Zeroizing::new(serde_json::to_vec(ceremony).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        sealing_key.expose(),
        MOBILE_CEREMONY_STATE_SUBKEY,
        plaintext.as_slice(),
        MOBILE_CEREMONY_STATE_AAD,
    )?;
    let wire_bytes =
        Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| VaultError::Serialization)?);
    write_private_file_atomic(&dest, wire_bytes.as_slice())
}

/// Loads and authenticates any unexpired [`PersistedMobileEmergencyCeremony`] from
/// `<state_dir>/emergency-recovery/active.bin`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `Ok(Some(PersistedMobileEmergencyCeremony))` if active, `Ok(None)` if absent or expired, or
///   `Err(MobileVaultError)`.
fn load_mobile_emergency_ceremony(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
) -> Result<Option<PersistedMobileEmergencyCeremony>, MobileVaultError> {
    let dest = state_dir.join("emergency-recovery").join("active.bin");
    let meta = match fs::symlink_metadata(&dest) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_MOBILE_CEREMONY_FILE_BYTES
    {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let raw = Zeroizing::new(fs::read(&dest).map_err(|err| MobileVaultError::Storage {
        reason: err.to_string(),
    })?);
    let envelope: DerivedAeadEnvelope =
        serde_json::from_slice(&raw).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    let sealing_key = load_mobile_ceremony_sealing_key(store)?;
    let plaintext = aead_open_with_subkey(
        sealing_key.expose(),
        MOBILE_CEREMONY_STATE_SUBKEY,
        &envelope,
        MOBILE_CEREMONY_STATE_AAD,
    )?;
    let ceremony: PersistedMobileEmergencyCeremony =
        serde_json::from_slice(&plaintext).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    if ceremony.format_version != 1 {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let now_unix = current_unix_secs();
    if now_unix > ceremony.expires_at_unix
        || now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
            < ceremony.created_at_unix
    {
        let _ = wipe_mobile_emergency_ceremony_artifacts(state_dir, store);
        return Ok(None);
    }
    Ok(Some(ceremony))
}

/// Loads the 256-bit ceremony sealing key from [`MobileSecureStore`].
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `Ok(LockedKey)` or `Err(MobileVaultError::AuthenticationFailed)`.
fn load_mobile_ceremony_sealing_key(
    store: &dyn MobileSecureStore,
) -> Result<LockedKey, MobileVaultError> {
    let raw_b64 = store
        .load_secret(
            MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE.to_owned(),
            PRIMARY_EMERGENCY_CEREMONY_ACCOUNT.to_owned(),
            String::new(),
        )?
        .map(Zeroizing::new)
        .ok_or(MobileVaultError::AuthenticationFailed)?;
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(raw_b64.trim_ascii().as_bytes())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    let mut key_arr = Zeroizing::new(
        <[u8; 32]>::try_from(decoded.as_slice())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    Ok(LockedKey::from_mut_array(&mut key_arr)?)
}

/// Derives `(LockedHybridSeed, HybridPublicKey)` from [`PersistedMobileEmergencyCeremony`].
///
/// # Arguments
/// * `ceremony` - Active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok((LockedHybridSeed, HybridPublicKey))` or `Err(MobileVaultError::AuthenticationFailed)`.
fn mobile_ceremony_keypair(
    ceremony: &PersistedMobileEmergencyCeremony,
) -> Result<(LockedHybridSeed, HybridPublicKey), MobileVaultError> {
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(ceremony.recovery_seed_base64.as_bytes())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    let mut seed_arr = Zeroizing::new(
        <[u8; 96]>::try_from(decoded.as_slice())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    let sk = LockedHybridSeed::from_mut_array(&mut seed_arr)?;
    let pk = derive_public_key_from_seed(&sk);
    Ok((sk, pk))
}

/// Projects an optional [`PersistedMobileEmergencyCeremony`] into [`MobileEmergencyCeremonyStatus`].
///
/// # Arguments
/// * `ceremony` - Optional active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok(MobileEmergencyCeremonyStatus)` or `Err(MobileVaultError)`.
fn project_mobile_ceremony_status(
    ceremony: Option<&PersistedMobileEmergencyCeremony>,
) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
    let Some(ceremony) = ceremony else {
        return Ok(MobileEmergencyCeremonyStatus {
            active: false,
            requester_note: None,
            request_token: None,
            sas_phrase: None,
            recovery_fingerprint: None,
            locator_applied: false,
            policy_epoch: 0,
            threshold: 0,
            total_guardians: 0,
            cooldown_hours: 0,
            collected_guardian_indices: Vec::new(),
            ready_to_complete: false,
        });
    };
    let (_sk, pk) = mobile_ceremony_keypair(ceremony)?;
    let req = EmergencyRecoveryRequest::new(&pk, None, ceremony.requester_note.clone())?;
    let req_token = req.encode_token()?;
    let sas_phrase = req.sas_words(&pk).join(" - ");
    let collected_indices: Vec<u8> = ceremony
        .collected_shares
        .iter()
        .map(|(idx, _)| *idx)
        .collect();

    if let Some(ref disc) = ceremony.discovered {
        let body = &disc.capsule_body;
        let ready = collected_indices.len() >= usize::from(body.threshold);
        Ok(MobileEmergencyCeremonyStatus {
            active: true,
            requester_note: ceremony.requester_note.clone(),
            request_token: Some(req_token),
            sas_phrase: Some(sas_phrase),
            recovery_fingerprint: Some(pk.short_fingerprint()),
            locator_applied: true,
            policy_epoch: body.policy_epoch,
            threshold: body.threshold,
            total_guardians: body.total_guardians,
            cooldown_hours: body.cooldown_hours,
            collected_guardian_indices: collected_indices,
            ready_to_complete: ready,
        })
    } else {
        Ok(MobileEmergencyCeremonyStatus {
            active: true,
            requester_note: ceremony.requester_note.clone(),
            request_token: Some(req_token),
            sas_phrase: Some(sas_phrase),
            recovery_fingerprint: Some(pk.short_fingerprint()),
            locator_applied: false,
            policy_epoch: 0,
            threshold: 0,
            total_guardians: 0,
            cooldown_hours: 0,
            collected_guardian_indices: collected_indices,
            ready_to_complete: false,
        })
    }
}

/// Validates a newly chosen Master Password (`1..=1024` UTF-8 bytes, non-whitespace).
///
/// # Arguments
/// * `password` - Candidate Master Password string.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError::InvalidInput)`.
fn validate_password_input(password: &str) -> Result<(), MobileVaultError> {
    if password.trim().is_empty() {
        return Err(MobileVaultError::InvalidInput {
            reason: "Master Password cannot be empty.".to_owned(),
        });
    }
    if password.len() > MAX_MOBILE_PASSWORD_BYTES {
        return Err(MobileVaultError::InvalidInput {
            reason: "Master Password must not exceed 1,024 bytes.".to_owned(),
        });
    }
    Ok(())
}

/// Returns `true` when `path` exists as a non-symlink regular file with `len() > 0`.
///
/// # Arguments
/// * `path` - Candidate `.vault` path.
///
/// # Returns
/// * `true` if `path` is a non-empty regular file; `false` otherwise.
fn is_nonempty_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file() && meta.len() > 0)
}

/// Re-hydrates `active.summaries` only when `vault.items_mutation_epoch()` advanced.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn refresh_summaries_if_needed(active: &mut UnlockedMobileState) -> Result<(), MobileVaultError> {
    let current_epoch = active.vault.items_mutation_epoch();
    if current_epoch != active.summary_epoch {
        active.summaries = active.vault.list_summaries()?;
        active.summary_epoch = current_epoch;
    }
    Ok(())
}

/// Updates or inserts a single `ItemSummary` inside `active.summaries` in `O(1)` SQLite point read.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
/// * `item_id` - Updated or newly inserted item UUID.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn upsert_cached_summary(
    active: &mut UnlockedMobileState,
    item_id: &Uuid,
) -> Result<(), MobileVaultError> {
    let fresh = active.vault.get_item_summary(item_id)?;
    if let Some(existing) = active.summaries.iter_mut().find(|s| s.id == *item_id) {
        *existing = fresh;
    } else {
        active.summaries.push(fresh);
    }
    active.summary_epoch = active.vault.items_mutation_epoch();
    Ok(())
}

/// Converts a core [`ItemSummary`] into an FFI [`MobileItemSummary`].
///
/// # Arguments
/// * `s` - Borrowed [`ItemSummary`].
///
/// # Returns
/// * [`MobileItemSummary`].
fn summary_to_mobile(s: &ItemSummary) -> MobileItemSummary {
    MobileItemSummary {
        item_id: s.id.to_string(),
        revision: s.revision,
        title: s.title.clone(),
        username: s.username.clone(),
        subtitle: s.subtitle.clone(),
        url: s.url.clone(),
        item_type: MobileItemType::from(s.item_type),
        favorite: s.favorite,
        has_password: s.has_password,
        has_totp: s.has_totp,
        tags: s.tags.clone(),
        updated_at_unix: s.updated_at_unix,
        trashed_at_unix: s.trashed_at_unix,
    }
}

/// Projects a [`coyote_vault_core::emergency::GuardianPassMeta`] into [`MobileGuardianPassView`].
///
/// # Arguments
/// * `pass_id` - Guardian Pass UUID.
/// * `meta` - Core [`coyote_vault_core::emergency::GuardianPassMeta`].
///
/// # Returns
/// * [`MobileGuardianPassView`].
fn guardian_pass_to_mobile(
    pass_id: Uuid,
    meta: &coyote_vault_core::emergency::GuardianPassMeta,
) -> MobileGuardianPassView {
    MobileGuardianPassView {
        pass_id: pass_id.to_string(),
        owner_display_name: meta.owner_display_name.clone(),
        guardian_index: meta.guardian_index,
        threshold: meta.threshold,
        total_guardians: meta.total_guardians,
        cooldown_hours: meta.cooldown_hours,
        verification_question: meta.verification_question.clone(),
        active_claim_unlock_at_unix: meta.active_claim.as_ref().map(|c| c.unlocks_at_unix),
    }
}

/// Selects production (`256 MiB`) or test-floor (`19 MiB`) Argon2id parameters for human slots.
///
/// # Arguments
/// * `testing` - Whether test-floor costs were requested.
///
/// # Returns
/// * `Ok(KdfParams)` or `Err(MobileVaultError)`.
fn make_human_kdf(testing: bool) -> Result<KdfParams, MobileVaultError> {
    if testing {
        Ok(KdfParams::new_for_testing()?)
    } else {
        Ok(KdfParams::new_default()?)
    }
}

/// Sanitizes a human-readable slot/device label (`1..=64` printable chars).
///
/// # Arguments
/// * `raw` - Raw label string.
/// * `fallback` - Default label if `raw` trims to empty.
///
/// # Returns
/// * Sanitized `String`.
fn sanitize_label(raw: &str, fallback: &str) -> String {
    let filtered: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if filtered.is_empty() {
        fallback.to_owned()
    } else {
        filtered
    }
}

/// Parses a hyphenated UUID string into [`Uuid`].
///
/// # Arguments
/// * `raw` - Candidate UUID string.
///
/// # Returns
/// * `Ok(Uuid)` or `Err(MobileVaultError::InvalidInput)`.
fn parse_uuid(raw: &str) -> Result<Uuid, MobileVaultError> {
    Uuid::try_parse(raw.trim()).map_err(|_| MobileVaultError::InvalidInput {
        reason: "Invalid UUID identifier.".to_owned(),
    })
}

/// Removes `.vault-wal` and `.vault-shm` sidecars after a SQLite handle has closed.
///
/// # Arguments
/// * `vault_path` - Primary `.vault` file path.
///
/// # Returns
/// * `()`.
fn remove_sidecars_only(vault_path: &Path) {
    let mut wal = vault_path.as_os_str().to_os_string();
    wal.push("-wal");
    let _ = fs::remove_file(PathBuf::from(wal));
    let mut shm = vault_path.as_os_str().to_os_string();
    shm.push("-shm");
    let _ = fs::remove_file(PathBuf::from(shm));
}

/// Removes `.vault`, `.vault-wal`, and `.vault-shm` files when re-initializing a quiescent path.
///
/// # Arguments
/// * `vault_path` - Primary `.vault` file path.
///
/// # Returns
/// * `()`.
fn remove_sqlite_and_sidecars(vault_path: &Path) {
    let _ = zero_wipe_and_unlink(vault_path);
    remove_sidecars_only(vault_path);
}

/// Returns current UTC Unix timestamp in seconds.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * Current Unix timestamp (`i64`).
fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}
