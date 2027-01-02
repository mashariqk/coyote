// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! End-to-end `UniFFI` Rust mobile controller integration & adversarial regression tests verifying:
//! - Vault creation, `512 KiB` (`Quantum: 8`, `>= 3` decoys) blind-pool sync, and `CYQ1` second-device pairing
//! - `< 20 MB` RAM split-secret biometric AutoFill unlock & prior-slot revocation on re-enrollment
//! - HTTPS web + signed Android APK (`android://<sha256>@<pkg>`) autofill isolation & cross-tenant rejection
//! - `10-in-10s` Anti-Harvesting Velocity Guard + persistent `harvest-lock.flag` across handle restarts
//! - Post-quantum Shared Folder (`0x05`/`0x06`) bi-directional mobile sync & per-channel Quantum-8 hygiene
//! - Complete `2-of-3` Trusted Contact Emergency Recovery (`ADR-036`) mobile cutover ceremony, SAS parity, and cooldown enforcement
//! - Pre-slot & Step-Up Emergency Distress PIN WAL handle quiescing, verified credential destruction, and retry resilience

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use coyote_vault_core::{
    envelope::{ItemType, RecordKind, VaultRecord},
    failpoints::install_db_decrypt_counter,
    pqc::RecipientKeyBundle,
    storage::{UnlockFactors, Vault},
    sync::HlcTimestamp,
};
use coyote_vault_uniffi::{
    CoyoteMobileVault, MobileApiCredentialDetails, MobileBlindPoolTransport, MobileCardDetails,
    MobileCustomField, MobileGuardianInput, MobileIdentityDetails, MobileItemInput, MobileItemType,
    MobileSecretField, MobileSecureStore, MobileSshKeyAlgorithm, MobileSshKeyDetails,
    MobileVaultError,
    keystore::{
        MOBILE_DISTRESS_PEPPER_SERVICE, MOBILE_SLOT_KEY_SERVICE, MOBILE_SLOT_STAMP_SERVICE,
        is_local_vault_shredded_or_unopenable, load_device_key_factor, profile_device_key_account,
        profile_harvest_lock_flag_path, profile_slot_stamp_account, profile_vault_path,
    },
    mobile_sync::DirectoryBlindPoolTransport,
};
use secrecy::SecretString;
use tempfile::TempDir;

#[derive(Default)]
struct InMemoryMobileKeystore {
    entries: Mutex<BTreeMap<(String, String), (String, bool)>>,
    fail_device_key_delete: AtomicBool,
    fail_device_key_store: AtomicBool,
    fail_slot_stamp_store: AtomicBool,
}

impl MobileSecureStore for InMemoryMobileKeystore {
    fn store_secret(
        &self,
        service: String,
        account: String,
        secret_value: String,
        require_biometric: bool,
    ) -> Result<(), MobileVaultError> {
        if self.fail_device_key_store.load(Ordering::SeqCst)
            && service == MOBILE_SLOT_KEY_SERVICE
            && account.starts_with("device_key:")
        {
            return Err(MobileVaultError::Storage {
                reason: "Simulated transient keystore device-key store failure.".to_owned(),
            });
        }
        if self.fail_slot_stamp_store.load(Ordering::SeqCst)
            && service == MOBILE_SLOT_STAMP_SERVICE
            && account.starts_with("slot_stamp:")
        {
            return Err(MobileVaultError::Storage {
                reason: "Simulated transient keystore stamp store failure.".to_owned(),
            });
        }
        self.entries
            .lock()
            .unwrap()
            .insert((service, account), (secret_value, require_biometric));
        Ok(())
    }

    fn load_secret(
        &self,
        service: String,
        account: String,
        _prompt: String,
    ) -> Result<Option<String>, MobileVaultError> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .get(&(service, account))
            .map(|(v, _)| v.clone()))
    }

    fn delete_secret(&self, service: String, account: String) -> Result<(), MobileVaultError> {
        if self.fail_device_key_delete.load(Ordering::SeqCst)
            && service == MOBILE_SLOT_KEY_SERVICE
            && account.starts_with("device_key:")
        {
            return Err(MobileVaultError::Storage {
                reason: "Simulated transient keystore delete failure.".to_owned(),
            });
        }
        self.entries.lock().unwrap().remove(&(service, account));
        Ok(())
    }
}

#[derive(Clone)]
struct SharedKeystore(Arc<InMemoryMobileKeystore>);

impl SharedKeystore {
    fn new() -> Self {
        Self(Arc::new(InMemoryMobileKeystore::default()))
    }
}

impl MobileSecureStore for SharedKeystore {
    fn store_secret(
        &self,
        service: String,
        account: String,
        secret_value: String,
        require_biometric: bool,
    ) -> Result<(), MobileVaultError> {
        self.0
            .store_secret(service, account, secret_value, require_biometric)
    }

    fn load_secret(
        &self,
        service: String,
        account: String,
        prompt: String,
    ) -> Result<Option<String>, MobileVaultError> {
        self.0.load_secret(service, account, prompt)
    }

    fn delete_secret(&self, service: String, account: String) -> Result<(), MobileVaultError> {
        self.0.delete_secret(service, account)
    }
}

fn count_512k_bins(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.metadata().map(|m| m.len() == 524_288).unwrap_or(false))
        .count()
}

#[test]
fn mobile_uniffi_sync_biometric_autofill_apk_isolation_persistent_harvest_lock_and_distress() {
    let tmp = TempDir::new().unwrap();
    let cloud_data_dir = tmp.path().join("icloud-vault-folder");
    std::fs::create_dir_all(&cloud_data_dir).unwrap();

    let iphone_state = tmp.path().join("iphone-group");
    let android_state = tmp.path().join("android-nobackup");
    let contact_state = tmp.path().join("contact-iphone");

    // 1. Create vault on iPhone with biometric AutoFill + seed iCloud blind pool.
    let iphone = CoyoteMobileVault::new_for_testing(
        iphone_state.to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let transport = DirectoryBlindPoolTransport::new(cloud_data_dir.clone()).unwrap();
    let created = iphone
        .create_vault(
            "MobileMasterPass!2026".into(),
            "iPhone 17 Pro".into(),
            true,
            Some(Box::new(transport)),
        )
        .unwrap();
    assert!(created.biometric_enrolled);
    assert!(created.recovery_grouped_code.contains('-'));

    let channel_dir = cloud_data_dir.join(&created.blind_channel_id);
    let bin_count = count_512k_bins(&channel_dir);
    assert!(bin_count >= 8 && bin_count.is_multiple_of(8));

    // Save both a web login (`https://app.github.com`) and a signed Android APK login!
    let cert_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let wrong_cert = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let web_id = iphone
        .save_login(
            None,
            "GitHub".into(),
            "octocat@github.com".into(),
            "GitHubMobileSecret#1".into(),
            Some("https://app.github.com/login".into()),
            Some("JBSWY3DPEHPK3PXP".into()),
            false,
            Some("Primary dev account".into()),
            true,
            vec!["dev".into()],
        )
        .unwrap();
    let apk_id = iphone
        .save_login(
            None,
            "Acme Mobile Banking".into(),
            "alice@acme.example".into(),
            "BankApkSecret#2".into(),
            Some(format!("android://{cert_hex}@com.acme.banking")),
            None,
            false,
            None,
            false,
            Vec::new(),
        )
        .unwrap();

    // Test Rust generators (password, EFF passphrase, ECDSA-P256 OpenSSH keypair).
    let pw = iphone.generate_password(28, true, true, true).unwrap();
    assert_eq!(pw.len(), 28);
    let phrase = iphone.generate_passphrase(5, true, true).unwrap();
    assert_eq!(phrase.split('-').count(), 5);
    let ssh = iphone
        .generate_ssh_keypair(
            MobileSshKeyAlgorithm::EcdsaP256,
            Some("mobile@coyote".into()),
        )
        .unwrap();
    assert!(ssh.public_key.starts_with("ecdsa-sha2-nistp256 "));

    // Sync outbound deltas to `cloud_data_dir` and lock iPhone.
    let push_rep = iphone
        .sync_directory(cloud_data_dir.to_string_lossy().into_owned())
        .unwrap();
    assert!(push_rep.pushed_objects >= 1);
    iphone.lock();

    // 2. Pair Android device via `CYQ1` Recovery Kit + Master Password.
    let android_keystore = SharedKeystore::new();
    let android = CoyoteMobileVault::new_for_testing(
        android_state.to_string_lossy().into_owned(),
        Box::new(android_keystore.clone()),
    )
    .unwrap();
    let pull_rep = android
        .connect_vault_directory_with_cyq1(
            cloud_data_dir.to_string_lossy().into_owned(),
            created.recovery_grouped_code.clone(),
            "MobileMasterPass!2026".into(),
            true,
        )
        .unwrap();
    assert_eq!(pull_rep.applied_items, 2);

    // Refuses unauthenticated overwrite when `primary.vault` already exists!
    let overwrite_err = android
        .connect_vault_directory_with_cyq1(
            cloud_data_dir.to_string_lossy().into_owned(),
            created.recovery_grouped_code.clone(),
            "MobileMasterPass!2026".into(),
            true,
        )
        .unwrap_err();
    assert!(matches!(
        overwrite_err,
        MobileVaultError::InvalidInput { .. }
    ));

    // Lock Android and test `< 20 MB` fast biometric split-secret unlock (`unlock_with_biometric_fast`)!
    android.lock();
    let unlocked_status = android
        .unlock_with_biometric_fast("Unlock Coyote AutoFill".into())
        .unwrap();
    assert!(unlocked_status.unlocked);
    assert_eq!(unlocked_status.active_item_count, 2);

    // Signed Android APK origin matches ONLY when BOTH package AND SHA-256 signing certificate match!
    let good_apk_origin = format!("android://{cert_hex}@com.acme.banking");
    let spoofed_cert_origin = format!("android://{wrong_cert}@com.acme.banking");
    assert_eq!(
        android
            .autofill_candidates_for_origin(good_apk_origin.clone(), None)
            .unwrap()
            .len(),
        1
    );
    assert!(
        android
            .autofill_candidates_for_origin(spoofed_cert_origin.clone(), None)
            .unwrap()
            .is_empty()
    );
    assert!(
        android
            .autofill_fill_credential(spoofed_cert_origin, apk_id.clone())
            .is_err()
    );
    let filled_apk = android
        .autofill_fill_credential(good_apk_origin, apk_id)
        .unwrap();
    assert_eq!(filled_apk.password, "BankApkSecret#2");

    // Web eTLD+1 subdomain match (`gist.github.com` -> `app.github.com`) works while `evil.com` is blocked!
    let filled_web = android
        .autofill_fill_credential("https://gist.github.com".into(), web_id.clone())
        .unwrap();
    assert_eq!(filled_web.password, "GitHubMobileSecret#1");
    assert_eq!(filled_web.totp_code.as_deref().unwrap().len(), 6);
    assert!(
        android
            .autofill_fill_credential("https://evil.com".into(), web_id)
            .is_err()
    );

    // 3. Test 10-in-10s Velocity Guard + persistent `harvest-lock.flag` across handle restarts!
    let mut extra_ids = Vec::new();
    for idx in 0..9usize {
        extra_ids.push(
            android
                .save_login(
                    None,
                    format!("Burst {idx}"),
                    format!("u{idx}"),
                    format!("Pw#{idx}"),
                    Some(format!("https://burst-{idx}.example.com")),
                    None,
                    false,
                    None,
                    false,
                    Vec::new(),
                )
                .unwrap(),
        );
    }
    for id in extra_ids.iter().take(7) {
        let _ = android.get_login_detail(id.clone()).unwrap();
    }
    // Target #10 cold-locks immediately and writes the profile's harvest-lock flag!
    let android_pid =
        uuid::Uuid::try_parse(&android.active_profile().unwrap().unwrap().profile_id).unwrap();
    let harvest_flag = profile_harvest_lock_flag_path(&android_state, android_pid);
    let burst_err = android.get_login_detail(extra_ids[7].clone()).unwrap_err();
    assert_eq!(burst_err, MobileVaultError::HarvestLocked);
    assert!(harvest_flag.is_file());
    assert!(!android.status().unwrap().unlocked);

    // Simulate process restart / AutoFill extension launch with a brand-new `CoyoteMobileVault` handle:
    // harvest-lock flag MUST persist and block `unlock_with_biometric_fast` until human password unlock!
    drop(android);
    let restarted_android = CoyoteMobileVault::new_for_testing(
        android_state.to_string_lossy().into_owned(),
        Box::new(android_keystore),
    )
    .unwrap();
    let restarted_status = restarted_android.status().unwrap();
    assert!(restarted_status.locked_by_harvest_guard);
    assert!(!restarted_status.biometric_enrolled);
    assert_eq!(
        restarted_android
            .unlock_with_biometric_fast("Try bypass after restart".into())
            .unwrap_err(),
        MobileVaultError::HarvestLocked
    );
    let cleared_status = restarted_android
        .unlock_with_password("MobileMasterPass!2026".into())
        .unwrap();
    assert!(cleared_status.unlocked);
    assert!(!cleared_status.locked_by_harvest_guard);
    assert!(cleared_status.biometric_enrolled);
    assert!(!harvest_flag.exists());
    restarted_android.lock();

    // 4. Test pre-slot Distress PIN on iPhone!
    let contact = CoyoteMobileVault::new_for_testing(
        contact_state.to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let _ = contact
        .create_vault(
            "ContactMaster!2026".into(),
            "Trusted Friend".into(),
            false,
            None,
        )
        .unwrap();
    let card_json = contact.export_contact_card_json().unwrap();
    let parsed_bundle: RecipientKeyBundle = serde_json::from_str(&card_json)
        .expect("mobile .coyote-contact must serialize directly as canonical RecipientKeyBundle");
    assert!(parsed_bundle.to_public_key().is_ok());
    contact.lock();

    iphone
        .unlock_with_password("MobileMasterPass!2026".into())
        .unwrap();
    let flush_transport = DirectoryBlindPoolTransport::new(cloud_data_dir.clone()).unwrap();
    let invites = iphone
        .configure_emergency_recovery(
            "MobileMasterPass!2026".into(),
            "Alice iPhone".into(),
            1,
            0,
            Some("Where did we hike?".into()),
            vec![MobileGuardianInput {
                label: "Trusted Friend".into(),
                contact_card_json: card_json,
            }],
            Some(Box::new(flush_transport)),
        )
        .unwrap();
    assert_eq!(invites.len(), 1);
    assert!(invites[0].invite_token.starts_with("CYGI1-"));

    assert!(
        iphone
            .set_distress_pin("MobileMasterPass!2026".into(), "1234567".into())
            .is_err(),
        "< 8-char Distress PIN must be rejected"
    );
    assert!(
        iphone
            .set_distress_pin(
                "MobileMasterPass!2026".into(),
                "MobileMasterPass!2027".into()
            )
            .is_err(),
        "1-edit typo Distress PIN must be rejected"
    );
    iphone
        .set_distress_pin("MobileMasterPass!2026".into(), "9911-Duress".into())
        .unwrap();
    let iphone_pid = iphone.active_profile().unwrap().unwrap().profile_id;
    let distress_files: Vec<_> = std::fs::read_dir(iphone_state.join("distress").join(&iphone_pid))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(distress_files.len(), 1);
    let sealed_distress_bytes = std::fs::read(&distress_files[0]).unwrap();
    let sealed_distress_str = String::from_utf8_lossy(&sealed_distress_bytes);
    assert!(
        !sealed_distress_str.contains("verifier_base64")
            && !sealed_distress_str.contains("m_cost_kib"),
        "distress/<profile_id>/<locator>.bin must be AEAD-sealed under distress_pepper"
    );
    iphone.lock();

    // Oversized (> 1024 byte) password submission fails fast pre-KDF without triggering Distress!
    let huge_pw = "X".repeat(2048);
    assert_eq!(
        iphone.unlock_with_password(huge_pw).unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );

    assert_eq!(
        iphone
            .unlock_with_password("9911-Duress".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );
    assert_eq!(
        iphone
            .unlock_with_password("MobileMasterPass!2026".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );
    let surviving_bins = count_512k_bins(&channel_dir);
    assert!(surviving_bins >= 8 && surviving_bins.is_multiple_of(8));
}

#[test]
fn step_up_distress_quiesces_open_wal_handles_and_preserves_verifier_until_keystore_wipe_verified()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("stepup-distress-state");
    let keystore = SharedKeystore::new();

    let mobile = CoyoteMobileVault::new_for_testing(
        state_dir.to_string_lossy().into_owned(),
        Box::new(keystore.clone()),
    )
    .unwrap();
    let _ = mobile
        .create_vault(
            "StepUpMaster!2026".into(),
            "iPhone StepUp".into(),
            true,
            None,
        )
        .unwrap();
    let _ = mobile
        .save_login(
            None,
            "WAL Active Item".into(),
            "wal@example.com".into(),
            "SecretInWal#1".into(),
            Some("https://wal.example.com".into()),
            None,
            false,
            None,
            false,
            Vec::new(),
        )
        .unwrap();
    mobile
        .set_distress_pin("StepUpMaster!2026".into(), "4455-Panic".into())
        .unwrap();

    // 1. Simulate a transient OS Keystore deletion failure on `PRIMARY_DEVICE_KEY_ACCOUNT` while the
    //    vault is UNLOCKED with an active SQLite WAL connection, and submit the Distress PIN inside
    //    a Step-Up method (`enroll_biometric_autofill`)!
    keystore
        .0
        .fail_device_key_delete
        .store(true, Ordering::SeqCst);
    assert_eq!(
        mobile
            .enroll_biometric_autofill("4455-Panic".into(), "Coerced StepUp".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );

    // Vault MUST be cold-locked immediately, biometrics wiped, and Stage-1 SQLite slots shredded,
    // while Distress pepper + `<locator>.bin` are preserved so a retry can finish deleting the Device Key!
    let mobile_pid =
        uuid::Uuid::try_parse(&mobile.active_profile().unwrap().unwrap().profile_id).unwrap();
    assert!(!mobile.status().unwrap().unlocked);
    assert!(!coyote_vault_uniffi::keystore::profile_bio_dir(&state_dir, mobile_pid).exists());
    let has_pepper_still = keystore
        .0
        .entries
        .lock()
        .unwrap()
        .keys()
        .any(|(svc, _)| svc == MOBILE_DISTRESS_PEPPER_SERVICE);
    assert!(
        has_pepper_still,
        "Distress pepper must not self-destruct while Device Key deletion failed verification"
    );
    assert_eq!(
        mobile
            .unlock_with_password("StepUpMaster!2026".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed,
        "Stage-1 SQLite slot shredding must already render vault un-openable"
    );

    // 2. Restore normal keystore deletion and retry Distress PIN: Device Key is now verified gone,
    //    Stage-2 header shredding completes, and Distress pepper + `<locator>.bin` self-destruct!
    keystore
        .0
        .fail_device_key_delete
        .store(false, Ordering::SeqCst);
    assert_eq!(
        mobile
            .unlock_with_password("4455-Panic".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );
    assert_eq!(
        keystore
            .load_secret(
                MOBILE_SLOT_KEY_SERVICE.into(),
                profile_device_key_account(mobile_pid),
                String::new()
            )
            .unwrap(),
        None
    );
    let pepper_after_retry = keystore
        .0
        .entries
        .lock()
        .unwrap()
        .keys()
        .any(|(svc, _)| svc == MOBILE_DISTRESS_PEPPER_SERVICE);
    assert!(
        !pepper_after_retry,
        "Distress pepper must self-destruct once all credentials and Stage-1/Stage-2 headers are verified shredded"
    );
    let remaining_distress_files = std::fs::read_dir(state_dir.join("distress"))
        .unwrap()
        .count();
    assert_eq!(remaining_distress_files, 0);
}

#[test]
fn shared_folder_mobile_sync_and_guards_preserve_quantum8_and_slot_hygiene() {
    let tmp = TempDir::new().unwrap();
    let sync_root = tmp.path().join("shared-sync-pool");
    std::fs::create_dir_all(&sync_root).unwrap();

    let alice_state = tmp.path().join("alice-mobile");
    let bob_state = tmp.path().join("bob-mobile");
    let alice_ks = SharedKeystore::new();
    let bob_ks = SharedKeystore::new();

    let alice = CoyoteMobileVault::new_for_testing(
        alice_state.to_string_lossy().into_owned(),
        Box::new(alice_ks.clone()),
    )
    .unwrap();
    let bob = CoyoteMobileVault::new_for_testing(
        bob_state.to_string_lossy().into_owned(),
        Box::new(bob_ks),
    )
    .unwrap();

    let _ = alice
        .create_vault("AlicePass!2026".into(), "Alice Phone".into(), true, None)
        .unwrap();
    let _ = bob
        .create_vault("BobPass!2026".into(), "Bob Phone".into(), false, None)
        .unwrap();

    // 1. Re-enrolling `enroll_biometric_autofill` revokes the previous biometric slot instead of leaking slots!
    let alice_pid =
        uuid::Uuid::try_parse(&alice.active_profile().unwrap().unwrap().profile_id).unwrap();
    let alice_vault_path = profile_vault_path(&alice_state, alice_pid);
    alice
        .enroll_biometric_autofill("AlicePass!2026".into(), "Alice Phone Re-Enrolled".into())
        .unwrap();
    alice.lock();
    {
        let factor =
            load_device_key_factor(&alice_ks, &profile_device_key_account(alice_pid)).unwrap();
        let secret_pw = SecretString::from("AlicePass!2026".to_owned());
        let raw_vault = Vault::open_with_factors(
            &alice_vault_path,
            UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        assert_eq!(
            raw_vault.list_slots().unwrap().len(),
            2,
            "Expected exactly 1 primary human slot + 1 active biometric slot"
        );
    }

    // 2. Insert a SecureNote directly and verify `save_login` refuses to overwrite non-Login records!
    let note_id = {
        let factor =
            load_device_key_factor(&alice_ks, &profile_device_key_account(alice_pid)).unwrap();
        let secret_pw = SecretString::from("AlicePass!2026".to_owned());
        let mut raw_vault = Vault::open_with_factors(
            &alice_vault_path,
            UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let note_rec = VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: "Private Recovery Note".into(),
            username: String::new(),
            password: String::new(),
            item_type: ItemType::SecureNote,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: Some("Do not convert to login".into()),
            updated_at_unix: 1_700_000_000,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        raw_vault.add_item(&note_rec).unwrap().to_string()
    };

    alice.unlock_with_password("AlicePass!2026".into()).unwrap();
    let wrong_type_err = alice
        .save_login(
            Some(note_id),
            "Corrupted Note".into(),
            "user".into(),
            "pw".into(),
            None,
            None,
            false,
            None,
            false,
            Vec::new(),
        )
        .unwrap_err();
    assert!(matches!(
        wrong_type_err,
        MobileVaultError::InvalidInput { .. }
    ));

    // 3. Create a post-quantum Shared Folder on Alice, invite Bob, assign a Login item, and sync `0x05`/`0x06`!
    let bob_card = bob.export_contact_card_json().unwrap();
    bob.lock();
    let folder_id = alice.create_shared_folder("Family Ops".into()).unwrap();
    let invite_json = alice
        .invite_shared_folder_member_json(folder_id.clone(), "Bob".into(), bob_card)
        .unwrap();
    let shared_item_id = alice
        .save_login(
            None,
            "Shared Streaming".into(),
            "family@streaming.example".into(),
            "InitialSharedPw#1".into(),
            Some("https://streaming.example".into()),
            None,
            false,
            None,
            true,
            vec!["shared".into()],
        )
        .unwrap();
    alice
        .assign_item_to_shared_folder(
            "AlicePass!2026".into(),
            shared_item_id.clone(),
            Some(folder_id.clone()),
        )
        .unwrap();

    let alice_push = alice
        .sync_directory(sync_root.to_string_lossy().into_owned())
        .unwrap();
    assert!(alice_push.pushed_objects >= 2);
    alice.lock();

    // Every channel directory inside `sync_root` (personal + shared folder) MUST be Quantum-8!
    let transport = DirectoryBlindPoolTransport::new(sync_root.clone()).unwrap();
    let channels =
        coyote_vault_uniffi::MobileBlindPoolTransport::list_channels(&transport).unwrap();
    assert_eq!(
        channels.len(),
        2,
        "Expected Alice's personal channel + shared folder channel"
    );
    for ch in &channels {
        let count = count_512k_bins(&sync_root.join(ch));
        assert!(
            count >= 8 && count.is_multiple_of(8),
            "Channel {ch} violated Quantum-8 ({count} objects)"
        );
    }

    // Bob accepts the shared-folder invite, syncs (`0x06` inbound pull), updates the shared password,
    // and pushes an incremental `0x05` shared-folder delta back to `sync_root`!
    bob.unlock_with_password("BobPass!2026".into()).unwrap();
    let accepted_fid = bob.accept_shared_folder_invite_json(invite_json).unwrap();
    assert_eq!(accepted_fid, folder_id);
    let bob_pull = bob
        .sync_directory(sync_root.to_string_lossy().into_owned())
        .unwrap();
    assert!(bob_pull.applied_items >= 1);
    let bob_detail = bob.get_login_detail(shared_item_id.clone()).unwrap();
    assert_eq!(bob_detail.password, "InitialSharedPw#1");

    let _ = bob
        .save_login(
            Some(shared_item_id.clone()),
            "Shared Streaming".into(),
            "family@streaming.example".into(),
            "RotatedByBob#2".into(),
            Some("https://streaming.example".into()),
            None,
            false,
            None,
            true,
            vec!["shared".into()],
        )
        .unwrap();
    let bob_push = bob
        .sync_directory(sync_root.to_string_lossy().into_owned())
        .unwrap();
    assert!(bob_push.pushed_objects >= 1);
    bob.lock();

    // Alice syncs and receives Bob's `0x05` shared-folder delta update!
    alice.unlock_with_password("AlicePass!2026".into()).unwrap();
    let alice_pull = alice
        .sync_directory(sync_root.to_string_lossy().into_owned())
        .unwrap();
    assert!(alice_pull.applied_items >= 1);
    let alice_updated = alice.get_login_detail(shared_item_id).unwrap();
    assert_eq!(alice_updated.password, "RotatedByBob#2");
    alice.lock();
}

#[test]
fn mobile_trusted_contact_2_of_3_emergency_recovery_cutover_sas_parity_and_cooldown_guards() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("owner-cloud-pool");
    std::fs::create_dir_all(&data_dir).unwrap();

    let owner = CoyoteMobileVault::new_for_testing(
        tmp.path()
            .join("owner-phone")
            .to_string_lossy()
            .into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let guardian1 = CoyoteMobileVault::new_for_testing(
        tmp.path().join("g1-phone").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let guardian2 = CoyoteMobileVault::new_for_testing(
        tmp.path().join("g2-phone").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let guardian3 = CoyoteMobileVault::new_for_testing(
        tmp.path().join("g3-phone").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let replacement_phone = CoyoteMobileVault::new_for_testing(
        tmp.path()
            .join("replacement-phone")
            .to_string_lossy()
            .into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();

    let owner_created = owner
        .create_vault(
            "OwnerOriginalPass!2026".into(),
            "Owner iPhone".into(),
            false,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(data_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let old_channel = owner_created.blind_channel_id.clone();

    let saved_id = owner
        .save_login(
            None,
            "Production AWS Root".into(),
            "root@coyotevault.com".into(),
            "CriticalRootSecret!99".into(),
            Some("https://console.aws.amazon.com".into()),
            Some("JBSWY3DPEHPK3PXP".into()),
            false,
            Some("Recovered via 2-of-3 quorum".into()),
            true,
            vec!["infra".into()],
        )
        .unwrap();
    owner
        .sync_directory(data_dir.to_string_lossy().into_owned())
        .unwrap();
    owner.lock();

    let _ = guardian1
        .create_vault("G1Pass!2026".into(), "Guardian 1".into(), false, None)
        .unwrap();
    let g1_card = guardian1.export_contact_card_json().unwrap();
    guardian1.lock();

    let _ = guardian2
        .create_vault("G2Pass!2026".into(), "Guardian 2".into(), false, None)
        .unwrap();
    let g2_card = guardian2.export_contact_card_json().unwrap();
    guardian2.lock();

    let _ = guardian3
        .create_vault("G3Pass!2026".into(), "Guardian 3".into(), false, None)
        .unwrap();
    let g3_card = guardian3.export_contact_card_json().unwrap();
    guardian3.lock();

    // First verify `24h` waiting-period enforcement (`start_or_approve_guardian_locator` returns `None`
    // and `approve_guardian_share` rejects before cooldown elapses).
    owner
        .unlock_with_password("OwnerOriginalPass!2026".into())
        .unwrap();
    let timed_invites = owner
        .configure_emergency_recovery(
            "OwnerOriginalPass!2026".into(),
            "Owner Timed".into(),
            2,
            24,
            Some("First concert?".into()),
            vec![
                MobileGuardianInput {
                    label: "G1".into(),
                    contact_card_json: g1_card.clone(),
                },
                MobileGuardianInput {
                    label: "G2".into(),
                    contact_card_json: g2_card.clone(),
                },
                MobileGuardianInput {
                    label: "G3".into(),
                    contact_card_json: g3_card.clone(),
                },
            ],
            Some(Box::new(
                DirectoryBlindPoolTransport::new(data_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    owner.lock();
    guardian3
        .unlock_with_password("G3Pass!2026".into())
        .unwrap();
    let g3_timed_pass = guardian3
        .accept_guardian_invite(timed_invites[2].invite_token.clone())
        .unwrap();

    let probe_ceremony = replacement_phone
        .begin_emergency_recovery(Some("Cooldown check".into()))
        .unwrap();
    let pending_locator = guardian3
        .start_or_approve_guardian_locator(
            g3_timed_pass.pass_id.clone(),
            probe_ceremony.request_token.clone().unwrap(),
            "G3Pass!2026".into(),
        )
        .unwrap();
    assert_eq!(
        pending_locator, None,
        "24h waiting timer must not release CYEL1 immediately"
    );
    guardian3.lock();
    replacement_phone.cancel_emergency_recovery().unwrap();

    // Now rotate policy to `2-of-3` (`policy_epoch = 2`, `0h` instant test cooldown) flushing `0x07`
    // immediately via `transport` (which also retires the epoch-1 `0x07` capsule & maintains Quantum-8!).
    owner
        .unlock_with_password("OwnerOriginalPass!2026".into())
        .unwrap();
    let invites = owner
        .configure_emergency_recovery(
            "OwnerOriginalPass!2026".into(),
            "Alice Owner".into(),
            2,
            0,
            Some("Favorite trail?".into()),
            vec![
                MobileGuardianInput {
                    label: "G1".into(),
                    contact_card_json: g1_card,
                },
                MobileGuardianInput {
                    label: "G2".into(),
                    contact_card_json: g2_card,
                },
                MobileGuardianInput {
                    label: "G3".into(),
                    contact_card_json: g3_card,
                },
            ],
            Some(Box::new(
                DirectoryBlindPoolTransport::new(data_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    assert_eq!(invites.len(), 3);
    owner
        .sync_directory(data_dir.to_string_lossy().into_owned())
        .unwrap();
    owner.lock();
    assert!(count_512k_bins(&data_dir.join(&old_channel)).is_multiple_of(8));

    guardian1
        .unlock_with_password("G1Pass!2026".into())
        .unwrap();
    let g1_pass = guardian1
        .accept_guardian_invite(invites[0].invite_token.clone())
        .unwrap();

    // Step 1: Replacement phone starts recovery ceremony -> `CYER1-...` + 4-word SAS phrase.
    let started = replacement_phone
        .begin_emergency_recovery(Some("New phone at airport".into()))
        .unwrap();
    assert!(started.active);
    let request_token = started.request_token.clone().unwrap();
    let inspected_by_g1 = guardian1
        .inspect_emergency_request(request_token.clone())
        .unwrap();
    assert_eq!(
        started.sas_phrase.as_deref(),
        Some(inspected_by_g1.sas_phrase.as_str()),
        "Recovering owner and guardian SAS phrases must match identically"
    );

    // Guardian #1 starts/approves Step-1 locator (`0h` cooldown -> immediate `CYEL1-...`).
    let cyel1 = guardian1
        .start_or_approve_guardian_locator(
            g1_pass.pass_id.clone(),
            request_token.clone(),
            "G1Pass!2026".into(),
        )
        .unwrap()
        .expect("0h cooldown should immediately issue CYEL1");
    guardian1.lock();

    guardian2
        .unlock_with_password("G2Pass!2026".into())
        .unwrap();
    let g2_pass = guardian2
        .accept_guardian_invite(invites[1].invite_token.clone())
        .unwrap();
    guardian2.lock();

    // Replacement phone applies `CYEL1-...` to discover the `0x07` capsule (`policy_epoch == 2`)
    // and extracts per-contact `CYEC1-...` share challenge tickets.
    let located = replacement_phone
        .apply_emergency_locator_directory(data_dir.to_string_lossy().into_owned(), cyel1)
        .unwrap();
    assert!(located.locator_applied);
    assert_eq!(located.policy_epoch, 2);
    assert_eq!(located.threshold, 2);
    assert_eq!(located.total_guardians, 3);

    let challenges = replacement_phone
        .issue_emergency_share_challenges()
        .unwrap();
    assert_eq!(challenges.len(), 3);
    assert!(challenges[0].challenge_token.starts_with("CYEC1-"));

    // Guardian #1 approves `CYEC1-...` after prior Step-1 claim; Guardian #2 approves `CYEC1-...`
    // directly with `request_token: Some(cyer1)` auto-starting the `0h` claim seamlessly!
    guardian1
        .unlock_with_password("G1Pass!2026".into())
        .unwrap();
    let share1 = guardian1
        .approve_guardian_share(
            g1_pass.pass_id,
            challenges[0].challenge_token.clone(),
            "G1Pass!2026".into(),
            None,
        )
        .unwrap();
    guardian1.lock();

    guardian2
        .unlock_with_password("G2Pass!2026".into())
        .unwrap();
    let share2 = guardian2
        .approve_guardian_share(
            g2_pass.pass_id,
            challenges[1].challenge_token.clone(),
            "G2Pass!2026".into(),
            Some(request_token),
        )
        .unwrap();
    guardian2.lock();

    let after_one = replacement_phone.collect_emergency_share(share1).unwrap();
    assert!(!after_one.ready_to_complete);
    assert_eq!(after_one.collected_guardian_indices, vec![1]);

    let after_two = replacement_phone.collect_emergency_share(share2).unwrap();
    assert!(after_two.ready_to_complete);
    assert_eq!(after_two.collected_guardian_indices, vec![1, 2]);

    // Step 3: Complete recovery cutover under a new Master Password + biometric AutoFill!
    let recovered = replacement_phone
        .complete_emergency_recovery_directory(
            data_dir.to_string_lossy().into_owned(),
            "RecoveredNewMaster!2027".into(),
            "Replacement iPhone".into(),
            true,
        )
        .unwrap();
    assert_ne!(
        recovered.blind_channel_id, old_channel,
        "Cutover must rotate recovery_seed and blind_channel_id"
    );
    assert!(recovered.biometric_enrolled);
    let new_channel_bins = count_512k_bins(&data_dir.join(&recovered.blind_channel_id));
    assert!(new_channel_bins >= 8 && new_channel_bins.is_multiple_of(8));

    // Recovered vault holds the original AWS secret, advances `policy_epoch` from 2 -> 3,
    // wipes `active.bin`, and unlocks cleanly with both the new Master Password and Biometrics!
    let aws_detail = replacement_phone.get_login_detail(saved_id).unwrap();
    assert_eq!(aws_detail.password, "CriticalRootSecret!99");
    let emg_after = replacement_phone.emergency_recovery_status().unwrap();
    assert!(emg_after.active);
    assert_eq!(emg_after.policy_epoch, 3);
    assert!(
        !replacement_phone
            .emergency_recovery_ceremony_status()
            .unwrap()
            .active
    );

    replacement_phone.lock();
    assert!(
        replacement_phone
            .unlock_with_biometric_fast("Unlock recovered vault".into())
            .unwrap()
            .unlocked
    );
    replacement_phone.lock();
    assert!(
        replacement_phone
            .unlock_with_password("RecoveredNewMaster!2027".into())
            .unwrap()
            .unlocked
    );

    // Also verify authenticated `reset_local_vault` allows re-pairing the rotated `CYQ1` kit!
    replacement_phone
        .reset_local_vault("RecoveredNewMaster!2027".into())
        .unwrap();
    assert!(!replacement_phone.status().unwrap().vault_exists);
    let reconnected = replacement_phone
        .connect_vault_directory_with_cyq1(
            data_dir.to_string_lossy().into_owned(),
            recovered.recovery_grouped_code,
            "RecoveredNewMaster!2027".into(),
            false,
        )
        .unwrap();
    assert!(reconnected.applied_items >= 1);
    replacement_phone.lock();
}

#[test]
fn mobile_parity_all_six_types_folders_files_lookout_cross_process_velocity_and_shredded_reset() {
    let tmp = TempDir::new().unwrap();
    let sync_dir = tmp.path().join("parity-sync-pool");
    std::fs::create_dir_all(&sync_dir).unwrap();
    let alice_state = tmp.path().join("alice-parity");
    let bob_state = tmp.path().join("bob-parity");
    let alice_ks = SharedKeystore::new();
    let bob_ks = SharedKeystore::new();

    let alice = CoyoteMobileVault::new_for_testing(
        alice_state.to_string_lossy().into_owned(),
        Box::new(alice_ks.clone()),
    )
    .unwrap();
    let _created = alice
        .create_vault(
            "ParityMaster!2026".into(),
            "Alice Parity Phone".into(),
            true,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();

    // 1. Personal Folders CRUD.
    let work_pf = alice.create_personal_folder("Work".into()).unwrap();
    alice
        .rename_personal_folder(work_pf.clone(), "Work Engineering".into())
        .unwrap();
    assert_eq!(
        alice.list_personal_folders().unwrap()[0].name,
        "Work Engineering"
    );

    // 2. All 6 MobileItemTypes + CustomFields (`Text`, `Hidden`, `Url`) + bare `"https://"` stripping + `clear_totp`.
    let login_id = alice
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::Login,
            title: "Multi-Domain SSO".into(),
            username: "alice@sso.example.com".into(),
            password: "weak".into(),
            url: Some("https://".into()), // bare placeholder stripped to None!
            notes: Some("SSO account".into()),
            totp_uri: Some("JBSWY3DPEHPK3PXP".into()),
            clear_totp: false,
            favorite: true,
            require_step_up: false,
            personal_folder_id: Some(work_pf.clone()),
            folder_id: None,
            step_up_master_password: None,
            tags: vec!["sso".into()],
            custom_fields: vec![
                MobileCustomField {
                    label: "Secondary Portal".into(),
                    kind: "url".into(),
                    value: "https://portal.sso-alt.example.com/login".into(),
                },
                MobileCustomField {
                    label: "Recovery Code".into(),
                    kind: "hidden".into(),
                    value: "REC-9988".into(),
                },
                MobileCustomField {
                    label: "Department".into(),
                    kind: "text".into(),
                    value: "Security".into(),
                },
            ],
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();
    let login_det = alice.get_item_detail(login_id.clone()).unwrap();
    assert_eq!(
        login_det.url, None,
        "Bare https:// placeholder must strip to None"
    );
    assert!(login_det.has_totp);
    assert_eq!(
        alice
            .get_item_secret(
                login_id.clone(),
                MobileSecretField::CustomField { index: 1 }
            )
            .unwrap(),
        "REC-9988"
    );

    // `additional_urls` (`CustomFieldKind::Url`) matches `autofill_candidates_for_origin` AND `autofill_fill_credential`!
    let alt_cands = alice
        .autofill_candidates_for_origin(
            "https://portal.sso-alt.example.com".into(),
            Some("Multi".into()),
        )
        .unwrap();
    assert_eq!(alt_cands.len(), 1);
    assert_eq!(alt_cands[0].item_id, login_id);

    // Clear TOTP via `clear_totp: true`.
    let _ = alice
        .save_item(MobileItemInput {
            item_id: Some(login_id.clone()),
            item_type: MobileItemType::Login,
            title: "Multi-Domain SSO".into(),
            username: "alice@sso.example.com".into(),
            password: "weak".into(),
            url: Some("https://id.sso.example.com".into()),
            notes: Some("SSO account".into()),
            totp_uri: None,
            clear_totp: true,
            favorite: true,
            require_step_up: false,
            personal_folder_id: Some(work_pf.clone()),
            folder_id: None,
            step_up_master_password: None,
            tags: vec!["sso".into()],
            custom_fields: login_det.custom_fields,
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();
    assert!(!alice.get_item_detail(login_id.clone()).unwrap().has_totp);

    let note_id = alice
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::SecureNote,
            title: "Disaster Runbook".into(),
            username: String::new(),
            password: String::new(),
            url: None,
            notes: Some("Top-secret bunker procedures".into()),
            totp_uri: None,
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: Some(work_pf.clone()),
            folder_id: None,
            step_up_master_password: None,
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();
    assert_eq!(
        alice
            .get_item_secret(note_id, MobileSecretField::PasswordOrPrimary)
            .unwrap(),
        "Top-secret bunker procedures"
    );

    let card_id = alice
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::PaymentCard,
            title: "Corporate Card".into(),
            username: String::new(),
            password: String::new(),
            url: None,
            notes: None,
            totp_uri: None,
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: None,
            step_up_master_password: None,
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: Some(MobileCardDetails {
                cardholder_name: "Alice Example".into(),
                brand: Some("Visa".into()),
                card_number: "4111222233334444".into(),
                expiry_month: Some(1),
                expiry_year: Some(2021), // expired for Lookout check!
                cvv: Some("987".into()),
                pin: Some("4321".into()),
                billing_zip: Some("94107".into()),
            }),
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();
    assert_eq!(
        alice
            .get_item_secret(card_id, MobileSecretField::CardCvv)
            .unwrap(),
        "987"
    );

    let _identity_id = alice
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::Identity,
            title: "Alice Passport".into(),
            username: String::new(),
            password: String::new(),
            url: None,
            notes: None,
            totp_uri: None,
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: None,
            step_up_master_password: None,
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: None,
            identity: Some(MobileIdentityDetails {
                full_name: "Alice Example".into(),
                email: Some("alice@coyotevault.com".into()),
                phone: Some("+1-555-0100".into()),
                company: Some("Coyote".into()),
                address_line1: Some("100 Market St".into()),
                address_line2: None,
                city: Some("San Francisco".into()),
                state_or_region: Some("CA".into()),
                postal_code: Some("94105".into()),
                country: Some("US".into()),
                id_number: Some("P-99887766".into()),
            }),
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();

    let gen_ssh = alice
        .generate_ssh_keypair(MobileSshKeyAlgorithm::Ed25519, Some("alice@ios".into()))
        .unwrap();
    let _ssh_id = alice
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::SshKey,
            title: "Prod Bastion Key".into(),
            username: "ubuntu".into(),
            password: String::new(),
            url: None,
            notes: None,
            totp_uri: None,
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: None,
            step_up_master_password: None,
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: None,
            identity: None,
            ssh_key: Some(MobileSshKeyDetails {
                public_key: gen_ssh.public_key,
                private_key: gen_ssh.private_key,
                fingerprint: Some(gen_ssh.fingerprint),
                key_type: Some(gen_ssh.key_type),
                ssh_agent_enabled: false,
            }),
            api_credential: None,
        })
        .unwrap();

    let api_id = alice
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::ApiCredential,
            title: "Deploy Token".into(),
            username: String::new(),
            password: "weak".into(), // reused with Multi-Domain SSO!
            url: None,
            notes: None,
            totp_uri: None,
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: None,
            step_up_master_password: None,
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: Some(MobileApiCredentialDetails {
                access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
                scope: Some("repo:write".into()),
                expires_at_unix: Some(1_600_000_000),
            }),
        })
        .unwrap();

    // 3. Encrypted File Attachments (`add_file_bytes`, `list_files`, `get_file_bytes`, `delete_file`).
    let payload = b"coyote-encrypted-mobile-attachment".to_vec();
    let file_id = alice
        .add_file_bytes(
            "cert.pem".into(),
            "application/x-pem-file".into(),
            payload.clone(),
            Some(api_id.clone()),
            None,
        )
        .unwrap();
    assert_eq!(
        alice.list_files(Some(api_id.clone()), false).unwrap().len(),
        1
    );
    assert_eq!(alice.get_file_bytes(file_id.clone()).unwrap(), payload);
    alice.delete_file(file_id).unwrap();
    assert!(alice.list_files(Some(api_id), false).unwrap().is_empty());

    // 4. Personal folder filtering & folder deletion unfiling items cleanly!
    assert_eq!(
        alice
            .query_items(None, None, Some(work_pf.clone()), None, false, false, 0, 50)
            .unwrap()
            .len(),
        2
    );
    alice.delete_personal_folder(work_pf).unwrap();
    assert_eq!(
        alice
            .get_item_detail(login_id.clone())
            .unwrap()
            .personal_folder_id,
        None
    );

    // 5. Lookout Audit (`weak_passwords`, `reused_passwords`, `missing_two_factor`, `expiring_or_expired`).
    let lookout = alice.run_lookout_audit("ParityMaster!2026".into()).unwrap();
    assert!(lookout.weak_passwords >= 1);
    assert!(lookout.reused_passwords >= 2);
    assert!(lookout.missing_two_factor >= 1);
    assert!(lookout.expiring_or_expired >= 2);
    assert!(!lookout.findings.is_empty());

    // 6. Full Generator controls, Distress PIN verify (`5` per `60s`), Biometric revoke, Password & Kit rotation!
    let custom_pw = alice
        .generate_password_full(24, true, false, true, false)
        .unwrap();
    assert_eq!(custom_pw.len(), 24);
    assert!(
        custom_pw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    );
    let custom_phrase = alice
        .generate_passphrase_full(4, ".".into(), false, false)
        .unwrap();
    assert_eq!(custom_phrase.split('.').count(), 4);

    alice
        .set_distress_pin("ParityMaster!2026".into(), "8877-VerifyMe".into())
        .unwrap();
    assert!(alice.status().unwrap().distress_configured);
    assert!(alice.verify_distress_pin("8877-VerifyMe".into()).unwrap());
    assert!(!alice.verify_distress_pin("wrong-candidate".into()).unwrap());
    assert!(
        alice.status().unwrap().unlocked,
        "verify_distress_pin must never lock or wipe"
    );

    alice
        .revoke_biometric_autofill("ParityMaster!2026".into())
        .unwrap();
    assert!(!alice.status().unwrap().biometric_enrolled);
    alice
        .enroll_biometric_autofill("ParityMaster!2026".into(), "Alice Re-Enrolled".into())
        .unwrap();
    assert!(alice.status().unwrap().biometric_enrolled);

    alice
        .rotate_master_password(
            "ParityMaster!2026".into(),
            "RotatedMaster!2027".into(),
            Some(Box::new(
                DirectoryBlindPoolTransport::new(sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let exported_kit = alice
        .export_recovery_kit("RotatedMaster!2027".into())
        .unwrap();
    let rotated_kit = alice
        .rotate_recovery_kit(
            "RotatedMaster!2027".into(),
            Some(Box::new(
                DirectoryBlindPoolTransport::new(sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    assert_ne!(exported_kit.blind_channel_id, rotated_kit.blind_channel_id);

    // 7. Shared Folder member revocation (grouped fingerprint) & `unshare_item_to_personal`!
    alice.lock();
    let bob = CoyoteMobileVault::new_for_testing(
        bob_state.to_string_lossy().into_owned(),
        Box::new(bob_ks),
    )
    .unwrap();
    let _ = bob
        .create_vault("BobParity!2026".into(), "Bob Phone".into(), false, None)
        .unwrap();
    let bob_card = bob.export_contact_card_json().unwrap();
    let bob_fp = bob.status().unwrap().public_key_fingerprint.unwrap();
    bob.lock();

    alice
        .unlock_with_password("RotatedMaster!2027".into())
        .unwrap();
    let sf_id = alice.create_shared_folder("SecOps".into()).unwrap();
    let _inv = alice
        .invite_shared_folder_member_json(sf_id.clone(), "Bob".into(), bob_card)
        .unwrap();
    assert_eq!(
        alice
            .list_shared_folder_members(sf_id.clone())
            .unwrap()
            .len(),
        2
    );
    alice
        .assign_item_to_shared_folder(
            "RotatedMaster!2027".into(),
            login_id.clone(),
            Some(sf_id.clone()),
        )
        .unwrap();
    let cloned_personal_id = alice.unshare_item_to_personal(login_id.clone()).unwrap();
    assert_ne!(cloned_personal_id, login_id);
    assert!(
        alice.get_item_detail(login_id).is_err(),
        "Old shared UUID must be tombstoned"
    );
    assert_eq!(
        alice.get_item_detail(cloned_personal_id).unwrap().folder_id,
        None
    );

    let grouped_fp = format!("{}-{}", bob_fp[..4].to_uppercase(), &bob_fp[4..]);
    alice
        .revoke_shared_folder_member(
            "RotatedMaster!2027".into(),
            sf_id.clone(),
            grouped_fp,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    assert_eq!(alice.list_shared_folder_members(sf_id).unwrap().len(), 1);

    // 8. Trash, `delete_item`, `empty_trash`, and Cross-Process Persistent `10-in-10s` Velocity Guard across `.lock()`!
    let mut autofill_ids = Vec::new();
    for idx in 0..11usize {
        autofill_ids.push(
            alice
                .save_login(
                    None,
                    format!("ExtFill {idx}"),
                    format!("u{idx}@ext.example.com"),
                    format!("ExtSecret#{idx}!99"),
                    Some(format!("https://ext-{idx}.example.com")),
                    None,
                    false,
                    None,
                    false,
                    Vec::new(),
                )
                .unwrap(),
        );
    }
    let doomed = autofill_ids.pop().unwrap();
    alice.set_item_trashed(doomed, true).unwrap();
    assert_eq!(alice.empty_trash().unwrap(), 1);
    alice.lock();

    // Intact locked vault MUST refuse `reset_shredded_local_vault()`!
    assert_eq!(
        alice.reset_shredded_local_vault().unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );

    // Simulate 10 consecutive AutoFill extension fills where EVERY fill unlocks via biometrics,
    // fills 1 credential, and immediately calls `alice.lock()`!
    // First clear any prior window by doing one clean password unlock + lock:
    alice
        .unlock_with_password("RotatedMaster!2027".into())
        .unwrap();
    alice.lock();

    for (idx, item_id) in autofill_ids.iter().enumerate().take(9) {
        alice
            .unlock_with_biometric_fast("AutoFill Fill".into())
            .unwrap();
        let _ = alice
            .autofill_fill_credential(format!("https://ext-{idx}.example.com"), item_id.clone())
            .unwrap();
        alice.lock();
    }
    // Fill #10 across `lock()` boundaries MUST trip `HarvestLocked` and record encrypted forensics!
    alice
        .unlock_with_biometric_fast("AutoFill Fill #10".into())
        .unwrap();
    let tenth_err = alice
        .autofill_fill_credential("https://ext-9.example.com".into(), autofill_ids[9].clone())
        .unwrap_err();
    assert_eq!(tenth_err, MobileVaultError::HarvestLocked);

    alice
        .unlock_with_password("RotatedMaster!2027".into())
        .unwrap();
    assert_eq!(alice.status().unwrap().pending_harvest_incidents, 1);
    let incidents = alice.list_harvest_incidents().unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].exposed_items.len(), 9);
    alice
        .acknowledge_harvest_incident("RotatedMaster!2027".into())
        .unwrap();
    assert_eq!(alice.status().unwrap().pending_harvest_incidents, 0);
    alice.lock();

    // 9. Execute Distress PIN and verify `reset_shredded_local_vault()` unbricks the post-Distress container!
    assert_eq!(
        alice
            .unlock_with_password("8877-VerifyMe".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );
    assert!(alice.status().unwrap().vault_exists);
    alice.reset_shredded_local_vault().unwrap();
    assert!(!alice.status().unwrap().vault_exists);
}

#[test]
fn non_blocking_lock_preempts_inflight_cloud_sync_and_lazy_index_paginates_cleanly() {
    struct SlowTransport {
        inner: DirectoryBlindPoolTransport,
        in_read: Arc<AtomicBool>,
        allow_continue: Arc<AtomicBool>,
    }

    impl MobileBlindPoolTransport for SlowTransport {
        fn list_channels(&self) -> Result<Vec<String>, MobileVaultError> {
            self.inner.list_channels()
        }

        fn list_channel_objects(
            &self,
            channel_hex: String,
        ) -> Result<Vec<String>, MobileVaultError> {
            self.inner.list_channel_objects(channel_hex)
        }

        fn read_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
        ) -> Result<Vec<u8>, MobileVaultError> {
            self.in_read.store(true, Ordering::SeqCst);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while !self.allow_continue.load(Ordering::SeqCst)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            self.inner.read_channel_object(channel_hex, object_id_hex)
        }

        fn read_channel_object_prefix(
            &self,
            channel_hex: String,
            object_id_hex: String,
            expected_bytes: u32,
            prefix_bytes: u32,
        ) -> Result<Vec<u8>, MobileVaultError> {
            self.inner.read_channel_object_prefix(
                channel_hex,
                object_id_hex,
                expected_bytes,
                prefix_bytes,
            )
        }

        fn probe_future_object_ids(
            &self,
            channel_hex: String,
            expected_bytes: u32,
        ) -> Result<Vec<String>, MobileVaultError> {
            self.inner
                .probe_future_object_ids(channel_hex, expected_bytes)
        }

        fn write_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
            bytes: Vec<u8>,
        ) -> Result<(), MobileVaultError> {
            self.inner
                .write_channel_object(channel_hex, object_id_hex, bytes)
        }

        fn delete_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
        ) -> Result<(), MobileVaultError> {
            self.inner.delete_channel_object(channel_hex, object_id_hex)
        }
    }

    let tmp = TempDir::new().unwrap();
    let sync_dir = tmp.path().join("preempt-pool");
    std::fs::create_dir_all(&sync_dir).unwrap();

    let writer = CoyoteMobileVault::new_for_testing(
        tmp.path().join("writer").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let created = writer
        .create_vault(
            "PreemptPass!2026".into(),
            "Writer".into(),
            true,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();

    // Populate 450 items to verify offset += 200 partial-sort pagination & conjunctive search!
    for i in 0..450usize {
        let _ = writer
            .save_login(
                None,
                format!("Item {:04}", 450 - i),
                format!("user{i}@scale.example.com"),
                format!("ScaleSecret#{i}"),
                Some(format!("https://app-{i}.scale.example.com")),
                None,
                false,
                None,
                i == 449,
                vec!["bulk".into()],
            )
            .unwrap();
    }
    let page0 = writer
        .query_items(Some("bulk".into()), None, None, None, false, false, 0, 200)
        .unwrap();
    let page1 = writer
        .query_items(
            Some("bulk".into()),
            None,
            None,
            None,
            false,
            false,
            200,
            200,
        )
        .unwrap();
    let page2 = writer
        .query_items(
            Some("bulk".into()),
            None,
            None,
            None,
            false,
            false,
            400,
            200,
        )
        .unwrap();
    assert_eq!(page0.len(), 200);
    assert_eq!(page1.len(), 200);
    assert_eq!(page2.len(), 50);
    assert!(
        page0[0].favorite,
        "Favorites must sort ahead of non-favorites"
    );
    writer.lock();

    // Pair reader before writer pushes the 450-item delta so reader has unseen `.bin` objects to pull.
    let reader = CoyoteMobileVault::new_for_testing(
        tmp.path().join("reader").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let _ = reader
        .connect_vault_directory_with_cyq1(
            sync_dir.to_string_lossy().into_owned(),
            created.recovery_grouped_code,
            "PreemptPass!2026".into(),
            false,
        )
        .unwrap();
    reader.lock();

    writer
        .unlock_with_password("PreemptPass!2026".into())
        .unwrap();
    let _ = writer
        .sync_directory(sync_dir.to_string_lossy().into_owned())
        .unwrap();
    writer.lock();

    reader
        .unlock_with_password("PreemptPass!2026".into())
        .unwrap();
    let in_read = Arc::new(AtomicBool::new(false));
    let allow_continue = Arc::new(AtomicBool::new(false));
    let slow_transport = SlowTransport {
        inner: DirectoryBlindPoolTransport::new(sync_dir).unwrap(),
        in_read: Arc::clone(&in_read),
        allow_continue: Arc::clone(&allow_continue),
    };
    let reader_bg = Arc::clone(&reader);
    let sync_handle =
        std::thread::spawn(move || reader_bg.sync_with_transport(Box::new(slow_transport)));

    while !in_read.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    // Call `reader.lock()` WHILE `SlowTransport::read_channel_object` is blocked on cloud I/O:
    // `lock()` MUST finish immediately (`< 50 ms`) without waiting for `allow_continue`!
    let lock_start = std::time::Instant::now();
    reader.lock();
    assert!(
        lock_start.elapsed() < std::time::Duration::from_millis(100),
        "lock() must never block on slow cloud/SAF transport I/O"
    );
    assert!(!reader.status().unwrap().unlocked);

    allow_continue.store(true, Ordering::SeqCst);
    let sync_res = sync_handle.join().unwrap();
    assert_eq!(
        sync_res.unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );
}

#[test]
fn mobile_streaming_autofill_origin_cache_zero_second_keystroke_decrypts_and_invalidation() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("autofill-stream-state");
    let ks = SharedKeystore::new();

    let mobile = CoyoteMobileVault::new_for_testing(
        state_dir.to_string_lossy().into_owned(),
        Box::new(ks.clone()),
    )
    .unwrap();
    let _ = mobile
        .create_vault(
            "StreamAutoFill!2026".into(),
            "AutoFill iPhone".into(),
            true,
            None,
        )
        .unwrap();

    let folder_id = mobile.create_personal_folder("Engineering".into()).unwrap();

    let primary_sso = mobile
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::Login,
            title: "Acme Production SSO".into(),
            username: "ops-primary@acme.example.com".into(),
            password: "SsoPrimarySecret!99".into(),
            url: Some("https://login.acme.example.com/auth".into()),
            notes: None,
            totp_uri: None,
            clear_totp: false,
            favorite: true,
            require_step_up: false,
            personal_folder_id: Some(folder_id),
            folder_id: None,
            step_up_master_password: None,
            tags: vec!["prod-tag".into()],
            custom_fields: vec![MobileCustomField {
                label: "Portal".into(),
                kind: "url".into(),
                value: "https://portal.acme.example.com".into(),
            }],
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();
    let _ = mobile
        .add_file_bytes(
            "sso-recovery.txt".into(),
            "text/plain".into(),
            b"backup-codes".to_vec(),
            Some(primary_sso.clone()),
            None,
        )
        .unwrap();

    let secondary_sso = mobile
        .save_login(
            None,
            "Acme Staging Login".into(),
            "staging-bot@acme.example.com".into(),
            "SsoStagingSecret!88".into(),
            Some("https://login.acme.example.com".into()),
            None,
            false,
            None,
            false,
            vec!["staging".into()],
        )
        .unwrap();

    // Verify canonical `username` / `password` normalization on non-Login types (`PaymentCard`).
    let card_id = mobile
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::PaymentCard,
            title: "Normalized Card".into(),
            username: "SHOULD_BE_STRIPPED".into(),
            password: "SHOULD_ALSO_BE_STRIPPED".into(),
            url: None,
            notes: None,
            totp_uri: None,
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: None,
            step_up_master_password: None,
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: Some(MobileCardDetails {
                cardholder_name: "Card Holder".into(),
                brand: Some("Visa".into()),
                card_number: "4242424242424242".into(),
                expiry_month: Some(12),
                expiry_year: Some(2030),
                cvv: Some("123".into()),
                pin: None,
                billing_zip: None,
            }),
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();
    let card_detail = mobile.get_item_detail(card_id).unwrap();
    assert!(card_detail.username.is_empty());
    assert!(card_detail.password.is_empty());
    assert_eq!(card_detail.card.unwrap().card_number, "4242424242424242");

    mobile.lock();

    let pid = uuid::Uuid::try_parse(&mobile.active_profile().unwrap().unwrap().profile_id).unwrap();
    let vault_path = profile_vault_path(&state_dir, pid);
    // Bulk-import 1,100 background items in a single SQLite transaction so `visit_summaries_streaming`
    // streams across 3 full `512`-row batches in `< 0.2s` test time.
    {
        let factor = load_device_key_factor(&ks, &profile_device_key_account(pid)).unwrap();
        let secret_pw = SecretString::from("StreamAutoFill!2026".to_owned());
        let mut core_vault = Vault::open_with_factors(
            &vault_path,
            UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let mut batch_entries = Vec::with_capacity(1100);
        for idx in 0..1100usize {
            let rec = VaultRecord {
                kind: RecordKind::Real,
                revision: 1,
                title: format!("Background Site {idx}"),
                username: format!("bg{idx}@other.example.net"),
                password: format!("BgPass#{idx}!2026"),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: Some(format!("https://site-{idx}.other.example.net")),
                notes: None,
                updated_at_unix: 1_700_000_000,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                require_step_up: false,
                hlc: HlcTimestamp::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: None,
            };
            batch_entries.push((uuid::Uuid::new_v4(), rec, Vec::new()));
        }
        let _ = core_vault.import_prepared_entries(&batch_entries).unwrap();
    }

    // Unlock via `< 20 MB` biometric fast path (`summary_index == None`).
    let counter = install_db_decrypt_counter(vault_path);
    let st = mobile
        .unlock_with_biometric_fast("AutoFill Biometric".into())
        .unwrap();
    assert!(st.unlocked);
    assert_eq!(
        counter.evaluations(),
        0,
        "unlock_with_biometric_fast must perform 0 vault_items decrypts"
    );

    // 1st AutoFill query streams `visit_summaries_streaming` in 512-row batches and populates the
    // per-origin `ZeroizeOnDrop` candidate cache.
    let first = mobile
        .autofill_candidates_for_origin("https://login.acme.example.com/oauth".into(), None)
        .unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].item_id, primary_sso);
    assert_eq!(first[1].item_id, secondary_sso);
    assert!(
        counter.evaluations() >= 1103,
        "Initial cache-miss streaming pass must verify all rows across multiple 512-row batches"
    );

    // 2nd & 3rd live-search keystrokes for the same canonical origin MUST run with 0 SQLite decrypts!
    counter.reset();
    let filtered_staging = mobile
        .autofill_candidates_for_origin(
            "https://login.acme.example.com/callback".into(),
            Some("staging-bot".into()),
        )
        .unwrap();
    assert_eq!(filtered_staging.len(), 1);
    assert_eq!(filtered_staging[0].item_id, secondary_sso);
    assert_eq!(
        counter.evaluations(),
        0,
        "2nd AutoFill search keystroke for cached origin must run with 0 SQLite decrypts"
    );

    let filtered_tag = mobile
        .autofill_candidates_for_origin(
            "https://login.acme.example.com".into(),
            Some("prod-tag".into()),
        )
        .unwrap();
    assert_eq!(filtered_tag.len(), 1);
    assert_eq!(filtered_tag[0].item_id, primary_sso);
    assert_eq!(
        counter.evaluations(),
        0,
        "3rd AutoFill search keystroke matching tag must run with 0 SQLite decrypts"
    );

    // Local item mutation MUST invalidate `autofill_origin_cache`.
    let added_sso = mobile
        .save_login(
            None,
            "Acme Breakglass".into(),
            "breakglass@acme.example.com".into(),
            "Breakglass!2026".into(),
            Some("https://login.acme.example.com".into()),
            None,
            false,
            None,
            true,
            Vec::new(),
        )
        .unwrap();
    counter.reset();
    let after_edit = mobile
        .autofill_candidates_for_origin("https://login.acme.example.com".into(), None)
        .unwrap();
    assert_eq!(after_edit.len(), 3);
    assert!(after_edit.iter().any(|c| c.item_id == added_sso));
    assert!(
        counter.evaluations() >= 1104,
        "Post-mutation AutoFill query must re-stream after origin cache invalidation"
    );

    counter.reset();
    let post_edit_warm = mobile
        .autofill_candidates_for_origin(
            "https://login.acme.example.com".into(),
            Some("breakglass".into()),
        )
        .unwrap();
    assert_eq!(post_edit_warm.len(), 1);
    assert_eq!(post_edit_warm[0].item_id, added_sso);
    assert_eq!(counter.evaluations(), 0);

    // `lock()` MUST drop and zeroize `autofill_origin_cache`.
    mobile.lock();
    mobile
        .unlock_with_biometric_fast("AutoFill Biometric Re-open".into())
        .unwrap();
    counter.reset();
    let reopened = mobile
        .autofill_candidates_for_origin("https://login.acme.example.com".into(), None)
        .unwrap();
    assert_eq!(reopened.len(), 3);
    assert!(
        counter.evaluations() >= 1104,
        "lock() must clear autofill_origin_cache so fresh session re-verifies"
    );
}

#[test]
fn mobile_interleaved_sync_and_external_write_invalidate_summary_index_before_local_mutation() {
    struct FailOnWriteTransport {
        inner: DirectoryBlindPoolTransport,
    }

    impl MobileBlindPoolTransport for FailOnWriteTransport {
        fn list_channels(&self) -> Result<Vec<String>, MobileVaultError> {
            self.inner.list_channels()
        }

        fn list_channel_objects(
            &self,
            channel_hex: String,
        ) -> Result<Vec<String>, MobileVaultError> {
            self.inner.list_channel_objects(channel_hex)
        }

        fn read_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
        ) -> Result<Vec<u8>, MobileVaultError> {
            self.inner.read_channel_object(channel_hex, object_id_hex)
        }

        fn read_channel_object_prefix(
            &self,
            channel_hex: String,
            object_id_hex: String,
            expected_bytes: u32,
            prefix_bytes: u32,
        ) -> Result<Vec<u8>, MobileVaultError> {
            self.inner.read_channel_object_prefix(
                channel_hex,
                object_id_hex,
                expected_bytes,
                prefix_bytes,
            )
        }

        fn probe_future_object_ids(
            &self,
            channel_hex: String,
            expected_bytes: u32,
        ) -> Result<Vec<String>, MobileVaultError> {
            self.inner
                .probe_future_object_ids(channel_hex, expected_bytes)
        }

        fn write_channel_object(
            &self,
            _channel_hex: String,
            _object_id_hex: String,
            _bytes: Vec<u8>,
        ) -> Result<(), MobileVaultError> {
            Err(MobileVaultError::Network {
                reason: "Simulated cloud upload interruption after inbound merge.".to_owned(),
            })
        }

        fn delete_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
        ) -> Result<(), MobileVaultError> {
            self.inner.delete_channel_object(channel_hex, object_id_hex)
        }
    }

    let tmp = TempDir::new().unwrap();
    let sync_dir = tmp.path().join("blind-pool");
    std::fs::create_dir_all(&sync_dir).unwrap();

    let dev_a_state = tmp.path().join("device-a");
    let dev_a_ks = SharedKeystore::new();
    let app_a = CoyoteMobileVault::new_for_testing(
        dev_a_state.to_string_lossy().into_owned(),
        Box::new(dev_a_ks.clone()),
    )
    .unwrap();
    let created = app_a
        .create_vault(
            "InterleavePass!2026".into(),
            "Device A".into(),
            true,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let _ = app_a
        .save_login(
            None,
            "Initial Item".into(),
            "init@example.com".into(),
            "InitPass!123".into(),
            Some("https://initial.example.com".into()),
            None,
            false,
            None,
            false,
            Vec::new(),
        )
        .unwrap();
    let _ = app_a
        .sync_directory(sync_dir.to_string_lossy().into_owned())
        .unwrap();

    // Hydrate `app_a`'s `MobileSummaryIndex`.
    assert_eq!(
        app_a
            .query_items(None, None, None, None, false, false, 0, 50)
            .unwrap()
            .len(),
        1
    );

    // 1. Simulate a sibling AutoFill extension process writing a new login to the same `.vault`
    //    while `app_a` holds a warm `MobileSummaryIndex`, followed by a non-item folder mutation
    //    on `app_a` (`create_personal_folder` -> `refresh_summary_stamps_only`).
    let autofill_ext = CoyoteMobileVault::new_for_testing(
        dev_a_state.to_string_lossy().into_owned(),
        Box::new(dev_a_ks),
    )
    .unwrap();
    autofill_ext
        .unlock_with_biometric_fast("AutoFill Save".into())
        .unwrap();
    let ext_saved_id = autofill_ext
        .save_login(
            None,
            "Saved In Extension".into(),
            "ext@example.com".into(),
            "ExtSavedPass!123".into(),
            Some("https://ext.example.com".into()),
            None,
            false,
            None,
            false,
            Vec::new(),
        )
        .unwrap();
    autofill_ext.lock();

    let _ = app_a.create_personal_folder("Local Folder".into()).unwrap();
    let after_ext = app_a
        .query_items(None, None, None, None, false, false, 0, 50)
        .unwrap();
    assert_eq!(after_ext.len(), 2);
    assert!(
        after_ext.iter().any(|item| item.item_id == ext_saved_id),
        "Pre-mutation freshness check must evict stale index instead of re-stamping over external AutoFill writes"
    );

    // 2. Pair Device B, push a synced item from Device B, and run an interrupted `sync_with_transport`
    //    on Device A that merges Device B's delta via `with_epoch_bound_vault` and then fails on
    //    outbound upload (`FailOnWriteTransport`), followed by another local folder mutation!
    let dev_b = CoyoteMobileVault::new_for_testing(
        tmp.path().join("device-b").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let _ = dev_b
        .connect_vault_directory_with_cyq1(
            sync_dir.to_string_lossy().into_owned(),
            created.recovery_grouped_code,
            "InterleavePass!2026".into(),
            false,
        )
        .unwrap();
    let peer_item_id = dev_b
        .save_login(
            None,
            "Synced From Peer B".into(),
            "peerb@example.com".into(),
            "PeerBPass!123".into(),
            Some("https://peerb.example.com".into()),
            None,
            false,
            None,
            false,
            Vec::new(),
        )
        .unwrap();
    let _ = dev_b
        .sync_directory(sync_dir.to_string_lossy().into_owned())
        .unwrap();
    dev_b.lock();

    // `app_a` already has a dirty local folder record, so `FailOnWriteTransport` merges Peer B's
    // inbound delta first and then errors during outbound `.bin` write!
    let partial_sync = app_a.sync_with_transport(Box::new(FailOnWriteTransport {
        inner: DirectoryBlindPoolTransport::new(sync_dir).unwrap(),
    }));
    assert!(partial_sync.is_err());

    // Immediately run a local non-item mutation (`create_personal_folder`): `with_epoch_bound_vault`
    // already invalidated `summary_index` before releasing `self.inner`, so `peer_item_id` MUST NOT
    // be hidden behind a stale re-stamped index!
    let _ = app_a
        .create_personal_folder("Post-Partial-Sync".into())
        .unwrap();
    let after_partial_sync = app_a
        .query_items(None, None, None, None, false, false, 0, 50)
        .unwrap();
    assert_eq!(after_partial_sync.len(), 3);
    assert!(
        after_partial_sync
            .iter()
            .any(|item| item.item_id == peer_item_id),
        "with_epoch_bound_vault must invalidate summary_index even when sync returns Err mid-flight"
    );
}

#[test]
fn mobile_keystore_stamp_write_failure_during_rotation_wipes_stale_slot_stamp() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("stamp-fail-state");
    let ks = SharedKeystore::new();

    let mobile = CoyoteMobileVault::new_for_testing(
        state_dir.to_string_lossy().into_owned(),
        Box::new(ks.clone()),
    )
    .unwrap();
    let _ = mobile
        .create_vault("StampOrig!2026".into(), "Pixel".into(), false, None)
        .unwrap();
    let pid = uuid::Uuid::try_parse(&mobile.active_profile().unwrap().unwrap().profile_id).unwrap();
    let vault_path = profile_vault_path(&state_dir, pid);
    let stamp_acct = profile_slot_stamp_account(pid);
    assert!(
        ks.0.load_secret(
            MOBILE_SLOT_STAMP_SERVICE.into(),
            stamp_acct.clone(),
            String::new(),
        )
        .unwrap()
        .is_some(),
        "Initial vault creation must seal slot stamp"
    );

    ks.0.fail_slot_stamp_store.store(true, Ordering::SeqCst);
    mobile
        .rotate_master_password("StampOrig!2026".into(), "StampRotated!2027".into(), None)
        .unwrap();
    mobile.lock();

    assert!(
        ks.0.load_secret(
            MOBILE_SLOT_STAMP_SERVICE.into(),
            stamp_acct.clone(),
            String::new(),
        )
        .unwrap()
        .is_none(),
        "Failed seal_authenticated_slot_stamp must immediately wipe any stale pre-rotation stamp"
    );
    assert!(
        !is_local_vault_shredded_or_unopenable(&state_dir, pid, &ks, &vault_path).unwrap(),
        "Intact rotated vault must never be misclassified as shredded when stamp write failed"
    );
    assert_eq!(
        mobile.reset_shredded_local_vault().unwrap_err(),
        MobileVaultError::AuthenticationFailed,
        "reset_shredded_local_vault must fail closed on intact rotated vault"
    );

    ks.0.fail_slot_stamp_store.store(false, Ordering::SeqCst);
    let unlocked = mobile
        .unlock_with_password("StampRotated!2027".into())
        .unwrap();
    assert!(unlocked.unlocked);
    assert!(
        ks.0.load_secret(MOBILE_SLOT_STAMP_SERVICE.into(), stamp_acct, String::new(),)
            .unwrap()
            .is_some()
    );
}

#[test]
fn mobile_distress_device_key_delete_failure_preserves_slot_stamp_and_allows_shredded_reset() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("distress-partial-dk-state");
    let ks = SharedKeystore::new();

    let mobile = CoyoteMobileVault::new_for_testing(
        state_dir.to_string_lossy().into_owned(),
        Box::new(ks.clone()),
    )
    .unwrap();
    let _ = mobile
        .create_vault("PartialDistress!2026".into(), "iPhone".into(), true, None)
        .unwrap();
    let pid = uuid::Uuid::try_parse(&mobile.active_profile().unwrap().unwrap().profile_id).unwrap();
    let vault_path = profile_vault_path(&state_dir, pid);
    let dk_acct = profile_device_key_account(pid);
    let stamp_acct = profile_slot_stamp_account(pid);
    mobile
        .set_distress_pin("PartialDistress!2026".into(), "9900-Coerced!".into())
        .unwrap();
    mobile.lock();

    ks.0.fail_device_key_delete.store(true, Ordering::SeqCst);
    assert_eq!(
        mobile
            .unlock_with_password("9900-Coerced!".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );

    assert!(
        ks.0.load_secret(
            MOBILE_SLOT_KEY_SERVICE.into(),
            dk_acct.clone(),
            String::new(),
        )
        .unwrap()
        .is_some(),
        "Simulated failure keeps device key in keystore"
    );
    assert!(
        ks.0.load_secret(
            MOBILE_SLOT_STAMP_SERVICE.into(),
            stamp_acct.clone(),
            String::new(),
        )
        .unwrap()
        .is_some(),
        "slot stamp must be preserved until device_key_verified_gone && biometrics_verified_gone"
    );
    assert!(
        is_local_vault_shredded_or_unopenable(&state_dir, pid, &ks, &vault_path).unwrap(),
        "Stage-1 slot shredding must be detected via slot stamp even when Device Key delete failed"
    );

    ks.0.fail_device_key_delete.store(false, Ordering::SeqCst);
    mobile.reset_shredded_local_vault().unwrap();
    assert!(!mobile.status().unwrap().vault_exists);
    assert!(!vault_path.exists());
    assert!(
        ks.0.load_secret(MOBILE_SLOT_KEY_SERVICE.into(), dk_acct, String::new())
            .unwrap()
            .is_none()
    );
    assert!(
        ks.0.load_secret(MOBILE_SLOT_STAMP_SERVICE.into(), stamp_acct, String::new())
            .unwrap()
            .is_none()
    );

    let fresh = mobile
        .create_vault("RecoveredFresh!2027".into(), "iPhone".into(), false, None)
        .unwrap();
    assert!(!fresh.blind_channel_id.is_empty());
}

#[test]
fn mobile_complete_emergency_recovery_keystore_error_rolls_back_primary_vault() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("cutover-rollback-pool");
    std::fs::create_dir_all(&data_dir).unwrap();

    let owner = CoyoteMobileVault::new_for_testing(
        tmp.path().join("owner").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let guardian = CoyoteMobileVault::new_for_testing(
        tmp.path().join("guardian").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let replacement_state = tmp.path().join("replacement");
    let replacement_ks = SharedKeystore::new();
    let replacement = CoyoteMobileVault::new_for_testing(
        replacement_state.to_string_lossy().into_owned(),
        Box::new(replacement_ks.clone()),
    )
    .unwrap();

    let _ = owner
        .create_vault(
            "OwnerCutover!2026".into(),
            "Owner".into(),
            false,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(data_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let _ = guardian
        .create_vault("GuardianCutover!2026".into(), "G1".into(), false, None)
        .unwrap();
    let g_card = guardian.export_contact_card_json().unwrap();
    let invites = owner
        .configure_emergency_recovery(
            "OwnerCutover!2026".into(),
            "Owner".into(),
            1,
            0,
            None,
            vec![MobileGuardianInput {
                label: "G1".into(),
                contact_card_json: g_card,
            }],
            Some(Box::new(
                DirectoryBlindPoolTransport::new(data_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    owner.lock();

    let pass = guardian
        .accept_guardian_invite(invites[0].invite_token.clone())
        .unwrap();

    let ceremony = replacement
        .begin_emergency_recovery(Some("Lost phone".into()))
        .unwrap();
    let req_tok = ceremony.request_token.unwrap();
    let locator_tok = guardian
        .start_or_approve_guardian_locator(
            pass.pass_id.clone(),
            req_tok.clone(),
            "GuardianCutover!2026".into(),
        )
        .unwrap()
        .unwrap();
    let _located = replacement
        .apply_emergency_locator(
            Box::new(DirectoryBlindPoolTransport::new(data_dir.clone()).unwrap()),
            locator_tok,
        )
        .unwrap();
    let challenges = replacement.issue_emergency_share_challenges().unwrap();
    let share_tok = guardian
        .approve_guardian_share(
            pass.pass_id,
            challenges[0].challenge_token.clone(),
            "GuardianCutover!2026".into(),
            Some(req_tok),
        )
        .unwrap();
    let ready = replacement.collect_emergency_share(share_tok).unwrap();
    assert!(ready.ready_to_complete);

    // Simulate a transient Keystore write failure on `PRIMARY_DEVICE_KEY_ACCOUNT` during cutover:
    // `complete_emergency_recovery` MUST roll back `primary.vault` instead of leaving an unopenable
    // `primary.vault` without a matching Device Key!
    replacement_ks
        .0
        .fail_device_key_store
        .store(true, Ordering::SeqCst);
    let err = replacement
        .complete_emergency_recovery(
            Box::new(DirectoryBlindPoolTransport::new(data_dir.clone()).unwrap()),
            "NewRecoveredPass!2027".into(),
            "Replacement".into(),
            false,
        )
        .unwrap_err();
    assert!(matches!(err, MobileVaultError::Storage { .. }));
    assert!(
        !replacement_state
            .join("vaults")
            .read_dir()
            .unwrap()
            .any(|e| {
                e.ok().is_some_and(|entry| {
                    entry.path().extension().and_then(|s| s.to_str()) == Some("vault")
                })
            }),
        "Failed complete_emergency_recovery must remove staged .vault on keystore error"
    );
    assert!(!replacement.status().unwrap().vault_exists);
}

#[test]
fn saf_and_mobile_prefix_scanner_preserve_existing_object_on_rename_failure_and_surface_update_required()
 {
    use coyote_vault_core::{
        emergency::{
            EmergencyLocatorReply, EmergencyRecoveryRequest, SYNC_KIND_EMERGENCY_CAPSULE,
            probe_emergency_locator,
        },
        keyfile::derive_keyfile_slices_factor,
        memory::LockedHybridSeed,
        pqc::derive_public_key_from_seed,
        recovery_qr::open_recovery_qr,
        storage::{UnlockFactors, Vault},
        sync::{
            SYNC_LOCATOR_PREFIX_BYTES, SYNC_OBJECT_BYTES_V1, blind_channel_id_hex,
            derive_sync_root_key, hex_lower, hkdf_sha384_32, parse_hex_array, random_object_id,
            seal_capsule_object_with_bytes,
        },
    };
    use secrecy::SecretString;
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicUsize;

    /// Fault-injecting mock `MobileBlindPoolTransport` modelling Android SAF overwrite semantics
    /// and asserting that `read_channel_object` (`512 KiB`) is NEVER invoked on non-matching chaff!
    #[derive(Clone)]
    struct StrictPrefixAndSafFaultTransport {
        inner: Arc<DirectoryBlindPoolTransport>,
        forbidden_chaff_ids: Arc<Mutex<BTreeSet<String>>>,
        fail_overwrite_rename: Arc<AtomicBool>,
        prefix_reads: Arc<AtomicUsize>,
        full_reads: Arc<AtomicUsize>,
    }

    impl MobileBlindPoolTransport for StrictPrefixAndSafFaultTransport {
        fn list_channels(&self) -> Result<Vec<String>, MobileVaultError> {
            self.inner.list_channels()
        }

        fn list_channel_objects(
            &self,
            channel_hex: String,
        ) -> Result<Vec<String>, MobileVaultError> {
            self.inner.list_channel_objects(channel_hex)
        }

        fn read_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
        ) -> Result<Vec<u8>, MobileVaultError> {
            if self
                .forbidden_chaff_ids
                .lock()
                .unwrap()
                .contains(&object_id_hex)
            {
                return Err(MobileVaultError::Storage {
                    reason: format!(
                        "BUG: read_channel_object (512 KiB) called on chaff object {object_id_hex}!"
                    ),
                });
            }
            self.full_reads.fetch_add(1, Ordering::SeqCst);
            self.inner.read_channel_object(channel_hex, object_id_hex)
        }

        fn read_channel_object_prefix(
            &self,
            channel_hex: String,
            object_id_hex: String,
            expected_bytes: u32,
            prefix_bytes: u32,
        ) -> Result<Vec<u8>, MobileVaultError> {
            assert_eq!(
                prefix_bytes, SYNC_LOCATOR_PREFIX_BYTES as u32,
                "outer locator prefix reads must request strictly 64 bytes"
            );
            self.prefix_reads.fetch_add(1, Ordering::SeqCst);
            let bytes = self.inner.read_channel_object_prefix(
                channel_hex,
                object_id_hex,
                expected_bytes,
                prefix_bytes,
            )?;
            assert_eq!(bytes.len(), SYNC_LOCATOR_PREFIX_BYTES);
            Ok(bytes)
        }

        fn probe_future_object_ids(
            &self,
            channel_hex: String,
            expected_bytes: u32,
        ) -> Result<Vec<String>, MobileVaultError> {
            self.inner
                .probe_future_object_ids(channel_hex, expected_bytes)
        }

        fn write_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
            bytes: Vec<u8>,
        ) -> Result<(), MobileVaultError> {
            let exists = self
                .inner
                .list_channel_objects(channel_hex.clone())?
                .contains(&object_id_hex);
            if exists && self.fail_overwrite_rename.load(Ordering::SeqCst) {
                // Simulate SAF staged replacement failing before commit: existing `<id>.bin` MUST
                // NEVER be unlinked prior to replacement commit!
                return Err(MobileVaultError::Storage {
                    reason: "Simulated SAF renameDocument failure on existing object.".to_owned(),
                });
            }
            self.inner
                .write_channel_object(channel_hex, object_id_hex, bytes)
        }

        fn delete_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
        ) -> Result<(), MobileVaultError> {
            self.inner.delete_channel_object(channel_hex, object_id_hex)
        }
    }

    let tmp = TempDir::new().unwrap();
    let pool_dir = tmp.path().join("slice2-pool");
    std::fs::create_dir_all(&pool_dir).unwrap();

    // 1. Seed a vault with a login, shared folder, and Trusted Contact Emergency Capsule (`0x07`).
    let alice_state = tmp.path().join("alice-state");
    let alice_ks = SharedKeystore::new();
    let alice = CoyoteMobileVault::new_for_testing(
        alice_state.to_string_lossy().into_owned(),
        Box::new(alice_ks.clone()),
    )
    .unwrap();
    let guardian = CoyoteMobileVault::new_for_testing(
        tmp.path()
            .join("guardian-state")
            .to_string_lossy()
            .into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();

    let created = alice
        .create_vault(
            "Slice2Master!2026".into(),
            "Alice Phone".into(),
            true,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(pool_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let _ = alice
        .save_login(
            None,
            "Prefix Scanned Login".into(),
            "alice@coyotevault.com".into(),
            "PrefixSecret!2026".into(),
            Some("https://vault.coyotevault.com".into()),
            None,
            false,
            None,
            true,
            Vec::new(),
        )
        .unwrap();
    let shared_folder_id = alice.create_shared_folder("Ops Team".into()).unwrap();
    let _ = guardian
        .create_vault("GuardianSlice2!2026".into(), "Guardian".into(), false, None)
        .unwrap();
    let g_card = guardian.export_contact_card_json().unwrap();
    let invites = alice
        .configure_emergency_recovery(
            "Slice2Master!2026".into(),
            "Alice".into(),
            1,
            0,
            None,
            vec![MobileGuardianInput {
                label: "Guardian 1".into(),
                contact_card_json: g_card,
            }],
            Some(Box::new(
                DirectoryBlindPoolTransport::new(pool_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let _ = alice
        .sync_directory(pool_dir.to_string_lossy().into_owned())
        .unwrap();

    // Verify Item 6: revoking the biometric slot directly in SQLite *without* re-sealing
    // `PRIMARY_SLOT_STAMP_ACCOUNT` NEVER falsely classifies the intact human-slot vault as shredded!
    let alice_pid =
        uuid::Uuid::try_parse(&alice.active_profile().unwrap().unwrap().profile_id).unwrap();
    let alice_vault_path = profile_vault_path(&alice_state, alice_pid);
    let alice_dk_acct = profile_device_key_account(alice_pid);
    alice.lock();
    {
        let raw_dk = alice_ks
            .0
            .load_secret(
                MOBILE_SLOT_KEY_SERVICE.into(),
                alice_dk_acct.clone(),
                String::new(),
            )
            .unwrap()
            .unwrap();
        let canonical = format!("{}\n", raw_dk.trim_ascii());
        let kf = derive_keyfile_slices_factor(&[canonical.as_bytes()]).unwrap();
        let pw = SecretString::from("Slice2Master!2026".to_owned());
        let mut direct_vault = Vault::open_with_factors(
            &alice_vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &kf,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let bio_slot_id = direct_vault
            .list_slots()
            .unwrap()
            .into_iter()
            .find(|s| s.label.starts_with("biometric:"))
            .unwrap()
            .slot_id;
        direct_vault
            .revoke_slot(
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &kf,
                    hardware_provider: None,
                    target_slot_id: None,
                },
                &bio_slot_id,
            )
            .unwrap();
    }
    assert!(
        !is_local_vault_shredded_or_unopenable(
            &alice_state,
            alice_pid,
            &alice_ks,
            &alice_vault_path
        )
        .unwrap(),
        "All-slot stamp must keep vault intact when secondary biometric slot is revoked before re-sealing"
    );

    // Record all decoy chaff IDs from Alice's `local_chaff_ids` across personal & shared channels!
    let (personal_chaff_hex, forbidden_chaff) = {
        let raw_dk = alice_ks
            .0
            .load_secret(MOBILE_SLOT_KEY_SERVICE.into(), alice_dk_acct, String::new())
            .unwrap()
            .unwrap();
        let canonical = format!("{}\n", raw_dk.trim_ascii());
        let kf = derive_keyfile_slices_factor(&[canonical.as_bytes()]).unwrap();
        let pw = SecretString::from("Slice2Master!2026".to_owned());
        let direct_vault = Vault::open_with_factors(
            &alice_vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &kf,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let mut set = BTreeSet::new();
        let mut first_personal = None;
        for id in direct_vault
            .sync_local_chaff_ids(&created.blind_channel_id)
            .unwrap()
        {
            let h = hex_lower(&id);
            if first_personal.is_none() {
                first_personal = Some(h.clone());
            }
            set.insert(h);
        }
        let shared_uuid = uuid::Uuid::parse_str(&shared_folder_id).unwrap();
        let shared_ch = direct_vault
            .shared_folder_sync_channel_id(&shared_uuid)
            .unwrap()
            .to_hex();
        for id in direct_vault.sync_local_chaff_ids(&shared_ch).unwrap() {
            set.insert(hex_lower(&id));
        }
        assert!(
            set.len() >= 6,
            "Expected at least 3 personal + 3 shared decoy chaff objects"
        );
        (first_personal.unwrap(), set)
    };

    let strict_transport = StrictPrefixAndSafFaultTransport {
        inner: Arc::new(DirectoryBlindPoolTransport::new(pool_dir.clone()).unwrap()),
        forbidden_chaff_ids: Arc::new(Mutex::new(forbidden_chaff.clone())),
        fail_overwrite_rename: Arc::new(AtomicBool::new(true)),
        prefix_reads: Arc::new(AtomicUsize::new(0)),
        full_reads: Arc::new(AtomicUsize::new(0)),
    };

    // 2. Verify overwrite failure preserves existing `<object_id>.bin` bytes intact on disk!
    let existing_chaff_hex = personal_chaff_hex;
    let original_bytes = strict_transport
        .inner
        .read_channel_object(created.blind_channel_id.clone(), existing_chaff_hex.clone())
        .unwrap();
    let replacement_bytes = vec![0xA5u8; SYNC_OBJECT_BYTES_V1 as usize];
    assert!(
        strict_transport
            .write_channel_object(
                created.blind_channel_id.clone(),
                existing_chaff_hex.clone(),
                replacement_bytes.clone(),
            )
            .is_err(),
        "Simulated rename failure must surface storage error"
    );
    let preserved_after_fail = strict_transport
        .inner
        .read_channel_object(created.blind_channel_id.clone(), existing_chaff_hex.clone())
        .unwrap();
    assert_eq!(
        preserved_after_fail, original_bytes,
        "Existing 512 KiB object must remain completely intact when overwrite/rename fails"
    );
    strict_transport
        .fail_overwrite_rename
        .store(false, Ordering::SeqCst);

    // 3. Pair a brand-new mobile device via `connect_vault_with_cyq1` AND run `sync_with_transport`
    //    AND run `apply_emergency_locator` through `StrictPrefixAndSafFaultTransport`:
    //    ANY `512 KiB` `read_channel_object` on chaff fails immediately!
    let bob = CoyoteMobileVault::new_for_testing(
        tmp.path().join("bob-state").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let connect_rep = bob
        .connect_vault_with_cyq1(
            Box::new(strict_transport.clone()),
            created.recovery_grouped_code.clone(),
            "Slice2Master!2026".into(),
            false,
        )
        .unwrap();
    assert!(connect_rep.applied_items >= 1);
    assert!(
        strict_transport.prefix_reads.load(Ordering::SeqCst) >= forbidden_chaff.len(),
        "All unseen objects (including chaff) must be probed via 64-byte prefix reads"
    );
    let _ = bob
        .sync_with_transport(Box::new(strict_transport.clone()))
        .unwrap();
    bob.lock();

    // Test emergency locator scan through `StrictPrefixAndSafFaultTransport` (0 full reads on chaff)
    // and verify cached `recovery_public_key` ceremony status resumption!
    let pass = guardian
        .accept_guardian_invite(invites[0].invite_token.clone())
        .unwrap();
    let recovering = CoyoteMobileVault::new_for_testing(
        tmp.path()
            .join("recovering-state")
            .to_string_lossy()
            .into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let ceremony_started = recovering
        .begin_emergency_recovery(Some("Prefix probe check".into()))
        .unwrap();
    let resumed_status = recovering.emergency_recovery_ceremony_status().unwrap();
    assert_eq!(resumed_status.request_token, ceremony_started.request_token);
    assert_eq!(
        resumed_status.recovery_fingerprint,
        ceremony_started.recovery_fingerprint
    );
    let req_tok = ceremony_started.request_token.unwrap();
    let locator_tok = guardian
        .start_or_approve_guardian_locator(
            pass.pass_id.clone(),
            req_tok.clone(),
            "GuardianSlice2!2026".into(),
        )
        .unwrap()
        .unwrap();
    let located = recovering
        .apply_emergency_locator(Box::new(strict_transport.clone()), locator_tok.clone())
        .unwrap();
    assert!(located.locator_applied);
    assert_eq!(located.threshold, 1);

    // 4. Now prove `1 MiB` (`1,048,576` B) `0x01` Setup Capsule AND `1 MiB` `0x07` Emergency Capsule
    //    surface `MobileVaultError::UpdateRequired { object_bytes: 1_048_576 }` via 64-byte future probes!
    let future_pool_dir = tmp.path().join("future-1mib-pool");
    std::fs::create_dir_all(&future_pool_dir).unwrap();

    // 4a. `1 MiB` (`1,048,576` B) `0x01` Setup Capsule under `sync_root`:
    let seed = open_recovery_qr(&created.recovery_grouped_code).unwrap();
    let sync_root = derive_sync_root_key(seed.expose()).unwrap();
    let future_bytes: u32 = 1_048_576;
    let future_01_channel = blind_channel_id_hex(&sync_root, future_bytes).unwrap();
    let future_01_id = random_object_id().unwrap();
    let future_01_frame = seal_capsule_object_with_bytes(
        &sync_root,
        future_bytes,
        b"opaque-future-v2-capsule-box",
        1,
        &future_01_id,
    )
    .unwrap();
    assert_eq!(future_01_frame.bytes.len(), future_bytes as usize);
    let future_01_dir = future_pool_dir.join(&future_01_channel);
    std::fs::create_dir_all(&future_01_dir).unwrap();
    std::fs::write(
        future_01_dir.join(format!("{}.bin", hex_lower(&future_01_id))),
        future_01_frame.bytes.as_slice(),
    )
    .unwrap();

    let future_strict = StrictPrefixAndSafFaultTransport {
        inner: Arc::new(DirectoryBlindPoolTransport::new(future_pool_dir.clone()).unwrap()),
        forbidden_chaff_ids: Arc::new(Mutex::new([hex_lower(&future_01_id)].into_iter().collect())),
        fail_overwrite_rename: Arc::new(AtomicBool::new(false)),
        prefix_reads: Arc::new(AtomicUsize::new(0)),
        full_reads: Arc::new(AtomicUsize::new(0)),
    };
    let future_joiner = CoyoteMobileVault::new_for_testing(
        tmp.path()
            .join("future-joiner")
            .to_string_lossy()
            .into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let connect_future_err = future_joiner
        .connect_vault_with_cyq1(
            Box::new(future_strict.clone()),
            created.recovery_grouped_code,
            "Slice2Master!2026".into(),
            false,
        )
        .unwrap_err();
    assert_eq!(
        connect_future_err,
        MobileVaultError::UpdateRequired {
            object_bytes: 1_048_576
        }
    );
    assert_eq!(
        future_strict.full_reads.load(Ordering::SeqCst),
        0,
        "1 MiB 0x01 UpdateRequired probe must only read 64-byte prefix, never full object"
    );

    // 4b. `1 MiB` (`1,048,576` B) `0x07` Emergency Capsule under `locator_key`:
    // Seal a genuine `1 MiB` `0x07` outer locator prefix (`outer_salt || AES-256-GCM(descriptor)`)
    // verified by `coyote_vault_core::emergency::probe_emergency_locator` and prove
    // `apply_emergency_locator` surfaces `MobileVaultError::UpdateRequired { object_bytes: 1_048_576 }`
    // with zero full-object reads!
    fn aes256_encrypt_block_test(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
        const SBOX: [u8; 256] = [
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf,
            0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5,
            0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
            0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e,
            0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
            0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef,
            0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff,
            0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d,
            0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee,
            0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
            0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5,
            0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25, 0x2e,
            0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
            0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55,
            0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
            0xb0, 0x54, 0xbb, 0x16,
        ];
        const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
        let xtime = |x: u8| -> u8 { (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 } };

        let mut w = [[0u8; 4]; 60];
        for i in 0..8 {
            w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
        }
        for i in 8..60 {
            let mut temp = w[i - 1];
            if i % 8 == 0 {
                temp = [
                    SBOX[temp[1] as usize] ^ RCON[(i / 8) - 1],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                    SBOX[temp[0] as usize],
                ];
            } else if i % 8 == 4 {
                temp = [
                    SBOX[temp[0] as usize],
                    SBOX[temp[1] as usize],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                ];
            }
            let prev = w[i - 8];
            w[i] = [
                prev[0] ^ temp[0],
                prev[1] ^ temp[1],
                prev[2] ^ temp[2],
                prev[3] ^ temp[3],
            ];
        }

        let mut s = *block;
        for col in 0..4 {
            for row in 0..4 {
                s[col * 4 + row] ^= w[col][row];
            }
        }
        for round in 1..=14 {
            for b in &mut s {
                *b = SBOX[*b as usize];
            }
            let t = s;
            s[1] = t[5];
            s[5] = t[9];
            s[9] = t[13];
            s[13] = t[1];
            s[2] = t[10];
            s[6] = t[14];
            s[10] = t[2];
            s[14] = t[6];
            s[3] = t[15];
            s[7] = t[3];
            s[11] = t[7];
            s[15] = t[11];
            if round < 14 {
                for col in 0..4 {
                    let i = col * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let all = a0 ^ a1 ^ a2 ^ a3;
                    s[i] ^= all ^ xtime(a0 ^ a1);
                    s[i + 1] ^= all ^ xtime(a1 ^ a2);
                    s[i + 2] ^= all ^ xtime(a2 ^ a3);
                    s[i + 3] ^= all ^ xtime(a3 ^ a0);
                }
            }
            for col in 0..4 {
                for row in 0..4 {
                    s[col * 4 + row] ^= w[round * 4 + col][row];
                }
            }
        }
        s
    }

    fn seal_future_emergency_locator_prefix_test(
        locator_key: &[u8; 32],
        channel: &[u8; 32],
        object_id: &[u8; 16],
        object_bytes: u32,
        threshold: u8,
        total_guardians: u8,
        policy_epoch: u64,
    ) -> [u8; 64] {
        let ghash_mul = |x: u128, y: u128| -> u128 {
            let mut z = 0u128;
            let mut v = y;
            for i in 0..128 {
                if ((x >> (127 - i)) & 1) != 0 {
                    z ^= v;
                }
                let lsb = v & 1;
                v >>= 1;
                if lsb != 0 {
                    v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
                }
            }
            z
        };

        let salt = [0x42u8; 32];
        let size_le = object_bytes.to_le_bytes();
        let mut info = Vec::new();
        info.extend_from_slice(b"coyote:v1:cnsa2:sync-emergency-locator:");
        info.extend_from_slice(channel);
        info.extend_from_slice(object_id);
        info.extend_from_slice(&size_le);
        let mut aad = Vec::new();
        aad.extend_from_slice(b"coyote:v1:cnsa2:sync-emergency-locator-aad:");
        aad.extend_from_slice(channel);
        aad.extend_from_slice(object_id);
        aad.extend_from_slice(&salt);
        aad.extend_from_slice(&size_le);

        let subkey = hkdf_sha384_32(locator_key, &salt, &info).unwrap();
        let mut descriptor = [0u8; 16];
        descriptor[0] = SYNC_KIND_EMERGENCY_CAPSULE;
        descriptor[1] = threshold;
        descriptor[2] = total_guardians;
        descriptor[3] = 0;
        descriptor[4..8].copy_from_slice(&size_le);
        descriptor[8..16].copy_from_slice(&policy_epoch.to_le_bytes());

        let h = u128::from_be_bytes(aes256_encrypt_block_test(&subkey, &[0u8; 16]));
        let mut j0 = [0u8; 16];
        j0[15] = 1;
        let mut ctr1 = [0u8; 16];
        ctr1[15] = 2;
        let ks1 = aes256_encrypt_block_test(&subkey, &ctr1);
        let mut c = [0u8; 16];
        for i in 0..16 {
            c[i] = descriptor[i] ^ ks1[i];
        }

        let mut y = 0u128;
        for chunk in aad.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            y = ghash_mul(y ^ u128::from_be_bytes(blk), h);
        }
        y = ghash_mul(y ^ u128::from_be_bytes(c), h);
        let mut len_blk = [0u8; 16];
        len_blk[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        len_blk[8..].copy_from_slice(&(128u64).to_be_bytes());
        y = ghash_mul(y ^ u128::from_be_bytes(len_blk), h);

        let tag_mask = u128::from_be_bytes(aes256_encrypt_block_test(&subkey, &j0));
        let tag = (y ^ tag_mask).to_be_bytes();

        let mut prefix = [0u8; 64];
        prefix[..32].copy_from_slice(&salt);
        prefix[32..48].copy_from_slice(&c);
        prefix[48..64].copy_from_slice(&tag);
        prefix
    }

    let sk_probe = LockedHybridSeed::generate().unwrap();
    let pk_probe = derive_public_key_from_seed(&sk_probe);
    let probe_req = EmergencyRecoveryRequest::new(&pk_probe, None, None).unwrap();
    let probe_req_tok = probe_req.encode_token().unwrap();
    let probe_loc_tok = guardian
        .start_or_approve_guardian_locator(
            pass.pass_id,
            probe_req_tok,
            "GuardianSlice2!2026".into(),
        )
        .unwrap()
        .unwrap();
    let parsed_reply = EmergencyLocatorReply::decode_token(&probe_loc_tok).unwrap();
    let (_rel_id, locator_key) = parsed_reply.open(&sk_probe, &pk_probe).unwrap();

    let orig_ch_bytes = parse_hex_array::<32>(&created.blind_channel_id).unwrap();
    let future_07_id = random_object_id().unwrap();
    let future_07_prefix = seal_future_emergency_locator_prefix_test(
        &locator_key,
        &orig_ch_bytes,
        &future_07_id,
        future_bytes,
        1,
        1,
        2,
    );
    let verified_desc = probe_emergency_locator(
        &locator_key,
        &orig_ch_bytes,
        future_bytes,
        &future_07_id,
        &future_07_prefix,
    )
    .unwrap()
    .expect("1 MiB 0x07 prefix must authenticate under probe_emergency_locator");
    assert_eq!(verified_desc.object_bytes, future_bytes);

    let mut future_07_raw = vec![0xEEu8; future_bytes as usize];
    future_07_raw[..64].copy_from_slice(&future_07_prefix);

    let future_emg_pool = tmp.path().join("future-1mib-emg-pool");
    let future_emg_ch_dir = future_emg_pool.join(&created.blind_channel_id);
    std::fs::create_dir_all(&future_emg_ch_dir).unwrap();
    std::fs::write(
        future_emg_ch_dir.join(format!("{}.bin", hex_lower(&future_07_id))),
        &future_07_raw,
    )
    .unwrap();

    let future_emg_strict = StrictPrefixAndSafFaultTransport {
        inner: Arc::new(DirectoryBlindPoolTransport::new(future_emg_pool).unwrap()),
        forbidden_chaff_ids: Arc::new(Mutex::new([hex_lower(&future_07_id)].into_iter().collect())),
        fail_overwrite_rename: Arc::new(AtomicBool::new(false)),
        prefix_reads: Arc::new(AtomicUsize::new(0)),
        full_reads: Arc::new(AtomicUsize::new(0)),
    };
    let apply_future_err = recovering
        .apply_emergency_locator(Box::new(future_emg_strict.clone()), locator_tok)
        .unwrap_err();
    assert_eq!(
        apply_future_err,
        MobileVaultError::UpdateRequired {
            object_bytes: 1_048_576
        }
    );
    assert_eq!(
        future_emg_strict.full_reads.load(Ordering::SeqCst),
        0,
        "1 MiB 0x07 UpdateRequired probe must only read 64-byte prefix, never full object"
    );
}

#[test]
fn phase_3d_mobile_step_up_leases_adr006_unshare_and_coyote_drop() {
    use coyote_vault_uniffi::models::MobileCoyoteDropTtl;

    let tmp = TempDir::new().unwrap();
    let owner_store = Box::new(InMemoryMobileKeystore::default());
    let owner = CoyoteMobileVault::new_for_testing(
        tmp.path()
            .join("owner-state")
            .to_string_lossy()
            .into_owned(),
        owner_store,
    )
    .unwrap();
    let _ = owner
        .create_vault("OwnerPass!2027".into(), "Owner".into(), false, None)
        .unwrap();

    let recip_store = Box::new(InMemoryMobileKeystore::default());
    let recip = CoyoteMobileVault::new_for_testing(
        tmp.path()
            .join("recip-state")
            .to_string_lossy()
            .into_owned(),
        recip_store,
    )
    .unwrap();
    let _ = recip
        .create_vault("RecipPass!2027".into(), "Recip".into(), false, None)
        .unwrap();
    let recip_card = recip.export_contact_card_json().unwrap();

    // 1. Add a normal shared item + a `require_step_up = true` shared item.
    let shared_fid = owner.create_shared_folder("Team".into()).unwrap();
    let normal_id = owner
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::Login,
            title: "Normal Shared".into(),
            username: "u".into(),
            password: "normal-pw".into(),
            url: Some("https://normal.example.com".into()),
            notes: None,
            totp_uri: None,
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: Some(shared_fid.clone()),
            step_up_master_password: Some("OwnerPass!2027".into()),
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();
    let protected_id = owner
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::Login,
            title: "Protected Root".into(),
            username: "root".into(),
            password: "ultra-secret-mobile-pw".into(),
            url: Some("https://root.example.com".into()),
            notes: Some("critical".into()),
            totp_uri: Some("JBSWY3DPEHPK3PXP".into()),
            clear_totp: false,
            favorite: true,
            require_step_up: true,
            personal_folder_id: None,
            folder_id: Some(shared_fid.clone()),
            step_up_master_password: Some("OwnerPass!2027".into()),
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();

    // 2. `ADR-006`: unsharing a normal shared item needs NO password!
    let unshared_normal = owner.unshare_item_to_personal(normal_id.clone()).unwrap();
    assert_ne!(unshared_normal, normal_id);
    assert!(owner.get_item_detail(normal_id).is_err());
    assert!(
        owner
            .get_item_detail(unshared_normal)
            .unwrap()
            .folder_id
            .is_none()
    );

    // 3. `require_step_up = true` MUST block reads, autofill, edits (including `save_login`),
    //    trash, delete, unshare, and Coyote Drop creation with `StepUpRequired`.
    assert_eq!(
        owner.get_item_detail(protected_id.clone()).unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    assert_eq!(
        owner
            .autofill_fill_credential("https://root.example.com".into(), protected_id.clone())
            .unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    assert_eq!(
        owner.generate_totp(protected_id.clone()).unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    assert_eq!(
        owner
            .save_login(
                Some(protected_id.clone()),
                "Hijack".into(),
                "root".into(),
                "new".into(),
                Some("https://root.example.com".into()),
                None,
                true,
                None,
                true,
                Vec::new(),
            )
            .unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    assert_eq!(
        owner
            .set_item_trashed(protected_id.clone(), true)
            .unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    assert_eq!(
        owner.delete_item(protected_id.clone()).unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    assert_eq!(
        owner
            .unshare_item_to_personal(protected_id.clone())
            .unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    assert_eq!(
        owner
            .create_coyote_drop_with_passphrase(
                protected_id.clone(),
                MobileCoyoteDropTtl::OneHour,
                None,
            )
            .unwrap_err(),
        MobileVaultError::StepUpRequired
    );

    // 4. Authorize 60s lease -> reads, `save_login` (preserving `require_step_up`!), and drops work!
    owner
        .authorize_item_step_up_with_password(protected_id.clone(), "OwnerPass!2027".into())
        .unwrap();
    owner
        .save_login(
            Some(protected_id.clone()),
            "Protected Root v2".into(),
            "root".into(),
            "ultra-secret-mobile-pw".into(),
            Some("https://root.example.com".into()),
            None,
            true,
            Some("critical".into()),
            true,
            Vec::new(),
        )
        .unwrap();
    assert!(
        owner
            .get_item_detail(protected_id.clone())
            .unwrap()
            .require_step_up,
        "save_login must preserve require_step_up"
    );

    // 5. PQC + passphrase Coyote Drops round-trip; passphrase drop opens while locked!
    let pqc_drop = owner
        .create_coyote_drop_for_contact(
            protected_id.clone(),
            recip_card,
            MobileCoyoteDropTtl::TwentyFourHours,
            Some("For you".into()),
        )
        .unwrap();
    let phrase_drop = owner
        .create_coyote_drop_with_passphrase(
            protected_id.clone(),
            MobileCoyoteDropTtl::OneHour,
            None,
        )
        .unwrap();
    let pqc_opened = recip.open_coyote_drop(pqc_drop.token, None).unwrap();
    assert_eq!(pqc_opened.password, "ultra-secret-mobile-pw");
    assert_eq!(pqc_opened.sender_note.as_deref(), Some("For you"));

    // 5b. BUG-DROP-03 + BUG-DROP-01: non-existent and trashed items must fail pre-charge without
    //     burning Velocity Guard slots, ItemLink custom fields must be stripped, and multi-category
    //     details + custom fields + TOTP + notes must round-trip through `save_opened_coyote_drop`.
    let card_item_id = owner
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::PaymentCard,
            title: "Corporate Travel Card".into(),
            username: String::new(),
            password: String::new(),
            url: Some("https://cards.example.com".into()),
            notes: Some("Line 1\nLine 2".into()),
            totp_uri: Some("JBSWY3DPEHPK3PXP".into()),
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: None,
            step_up_master_password: None,
            tags: Vec::new(),
            custom_fields: vec![
                MobileCustomField {
                    label: "Support".into(),
                    kind: "text".into(),
                    value: "800-555-0199".into(),
                },
                MobileCustomField {
                    label: "Secret PIN Hint".into(),
                    kind: "hidden".into(),
                    value: "998877".into(),
                },
                MobileCustomField {
                    label: "Sender Vault Link".into(),
                    kind: "item_link".into(),
                    value: protected_id.clone(),
                },
            ],
            card: Some(MobileCardDetails {
                cardholder_name: "Alice Owner".into(),
                brand: Some("Visa".into()),
                card_number: "4111111111111111".into(),
                expiry_month: Some(11),
                expiry_year: Some(2030),
                cvv: Some("321".into()),
                pin: Some("6543".into()),
                billing_zip: Some("94107".into()),
            }),
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();
    let card_drop = owner
        .create_coyote_drop_with_passphrase(
            card_item_id.clone(),
            MobileCoyoteDropTtl::TwentyFourHours,
            Some("Use for flight booking".into()),
        )
        .unwrap();
    let opened_card = recip
        .open_coyote_drop(card_drop.token, card_drop.passphrase)
        .unwrap();
    assert_eq!(opened_card.item_type, MobileItemType::PaymentCard);
    assert_eq!(opened_card.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(opened_card.notes.as_deref(), Some("Line 1\nLine 2"));
    assert_eq!(
        opened_card
            .card_details
            .as_ref()
            .map(|c| c.card_number.as_str()),
        Some("4111111111111111")
    );
    assert_eq!(
        opened_card
            .card_details
            .as_ref()
            .and_then(|c| c.cvv.as_deref()),
        Some("321")
    );
    assert_eq!(opened_card.custom_fields.len(), 2);
    assert!(
        opened_card
            .custom_fields
            .iter()
            .all(|cf| cf.kind != "item_link"),
        "sender-vault ItemLink UUIDs must be stripped from Coyote Drops"
    );

    let saved_copy_id = recip.save_opened_coyote_drop(opened_card).unwrap();
    let saved_copy = recip.get_item_detail(saved_copy_id).unwrap();
    assert_eq!(saved_copy.item_type, MobileItemType::PaymentCard);
    assert!(saved_copy.has_totp);
    assert_eq!(saved_copy.notes.as_deref(), Some("Line 1\nLine 2"));
    assert_eq!(
        saved_copy.card.as_ref().map(|c| c.card_number.as_str()),
        Some("4111111111111111")
    );
    assert_eq!(saved_copy.custom_fields.len(), 2);

    // Trash `card_item_id` and issue 12 failing drop attempts across trashed + missing IDs:
    // none may consume Velocity Guard slots or trigger `HarvestLocked`!
    owner.set_item_trashed(card_item_id.clone(), true).unwrap();
    let recip_card_for_trash = recip.export_contact_card_json().unwrap();
    for _ in 0..6 {
        let err_phrase = owner
            .create_coyote_drop_with_passphrase(
                card_item_id.clone(),
                MobileCoyoteDropTtl::OneHour,
                None,
            )
            .unwrap_err();
        assert!(matches!(err_phrase, MobileVaultError::InvalidInput { .. }));
        let err_pqc = owner
            .create_coyote_drop_for_contact(
                card_item_id.clone(),
                recip_card_for_trash.clone(),
                MobileCoyoteDropTtl::OneHour,
                None,
            )
            .unwrap_err();
        assert!(matches!(err_pqc, MobileVaultError::InvalidInput { .. }));
        let missing_id = uuid::Uuid::new_v4().to_string();
        assert_eq!(
            owner
                .create_coyote_drop_with_passphrase(missing_id, MobileCoyoteDropTtl::OneHour, None)
                .unwrap_err(),
            MobileVaultError::NotFound
        );
    }
    assert!(
        owner.status().unwrap().unlocked,
        "pre-charge NotFound / Trashed rejections must not trip Velocity Guard"
    );

    // Locking clears the 60s lease immediately, and passphrase drop still opens!
    owner.lock();
    let locked_opened = owner
        .open_coyote_drop(phrase_drop.token, phrase_drop.passphrase)
        .unwrap();
    assert_eq!(locked_opened.password, "ultra-secret-mobile-pw");

    owner.unlock_with_password("OwnerPass!2027".into()).unwrap();
    assert_eq!(
        owner.get_item_detail(protected_id.clone()).unwrap_err(),
        MobileVaultError::StepUpRequired
    );

    // 6. H2: `add_file_bytes`, `get_file_bytes`, `delete_file`, and `unshare_file_to_personal`
    //    on a file attached to a `require_step_up` parent MUST fail closed without the parent lease.
    assert_eq!(
        owner
            .add_file_bytes(
                "runbook.txt".into(),
                "text/plain".into(),
                b"mobile-detach".to_vec(),
                Some(protected_id.clone()),
                Some(shared_fid.clone()),
            )
            .unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    owner
        .authorize_item_step_up_with_password(protected_id.clone(), "OwnerPass!2027".into())
        .unwrap();
    let shared_file_id = owner
        .add_file_bytes(
            "runbook.txt".into(),
            "text/plain".into(),
            b"mobile-detach".to_vec(),
            Some(protected_id.clone()),
            Some(shared_fid),
        )
        .unwrap();
    // Drop lease via lock + unlock and confirm file ops enforce parent `require_step_up`.
    owner.lock();
    owner.unlock_with_password("OwnerPass!2027".into()).unwrap();
    assert_eq!(
        owner.get_file_bytes(shared_file_id.clone()).unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    assert_eq!(
        owner.delete_file(shared_file_id.clone()).unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    assert_eq!(
        owner
            .unshare_file_to_personal(shared_file_id.clone())
            .unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    owner
        .authorize_item_step_up_with_password(protected_id.clone(), "OwnerPass!2027".into())
        .unwrap();
    let detached_file_id = owner.unshare_file_to_personal(shared_file_id).unwrap();
    let personal_files = owner.list_files(None, false).unwrap();
    let detached = personal_files
        .iter()
        .find(|f| f.file_id == detached_file_id)
        .unwrap();
    assert_eq!(detached.folder_id, None);
    assert_eq!(detached.attached_to_item_id, None);

    // 7. Unsharing protected shared item preserves `require_step_up` (and does NOT transfer the
    //    old UUID's 60s lease to the newly minted personal UUID).
    let unshared_protected = owner.unshare_item_to_personal(protected_id).unwrap();
    assert_eq!(
        owner
            .get_item_detail(unshared_protected.clone())
            .unwrap_err(),
        MobileVaultError::StepUpRequired
    );
    owner
        .authorize_item_step_up_with_password(unshared_protected.clone(), "OwnerPass!2027".into())
        .unwrap();
    assert!(
        owner
            .get_item_detail(unshared_protected)
            .unwrap()
            .require_step_up
    );
}

#[test]
fn phase_4_multi_vault_profiles_isolated_distress_and_autofill_quick_sync() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("multi-state");
    let work_dir = tmp.path().join("work-data");
    std::fs::create_dir_all(&work_dir).unwrap();
    let ks = SharedKeystore::new();
    let mobile = CoyoteMobileVault::new_for_testing(
        state_dir.to_string_lossy().into_owned(),
        Box::new(ks.clone()),
    )
    .unwrap();

    // 1. Create two independent profiles (`Personal` and `Work`).
    let _personal_created = mobile
        .create_vault_profile(
            "Personal".into(),
            "PersonalPass!2027".into(),
            "iPhone".into(),
            true,
            None,
        )
        .unwrap();
    let personal_id = mobile.active_profile().unwrap().unwrap().profile_id;
    let personal_item = mobile
        .save_item(MobileItemInput {
            item_id: None,
            item_type: MobileItemType::Login,
            title: "Personal Bank".into(),
            username: "me@example.com".into(),
            password: "personal-secret-password".into(),
            url: Some("https://personal-bank.example.com".into()),
            notes: None,
            totp_uri: None,
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: None,
            step_up_master_password: None,
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();

    let work_created = mobile
        .create_vault_profile(
            "Work".into(),
            "WorkPass!2027".into(),
            "iPhone".into(),
            false,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(work_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let work_id = mobile.active_profile().unwrap().unwrap().profile_id;
    assert_ne!(personal_id, work_id);
    assert_eq!(mobile.list_profiles().unwrap().len(), 2);

    // Rename `Work` -> `Corp`.
    let renamed = mobile
        .rename_profile(work_id.clone(), "Corp".into())
        .unwrap();
    assert_eq!(renamed.display_name, "Corp");

    // 2. Enroll Distress PIN on `Corp` and trigger it -> ONLY `Corp` is bricked!
    mobile
        .set_distress_pin("WorkPass!2027".into(), "8899-Coerced!".into())
        .unwrap();
    mobile.lock();
    assert_eq!(
        mobile
            .unlock_with_password("8899-Coerced!".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );
    let work_uuid = uuid::Uuid::try_parse(&work_id).unwrap();
    assert!(
        is_local_vault_shredded_or_unopenable(
            &state_dir,
            work_uuid,
            &ks,
            &profile_vault_path(&state_dir, work_uuid),
        )
        .unwrap(),
        "Distress PIN must shred targeted Corp profile"
    );
    // Switch back to `Personal` and confirm all secrets & biometric slot survived untouched!
    let switched = mobile.switch_profile(personal_id.clone()).unwrap();
    assert!(!switched.unlocked);
    assert!(switched.biometric_enrolled);
    mobile
        .unlock_with_biometric_fast("Confirm Personal survived".into())
        .unwrap();
    assert_eq!(
        mobile.get_item_detail(personal_item).unwrap().password,
        "personal-secret-password"
    );
    // Removing shredded `Corp` requires `confirm_shredded_removal = true`.
    assert!(
        mobile
            .delete_local_profile(work_id.clone(), None, false)
            .is_err()
    );
    mobile.delete_local_profile(work_id, None, true).unwrap();
    assert_eq!(mobile.list_profiles().unwrap().len(), 1);

    // 3. Test `autofill_quick_sync` shard cap using a second device publishing 6 updates.
    let device2_state = tmp.path().join("device2-state");
    let device2 = CoyoteMobileVault::new_for_testing(
        device2_state.to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let work_sync_dir = tmp.path().join("quick-sync-data");
    std::fs::create_dir_all(&work_sync_dir).unwrap();
    let created_sync = device2
        .create_vault_profile(
            "SyncSrc".into(),
            "QuickSync!2027".into(),
            "Phone1".into(),
            false,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(work_sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let phone2_state = tmp.path().join("phone2-state");
    let phone2 = CoyoteMobileVault::new_for_testing(
        phone2_state.to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let _ = phone2
        .connect_vault_profile_with_cyq1(
            "Synced".into(),
            Box::new(DirectoryBlindPoolTransport::new(work_sync_dir.clone()).unwrap()),
            created_sync.recovery_compact_code,
            "QuickSync!2027".into(),
            false,
        )
        .unwrap();
    for i in 0..6 {
        let _ = device2
            .save_item(MobileItemInput {
                item_id: None,
                item_type: MobileItemType::Login,
                title: format!("Quick Item {i}"),
                username: format!("u{i}@example.com"),
                password: format!("pw-{i}-secret"),
                url: Some(format!("https://q{i}.example.com")),
                notes: None,
                totp_uri: None,
                clear_totp: false,
                favorite: false,
                require_step_up: false,
                personal_folder_id: None,
                folder_id: None,
                step_up_master_password: None,
                tags: Vec::new(),
                custom_fields: Vec::new(),
                card: None,
                identity: None,
                ssh_key: None,
                api_credential: None,
            })
            .unwrap();
        let _ = device2
            .sync_with_transport(Box::new(
                DirectoryBlindPoolTransport::new(work_sync_dir.clone()).unwrap(),
            ))
            .unwrap();
    }
    let quick_report = phone2
        .autofill_quick_sync(
            Box::new(DirectoryBlindPoolTransport::new(work_sync_dir).unwrap()),
            2,
        )
        .unwrap();
    assert!(
        quick_report.pulled_objects <= 2,
        "autofill_quick_sync must strictly honor max_new_shards cap"
    );
    assert_eq!(quick_report.pushed_objects, 0);
    assert!(!work_created.blind_channel_id.is_empty());

    // 4. Verify `16`-profile cap rejects profile `#17`.
    for i in 1..16 {
        let _ = mobile
            .create_vault_profile(
                format!("Extra {i}"),
                "ExtraPass!2027".into(),
                "iPhone".into(),
                false,
                None,
            )
            .unwrap();
    }
    assert_eq!(mobile.list_profiles().unwrap().len(), 16);
    assert!(
        mobile
            .create_vault_profile(
                "Overflow".into(),
                "ExtraPass!2027".into(),
                "iPhone".into(),
                false,
                None
            )
            .is_err()
    );

    // 5. Verify `connect_vault_profile_with_cyq1` pairs a 2nd profile when an active profile exists,
    //    AND Distress PINs on two profiles sharing the same `identity_commitment` stay isolated!
    let paired_report = phone2
        .connect_vault_profile_with_cyq1(
            "Paired Copy".into(),
            Box::new(DirectoryBlindPoolTransport::new(work_dir.clone()).unwrap()),
            work_created.recovery_compact_code.clone(),
            "WorkPass!2027".into(),
            false,
        )
        .unwrap();
    assert_eq!(phone2.list_profiles().unwrap().len(), 2);
    let paired_id = phone2.active_profile().unwrap().unwrap().profile_id;
    assert_eq!(
        phone2.active_profile().unwrap().unwrap().display_name,
        "Paired Copy"
    );
    assert!(paired_report.pulled_objects <= 16);

    let twin_id = {
        let _ = phone2
            .connect_vault_profile_with_cyq1(
                "Paired Twin".into(),
                Box::new(DirectoryBlindPoolTransport::new(work_dir).unwrap()),
                work_created.recovery_compact_code,
                "WorkPass!2027".into(),
                false,
            )
            .unwrap();
        phone2.active_profile().unwrap().unwrap().profile_id
    };
    phone2
        .set_distress_pin("WorkPass!2027".into(), "Twin-Duress-99!".into())
        .unwrap();
    phone2.switch_profile(paired_id.clone()).unwrap();
    phone2.unlock_with_password("WorkPass!2027".into()).unwrap();
    assert!(
        !phone2.status().unwrap().distress_configured,
        "sibling profile sharing identity_commitment must NOT see Twin's Distress PIN"
    );
    phone2
        .set_distress_pin("WorkPass!2027".into(), "Copy-Duress-77!".into())
        .unwrap();
    // Delete `Paired Copy` and verify `Paired Twin`'s Distress PIN is still armed!
    phone2
        .delete_local_profile(paired_id, Some("WorkPass!2027".into()), false)
        .unwrap();
    phone2.switch_profile(twin_id).unwrap();
    phone2.unlock_with_password("WorkPass!2027".into()).unwrap();
    assert!(
        phone2.status().unwrap().distress_configured,
        "deleting sibling profile sharing identity_commitment must NOT disarm Twin's Distress PIN"
    );
    assert!(
        phone2
            .verify_distress_pin("Twin-Duress-99!".into())
            .unwrap()
    );
    phone2.lock();
    assert_eq!(
        phone2
            .unlock_with_password("Twin-Duress-99!".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );
}

#[test]
fn phase_6_synced_passkeys_create_assert_preserve_and_reject_phishing() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let sync_dir = tmp.path().join("sync");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&sync_dir).unwrap();
    let store: Box<dyn MobileSecureStore> = Box::new(SharedKeystore::new());
    let transport: Box<dyn MobileBlindPoolTransport> =
        Box::new(DirectoryBlindPoolTransport::new(sync_dir).unwrap());
    let mobile = CoyoteMobileVault::new(state_dir.to_string_lossy().into_owned(), store).unwrap();
    let _ = mobile
        .create_vault(
            "Passkeys".into(),
            "MobilePass!2027".into(),
            false,
            Some(transport),
        )
        .unwrap();

    let chal = URL_SAFE_NO_PAD.encode([0x31u8; 32]);
    let user_handle = URL_SAFE_NO_PAD.encode([0x44u8; 16]);
    let created = mobile
        .create_passkey_credential(
            "https://accounts.example.com".into(),
            "example.com".into(),
            "Example".into(),
            user_handle,
            "alice@example.com".into(),
            "Alice".into(),
            chal.clone(),
            "es256".into(),
            Vec::new(),
        )
        .unwrap();
    assert_eq!(created.algorithm, "es256");

    // 0-decrypt candidate match on sibling subdomain; phishing origin rejected.
    let cands = mobile
        .passkey_candidates_for_rp(
            "https://app.example.com".into(),
            Some("example.com".into()),
            vec![created.credential_id_b64url.clone()],
        )
        .unwrap();
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].item_id, created.item_id);
    assert!(
        mobile
            .passkey_candidates_for_rp(
                "https://evil-example.com".into(),
                Some("example.com".into()),
                Vec::new(),
            )
            .is_err()
    );

    // Editing Login metadata via `save_item` preserves the enrolled passkey.
    let detail = mobile.get_item_detail(created.item_id.clone()).unwrap();
    assert!(detail.has_passkey);
    assert_eq!(detail.passkey_rp_id.as_deref(), Some("example.com"));
    mobile
        .save_item(MobileItemInput {
            item_id: Some(created.item_id.clone()),
            item_type: MobileItemType::Login,
            title: "Example Updated".into(),
            username: detail.username,
            password: detail.password,
            url: detail.url,
            notes: Some("edited note".into()),
            totp_uri: None,
            clear_totp: false,
            favorite: true,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: None,
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
            step_up_master_password: None,
        })
        .unwrap();
    let after = mobile.get_item_detail(created.item_id.clone()).unwrap();
    assert!(after.has_passkey);

    // Sign assertion against sibling subdomain.
    let assertion = mobile
        .assert_passkey_credential(
            created.item_id,
            "https://app.example.com".into(),
            "example.com".into(),
            chal,
        )
        .unwrap();
    assert_eq!(assertion.credential_id_b64url, created.credential_id_b64url);
    assert!(!assertion.signature_b64url.is_empty());
}

#[test]
fn fido_cxf_passkey_export_and_import_round_trip() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use coyote_vault_uniffi::mobile_sync::DirectoryBlindPoolTransport;
    use coyote_vault_uniffi::{MobileBlindPoolTransport, MobileStepUpAuth};

    let tmp = TempDir::new().unwrap();
    let src_state = tmp.path().join("cxf-src-state");
    let src_sync = tmp.path().join("cxf-src-sync");
    let dst_state = tmp.path().join("cxf-dst-state");
    let dst_sync = tmp.path().join("cxf-dst-sync");
    std::fs::create_dir_all(&src_sync).unwrap();
    std::fs::create_dir_all(&dst_sync).unwrap();

    let src_store = Box::new(SharedKeystore::new());
    let src_transport: Box<dyn MobileBlindPoolTransport> =
        Box::new(DirectoryBlindPoolTransport::new(src_sync).unwrap());
    let src =
        CoyoteMobileVault::new_for_testing(src_state.to_string_lossy().into_owned(), src_store)
            .unwrap();
    let _ = src
        .create_vault(
            "SourcePass!2027".into(),
            "Source".into(),
            true,
            Some(src_transport),
        )
        .unwrap();

    let chal = URL_SAFE_NO_PAD.encode([0x5Au8; 32]);
    let es256 = src
        .create_passkey_credential(
            "https://login.alpha.example.com".into(),
            "alpha.example.com".into(),
            "Alpha".into(),
            URL_SAFE_NO_PAD.encode([0x11u8; 16]),
            "alice@alpha.example.com".into(),
            "Alice".into(),
            chal.clone(),
            "es256".into(),
            Vec::new(),
        )
        .unwrap();
    let eddsa = src
        .create_passkey_credential(
            "https://auth.beta.example.com".into(),
            "beta.example.com".into(),
            "Beta".into(),
            URL_SAFE_NO_PAD.encode([0x22u8; 16]),
            "alice@beta.example.com".into(),
            "Alice".into(),
            chal.clone(),
            "eddsa".into(),
            Vec::new(),
        )
        .unwrap();

    // 1. Export encrypted `.coyote-cxf` via Biometric Step-Up and `.cxf` JSON via Master Password.
    let encrypted = src
        .export_fido_cxf(
            MobileStepUpAuth::Biometric,
            Some("correct-horse-mobile-cxf".into()),
            false,
            1_750_100_000,
        )
        .unwrap();
    assert!(encrypted.encrypted);
    assert_eq!(encrypted.suggested_filename, "coyote-passkeys.coyote-cxf");
    assert_eq!(encrypted.exported_items, 2);

    let plain_json = src
        .export_fido_cxf(
            MobileStepUpAuth::MasterPassword {
                password: "SourcePass!2027".into(),
            },
            None,
            false,
            1_750_100_005,
        )
        .unwrap();
    assert!(!plain_json.encrypted);
    assert_eq!(plain_json.suggested_filename, "coyote-passkeys.cxf");
    assert_eq!(plain_json.exported_items, 2);

    // 2. Import into a fresh destination vault.
    let dst_store = Box::new(SharedKeystore::new());
    let dst_transport: Box<dyn MobileBlindPoolTransport> =
        Box::new(DirectoryBlindPoolTransport::new(dst_sync).unwrap());
    let dst =
        CoyoteMobileVault::new_for_testing(dst_state.to_string_lossy().into_owned(), dst_store)
            .unwrap();
    let _ = dst
        .create_vault(
            "DestPass!2027".into(),
            "Dest".into(),
            false,
            Some(dst_transport),
        )
        .unwrap();

    // Wrong passphrase returns InvalidInput and keeps vault unlocked.
    let wrong = dst
        .import_fido_cxf(
            encrypted.payload.clone(),
            Some("wrong-passphrase-123".into()),
            true,
            1_750_100_010,
        )
        .unwrap_err();
    assert!(matches!(wrong, MobileVaultError::InvalidInput { .. }));
    assert!(dst.status().unwrap().unlocked);

    // Dry-run preview writes nothing.
    let dry = dst
        .import_fido_cxf(
            encrypted.payload.clone(),
            Some("correct-horse-mobile-cxf".into()),
            true,
            1_750_100_015,
        )
        .unwrap();
    assert_eq!(dry.imported_items, 2);
    assert_eq!(dry.skipped_duplicates, 0);
    assert_eq!(dst.status().unwrap().active_item_count, 0);

    // Live import writes both passkeys.
    let live = dst
        .import_fido_cxf(
            encrypted.payload,
            Some("correct-horse-mobile-cxf".into()),
            false,
            1_750_100_020,
        )
        .unwrap();
    assert_eq!(live.imported_items, 2);
    assert_eq!(live.skipped_duplicates, 0);
    assert_eq!(dst.status().unwrap().active_item_count, 2);

    // Re-importing the plain `.cxf` skips both duplicates cleanly.
    let dup = dst
        .import_fido_cxf(plain_json.payload, None, false, 1_750_100_025)
        .unwrap();
    assert_eq!(dup.imported_items, 0);
    assert_eq!(dup.skipped_duplicates, 2);

    // Both imported ES256 and EdDSA passkeys sign valid WebAuthn assertions!
    let alpha_cands = dst
        .passkey_candidates_for_rp(
            "https://login.alpha.example.com".into(),
            Some("alpha.example.com".into()),
            vec![es256.credential_id_b64url.clone()],
        )
        .unwrap();
    assert_eq!(alpha_cands.len(), 1);
    let alpha_assert = dst
        .assert_passkey_credential(
            alpha_cands[0].item_id.clone(),
            "https://login.alpha.example.com".into(),
            "alpha.example.com".into(),
            chal.clone(),
        )
        .unwrap();
    assert_eq!(
        alpha_assert.credential_id_b64url,
        es256.credential_id_b64url
    );
    assert!(!alpha_assert.signature_b64url.is_empty());

    let beta_cands = dst
        .passkey_candidates_for_rp(
            "https://auth.beta.example.com".into(),
            Some("beta.example.com".into()),
            vec![eddsa.credential_id_b64url.clone()],
        )
        .unwrap();
    assert_eq!(beta_cands.len(), 1);
    let beta_assert = dst
        .assert_passkey_credential(
            beta_cands[0].item_id.clone(),
            "https://auth.beta.example.com".into(),
            "beta.example.com".into(),
            chal,
        )
        .unwrap();
    assert_eq!(beta_assert.credential_id_b64url, eddsa.credential_id_b64url);
    assert!(!beta_assert.signature_b64url.is_empty());
}

#[test]
fn mobile_passkey_rp_tag_index_zero_hijack_and_distress_wipe() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use coyote_vault_uniffi::keystore::{
        MOBILE_PASSKEY_RP_TAG_KEY_SERVICE, profile_passkey_rp_key_account,
        profile_passkey_rp_tags_path,
    };

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("rp-tag-state");
    let sync_dir = tmp.path().join("rp-tag-sync");
    std::fs::create_dir_all(&sync_dir).unwrap();
    let ks = SharedKeystore::new();

    let mobile = CoyoteMobileVault::new_for_testing(
        state_dir.to_string_lossy().into_owned(),
        Box::new(ks.clone()),
    )
    .unwrap();

    // 0. Before any vault exists, `may_have_passkey_for_rp` fails closed (`false`).
    assert!(!mobile.may_have_passkey_for_rp("https://alpha.example.com".into(), None));

    let _ = mobile
        .create_vault(
            "PasskeyTagPass!2026".into(),
            "iPhone".into(),
            false,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let pid1 =
        uuid::Uuid::try_parse(&mobile.active_profile().unwrap().unwrap().profile_id).unwrap();

    // 1. Fresh empty vault holds zero passkeys (unlocked & locked).
    assert!(mobile.list_passkey_identities().unwrap().is_empty());
    assert!(!mobile.may_have_passkey_for_rp("https://alpha.example.com".into(), None));
    mobile.lock();
    assert!(!mobile.may_have_passkey_for_rp("https://alpha.example.com".into(), None));

    // 2. Unlock, create an ES256 passkey for `alpha.example.com`, verify `list_passkey_identities`
    //    carries `user_handle_b64url`, and confirm locked `may_have_passkey_for_rp` matches strictly
    //    `alpha.example.com` (and its subdomain origins) while returning `false` for other RPs!
    mobile
        .unlock_with_password("PasskeyTagPass!2026".into())
        .unwrap();
    let chal = URL_SAFE_NO_PAD.encode([0x41u8; 32]);
    let handle_b64 = URL_SAFE_NO_PAD.encode([0x19u8; 16]);
    let created = mobile
        .create_passkey_credential(
            "https://login.alpha.example.com".into(),
            "alpha.example.com".into(),
            "Alpha".into(),
            handle_b64.clone(),
            "alice@alpha.example.com".into(),
            "Alice".into(),
            chal.clone(),
            "es256".into(),
            Vec::new(),
        )
        .unwrap();
    let identities = mobile.list_passkey_identities().unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].item_id, created.item_id);
    assert_eq!(identities[0].rp_id, "alpha.example.com");
    assert_eq!(identities[0].user_handle_b64url, handle_b64);

    // 0-decrypt `find_passkey_item_id_for_user_handle` resolves the exact item UUID.
    assert_eq!(
        mobile
            .find_passkey_item_id_for_user_handle(
                "https://login.alpha.example.com".into(),
                "alpha.example.com".into(),
                handle_b64.clone(),
            )
            .unwrap(),
        Some(created.item_id.clone())
    );

    // Verify locked Keystore-HMAC RP tag file carries zero plaintext domain strings!
    let tag_file = profile_passkey_rp_tags_path(&state_dir, pid1);
    let raw_tags = std::fs::read(&tag_file).unwrap();
    assert_eq!(raw_tags.len(), 32);
    assert!(
        !raw_tags
            .windows("alpha".len())
            .any(|w| w.eq_ignore_ascii_case(b"alpha")),
        "passkey-rp-tags file must store only keyed HMAC-SHA256 digests, never plaintext RP names"
    );

    mobile.lock();
    assert!(mobile.may_have_passkey_for_rp(
        "https://login.alpha.example.com".into(),
        Some("alpha.example.com".into()),
    ));
    assert!(!mobile.may_have_passkey_for_rp("https://beta.example.com".into(), None));
    assert!(!mobile.may_have_passkey_for_rp("http://alpha.example.com".into(), None));

    // 3. Trash -> tag removed (`false` when locked); Restore -> tag restored (`true` when locked).
    mobile
        .unlock_with_password("PasskeyTagPass!2026".into())
        .unwrap();
    mobile
        .set_item_trashed(created.item_id.clone(), true)
        .unwrap();
    assert!(mobile.list_passkey_identities().unwrap().is_empty());
    mobile.lock();
    assert!(!mobile.may_have_passkey_for_rp(
        "https://login.alpha.example.com".into(),
        Some("alpha.example.com".into()),
    ));

    mobile
        .unlock_with_password("PasskeyTagPass!2026".into())
        .unwrap();
    mobile
        .set_item_trashed(created.item_id.clone(), false)
        .unwrap();
    assert_eq!(mobile.list_passkey_identities().unwrap().len(), 1);
    mobile.lock();
    assert!(mobile.may_have_passkey_for_rp(
        "https://login.alpha.example.com".into(),
        Some("alpha.example.com".into()),
    ));

    // 4. Multi-profile isolation: creating Profile 2 switches active profile; locked lookup for
    //    Profile 1's RP returns `false` while Profile 2 is active, and `true` again after switching
    //    back to Profile 1.
    let _ = mobile
        .create_vault_profile(
            "Work".into(),
            "WorkPass!2026".into(),
            "iPhone".into(),
            false,
            None,
        )
        .unwrap();
    let pid2 =
        uuid::Uuid::try_parse(&mobile.active_profile().unwrap().unwrap().profile_id).unwrap();
    mobile.lock();
    assert!(!mobile.may_have_passkey_for_rp(
        "https://login.alpha.example.com".into(),
        Some("alpha.example.com".into()),
    ));
    mobile
        .delete_local_profile(pid2.to_string(), Some("WorkPass!2026".into()), false)
        .unwrap();
    assert!(!profile_passkey_rp_tags_path(&state_dir, pid2).exists());
    assert!(
        ks.0.load_secret(
            MOBILE_PASSKEY_RP_TAG_KEY_SERVICE.into(),
            profile_passkey_rp_key_account(pid2),
            String::new(),
        )
        .unwrap()
        .is_none()
    );
    assert!(mobile.may_have_passkey_for_rp(
        "https://login.alpha.example.com".into(),
        Some("alpha.example.com".into()),
    ));

    // 5. Emergency Distress PIN verified wipe destroys both `passkey-rp-tags-<pid>.bin` and
    //    its OS Keystore HMAC key without touching the cloud blind pool.
    mobile
        .unlock_with_password("PasskeyTagPass!2026".into())
        .unwrap();
    mobile
        .set_distress_pin("PasskeyTagPass!2026".into(), "7788-Duress!".into())
        .unwrap();
    mobile.lock();
    assert_eq!(
        mobile
            .unlock_with_password("7788-Duress!".into())
            .unwrap_err(),
        MobileVaultError::AuthenticationFailed
    );
    assert!(!tag_file.exists());
    assert!(
        ks.0.load_secret(
            MOBILE_PASSKEY_RP_TAG_KEY_SERVICE.into(),
            profile_passkey_rp_key_account(pid1),
            String::new(),
        )
        .unwrap()
        .is_none()
    );
    assert!(!mobile.may_have_passkey_for_rp(
        "https://login.alpha.example.com".into(),
        Some("alpha.example.com".into()),
    ));
}

#[test]
fn mobile_passkey_rp_tags_survive_biometric_upgrade_and_partial_pull_sync_error() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use coyote_vault_uniffi::keystore::{
        MOBILE_PASSKEY_RP_TAG_KEY_SERVICE, profile_passkey_rp_key_account,
        profile_passkey_rp_tags_path,
    };

    struct FailOnWriteTransport {
        inner: DirectoryBlindPoolTransport,
    }
    impl MobileBlindPoolTransport for FailOnWriteTransport {
        fn list_channels(&self) -> Result<Vec<String>, MobileVaultError> {
            self.inner.list_channels()
        }
        fn list_channel_objects(
            &self,
            channel_hex: String,
        ) -> Result<Vec<String>, MobileVaultError> {
            self.inner.list_channel_objects(channel_hex)
        }
        fn read_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
        ) -> Result<Vec<u8>, MobileVaultError> {
            self.inner.read_channel_object(channel_hex, object_id_hex)
        }
        fn read_channel_object_prefix(
            &self,
            channel_hex: String,
            object_id_hex: String,
            expected_bytes: u32,
            prefix_bytes: u32,
        ) -> Result<Vec<u8>, MobileVaultError> {
            self.inner.read_channel_object_prefix(
                channel_hex,
                object_id_hex,
                expected_bytes,
                prefix_bytes,
            )
        }
        fn probe_future_object_ids(
            &self,
            channel_hex: String,
            expected_bytes: u32,
        ) -> Result<Vec<String>, MobileVaultError> {
            self.inner
                .probe_future_object_ids(channel_hex, expected_bytes)
        }
        fn write_channel_object(
            &self,
            _channel_hex: String,
            _object_id_hex: String,
            _bytes: Vec<u8>,
        ) -> Result<(), MobileVaultError> {
            Err(MobileVaultError::Network {
                reason: "Simulated upload failure after pulling passkey shard.".to_owned(),
            })
        }
        fn delete_channel_object(
            &self,
            channel_hex: String,
            object_id_hex: String,
        ) -> Result<(), MobileVaultError> {
            self.inner.delete_channel_object(channel_hex, object_id_hex)
        }
    }

    let tmp = TempDir::new().unwrap();
    let sync_dir = tmp.path().join("upgrade-sync");
    std::fs::create_dir_all(&sync_dir).unwrap();
    let dev_a_state = tmp.path().join("dev-a");
    let dev_a_ks = SharedKeystore::new();
    let dev_a = CoyoteMobileVault::new_for_testing(
        dev_a_state.to_string_lossy().into_owned(),
        Box::new(dev_a_ks.clone()),
    )
    .unwrap();
    let created_kit = dev_a
        .create_vault(
            "UpgradePass!2026".into(),
            "iPhone A".into(),
            true,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let pid_a =
        uuid::Uuid::try_parse(&dev_a.active_profile().unwrap().unwrap().profile_id).unwrap();
    let chal = URL_SAFE_NO_PAD.encode([0x55u8; 32]);
    let _ = dev_a
        .create_passkey_credential(
            "https://github.com".into(),
            "github.com".into(),
            "GitHub".into(),
            URL_SAFE_NO_PAD.encode([0x01u8; 16]),
            "alice@github.com".into(),
            "Alice".into(),
            chal.clone(),
            "es256".into(),
            Vec::new(),
        )
        .unwrap();
    let _ = dev_a
        .sync_directory(sync_dir.to_string_lossy().into_owned())
        .unwrap();
    dev_a.lock();

    // 1. Simulate pre-v0.2.10 upgrade where `passkey-rp-tags-<pid>.bin` and Keystore RP key are
    //    both absent, then unlock via `unlock_with_biometric_fast` and create a NEW passkey for
    //    `example.com`: `insert_passkey_rp_tags_incremental` must fall back to full rebuild so
    //    pre-existing `github.com` is NOT silently dropped!
    let _ = std::fs::remove_file(profile_passkey_rp_tags_path(&dev_a_state, pid_a));
    let _ = dev_a_ks.0.delete_secret(
        MOBILE_PASSKEY_RP_TAG_KEY_SERVICE.into(),
        profile_passkey_rp_key_account(pid_a),
    );
    dev_a
        .unlock_with_biometric_fast("Biometric Unlock".into())
        .unwrap();
    let _ = dev_a
        .create_passkey_credential(
            "https://example.com".into(),
            "example.com".into(),
            "Example".into(),
            URL_SAFE_NO_PAD.encode([0x02u8; 16]),
            "alice@example.com".into(),
            "Alice".into(),
            chal.clone(),
            "eddsa".into(),
            Vec::new(),
        )
        .unwrap();
    dev_a.lock();
    assert!(
        dev_a.may_have_passkey_for_rp("https://github.com".into(), None),
        "pre-existing github.com passkey must survive biometric unlock + new passkey creation"
    );
    assert!(dev_a.may_have_passkey_for_rp("https://example.com".into(), None));

    // 2. Pair Device B, push a new `gitlab.com` passkey from Device B, then have Device A run a
    //    sync that pulls Device B's passkey and FAILS on outbound upload (`FailOnWriteTransport`):
    //    Device A's locked `may_have_passkey_for_rp("https://gitlab.com")` MUST still be `true`!
    let dev_b = CoyoteMobileVault::new_for_testing(
        tmp.path().join("dev-b").to_string_lossy().into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let _ = dev_b
        .connect_vault_directory_with_cyq1(
            sync_dir.to_string_lossy().into_owned(),
            created_kit.recovery_grouped_code,
            "UpgradePass!2026".into(),
            false,
        )
        .unwrap();
    let _ = dev_b
        .create_passkey_credential(
            "https://gitlab.com".into(),
            "gitlab.com".into(),
            "GitLab".into(),
            URL_SAFE_NO_PAD.encode([0x03u8; 16]),
            "alice@gitlab.com".into(),
            "Alice".into(),
            chal,
            "es256".into(),
            Vec::new(),
        )
        .unwrap();
    let _ = dev_b
        .sync_directory(sync_dir.to_string_lossy().into_owned())
        .unwrap();
    dev_b.lock();

    dev_a
        .unlock_with_password("UpgradePass!2026".into())
        .unwrap();
    let sync_err = dev_a.sync_with_transport(Box::new(FailOnWriteTransport {
        inner: DirectoryBlindPoolTransport::new(sync_dir).unwrap(),
    }));
    assert!(sync_err.is_err());
    dev_a.lock();
    assert!(
        dev_a.may_have_passkey_for_rp("https://gitlab.com".into(), None),
        "partial-pull sync failure must still persist pulled passkey RP tags"
    );

    // 3. Shared-folder passkey sync: when Owner promotes a passkey into a Shared Folder and syncs,
    //    Member's `merge_shared_folder_bundle` must propagate `added_active_passkey_rps` so Member's
    //    locked `may_have_passkey_for_rp` returns `true`, and when Owner trashes the shared passkey
    //    and syncs, `removed_active_passkey` must remove the stale RP tag on Member!
    let shared_sync_dir = tmp.path().join("shared-passkey-sync");
    std::fs::create_dir_all(&shared_sync_dir).unwrap();
    let owner = CoyoteMobileVault::new_for_testing(
        tmp.path()
            .join("shared-owner")
            .to_string_lossy()
            .into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let _ = owner
        .create_vault(
            "OwnerSharedPass!2026".into(),
            "Owner".into(),
            false,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(shared_sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let member = CoyoteMobileVault::new_for_testing(
        tmp.path()
            .join("shared-member")
            .to_string_lossy()
            .into_owned(),
        Box::new(InMemoryMobileKeystore::default()),
    )
    .unwrap();
    let _ = member
        .create_vault(
            "MemberSharedPass!2026".into(),
            "Member".into(),
            false,
            Some(Box::new(
                DirectoryBlindPoolTransport::new(shared_sync_dir.clone()).unwrap(),
            )),
        )
        .unwrap();
    let member_card = member.export_contact_card_json().unwrap();
    let folder_id = owner.create_shared_folder("Team Passkeys".into()).unwrap();
    let invite_json = owner
        .invite_shared_folder_member_json(folder_id.clone(), "Member".into(), member_card)
        .unwrap();
    let _ = member
        .accept_shared_folder_invite_json(invite_json)
        .unwrap();
    let shared_pk = owner
        .create_passkey_credential(
            "https://team.example.org".into(),
            "team.example.org".into(),
            "Team".into(),
            URL_SAFE_NO_PAD.encode([0x77u8; 16]),
            "ops@team.example.org".into(),
            "Ops".into(),
            URL_SAFE_NO_PAD.encode([0x88u8; 32]),
            "es256".into(),
            Vec::new(),
        )
        .unwrap();
    let _ = owner
        .save_item(MobileItemInput {
            item_id: Some(shared_pk.item_id.clone()),
            item_type: MobileItemType::Login,
            title: "Team".into(),
            username: "ops@team.example.org".into(),
            password: String::new(),
            url: Some("https://team.example.org".into()),
            notes: None,
            totp_uri: None,
            clear_totp: false,
            favorite: false,
            require_step_up: false,
            personal_folder_id: None,
            folder_id: Some(folder_id),
            step_up_master_password: Some("OwnerSharedPass!2026".into()),
            tags: Vec::new(),
            custom_fields: Vec::new(),
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
        .unwrap();
    let _ = owner
        .sync_directory(shared_sync_dir.to_string_lossy().into_owned())
        .unwrap();
    let _ = member
        .sync_directory(shared_sync_dir.to_string_lossy().into_owned())
        .unwrap();
    member.lock();
    assert!(
        member.may_have_passkey_for_rp("https://team.example.org".into(), None),
        "shared-folder passkey merge must populate locked RP tags on member"
    );

    owner.set_item_trashed(shared_pk.item_id, true).unwrap();
    let _ = owner
        .sync_directory(shared_sync_dir.to_string_lossy().into_owned())
        .unwrap();
    member
        .unlock_with_password("MemberSharedPass!2026".into())
        .unwrap();
    let _ = member
        .sync_directory(shared_sync_dir.to_string_lossy().into_owned())
        .unwrap();
    member.lock();
    assert!(
        !member.may_have_passkey_for_rp("https://team.example.org".into(), None),
        "trashing a shared-folder passkey must clear locked RP tags on member"
    );
}
