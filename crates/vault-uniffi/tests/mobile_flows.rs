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
    storage::{UnlockFactors, Vault},
    sync::HlcTimestamp,
};
use coyote_vault_uniffi::{
    CoyoteMobileVault, MobileGuardianInput, MobileSecureStore, MobileSshKeyAlgorithm,
    MobileVaultError,
    keystore::{
        MOBILE_DISTRESS_PEPPER_SERVICE, MOBILE_SLOT_KEY_SERVICE, PRIMARY_DEVICE_KEY_ACCOUNT,
        load_device_key_factor,
    },
    mobile_sync::DirectoryBlindPoolTransport,
};
use secrecy::SecretString;
use tempfile::TempDir;

#[derive(Default)]
struct InMemoryMobileKeystore {
    entries: Mutex<BTreeMap<(String, String), (String, bool)>>,
    fail_device_key_delete: AtomicBool,
}

impl MobileSecureStore for InMemoryMobileKeystore {
    fn store_secret(
        &self,
        service: String,
        account: String,
        secret_value: String,
        require_biometric: bool,
    ) -> Result<(), MobileVaultError> {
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
            && account == PRIMARY_DEVICE_KEY_ACCOUNT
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
    // Target #10 cold-locks immediately and writes `<state_dir>/harvest-lock.flag`!
    let burst_err = android.get_login_detail(extra_ids[7].clone()).unwrap_err();
    assert_eq!(burst_err, MobileVaultError::HarvestLocked);
    assert!(android_state.join("harvest-lock.flag").is_file());
    assert!(!android.status().unwrap().unlocked);

    // Simulate process restart / AutoFill extension launch with a brand-new `CoyoteMobileVault` handle:
    // `harvest-lock.flag` MUST persist and block `unlock_with_biometric_fast` until human password unlock!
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
    assert!(!android_state.join("harvest-lock.flag").exists());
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
    let card_json = contact
        .export_contact_card_json(Some("Trusted Friend".into()))
        .unwrap();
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
    let distress_files: Vec<_> = std::fs::read_dir(iphone_state.join("distress"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(distress_files.len(), 1);
    let sealed_distress_bytes = std::fs::read(&distress_files[0]).unwrap();
    let sealed_distress_str = String::from_utf8_lossy(&sealed_distress_bytes);
    assert!(
        !sealed_distress_str.contains("verifier_base64")
            && !sealed_distress_str.contains("m_cost_kib"),
        "distress/<locator>.bin must be AEAD-sealed under distress_pepper"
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
    assert!(!mobile.status().unwrap().unlocked);
    assert!(!state_dir.join("biometrics").exists());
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
        "Stage-1 SQLite slot shredding must already render primary.vault un-openable"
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
                PRIMARY_DEVICE_KEY_ACCOUNT.into(),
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
    alice
        .enroll_biometric_autofill("AlicePass!2026".into(), "Alice Phone Re-Enrolled".into())
        .unwrap();
    alice.lock();
    {
        let factor = load_device_key_factor(&alice_ks, PRIMARY_DEVICE_KEY_ACCOUNT).unwrap();
        let secret_pw = SecretString::from("AlicePass!2026".to_owned());
        let raw_vault = Vault::open_with_factors(
            &alice_state.join("vaults").join("primary.vault"),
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
        let factor = load_device_key_factor(&alice_ks, PRIMARY_DEVICE_KEY_ACCOUNT).unwrap();
        let secret_pw = SecretString::from("AlicePass!2026".to_owned());
        let mut raw_vault = Vault::open_with_factors(
            &alice_state.join("vaults").join("primary.vault"),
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
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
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
    let bob_card = bob.export_contact_card_json(Some("Bob".into())).unwrap();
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

    // Alice syncs and receives Bob's `0x05` shared-folder delta update!
    let alice_pull = alice
        .sync_directory(sync_root.to_string_lossy().into_owned())
        .unwrap();
    assert!(alice_pull.applied_items >= 1);
    let alice_updated = alice.get_login_detail(shared_item_id).unwrap();
    assert_eq!(alice_updated.password, "RotatedByBob#2");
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
            "root@coyote.security".into(),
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

    let _ = guardian1
        .create_vault("G1Pass!2026".into(), "Guardian 1".into(), false, None)
        .unwrap();
    let g1_card = guardian1
        .export_contact_card_json(Some("G1".into()))
        .unwrap();
    guardian1.lock();

    let _ = guardian2
        .create_vault("G2Pass!2026".into(), "Guardian 2".into(), false, None)
        .unwrap();
    let g2_card = guardian2
        .export_contact_card_json(Some("G2".into()))
        .unwrap();
    guardian2.lock();

    let _ = guardian3
        .create_vault("G3Pass!2026".into(), "Guardian 3".into(), false, None)
        .unwrap();
    let g3_card = guardian3
        .export_contact_card_json(Some("G3".into()))
        .unwrap();
    guardian3.lock();

    // First verify `24h` waiting-period enforcement (`start_or_approve_guardian_locator` returns `None`
    // and `approve_guardian_share` rejects before cooldown elapses).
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
    guardian2
        .unlock_with_password("G2Pass!2026".into())
        .unwrap();
    let g1_pass = guardian1
        .accept_guardian_invite(invites[0].invite_token.clone())
        .unwrap();
    let g2_pass = guardian2
        .accept_guardian_invite(invites[1].invite_token.clone())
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

    // Guardian #1 & Guardian #2 start/approve Step-1 locator (`0h` cooldown -> immediate `CYEL1-...`).
    let cyel1 = guardian1
        .start_or_approve_guardian_locator(
            g1_pass.pass_id.clone(),
            request_token.clone(),
            "G1Pass!2026".into(),
        )
        .unwrap()
        .expect("0h cooldown should immediately issue CYEL1");
    let _ = guardian2
        .start_or_approve_guardian_locator(
            g2_pass.pass_id.clone(),
            request_token,
            "G2Pass!2026".into(),
        )
        .unwrap()
        .unwrap();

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

    // Guardian #1 and Guardian #2 approve their respective `CYEC1-...` challenges -> `CYRS1-...`.
    let share1 = guardian1
        .approve_guardian_share(
            g1_pass.pass_id,
            challenges[0].challenge_token.clone(),
            "G1Pass!2026".into(),
        )
        .unwrap();
    let share2 = guardian2
        .approve_guardian_share(
            g2_pass.pass_id,
            challenges[1].challenge_token.clone(),
            "G2Pass!2026".into(),
        )
        .unwrap();
    guardian1.lock();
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
}
