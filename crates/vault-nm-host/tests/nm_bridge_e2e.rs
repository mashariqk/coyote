// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! End-to-end Native Messaging firewall, profile-bound pairing isolation, 16-field length-prefixed
//! `coyote-browser-hmac-v2` signing, 64-slot sliding-window replay resistance, Velocity Guard
//! re-unlock & pre-monitor origin protections, and Distress PIN wipe integration tests.

use std::{io::Cursor, sync::Arc};

use coyote_vault_core::{
    VaultError,
    crypto::KdfParams,
    envelope::{CustomFieldKind, ItemType},
    hardware::{HardwareKeyProvider, HardwareResponse, YubiKeyConfig},
};
use coyote_vault_daemon::{
    DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig, SessionState,
    biometrics::SimulatedBiometricProvider,
    browser_bridge::{BrowserHmacFields, canonical_generator_spec, compute_browser_request_hmac},
    hardware::HardwareProviderFactory,
    keychain::SimulatedKeychainProvider,
    protocol::{
        BrowserCopyField, BrowserSecretGeneratorKind, CustomFieldInput, FactorCredentials,
        SensitiveString,
    },
};
use coyote_vault_nm_host::{
    NmAuthHeader, NmHostConfig, NmRequest, NmResponse, read_nm_frame, run_nm_stdio_loop,
};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

struct SimulatedHardware;

impl HardwareKeyProvider for SimulatedHardware {
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        _challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        config.validate()?;
        match config {
            YubiKeyConfig::OtpHmacSha1 { .. } => {
                Ok(HardwareResponse::OtpHmacSha1(Zeroizing::new([0x11; 20])))
            }
            YubiKeyConfig::Fido2HmacSecret { .. } => Ok(HardwareResponse::Fido2HmacSecret(
                Zeroizing::new([0x42; 32]),
            )),
        }
    }
}

struct SimulatedHardwareFactory;

impl HardwareProviderFactory for SimulatedHardwareFactory {
    fn create(
        &self,
        _serial_override: Option<u32>,
        _pin: Option<Zeroizing<String>>,
    ) -> Arc<dyn HardwareKeyProvider> {
        Arc::new(SimulatedHardware)
    }

    fn enroll_fido2(
        &self,
        _serial_override: Option<u32>,
        _pin: Option<Zeroizing<String>>,
        _relying_party_id: &str,
    ) -> Result<(Arc<dyn HardwareKeyProvider>, Vec<u8>), VaultError> {
        Ok((Arc::new(SimulatedHardware), vec![0xAA; 48]))
    }
}

fn encode_nm_frame(req: &NmRequest) -> Vec<u8> {
    let json = serde_json::to_vec(req).unwrap();
    let len = u32::try_from(json.len()).unwrap();
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&json);
    out
}

fn sign_nm_header(
    secret: &[u8; 32],
    pairing_id: Uuid,
    profile_id: Uuid,
    caller_origin: &str,
    seq: u64,
    fields: &BrowserHmacFields<'_>,
) -> NmAuthHeader {
    use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    let timestamp_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let nonce_hex = format!("{seq:032x}");
    let tag = compute_browser_request_hmac(
        secret,
        pairing_id,
        profile_id,
        caller_origin,
        seq,
        timestamp_ms,
        &nonce_hex,
        fields,
    )
    .unwrap();
    NmAuthHeader {
        pairing_id,
        seq,
        timestamp_ms,
        nonce_hex,
        signature_base64: STANDARD_NO_PAD.encode(tag),
    }
}

#[test]
fn native_messaging_bridge_enforces_profile_isolation_velocity_guard_reunlock_and_distress_wipe() {
    use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};

    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let state_dir = tmp.path().join("state");
    let data_dir_a = tmp.path().join("vault-data-a");
    let data_dir_b = tmp.path().join("vault-data-b");
    std::fs::create_dir_all(&data_dir_a).unwrap();
    std::fs::create_dir_all(&data_dir_b).unwrap();

    let mut config = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    config.kdf_params = KdfParams::new_for_testing().unwrap();

    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let hardware = Arc::new(SimulatedHardwareFactory);
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let mut server =
        DaemonServer::start_with_all_providers(config, biometric, keychain, hardware).unwrap();
    let sim_clipboard = server.install_simulated_clipboard_for_testing();

    let client = DaemonClient::connect(&runtime_dir).unwrap();

    // `InstallBrowserNativeHost` MUST fail closed while `ColdLocked` before any vault is unlocked!
    assert!(
        client
            .request(&DaemonRequest::InstallBrowserNativeHost {
                chrome_extension_ids: Vec::new(),
                firefox_extension_ids: Vec::new(),
            })
            .is_err()
    );

    let master_pw = "CorrectHorseBatteryStaple!2026";
    let profile_a_id = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Profile A Primary".into(),
            data_dir: data_dir_a.clone(),
            master_password: SensitiveString::new(master_pw),
            label: "Primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: true,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        other => panic!(
            "unexpected create response: {:?}",
            std::mem::discriminant(&other)
        ),
    };

    // Enroll a Distress PIN on Profile A so we verify duress browser-pairing destruction at the end.
    client
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(master_pw),
                keyfile_paths: Vec::new(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new("DuressPin#8822"),
        })
        .unwrap();

    // Seed 11 distinct logins (`github.com` + 10 others) plus 1 `SecureNote` item on Profile A.
    let mut seeded_ids = Vec::new();
    for idx in 0..11usize {
        let host = if idx == 0 {
            "https://app.github.com/login".to_owned()
        } else {
            format!("https://site-{idx}.example.com/auth")
        };
        let resp = client
            .request(&DaemonRequest::AddItem {
                title: format!("Site {idx}"),
                username: format!("user{idx}@example.com"),
                password: SensitiveString::new(format!("SecretPass#{idx}")),
                item_type: ItemType::Login,
                totp: Some(SensitiveString::new("JBSWY3DPEHPK3PXP")),
                details: None,
                custom_fields: if idx == 0 {
                    vec![CustomFieldInput {
                        label: "Enterprise URL".into(),
                        kind: CustomFieldKind::Url,
                        value: Some(SensitiveString::new("https://ghe.corp.example/login")),
                        existing_index: None,
                    }]
                } else {
                    Vec::new()
                },
                url: Some(host),
                notes: None,
                folder_id: None,
                favorite: idx == 0,
                personal_folder_id: None,
                tags: if idx == 0 {
                    vec!["engineering".into()]
                } else {
                    Vec::new()
                },
                require_step_up: false,
            })
            .unwrap();
        if let DaemonResponse::ItemAdded { id } = resp {
            seeded_ids.push(id);
        }
    }

    let note_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Internal Note".into(),
            username: String::new(),
            password: SensitiveString::new(String::new()),
            item_type: ItemType::SecureNote,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://github.com".into()),
            notes: Some("Private memo".into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => panic!("expected SecureNote ItemAdded"),
    };

    // Mint a 4-word pairing code from Profile A.
    let pairing_code = match client
        .request(&DaemonRequest::BeginBrowserPairing {
            label: "Firefox Dev".into(),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPairingTicketIssued {
            ref pairing_code, ..
        } => pairing_code.as_str().to_owned(),
        _ => panic!("expected pairing ticket"),
    };

    let caller_origin = "moz-addon://security@coyotevault.com".to_owned();
    let nm_config = NmHostConfig {
        extension_origin: caller_origin.clone(),
        runtime_dir_override: Some(runtime_dir.clone()),
    };

    let run_nm = |req: &NmRequest| -> NmResponse {
        let input = encode_nm_frame(req);
        let mut reader = Cursor::new(input);
        let mut output = Vec::new();
        run_nm_stdio_loop(&nm_config, &mut reader, &mut output).unwrap();
        let mut out_reader = Cursor::new(output);
        let frame = read_nm_frame(&mut out_reader).unwrap().unwrap();
        serde_json::from_slice(&frame).unwrap()
    };

    // 0. Unauthenticated `Status { auth: None }` MUST report `paired: false, pairing_revoked: false`.
    match run_nm(&NmRequest::Status { auth: None }) {
        NmResponse::BridgeState {
            daemon_running,
            paired,
            pairing_revoked,
            ..
        } => {
            assert!(daemon_running);
            assert!(!paired);
            assert!(!pairing_revoked);
        }
        _ => panic!("expected unpaired BridgeState with pairing_revoked=false"),
    }

    let gen_before_pair = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.vault_generation,
        _ => panic!("expected Status"),
    };

    // 1. Complete pairing via `coyote-nm-host` and verify bound `profile_id == profile_a_id`
    //    AND `vault_generation` advanced immediately!
    let (pairing_id, bound_profile_id, secret) = match run_nm(&NmRequest::CompletePairing {
        pairing_code,
        browser_label: Some("Firefox".into()),
    }) {
        NmResponse::PairingCompleted {
            profile_id,
            ref pairing,
            ref pairing_secret_base64,
        } => {
            assert_eq!(profile_id, profile_a_id);
            assert_eq!(pairing.profile_id, profile_a_id);
            let raw = STANDARD_NO_PAD
                .decode(pairing_secret_base64.as_bytes())
                .unwrap();
            let arr: [u8; 32] = raw.try_into().unwrap();
            (pairing.pairing_id, profile_id, arr)
        }
        _ => panic!("expected PairingCompleted"),
    };
    let gen_after_pair = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.vault_generation,
        _ => panic!("expected Status"),
    };
    assert!(
        gen_after_pair > gen_before_pair,
        "CompleteBrowserPairing must advance vault_generation for live Desktop UI refresh"
    );

    let mut seq = 1u64;

    // 1b. Transient clock skew or `watcher_paused` on `Status` MUST NEVER report `pairing_revoked: true`!
    let skewed_ts_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
        + 180_000;
    let skewed_nonce = format!("{:032x}", 999u64);
    let skewed_tag = compute_browser_request_hmac(
        &secret,
        pairing_id,
        bound_profile_id,
        &caller_origin,
        999,
        skewed_ts_ms,
        &skewed_nonce,
        &BrowserHmacFields {
            operation: "status",
            ..BrowserHmacFields::default()
        },
    )
    .unwrap();
    match run_nm(&NmRequest::Status {
        auth: Some(NmAuthHeader {
            pairing_id,
            seq: 999,
            timestamp_ms: skewed_ts_ms,
            nonce_hex: skewed_nonce,
            signature_base64: STANDARD_NO_PAD.encode(skewed_tag),
        }),
    }) {
        NmResponse::BridgeState {
            paired,
            pairing_revoked,
            state,
            ..
        } => {
            assert!(
                paired,
                "stored pairing must remain paired=true on clock skew"
            );
            assert!(
                !pairing_revoked,
                "transient clock skew must never trigger pairing_revoked=true"
            );
            assert_eq!(state, SessionState::ColdLocked);
        }
        _ => panic!("expected BridgeState on clock-skewed status"),
    }

    server.set_watcher_paused_for_testing(true);
    match run_nm(&NmRequest::Status {
        auth: Some(sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "status",
                ..BrowserHmacFields::default()
            },
        )),
    }) {
        NmResponse::BridgeState {
            paired,
            pairing_revoked,
            state,
            ..
        } => {
            assert!(paired);
            assert!(!pairing_revoked);
            assert_eq!(state, SessionState::ColdLocked);
        }
        _ => panic!("expected non-revoked BridgeState while watcher_paused"),
    }
    server.set_watcher_paused_for_testing(false);

    // 2. List candidates for `https://gist.github.com` AND secondary `CustomFieldKind::Url`
    //    `https://ghe.corp.example` with conjunctive multi-token `search_query` (`0` decrypts).
    let list_resp = run_nm(&NmRequest::ListCandidates {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "list_candidates",
                tab_origin: "https://ghe.corp.example",
                search_query: "site user0 engineering",
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://ghe.corp.example".into(),
        search_query: Some("site user0 engineering".into()),
    });
    match list_resp {
        NmResponse::Candidates { ref candidates, .. } => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].item_id, seeded_ids[0]);
            assert_eq!(candidates[0].match_rank, "exact_origin");
            assert!(candidates[0].has_totp);
        }
        _ => panic!("expected Candidates via secondary URL + conjunctive tokens"),
    }

    // Tampering with `search_query` while keeping the signed header MUST fail HMAC verification!
    seq += 1;
    let tampered_search = run_nm(&NmRequest::ListCandidates {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "list_candidates",
                tab_origin: "https://gist.github.com",
                search_query: "user0",
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://gist.github.com".into(),
        search_query: Some("injected".into()),
    });
    assert!(matches!(tampered_search, NmResponse::Error { .. }));

    // 3. Profile Isolation: Create & unlock Profile B!
    //    Profile A's pairing MUST NOT see Profile B's name/logins, and Profile B MUST NOT see or
    //    revoke Profile A's browser pairing!
    let _profile_b_id = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Profile B Secret".into(),
            data_dir: data_dir_b,
            master_password: SensitiveString::new("SecondProfilePassphrase!2026"),
            label: "Secondary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: true,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => panic!("expected Profile B VaultCreated"),
    };

    match client.request(&DaemonRequest::ListBrowserPairings).unwrap() {
        DaemonResponse::BrowserPairings { ref pairings } => assert!(pairings.is_empty()),
        _ => panic!("expected empty BrowserPairings for Profile B"),
    }
    assert!(
        client
            .request(&DaemonRequest::RevokeBrowserPairing { pairing_id })
            .is_err()
    );

    seq += 1;
    match run_nm(&NmRequest::Status {
        auth: Some(sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "status",
                ..BrowserHmacFields::default()
            },
        )),
    }) {
        NmResponse::BridgeState {
            state,
            paired,
            ref active_profile_name,
            simplelogin_configured,
            biometric_unlock_available,
            ..
        } => {
            assert!(paired);
            assert_eq!(state, SessionState::ColdLocked);
            assert!(active_profile_name.is_none());
            assert!(!simplelogin_configured);
            assert!(!biometric_unlock_available);
        }
        _ => panic!("expected locked/isolated BridgeState when Profile B is unlocked"),
    }

    seq += 1;
    let cross_profile_list = run_nm(&NmRequest::ListCandidates {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "list_candidates",
                tab_origin: "https://github.com",
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://github.com".into(),
        search_query: None,
    });
    assert!(matches!(cross_profile_list, NmResponse::Error { .. }));

    // Switch back to Profile A!
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a_id),
            target_slot_id: None,
            credentials: FactorCredentials {
                master_password: SensitiveString::new(master_pw),
                keyfile_paths: Vec::new(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
        })
        .unwrap();

    // 4. 12 failed cross-origin / SecureNote `FillCredential` attempts MUST NOT charge `HarvestMonitor`!
    for &target_id in seeded_ids.iter().take(11) {
        seq += 1;
        let phish_resp = run_nm(&NmRequest::FillCredential {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                bound_profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "fill_credential",
                    tab_origin: "https://evil.com",
                    target_id: &target_id.to_string(),
                    ..BrowserHmacFields::default()
                },
            ),
            tab_origin: "https://evil.com".into(),
            item_id: target_id,
        });
        assert!(matches!(phish_resp, NmResponse::Error { .. }));
    }
    seq += 1;
    let non_login_resp = run_nm(&NmRequest::FillCredential {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "fill_credential",
                tab_origin: "https://github.com",
                target_id: &note_id.to_string(),
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://github.com".into(),
        item_id: note_id,
    });
    assert!(matches!(non_login_resp, NmResponse::Error { .. }));

    // Session is STILL `Unlocked` (0 false Velocity Guard charges from rejected phishing calls!)
    // and legitimate fill on `https://github.com` succeeds as target #1!
    seq += 1;
    match run_nm(&NmRequest::FillCredential {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "fill_credential",
                tab_origin: "https://github.com",
                target_id: &seeded_ids[0].to_string(),
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://github.com".into(),
        item_id: seeded_ids[0],
    }) {
        NmResponse::Credential {
            ref username,
            ref password,
            ref totp_code,
            ..
        } => {
            assert_eq!(username, "user0@example.com");
            assert_eq!(password, "SecretPass#0");
            assert_eq!(totp_code.as_deref().unwrap().len(), 6);
        }
        _ => panic!("expected Credential"),
    }

    // 5. Generate secret with `lowercase: false` (verifying `lowercase` wiring!) & SaveLogin.
    let uppercase_only_kind = BrowserSecretGeneratorKind::Password {
        length: 20,
        uppercase: true,
        lowercase: false,
        digits: true,
        symbols: false,
    };
    let gen_spec = canonical_generator_spec(uppercase_only_kind);
    seq += 1;
    match run_nm(&NmRequest::GenerateSecret {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "generate_secret",
                generator_spec: &gen_spec,
                ..BrowserHmacFields::default()
            },
        ),
        kind: uppercase_only_kind,
    }) {
        NmResponse::GeneratedSecret { ref value } => {
            assert_eq!(value.len(), 20);
            assert!(!value.chars().any(|ch| ch.is_ascii_lowercase()));
        }
        _ => panic!("expected GeneratedSecret"),
    }

    seq += 1;
    let saved_gitlab_id = match run_nm(&NmRequest::SaveLogin {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "save_login",
                tab_origin: "https://gitlab.com/users/sign_in",
                title: "GitLab",
                username: "dev@gitlab.example",
                password: "NewBrowserSavedPassword!99",
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://gitlab.com/users/sign_in".into(),
        title: "GitLab".into(),
        username: "dev@gitlab.example".into(),
        password: "NewBrowserSavedPassword!99".into(),
    }) {
        NmResponse::LoginSaved { item_id } => item_id,
        _ => panic!("expected LoginSaved"),
    };

    // 5b. Upsert matching `(tab_origin, case-insensitive username)` on `SaveLogin`:
    //     Re-saving `DEV@GitLab.example` on `https://gitlab.com` updates `saved_gitlab_id` in-place
    //     and records `"NewBrowserSavedPassword!99"` in `password_history`!
    seq += 1;
    match run_nm(&NmRequest::SaveLogin {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "save_login",
                tab_origin: "https://gitlab.com/profile/password",
                title: "",
                username: "  DEV@GitLab.example  ",
                password: "RotatedBrowserPassword!100",
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://gitlab.com/profile/password".into(),
        title: String::new(),
        username: "  DEV@GitLab.example  ".into(),
        password: "RotatedBrowserPassword!100".into(),
    }) {
        NmResponse::LoginSaved { item_id } => assert_eq!(
            item_id, saved_gitlab_id,
            "SaveLogin must upsert existing exact-origin login instead of creating duplicates"
        ),
        _ => panic!("expected LoginSaved upsert"),
    }
    match client
        .request(&DaemonRequest::GetPasswordHistory {
            id: saved_gitlab_id,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::PasswordHistory { ref entries } => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].password.as_str(), "NewBrowserSavedPassword!99");
        }
        _ => panic!("expected PasswordHistory with replaced password"),
    }

    // 5c. Concealed `CopySecret` (`Password` & `Totp`), `Lock` (scrubbing clipboard + zero-subprocess
    //     locked biometric status), and `RevokeSelf`:
    seq += 1;
    let copy_pw_input = encode_nm_frame(&NmRequest::CopySecret {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "copy_password",
                tab_origin: "https://ghe.corp.example",
                target_id: &seeded_ids[0].to_string(),
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://ghe.corp.example".into(),
        item_id: seeded_ids[0],
        copy_field: BrowserCopyField::Password,
    });
    let mut copy_out = Vec::new();
    run_nm_stdio_loop(&nm_config, &mut Cursor::new(copy_pw_input), &mut copy_out).unwrap();
    // Verify the secret password NEVER appears anywhere in the `stdout` Native Messaging wire bytes!
    assert!(
        !String::from_utf8_lossy(&copy_out).contains("SecretPass#0"),
        "CopySecret must never transmit plaintext secrets over Native Messaging stdio"
    );
    let copy_frame = read_nm_frame(&mut Cursor::new(copy_out)).unwrap().unwrap();
    assert!(matches!(
        serde_json::from_slice::<NmResponse>(&copy_frame).unwrap(),
        NmResponse::SecretCopied
    ));
    assert_eq!(
        sim_clipboard
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.as_str().to_owned())
            .as_deref(),
        Some("SecretPass#0")
    );

    seq += 1;
    assert!(matches!(
        run_nm(&NmRequest::CopySecret {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                bound_profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "copy_totp",
                    tab_origin: "https://github.com",
                    target_id: &seeded_ids[0].to_string(),
                    ..BrowserHmacFields::default()
                },
            ),
            tab_origin: "https://github.com".into(),
            item_id: seeded_ids[0],
            copy_field: BrowserCopyField::Totp,
        }),
        NmResponse::SecretCopied
    ));
    assert_eq!(
        sim_clipboard
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.as_str().len()),
        Some(6)
    );

    // Pair a second Chromium extension and verify `RevokeSelf` removes it and flags `pairing_revoked: true`!
    let chrome_code = match client
        .request(&DaemonRequest::BeginBrowserPairing {
            label: "Chrome Temp".into(),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPairingTicketIssued {
            ref pairing_code, ..
        } => pairing_code.as_str().to_owned(),
        _ => panic!("expected Chrome pairing ticket"),
    };
    let chrome_caller = "chrome-extension://abcdefghijklmnopabcdefghijklmnop".to_owned();
    let chrome_nm_cfg = NmHostConfig {
        extension_origin: chrome_caller.clone(),
        runtime_dir_override: Some(runtime_dir.clone()),
    };
    let run_chrome_nm = |req: &NmRequest| -> NmResponse {
        let input = encode_nm_frame(req);
        let mut out = Vec::new();
        run_nm_stdio_loop(&chrome_nm_cfg, &mut Cursor::new(input), &mut out).unwrap();
        let frame = read_nm_frame(&mut Cursor::new(out)).unwrap().unwrap();
        serde_json::from_slice(&frame).unwrap()
    };
    let (chrome_pid, _, chrome_secret) = match run_chrome_nm(&NmRequest::CompletePairing {
        pairing_code: chrome_code,
        browser_label: Some("Chrome".into()),
    }) {
        NmResponse::PairingCompleted {
            profile_id,
            ref pairing,
            ref pairing_secret_base64,
        } => {
            let raw = STANDARD_NO_PAD
                .decode(pairing_secret_base64.as_bytes())
                .unwrap();
            let arr: [u8; 32] = raw.try_into().unwrap();
            (pairing.pairing_id, profile_id, arr)
        }
        _ => panic!("expected Chrome PairingCompleted"),
    };

    // Lock the vault via `NmRequest::Lock` on Firefox -> scrubs clipboard immediately, and locked
    // `Status` reports `biometric_unlock_available: true, pairing_revoked: false`, AND `RevokeSelf`
    // works even while the vault is locked!
    seq += 1;
    assert!(matches!(
        run_nm(&NmRequest::Lock {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                bound_profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "lock",
                    ..BrowserHmacFields::default()
                },
            ),
        }),
        NmResponse::Locked
    ));
    assert!(
        sim_clipboard.lock().unwrap().is_none(),
        "BrowserLockVault must immediately scrub any active concealed clipboard secret"
    );

    seq += 1;
    match run_nm(&NmRequest::Status {
        auth: Some(sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "status",
                ..BrowserHmacFields::default()
            },
        )),
    }) {
        NmResponse::BridgeState {
            paired,
            pairing_revoked,
            biometric_unlock_available,
            state,
            ..
        } => {
            assert!(paired);
            assert!(!pairing_revoked);
            assert!(biometric_unlock_available);
            assert_ne!(state, SessionState::Unlocked);
        }
        _ => panic!("expected locked BridgeState with biometric_unlock_available=true"),
    }

    assert!(matches!(
        run_chrome_nm(&NmRequest::RevokeSelf {
            auth: sign_nm_header(
                &chrome_secret,
                chrome_pid,
                profile_a_id,
                &chrome_caller,
                1,
                &BrowserHmacFields {
                    operation: "revoke_self",
                    ..BrowserHmacFields::default()
                },
            ),
        }),
        NmResponse::Unpaired
    ));
    match run_chrome_nm(&NmRequest::Status {
        auth: Some(sign_nm_header(
            &chrome_secret,
            chrome_pid,
            profile_a_id,
            &chrome_caller,
            2,
            &BrowserHmacFields {
                operation: "status",
                ..BrowserHmacFields::default()
            },
        )),
    }) {
        NmResponse::BridgeState {
            paired,
            pairing_revoked,
            ..
        } => {
            assert!(!paired);
            assert!(
                pairing_revoked,
                "genuinely revoked pairing must report pairing_revoked=true"
            );
        }
        _ => panic!("expected revoked BridgeState for Chrome"),
    }

    // Re-unlock Profile A with Master Password so Velocity Guard starts fresh on this cold-unlocked session,
    // then access `seeded_ids[0]` once (`1/10`) before running step 6 (`2..=10/10`)!
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a_id),
            target_slot_id: None,
            credentials: FactorCredentials {
                master_password: SensitiveString::new(master_pw),
                keyfile_paths: Vec::new(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
        })
        .unwrap();
    seq += 1;
    assert!(matches!(
        run_nm(&NmRequest::CopySecret {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                bound_profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "copy_password",
                    tab_origin: "https://github.com",
                    target_id: &seeded_ids[0].to_string(),
                    ..BrowserHmacFields::default()
                },
            ),
            tab_origin: "https://github.com".into(),
            item_id: seeded_ids[0],
            copy_field: BrowserCopyField::Password,
        }),
        NmResponse::SecretCopied
    ));
    // Verify `coyoted-clipboard`'s timed auto-clear worker clears active secrets automatically!
    server.set_clipboard_clear_delay_ms_for_testing(40);
    let clear_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < clear_deadline {
        if sim_clipboard.lock().unwrap().is_none() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    assert!(
        sim_clipboard.lock().unwrap().is_none(),
        "coyoted-clipboard worker must automatically scrub active secrets after timeout"
    );

    // 6. Velocity Guard Re-Unlock Protection:
    //    Decrypt 4 more distinct items (bringing `HarvestMonitor` to 5/10), call `UnlockBiometric`
    //    while ALREADY `Unlocked` (attempting to reset `HarvestMonitor` back to `0/10`), then
    //    decrypt items 5..=9: target #10 (`idx = 9`) MUST STILL trip `harvest_locked`!
    for (idx, &target_id) in seeded_ids.iter().enumerate().take(5).skip(1) {
        seq += 1;
        let origin = format!("https://site-{idx}.example.com");
        let resp = run_nm(&NmRequest::FillCredential {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                bound_profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "fill_credential",
                    tab_origin: &origin,
                    target_id: &target_id.to_string(),
                    ..BrowserHmacFields::default()
                },
            ),
            tab_origin: origin,
            item_id: target_id,
        });
        assert!(matches!(resp, NmResponse::Credential { .. }));
    }

    // Attempt biometric re-unlock mid-burst while already unlocked!
    seq += 1;
    let reunlock_resp = run_nm(&NmRequest::UnlockBiometric {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "unlock_biometric",
                ..BrowserHmacFields::default()
            },
        ),
    });
    assert!(matches!(
        reunlock_resp,
        NmResponse::BridgeState {
            state: SessionState::Unlocked,
            ..
        }
    ));

    for (idx, &target_id) in seeded_ids.iter().enumerate().take(9).skip(5) {
        seq += 1;
        let origin = format!("https://site-{idx}.example.com");
        let resp = run_nm(&NmRequest::FillCredential {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                bound_profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "fill_credential",
                    tab_origin: &origin,
                    target_id: &target_id.to_string(),
                    ..BrowserHmacFields::default()
                },
            ),
            tab_origin: origin,
            item_id: target_id,
        });
        assert!(matches!(resp, NmResponse::Credential { .. }));
    }

    // Target #10 (`idx = 9`) STILL trips `HarvestLocked` BEFORE returning its password!
    seq += 1;
    let origin_10 = "https://site-9.example.com".to_owned();
    let burst_resp = run_nm(&NmRequest::FillCredential {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "fill_credential",
                tab_origin: &origin_10,
                target_id: &seeded_ids[9].to_string(),
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: origin_10,
        item_id: seeded_ids[9],
    });
    match burst_resp {
        NmResponse::Error { ref code, .. } => assert_eq!(code, "harvest_locked"),
        _ => {
            panic!("expected harvest_locked error on 10th distinct target despite UnlockBiometric")
        }
    }

    // 7. Trigger Emergency Distress PIN and verify the browser extension pairing is wiped!
    let _ = client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile_a_id),
        target_slot_id: None,
        credentials: FactorCredentials {
            master_password: SensitiveString::new("DuressPin#8822"),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
    });
    seq += 1;
    match run_nm(&NmRequest::Status {
        auth: Some(sign_nm_header(
            &secret,
            pairing_id,
            bound_profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "status",
                ..BrowserHmacFields::default()
            },
        )),
    }) {
        NmResponse::BridgeState {
            daemon_running,
            state,
            paired,
            pairing_revoked,
            ..
        } => {
            assert!(daemon_running);
            assert_eq!(state, SessionState::ColdLocked);
            assert!(!paired);
            assert!(
                pairing_revoked,
                "Distress wipe must report pairing_revoked=true so extensions purge local keys"
            );
        }
        _ => panic!("expected BridgeState with paired=false after Distress wipe"),
    }

    server.stop();
}

#[test]
fn native_messaging_stdio_loop_reuses_client_and_recovers_across_daemon_restarts_without_replaying_seq()
 {
    use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use std::io::{Read, Write};
    use std::sync::mpsc;

    struct PipeReader {
        rx: mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
    }

    impl Read for PipeReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            while self.pos >= self.buf.len() {
                match self.rx.recv() {
                    Ok(chunk) => {
                        self.buf = chunk;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let available = self.buf.len() - self.pos;
            let count = available.min(out.len());
            out[..count].copy_from_slice(&self.buf[self.pos..self.pos + count]);
            self.pos += count;
            Ok(count)
        }
    }

    struct PipeWriter {
        tx: mpsc::Sender<Vec<u8>>,
    }

    impl Write for PipeWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.tx
                .send(data.to_vec())
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe closed"))?;
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let state_dir = tmp.path().join("state");
    let data_dir = tmp.path().join("vault-data");
    std::fs::create_dir_all(&data_dir).unwrap();

    let biometric: Arc<dyn coyote_vault_daemon::biometrics::BiometricProvider> =
        Arc::new(SimulatedBiometricProvider::new());
    let keychain: Arc<dyn coyote_vault_daemon::keychain::KeychainProvider> =
        Arc::new(SimulatedKeychainProvider::new());
    let make_config = || {
        let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
        cfg.kdf_params = KdfParams::new_for_testing().unwrap();
        cfg
    };

    let mut server1 = DaemonServer::start_with_all_providers(
        make_config(),
        Arc::clone(&biometric),
        Arc::clone(&keychain),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client1 = DaemonClient::connect(&runtime_dir).unwrap();

    let master_pw = "PersistentNmStreamPass!2026";
    let profile_id = match client1
        .request(&DaemonRequest::CreateVault {
            display_name: "Persistent Stream Profile".into(),
            data_dir,
            master_password: SensitiveString::new(master_pw),
            label: "Primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: true,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => panic!("expected VaultCreated"),
    };

    let item_id = match client1
        .request(&DaemonRequest::AddItem {
            title: "GitHub Persistent".into(),
            username: "stream@example.com".into(),
            password: SensitiveString::new("PersistentSecret#42"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://github.com/login".into()),
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => panic!("expected ItemAdded"),
    };

    let pairing_code = match client1
        .request(&DaemonRequest::BeginBrowserPairing {
            label: "Persistent Stream Firefox".into(),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPairingTicketIssued {
            ref pairing_code, ..
        } => pairing_code.as_str().to_owned(),
        _ => panic!("expected pairing ticket"),
    };

    let caller_origin = "moz-addon://security@coyotevault.com".to_owned();
    let nm_config = NmHostConfig {
        extension_origin: caller_origin.clone(),
        runtime_dir_override: Some(runtime_dir.clone()),
    };

    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
    let host_thread = std::thread::spawn(move || {
        let mut reader = PipeReader {
            rx: in_rx,
            buf: Vec::new(),
            pos: 0,
        };
        let mut writer = PipeWriter { tx: out_tx };
        run_nm_stdio_loop(&nm_config, &mut reader, &mut writer)
    });

    let mut resp_reader = PipeReader {
        rx: out_rx,
        buf: Vec::new(),
        pos: 0,
    };
    let mut send_and_recv = |req: &NmRequest| -> NmResponse {
        in_tx.send(encode_nm_frame(req)).unwrap();
        let frame = read_nm_frame(&mut resp_reader).unwrap().unwrap();
        serde_json::from_slice(&frame).unwrap()
    };

    // Frame 1 & 2 & 3 & 4 over ONE persistent `run_nm_stdio_loop` stream:
    match send_and_recv(&NmRequest::Status { auth: None }) {
        NmResponse::BridgeState {
            daemon_running,
            paired,
            ..
        } => {
            assert!(daemon_running);
            assert!(!paired);
        }
        _ => panic!("expected initial BridgeState"),
    }

    let (pairing_id, secret) = match send_and_recv(&NmRequest::CompletePairing {
        pairing_code,
        browser_label: Some("Firefox Persistent".into()),
    }) {
        NmResponse::PairingCompleted {
            profile_id: bound,
            ref pairing,
            ref pairing_secret_base64,
        } => {
            assert_eq!(bound, profile_id);
            let raw = STANDARD_NO_PAD
                .decode(pairing_secret_base64.as_bytes())
                .unwrap();
            let arr: [u8; 32] = raw.try_into().unwrap();
            (pairing.pairing_id, arr)
        }
        _ => panic!("expected PairingCompleted"),
    };

    let mut seq = 1u64;
    match send_and_recv(&NmRequest::Status {
        auth: Some(sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "status",
                ..BrowserHmacFields::default()
            },
        )),
    }) {
        NmResponse::BridgeState {
            daemon_running,
            paired,
            state,
            ..
        } => {
            assert!(daemon_running);
            assert!(paired);
            assert_eq!(state, SessionState::Unlocked);
        }
        _ => panic!("expected unlocked paired BridgeState"),
    }

    seq += 1;
    match send_and_recv(&NmRequest::ListCandidates {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "list_candidates",
                tab_origin: "https://github.com",
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://github.com".into(),
        search_query: None,
    }) {
        NmResponse::Candidates { ref candidates, .. } => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].item_id, item_id);
        }
        _ => panic!("expected Candidates on persistent stream"),
    }

    // Restart #1: stop `server1` and start `server2` while `run_nm_stdio_loop` holds `server1`'s cached client.
    // Unsigned `Status { auth: None }` MUST drop the stale client, reconnect, and succeed within the same call!
    drop(client1);
    server1.stop();
    drop(server1);

    let mut server2 = DaemonServer::start_with_all_providers(
        make_config(),
        Arc::clone(&biometric),
        Arc::clone(&keychain),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();

    match send_and_recv(&NmRequest::Status { auth: None }) {
        NmResponse::BridgeState {
            daemon_running,
            state,
            ..
        } => {
            assert!(
                daemon_running,
                "unsigned Status probe must transparently reconnect across DaemonServer restart"
            );
            assert_eq!(state, SessionState::ColdLocked);
        }
        _ => panic!("expected reconnected BridgeState after first DaemonServer restart"),
    }

    seq += 1;
    match send_and_recv(&NmRequest::UnlockBiometric {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "unlock_biometric",
                ..BrowserHmacFields::default()
            },
        ),
    }) {
        NmResponse::BridgeState { state, paired, .. } => {
            assert!(paired);
            assert_eq!(state, SessionState::Unlocked);
        }
        _ => panic!("expected UnlockBiometric to succeed on restarted DaemonServer #2"),
    }

    // Restart #2: stop `server2` and start `server3` while `run_nm_stdio_loop` holds `server2`'s cached client.
    // Pre-send `has_current_capability()` detects the rotated `coyoted.auth` BEFORE sending `seq`,
    // refreshing `cached_client` once so even signed `Status`/`ListCandidates` frames succeed on the
    // first attempt after a daemon restart without ever replaying a sent `seq`!
    server2.stop();
    drop(server2);

    let mut server3 = DaemonServer::start_with_all_providers(
        make_config(),
        Arc::clone(&biometric),
        Arc::clone(&keychain),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    {
        let client3 = DaemonClient::connect(&runtime_dir).unwrap();
        client3
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_id),
                target_slot_id: None,
                credentials: FactorCredentials {
                    master_password: SensitiveString::new(master_pw),
                    keyfile_paths: Vec::new(),
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            })
            .unwrap();
    }

    seq += 1;
    match send_and_recv(&NmRequest::ListCandidates {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "list_candidates",
                tab_origin: "https://github.com",
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://github.com".into(),
        search_query: None,
    }) {
        NmResponse::Candidates { ref candidates, .. } => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].item_id, item_id);
        }
        _ => panic!(
            "expected signed ListCandidates to refresh capability pre-send and succeed across restart"
        ),
    }

    seq += 1;
    match send_and_recv(&NmRequest::FillCredential {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "fill_credential",
                tab_origin: "https://github.com",
                target_id: &item_id.to_string(),
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://github.com".into(),
        item_id,
    }) {
        NmResponse::Credential {
            ref username,
            ref password,
            ..
        } => {
            assert_eq!(username, "stream@example.com");
            assert_eq!(password, "PersistentSecret#42");
        }
        _ => panic!("expected FillCredential to succeed with seq + 1 after lazy reconnect"),
    }

    drop(in_tx);
    host_thread.join().unwrap().unwrap();
    server3.stop();
}

#[test]
fn native_messaging_passkeys_create_list_zero_decrypt_assert_and_reject_phishing() {
    use coyote_vault_core::passkey::PasskeyAlgorithm;
    use coyote_vault_daemon::base64::{
        Engine as _,
        engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    };

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let runtime_dir = root.join("run");
    let state_dir = root.join("state");
    let data_dir = root.join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let mut config = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    config.kdf_params = KdfParams::new_for_testing().unwrap();
    let mut server = DaemonServer::start_with_all_providers(
        config,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();
    let profile_id = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Passkey Vault".into(),
            data_dir: data_dir.clone(),
            master_password: SensitiveString::new("PasskeyMaster!2027"),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => panic!("expected VaultCreated"),
    };

    let pairing_code = match client
        .request(&DaemonRequest::BeginBrowserPairing {
            label: "Chrome Passkeys".into(),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPairingTicketIssued {
            ref pairing_code, ..
        } => pairing_code.as_str().to_owned(),
        _ => panic!("expected pairing ticket"),
    };

    let caller_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop".to_owned();
    let host_cfg = NmHostConfig {
        extension_origin: caller_origin.clone(),
        runtime_dir_override: Some(runtime_dir.clone()),
    };
    let run_nm = |req: &NmRequest| -> NmResponse {
        let input = encode_nm_frame(req);
        let mut reader = Cursor::new(input);
        let mut output = Vec::new();
        run_nm_stdio_loop(&host_cfg, &mut reader, &mut output).unwrap();
        let mut out_reader = Cursor::new(output);
        let frame = read_nm_frame(&mut out_reader).unwrap().unwrap();
        serde_json::from_slice(&frame).unwrap()
    };

    let (pairing_id, secret) = match run_nm(&NmRequest::CompletePairing {
        pairing_code,
        browser_label: Some("Chrome".into()),
    }) {
        NmResponse::PairingCompleted {
            ref pairing,
            ref pairing_secret_base64,
            ..
        } => (
            pairing.pairing_id,
            STANDARD_NO_PAD
                .decode(pairing_secret_base64.as_bytes())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
        _ => panic!("expected PairingCompleted"),
    };

    let challenge = URL_SAFE_NO_PAD.encode([0x55u8; 32]);
    let user_handle = URL_SAFE_NO_PAD.encode([0x77u8; 16]);
    let mut seq = 1u64;

    // 1. Create synced ES256 passkey for https://accounts.example.com (rpId = example.com).
    let create_bound = "Alice\0es256\0".to_owned();
    let (item_id, cred_id, client_data_b64) = match run_nm(&NmRequest::CreatePasskey {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "create_passkey",
                tab_origin: "https://accounts.example.com",
                search_query: "example.com",
                generator_spec: &challenge,
                alias_kind: &user_handle,
                title: "Example",
                username: "alice@example.com",
                password: &create_bound,
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://accounts.example.com".into(),
        rp_id: "example.com".into(),
        rp_name: "Example".into(),
        user_handle_b64url: user_handle.clone(),
        user_name: "alice@example.com".into(),
        user_display_name: "Alice".into(),
        challenge_b64url: challenge.clone(),
        algorithm: PasskeyAlgorithm::Es256,
        exclude_credential_ids: Vec::new(),
    }) {
        NmResponse::PasskeyCreated {
            item_id,
            ref credential_id_b64url,
            ref client_data_json_b64url,
            ref algorithm,
            ..
        } => {
            assert_eq!(algorithm, "es256");
            (
                item_id,
                credential_id_b64url.clone(),
                client_data_json_b64url.clone(),
            )
        }
        _ => panic!("expected PasskeyCreated"),
    };
    let client_data_str =
        String::from_utf8(URL_SAFE_NO_PAD.decode(client_data_b64.as_bytes()).unwrap()).unwrap();
    assert!(client_data_str.contains("\"origin\":\"https://accounts.example.com\""));

    // 2. Duplicate create with matching excludeCredentials must fail closed.
    seq += 1;
    let excl_bound = format!("Alice\0es256\0{cred_id}");
    assert!(matches!(
        run_nm(&NmRequest::CreatePasskey {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "create_passkey",
                    tab_origin: "https://accounts.example.com",
                    search_query: "example.com",
                    generator_spec: &challenge,
                    alias_kind: &user_handle,
                    title: "Example",
                    username: "alice@example.com",
                    password: &excl_bound,
                    ..BrowserHmacFields::default()
                },
            ),
            tab_origin: "https://accounts.example.com".into(),
            rp_id: "example.com".into(),
            rp_name: "Example".into(),
            user_handle_b64url: user_handle,
            user_name: "alice@example.com".into(),
            user_display_name: "Alice".into(),
            challenge_b64url: challenge.clone(),
            algorithm: PasskeyAlgorithm::Es256,
            exclude_credential_ids: vec![cred_id.clone()],
        }),
        NmResponse::Error { .. }
    ));

    // 3. ListPasskeyCandidates returns matching passkey on exact & sibling subdomains.
    seq += 1;
    match run_nm(&NmRequest::ListPasskeyCandidates {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "list_passkey_candidates",
                tab_origin: "https://app.example.com",
                search_query: "example.com",
                generator_spec: &cred_id,
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://app.example.com".into(),
        rp_id: Some("example.com".into()),
        allow_credential_ids: vec![cred_id.clone()],
    }) {
        NmResponse::PasskeyCandidates {
            ref rp_id,
            ref candidates,
            ..
        } => {
            assert_eq!(rp_id, "example.com");
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].item_id, item_id);
        }
        _ => panic!("expected PasskeyCandidates"),
    }

    // 4. Phishing origin must fail closed on both List and GetAssertion.
    seq += 1;
    assert!(matches!(
        run_nm(&NmRequest::GetPasskeyAssertion {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "get_passkey_assertion",
                    tab_origin: "https://evil-example.com",
                    target_id: &item_id.to_string(),
                    search_query: "example.com",
                    generator_spec: &challenge,
                    ..BrowserHmacFields::default()
                },
            ),
            tab_origin: "https://evil-example.com".into(),
            item_id,
            rp_id: "example.com".into(),
            challenge_b64url: challenge.clone(),
        }),
        NmResponse::Error { .. }
    ));

    // 5. Legitimate assertion succeeds and carries daemon-built clientDataJSON.
    seq += 1;
    match run_nm(&NmRequest::GetPasskeyAssertion {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "get_passkey_assertion",
                tab_origin: "https://app.example.com",
                target_id: &item_id.to_string(),
                search_query: "example.com",
                generator_spec: &challenge,
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://app.example.com".into(),
        item_id,
        rp_id: "example.com".into(),
        challenge_b64url: challenge,
    }) {
        NmResponse::PasskeyAssertion {
            ref credential_id_b64url,
            ref client_data_json_b64url,
            ref signature_b64url,
            ..
        } => {
            assert_eq!(credential_id_b64url, &cred_id);
            let cd = String::from_utf8(
                URL_SAFE_NO_PAD
                    .decode(client_data_json_b64url.as_bytes())
                    .unwrap(),
            )
            .unwrap();
            assert!(cd.contains("\"origin\":\"https://app.example.com\""));
            assert!(!signature_b64url.is_empty());
        }
        _ => panic!("expected PasskeyAssertion"),
    }

    // 6. Hard-lock daemon and verify cross-domain rpId returns `invalid_input` (triggering
    //    `SecurityError` in content.js) even while locked.
    match client.request(&DaemonRequest::Lock { hard: true }).unwrap() {
        DaemonResponse::Locked { .. } => {}
        _ => panic!("expected Locked"),
    }
    seq += 1;
    match run_nm(&NmRequest::ListPasskeyCandidates {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "list_passkey_candidates",
                tab_origin: "https://app.example.com",
                search_query: "evil.example.org",
                ..BrowserHmacFields::default()
            },
        ),
        tab_origin: "https://app.example.com".into(),
        rp_id: Some("evil.example.org".into()),
        allow_credential_ids: Vec::new(),
    }) {
        NmResponse::Error { ref code, .. } => {
            assert_eq!(code, "invalid_input");
        }
        _ => panic!("expected invalid_input Error for cross-domain rpId while locked"),
    }

    server.stop();
}

#[test]
fn firefox_soft_lock_then_biometric_unlock_past_probe_grace_stays_unlocked() {
    use coyote_vault_daemon::base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
    use std::time::Duration;

    let temp = TempDir::new().unwrap();
    let runtime_dir = temp.path().join("runtime");
    let state_dir = temp.path().join("state");
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();

    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.kdf_params = KdfParams::new_for_testing().unwrap();
    cfg.allow_soft_biometric = true;
    cfg.lock_on_screen_lock = true;
    cfg.screen_lock_probe_grace = Duration::from_millis(150);
    cfg.idle_probe_interval = Duration::from_millis(50);

    let mut server = DaemonServer::start_with_all_providers(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    let create_resp = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Firefox TouchID".into(),
            data_dir,
            master_password: SensitiveString::new("correct-horse-battery-staple"),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: true,
        })
        .unwrap();
    let profile_id = match create_resp {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => panic!("expected VaultCreated"),
    };
    let _ = client
        .request(&DaemonRequest::AddItem {
            item_type: ItemType::Login,
            title: "Example Login".into(),
            username: "alice@example.com".into(),
            password: SensitiveString::new("hunter2-secret-pass"),
            url: Some("https://example.com".into()),
            notes: None,
            totp: None,
            tags: Vec::new(),
            favorite: false,
            folder_id: None,
            personal_folder_id: None,
            details: None,
            custom_fields: Vec::new(),
            require_step_up: false,
        })
        .unwrap();

    let ticket_code = match client
        .request(&DaemonRequest::BeginBrowserPairing {
            label: "Firefox".into(),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPairingTicketIssued {
            ref pairing_code, ..
        } => pairing_code.as_str().to_owned(),
        _ => panic!("expected BrowserPairingTicketIssued"),
    };

    let caller_origin = "moz-addon://security@coyotevault.com".to_owned();
    let nm_cfg = NmHostConfig {
        extension_origin: caller_origin.clone(),
        runtime_dir_override: Some(runtime_dir.clone()),
    };
    let run_nm = |req: &NmRequest| -> NmResponse {
        let mut input = Cursor::new(encode_nm_frame(req));
        let mut output = Vec::new();
        run_nm_stdio_loop(&nm_cfg, &mut input, &mut output).unwrap();
        let mut out_cursor = Cursor::new(output);
        let raw = read_nm_frame(&mut out_cursor).unwrap().unwrap();
        serde_json::from_slice(&raw).unwrap()
    };

    let (pairing_id, secret) = match run_nm(&NmRequest::CompletePairing {
        pairing_code: ticket_code,
        browser_label: Some("Firefox".into()),
    }) {
        NmResponse::PairingCompleted {
            ref pairing,
            ref pairing_secret_base64,
            ..
        } => {
            let bytes = STANDARD_NO_PAD
                .decode(pairing_secret_base64.as_bytes())
                .unwrap();
            let secret: [u8; 32] = bytes.try_into().unwrap();
            (pairing.pairing_id, secret)
        }
        _ => panic!("expected PairingCompleted"),
    };

    // Wait longer than `screen_lock_probe_grace` (150ms) so the initial `unlocked_at` timestamp
    // is strictly older than the grace window before locking from Firefox.
    std::thread::sleep(Duration::from_millis(220));

    let mut seq = 1u64;
    assert!(matches!(
        run_nm(&NmRequest::Lock {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "lock",
                    ..BrowserHmacFields::default()
                },
            ),
        }),
        NmResponse::Locked
    ));

    // Confirm SoftLocked posture and wait past `screen_lock_probe_grace` while `coyoted-idle-probe`
    // is parked so `IdleProbeCache` remains empty until after biometric unlock completes.
    std::thread::sleep(Duration::from_millis(220));

    seq += 1;
    let unlocked = run_nm(&NmRequest::UnlockBiometric {
        auth: sign_nm_header(
            &secret,
            pairing_id,
            profile_id,
            &caller_origin,
            seq,
            &BrowserHmacFields {
                operation: "unlock_biometric",
                ..BrowserHmacFields::default()
            },
        ),
    });
    assert!(
        matches!(
            unlocked,
            NmResponse::BridgeState {
                state: SessionState::Unlocked,
                paired: true,
                ..
            }
        ),
        "expected Unlocked after soft-lock biometric resume, got error or locked state"
    );

    // Subsequent status and candidate list calls must remain Unlocked (never flash back to Locked).
    seq += 1;
    assert!(matches!(
        run_nm(&NmRequest::Status {
            auth: Some(sign_nm_header(
                &secret,
                pairing_id,
                profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "status",
                    ..BrowserHmacFields::default()
                },
            )),
        }),
        NmResponse::BridgeState {
            state: SessionState::Unlocked,
            paired: true,
            ..
        }
    ));

    seq += 1;
    assert!(matches!(
        run_nm(&NmRequest::ListCandidates {
            auth: sign_nm_header(
                &secret,
                pairing_id,
                profile_id,
                &caller_origin,
                seq,
                &BrowserHmacFields {
                    operation: "list_candidates",
                    tab_origin: "https://example.com",
                    ..BrowserHmacFields::default()
                },
            ),
            tab_origin: "https://example.com".into(),
            search_query: None,
        }),
        NmResponse::Candidates { ref candidates, .. } if candidates.len() == 1
    ));

    server.stop();
}
