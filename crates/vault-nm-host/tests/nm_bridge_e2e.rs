// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! End-to-end Native Messaging firewall, profile-bound pairing isolation, 16-field length-prefixed
//! `coyote-browser-hmac-v2` signing, 64-slot sliding-window replay resistance, Velocity Guard
//! re-unlock & pre-monitor origin protections, and Distress PIN wipe integration tests.

use std::{io::Cursor, sync::Arc};

use coyote_vault_core::{
    VaultError,
    crypto::KdfParams,
    envelope::ItemType,
    hardware::{HardwareKeyProvider, HardwareResponse, YubiKeyConfig},
};
use coyote_vault_daemon::{
    DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig, SessionState,
    biometrics::SimulatedBiometricProvider,
    browser_bridge::{BrowserHmacFields, canonical_generator_spec, compute_browser_request_hmac},
    hardware::HardwareProviderFactory,
    keychain::SimulatedKeychainProvider,
    protocol::{BrowserSecretGeneratorKind, FactorCredentials, SensitiveString},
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
                custom_fields: Vec::new(),
                url: Some(host),
                notes: None,
                folder_id: None,
                favorite: idx == 0,
                personal_folder_id: None,
                tags: Vec::new(),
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

    let caller_origin = "moz-addon://coyote-vault@coyote.security".to_owned();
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

    // 1. Complete pairing via `coyote-nm-host` and verify bound `profile_id == profile_a_id`.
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

    let mut seq = 1u64;

    // 2. List candidates for `https://gist.github.com` (`0` decrypts, search_query bound in HMAC).
    let list_resp = run_nm(&NmRequest::ListCandidates {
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
        search_query: Some("user0".into()),
    });
    match list_resp {
        NmResponse::Candidates { ref candidates, .. } => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].item_id, seeded_ids[0]);
            assert!(candidates[0].has_totp);
        }
        _ => panic!("expected Candidates"),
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
    match run_nm(&NmRequest::SaveLogin {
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
        NmResponse::LoginSaved { .. } => {}
        _ => panic!("expected LoginSaved"),
    }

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
            ..
        } => {
            assert!(daemon_running);
            assert_eq!(state, SessionState::ColdLocked);
            assert!(!paired);
        }
        _ => panic!("expected BridgeState with paired=false after Distress wipe"),
    }

    server.stop();
}
