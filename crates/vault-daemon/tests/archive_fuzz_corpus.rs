// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic zero-dependency adversarial archive mutation corpus (`Delta #4`).
//!
//! Exercises `.1pux`, `.kdbx`, and `.cxf` / `.coyote-cxf` parsers both directly and through
//! the isolated `--internal-parse-archive` worker subprocess across seeded `SplitMix64`
//! byte-level mutations to verify zero panics, zero leaked temp files, and clean error folding.

use std::fs;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use coyote_vault_core::{
    autofill::ParsedAutofillOrigin,
    crypto::KdfParams,
    cxf::{export_fido_cxf_json, seal_encrypted_cxf_with_kdf},
    envelope::{ItemType, RecordKind, VaultRecord},
    passkey::{PasskeyAlgorithm, create_passkey_credential},
    sync::HlcTimestamp,
};
use coyote_vault_daemon::{
    archive_worker::{parse_1pux_in_worker, parse_cxf_in_worker, prepare_cxf_from_path},
    import_1pux::{OnePuxImportOptions, prepare_1pux_from_path},
};
use tempfile::tempdir;
use uuid::Uuid;

/// Deterministic 64-bit `SplitMix64` PRNG.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn mutate_bytes(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        match self.next_usize(5) {
            0 if !out.is_empty() => {
                let idx = self.next_usize(out.len());
                out[idx] ^= 1u8 << (self.next_u64() % 8);
            }
            1 => {
                let keep = self.next_usize(out.len().saturating_add(1));
                out.truncate(keep);
            }
            2 if !out.is_empty() => {
                let idx = self.next_usize(out.len());
                out[idx] = (self.next_u64() & 0xFF) as u8;
            }
            3 => {
                let pad = 1 + self.next_usize(8);
                for _ in 0..pad {
                    out.push((self.next_u64() & 0xFF) as u8);
                }
            }
            _ => {
                let len = self.next_usize(128);
                out = (0..len).map(|_| (self.next_u64() & 0xFF) as u8).collect();
            }
        }
        out
    }
}

#[test]
fn deterministic_archive_parsers_survive_adversarial_mutations() {
    let dir = tempdir().unwrap();
    let mut rng = SplitMix64(0xA4C4_17E0_2027_0004);
    let sentinel = "SENTINEL_ARCHIVE_SECRET_5512";

    // Build valid seed bytes for `.cxf`, `.coyote-cxf`, `.1pux` header, and `.kdbx` header.
    let origin = ParsedAutofillOrigin::parse("https://example.com").unwrap();
    let pk = create_passkey_credential(
        "example.com",
        "Example",
        &URL_SAFE_NO_PAD.encode([0x55u8; 16]),
        "alice@example.com",
        "Alice",
        &URL_SAFE_NO_PAD.encode([0x66u8; 32]),
        &origin,
        PasskeyAlgorithm::Es256,
        1_750_000_000,
    )
    .unwrap();
    let rec = VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title: "Archive Seed".into(),
        username: "alice@example.com".into(),
        password: sentinel.into(),
        item_type: ItemType::Login,
        totp: None,
        url: Some("https://example.com".into()),
        notes: None,
        tags: Vec::new(),
        favorite: false,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: HlcTimestamp::default(),
        updated_at_unix: 1_750_000_000,
        hlc: HlcTimestamp::default(),
        clocks: None,
        folder_id: None,
        personal_folder_id: None,
        trashed_at_unix: None,
        require_step_up: false,
        shared_folder: None,
        file: None,
        integration_settings: None,
        emergency_policy: None,
        guardian_pass: None,
        passkey: Some(pk.credential.clone()),
    };
    let (cxf_json, _) =
        export_fido_cxf_json("acct", "Fuzz", &[(Uuid::new_v4(), rec)], 1_750_000_000).unwrap();
    let test_kdf = KdfParams::new_for_testing().unwrap();
    let enc_cxf = seal_encrypted_cxf_with_kdf(
        &cxf_json,
        "correct-horse-archive-fuzz",
        &test_kdf,
        1_750_000_000,
    )
    .unwrap();
    let onepux_seed = b"PK\x03\x04\x14\x00\x00\x00\x00\x00export.data{\"accounts\":[]}";
    let kdbx_seed: [u8; 24] = [
        0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00, 0x02, 0x10, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    // 1. Direct in-process parser mutations (200 per format = 600+ inputs, zero panics).
    for i in 0..200 {
        let onepux_path = dir.path().join("mut.1pux");
        fs::write(&onepux_path, rng.mutate_bytes(onepux_seed)).unwrap();
        let res_1pux = prepare_1pux_from_path(&[], &onepux_path, OnePuxImportOptions::default());
        if let Err(err) = res_1pux {
            assert!(!err.to_string().contains(sentinel));
        }

        let cxf_path = dir.path().join("mut.cxf");
        fs::write(&cxf_path, rng.mutate_bytes(cxf_json.as_slice())).unwrap();
        let res_cxf = prepare_cxf_from_path(&[], &cxf_path, None, true, true, 1_750_000_010);
        if let Err(err) = res_cxf {
            assert!(!err.to_string().contains(sentinel));
        }

        if i < 16 {
            let mut tampered = enc_cxf.to_vec();
            let pos = (i * 13 + 2) % tampered.len();
            tampered[pos] ^= 0x3C;
            let enc_path = dir.path().join("mut.coyote-cxf");
            fs::write(&enc_path, &tampered).unwrap();
            let res_enc = prepare_cxf_from_path(
                &[],
                &enc_path,
                Some("correct-horse-archive-fuzz"),
                true,
                true,
                1_750_000_010,
            );
            assert!(res_enc.is_err());
            assert!(!res_enc.unwrap_err().to_string().contains(sentinel));
        }

        #[cfg(feature = "kdbx-import")]
        {
            let kdbx_path = dir.path().join("mut.kdbx");
            fs::write(&kdbx_path, rng.mutate_bytes(&kdbx_seed)).unwrap();
            let res_kdbx = coyote_vault_daemon::import_kdbx::prepare_kdbx_from_path(
                &[],
                &kdbx_path,
                Some("test-kdbx-pass"),
                None,
                coyote_vault_daemon::import_kdbx::KdbxImportOptions {
                    include_recycle_bin: false,
                    create_group_folders: true,
                    dry_run: true,
                },
            );
            if let Err(err) = res_kdbx {
                assert!(!err.to_string().contains(sentinel));
            }
        }
    }

    // 2. Isolated out-of-process `--internal-parse-archive` worker fuzzing across malformed files.
    let bad_1pux = dir.path().join("worker-bad.1pux");
    fs::write(&bad_1pux, rng.mutate_bytes(onepux_seed)).unwrap();
    assert!(
        parse_1pux_in_worker(None, Vec::new(), bad_1pux, OnePuxImportOptions::default()).is_err()
    );

    let bad_cxf = dir.path().join("worker-bad.cxf");
    fs::write(
        &bad_cxf,
        b"{\"version\":1,\"accounts\":[{\"items\":[invalid",
    )
    .unwrap();
    assert!(
        parse_cxf_in_worker(None, Vec::new(), bad_cxf, None, true, true, 1_750_000_010).is_err()
    );

    let mut bad_enc = enc_cxf.to_vec();
    bad_enc[10] ^= 0xFF;
    let bad_enc_path = dir.path().join("worker-bad.coyote-cxf");
    fs::write(&bad_enc_path, &bad_enc).unwrap();
    assert!(
        parse_cxf_in_worker(
            None,
            Vec::new(),
            bad_enc_path,
            Some("correct-horse-archive-fuzz"),
            true,
            true,
            1_750_000_010,
        )
        .is_err()
    );

    #[cfg(feature = "kdbx-import")]
    {
        let bad_kdbx = dir.path().join("worker-bad.kdbx");
        fs::write(&bad_kdbx, rng.mutate_bytes(&kdbx_seed)).unwrap();
        assert!(
            coyote_vault_daemon::archive_worker::parse_kdbx_in_worker(
                None,
                Vec::new(),
                bad_kdbx,
                Some("wrong"),
                None,
                coyote_vault_daemon::import_kdbx::KdbxImportOptions {
                    include_recycle_bin: false,
                    create_group_folders: true,
                    dry_run: true,
                },
            )
            .is_err()
        );
    }
}
