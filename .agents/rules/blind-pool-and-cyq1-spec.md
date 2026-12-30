---
trigger: model_decision
description: "Use for Vault Data Folders, 512 KiB sync framing, compaction, decoy chaff, shared folders, or CYQ1 recovery/bootstrap."
---

# Blind Sync Pool & Unified `CYQ1` Specification

Read @docs/architecture/CURRENT_ARCHITECTURE.md for exact structs, byte offsets, and domain labels before changing sync, compaction, or recovery.

- **Flat layout:** `<data_dir>/<blind_channel_id>/<32-lowercase-hex-object-id>.bin`. The channel is 64 lowercase hex characters. Every current `.bin` object is exactly `524,288` bytes; reject wrong lengths and non-regular/symlink files before allocating/reading bodies.
- **Outer framing:** `0..32` random `outer_salt`; `32..64` encrypted `blind_locator` or random CAS/chaff bytes; `64..76` random `body_nonce`; `76..524288` AES-256-GCM ciphertext plus 16-byte tag. The decrypted inner body is `524,196` bytes. Inner length fields are little-endian `u32`; CSPRNG padding fills the remainder.
- **Kinds:** `0x01` Setup Capsule, `0x02` personal delta, `0x03` personal checkpoint, `0x04` CAS attachment slice, `0x05` shared delta, `0x06` shared checkpoint, and `0x07` Trusted Contact Emergency Capsule (keyed strictly by `locator_key`, Shamir `GF(2^8)` + hybrid `X25519`/`ML-KEM-1024`, auto-refreshed on `CYQ1` rotation/cutover). Shards bind kind, group ID, index/count, slice length, and whole-payload SHA-384. Incomplete groups remain pending rather than applied or invalid.
- **Size binding:** Bind `u32::to_le_bytes(object_bytes)` in channel derivation and locator/body/inner AAD as documented. The four forward-compatibility mechanisms are channel/payload size fields, `SyncDeviceMetadata.max_supported_object_bytes`, `SyncControlNotice::ChannelUpgradeNotice`, and persisted `required_upgrade_object_bytes`; only `524,288` is currently supported.
- **Quantum-8 hygiene:** Maintain file counts in multiples of `8`, with at least `3` decoys. Track locally minted decoys in encrypted `local_chaff_ids`; never expose this set as shared metadata or delete unrecognized peer files as chaff. A fresh pool has eight identical-length `.bin` files.
- **Write-first compaction:** Prepare checkpoint and a `capsule_seq + 1` capsule under a fresh object ID; write/fsync new snapshot, capsule, CAS, and two fresh decoys before deleting old objects; commit authenticated local state; unlink superseded objects and only known local chaff; re-quantize and persist maintenance deltas.
- **Password-free outer rotation:** Compaction reuses the DEK-encrypted cached `sealed_capsule_box`, changing its outer salt, nonce, padding, sequence, and filename without storing or requesting the Master Password. Password rotation instead rebuilds the password-bound inner box.
- **Immutable `CYQ1`:** Binary payload is `[0x01 | 32-byte recovery_seed | 4-byte little-endian IEEE CRC-32]`, exactly 37 bytes. It contains no password-derived bytes or password-verifying MAC/AEAD tag. Validate canonical Base32 and CRC-32 before KDF; the password-bound two-layer Setup Capsule performs authenticated new-device bootstrap.
