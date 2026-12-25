# Coyote Current Architecture

This is the living reference for the live Coyote `v0.2.6` source, not a historical design proposal. Runtime constants, labels, commands, and invariants were checked against the workspace before this context migration. When source behavior changes, update this file, @docs/architecture/DECISIONS.md, and @crates/vault-core/tests/architecture_guardrails.rs together.

## 1. Processes and trust boundaries

| Component | Package / entry point | Responsibility |
|---|---|---|
| `crates/vault-core` | `coyote-vault-core` library | Panic-free, headless cryptography, `CYQ1` codec, local SQLite cache, records/files, synced `IntegrationSettingsRecord`, HLC/CRDT merge, and blind-sync binary framing |
| `crates/vault-integrations` | `coyote-vault-integrations` library | Open-core breach and alias traits (`PasswordBreachProvider`, `AccountBreachProvider`, `EmailAliasProvider`), SSRF-hardened `rustls` HTTP client, zero-`mmap` offline HIBP raw-dump engine, HIBP `k`-anonymity/catalog/account providers, and SimpleLogin BYOK client |
| `crates/vault-daemon` | `coyote-vault-daemon`; `coyoted` binary | Session state, authenticated IPC, profile registry, machine-local `preferences.json`, keychain/biometric providers, hardware integration, path-based file/sync work, `10-in-10s` `HarvestMonitor`, `WatchVaultActivity`, cancellable breach audits, Distress PIN |
| `crates/vault-cli` | `coyote-vault-cli`; `coyote` binary | Clap commands, echo-disabled TTY interaction, explicit zeroizing stdin, daemon client or standalone vault operations |
| `apps/coyote-desktop` | `coyote-desktop`; Tauri `app_lib` | Thin daemon client, Menu Bar / System Tray lifecycle + procedural `2s` `#F59E0B` amber activity ring, native dialogs/clipboard, and dual-theme vanilla ES-module WebView; no `Vault`, DEK, or SQLite ownership |

The root workspace contains core, integrations, daemon, and CLI. `apps/coyote-desktop/src-tauri/Cargo.toml` declares its own workspace, has a committed lockfile and release profile, and depends only on `coyote-vault-daemon` among Coyote crates. Core contains no OS keychain, network, environment-variable, subprocess, hardware, terminal, or watcher integration. `vault-integrations` owns outbound HTTPS (`rustls` TLS 1.2/1.3, zero redirects, 2 MiB body cap, connection-time SSRF public-IP enforcement) and stateless positioned-read (`read_at` / `seek_read`) raw-dump lookups without `unsafe` or `mmap`. The daemon owns local state, sessions, and background workers. Only the Unix daemon and CLI binary entry points contain the approved core-dump-suppression unsafe block.

## 2. Cryptographic and memory model

### Primitive and key hierarchy

- `KdfParams` is `m_cost_kib`, `t_cost`, `p_cost`, and a 16-byte salt, canonically encoded as three little-endian `u32` values followed by salt (28 bytes). Production defaults are 256 MiB, 3 passes, and 4 lanes. Bounds are checked before allocation/KDF: 19,456..=1,048,576 KiB, 1..=16 passes/lanes, and aggregate `m_cost * t_cost <= 8 * 1,048,576` KiB.
- Argon2id V0x13 produces a 48-byte intermediate. Possession factors enter through Argon2's RFC 9106 secret slot; HKDF-SHA384 expands the selected key. Test-only fixtures use the validated 19,456 KiB floor.
- On unlock, `SessionSubkeys::derive(&dek)` derives three domain-separated 256-bit subkeys once via `blake3::derive_key` into page-locked `LockedKey` allocations: `"coyote.v2.record-xchacha20"` (`vault_items` rows and `"system:integrations:v1"`), `"coyote.v2.attachment-xchacha20"` (`vault_blocks` 64 KiB file chunks and chaff blocks), and `"coyote.v2.watchtower-hmac"` (Lookout reuse and breach-cache keyed digests). Because `XChaCha20-Poly1305` folds per-record subkey derivation into `HChaCha20` over a fresh 192-bit (`24`-byte) CSPRNG `XNonce` on every `INSERT` and `UPDATE`, `scan_metadata` avoids per-row HKDF + AES key-schedule expansions while remaining collision-safe across offline multi-device merges.
- Because `XChaCha20-Poly1305` is not intrinsically key-committing, `vault_header` stores `cipher_suite = 0x01` and a 32-byte `dek_commitment = blake3::derive_key("coyote.v2.key-commit", dek)` (also bound into `identity_seed_aad` and `identity_envelope_commitment`), and `SharedFolderSyncBundle` carries a 32-byte `fek_commitment = blake3::derive_key("coyote.v2.key-commit", fek)` bound into `shared_sync_aad` and verified in constant time before AEAD decryption.
- Slot wrapping, manifests, hybrid share payloads, and 512 KiB blind-sync outer envelopes use `aead_seal_with_subkey`, sampling a fresh 32-byte salt and 12-byte nonce from `getrandom::fill` to derive a one-time 256-bit AES-256-GCM key via HKDF-SHA384. Decryption/padding/credential failures collapse to `VaultError::AuthenticationFailed` at the cryptographic boundary.
- `LockedKey = LockedBuffer<32>` and `LockedHybridSeed = LockedBuffer<96>` allocate dedicated 64 KiB-aligned heap pages pinned with `region::lock`. Drop zeroizes before lock release and deallocation. Transient plaintext, KDF/HKDF output, JSON, decoded material, and sync objects use `Zeroizing` and secret-bearing types implement deterministic cleanup.
- Hybrid identity uses X25519 plus ML-KEM-1024 (FIPS 203). The 96-byte identity seed is `32-byte X25519 static seed || 64-byte ML-KEM d || z` keygen material. Public keys are derived only after authenticating the local seed. X25519 rejects all-zero shared secrets; ML-KEM validates public keys; HKDF binds the full hybrid transcript.
- Local records use 512-byte ISO/IEC 7816-4 padding encrypted in place under `XChaCha20-Poly1305` (`chacha20poly1305 0.11`, `reduced-round` disabled). Each write samples a fresh 24-byte `XNonce` and binds `AAD = b"coyote.record.v2\0" || [cipher_suite_u8, record_kind_u8] || b"\0" || row_id.as_bytes()` (`RECORD_AAD_KIND_INTEGRATION_SETTINGS = 0x02` exclusively for `"system:integrations:v1"` vs `RECORD_AAD_KIND_VAULT_ITEM = 0x01` for all UUID rows) so cross-row and cross-kind ciphertext swaps fail Poly1305 verification while keeping chaff indistinguishable on disk; file chunks bind `AAD = b"coyote.file.v2\0" || file_uuid_bytes || chunk_index_u32_le || is_final_chunk_u8` (`[0u8; 16]`, `0`, `true` for chaff blocks) to prevent reordering, truncation, or cross-file splicing.

### Domain-separation catalog

HKDF-SHA384 and AES-256-GCM strings in `vault-core` use the permanent `coyote:v1:cnsa2:` prefix, while v2 `BLAKE3` and `XChaCha20-Poly1305` contexts use `coyote.v2.*`, `coyote.record.v2\0`, and `coyote.file.v2\0`:

| Area | Exact labels |
|---|---|
| Identity and slots | `identity-wrap-subkey`; `identity-seed-aad:`; `identity-envelope:`; `composite-pepper`; `slot-kek`; `slot-dek-aad:`; `slot-dek-wrap-subkey`; `slots-manifest-aad:`; `slots-manifest-subkey` |
| v2 Records, files & commitment | `coyote.v2.record-xchacha20`; `coyote.v2.attachment-xchacha20`; `coyote.v2.watchtower-hmac`; `coyote.v2.key-commit`; `coyote.record.v2\0`; `coyote.file.v2\0`; `blocks-manifest-aad:`; `blocks-manifest-subkey` |
| Device-key derivation | `keyfile-stream-v1:`; `keyfile-combiner-salt`; `keyfile-factor-v1` |
| Hybrid sharing | `hybrid-kem:x25519-mlkem1024:`; `share-payload-subkey`; `share-payload-aad:`; `pubkey-fingerprint:`; `folder-epoch-root`; `folder-epoch-step:`; `folder-owner-grant-mac:` |
| Folder storage/sync | `shared-folder-sync-aad:`; `folder-invite-v1:`; `folder-grant-aad:`; `sync-channel-id:shared-folder-v1:`; `sync-local-dek-fingerprint` |
| Setup Capsule | `sync-root-key`; `sync-blind-channel-id:`; `sync-capsule-locator:`; `sync-capsule-locator-aad:`; `sync-body-capsule:`; `sync-body-capsule-aad:`; `sync-capsule-inner:`; `sync-capsule-kek` |
| Personal operations | `sync-op-locator:`; `sync-op-locator-aad:`; `sync-body-operation:`; `sync-body-operation-aad:` |
| Attachment CAS | `sync-body-cas:`; `sync-body-cas-aad:`; `sync-cas-id-salt`; `sync-cas-id-key`; `sync-cas-file` |
| Shared-folder frames | `sync-shared-locator:`; `sync-shared-locator-aad:`; `sync-body-shared:`; `sync-body-shared-aad:`; `sync-shared-discovery:`; `sync-shared-discovery-salt` |
| Hardware factors | `hw-factor:otp-hmac-sha1`; `hw-factor:fido2-hmac-secret` |

Daemon-only labels additionally separate soft-lock, IPC request/response, Distress enrollment/verifier/locator, and relay credential purposes without moving them into core.

## 3. Vault Data Folder, profiles, and local SQLite

Every vault requires a user-selected Vault Data Folder (`data_dir`). A registry at `state_dir/profiles.json` stores `profile_id`, `display_name`, canonical `data_dir`, `blind_channel_id`, `cache_vault_path`, and `last_opened_unix`. The cache is `state_dir/vaults/<profile_id>.vault`, not a user-juggled standalone vault. Registry updates use a private temporary file and the shared atomic replacement path; the registry is capped at 256 profiles and 256 KiB.

Device Keys are stored in the per-slot OS keychain entry or, with explicit opt-out, an isolated `0600` file such as `state_dir/keys/<profile_id>.key`. Raw and canonical containment checks, including case-insensitive component comparison on macOS/Windows, keep `data_dir`, `state_dir`, runtime sockets/auth files, keychain state, and biometric state separate. No `.key` import/export may land in any selected or registered `data_dir`. New vault/key outputs refuse existing paths; existing SQLite caches open without implicit creation.

The shared `coyote_vault_daemon::profiles` helpers are the single path-policy implementation used by daemon, CLI, and Tauri: `resolve_with_existing_ancestor` rejects empty/control/bidi paths, canonicalizes existing prefixes, preserves and normalizes lexical `.`/`..` in missing tails, and follows dangling symlinks with a 40-hop limit. `path_starts_with_mode` provides testable case folding and normalizes raw versus verbatim Windows disk/UNC prefixes; `paths_equal`, `path_overlaps_root`, and `paths_overlap_either_direction` cover raw/resolved equality and containment. Resolution failures fail closed for containment, and folder/state disjointness is checked in both directions before creation and again after final canonicalization.

### Exactly four SQLite tables

- `vault_header`: `id`, `version = 1`, `cipher_suite = 1` (`XChaCha20-Poly1305`), 32-byte `dek_commitment`, `identity_salt`, `identity_nonce`, `wrapped_identity_seed`, `slots_manifest_salt`, `slots_manifest_nonce`, `wrapped_slots_manifest`, `blocks_manifest_salt`, `blocks_manifest_nonce`, `wrapped_blocks_manifest`.
- `vault_key_slots`: `slot_id`, `factor_mask`, `kdf_params`, optional `yubikey_challenge`, optional `yubikey_config`, `dek_salt`, `dek_nonce`, `wrapped_dek`.
- `vault_items`: `id`, 24-byte `nonce`, `ciphertext`.
- `vault_blocks`: `block_id`, 24-byte `nonce`, `ciphertext` (`65,552` bytes).

The DEK-encrypted `SlotsManifest` binds the identity commitment and slot hash and carries recovery seed, sync state, security posture (including `PersistedBreachEntry` BLAKE3-keyed non-secret breach cache entries), and encrypted slot labels/timestamps. Synced integration credentials (`RecordKind::IntegrationSettings`, stored under canonical row key `"system:integrations:v1"` and projected as `INTEGRATION_SETTINGS_RECORD_ID` during CRDT sync) live inside `vault_items` under 512-byte padding and LWW HLC CRDT merge, whereas host-specific preferences (`hibp_raw_dump_path` and `keep_in_background`) live strictly in private `0600` `state_dir/preferences.json`. Hybrid public keys are not stored in SQLite. No password-only or `CYQ1` unlock slot exists locally.

Item rows maintain 64-row buckets with at least 16 decoys and one-/two-/six-block encrypted chaff. Unresolved `personal_folder_id` references resolve non-fatally to `None` on user-facing reads while leaving encrypted rows intact on disk so out-of-order `PersonalFolder` shards self-heal on arrival; `merge_records_atomic` rejects dual shared/personal folder parentage or non-folder targets and deterministically unfiles items pointing to tombstoned personal folders using the tombstone's HLC and timestamp. `ItemSummary` (and `ItemSummaryView` over IPC) aggregates `attachment_bytes`, `total_size_bytes` (logical record bytes plus active attachments), UTC `expires_at_unix` (exact end-of-month `23:59:59Z` for `PaymentCard` and configured expiry for `ApiCredential`), and `custom_field_labels` without exposing hidden custom-field values. File blocks are 64 KiB plaintext with 65,552-byte ciphertext; a fresh pool has 16 authenticated blocks. Files are capped at 12 MiB (`12,582,912` bytes, up to `192` 64 KiB blocks per file) and login attachments at eight files per item. Connections enforce WAL, `synchronous = FULL`, `secure_delete = ON`, foreign keys, memory temporary storage, and busy timeout; mutating flows checkpoint/truncate WAL, and `sync_state` mutators acquire `BEGIN IMMEDIATE` before loading `SlotsManifest` so concurrent dirty/ignored/chaff updates cannot clobber each other.

## 4. Blind Sync Pool

### Directory and object layout

A channel is `<data_dir>/<64-lowercase-hex blind_channel_id>/<32-lowercase-hex object_id>.bin`. Capsules, shards, CAS slices, and chaff share one flat directory. Temporary `.tmp-<uuid>.part` files are written/fsynced before rename and ignored during scans.

Current constants:

| Constant | Value |
|---|---:|
| `SYNC_OBJECT_BYTES_V1` | `524,288` bytes (512 KiB) |
| `SYNC_FRAME_OVERHEAD_BYTES` | `92` bytes |
| `SYNC_INNER_BYTES` | `524,196` bytes |
| `CAS_CHUNK_BYTES` | `524,191` bytes |
| `SYNC_SHARD_PAYLOAD_BYTES` | `524,123` bytes |
| `SYNC_POOL_QUANTUM` | `8` files |
| `SYNC_MIN_CHAFF_OBJECTS` | `3` files |
| `SYNC_CHURN_CHAFF_COUNT` | `2` files |
| `MAX_SYNC_SHARDS` | `2,048` |
| `MAX_APPLIED_OP_IDS` | `65,536` |

Size helpers saturate at zero for invalid inputs; downstream validation rejects them rather than allowing underflow. `SUPPORTED_OBJECT_BYTES` contains only 524,288. Shape validation permits power-of-two future sizes through 64 MiB, while an unsupported larger valid shape produces typed `VaultError::UpdateRequired`.

The outer frame is:

```text
0..32        outer_salt: 32 fresh CSPRNG bytes
32..64       blind_locator: 32-byte encrypted locator, or CSPRNG for CAS/chaff
64..76       body_nonce: 12 fresh CSPRNG bytes
76..524288   body ciphertext (524,196 B) || AES-256-GCM tag (16 B)
```

Every object uses fresh single-use HKDF/AES key material. Locator/body keys and AAD bind channel or epoch/folder context, object ID, outer salt, locator, body nonce, and `u32::to_le_bytes(object_bytes)` as appropriate.

After AEAD authentication, inner payloads are:

- Setup Capsule `0x01`: kind, little-endian `u32` sealed-box length, `sealed_capsule_box`, CSPRNG tail padding.
- Personal delta `0x02`, personal checkpoint `0x03`, shared delta `0x05`, shared checkpoint `0x06`: kind, 16-byte group ID, `u16` shard index/count, little-endian `u32` slice length, 48-byte whole-payload SHA-384, slice, CSPRNG tail padding. The sharded header is 73 bytes. A complete group is applied only when every shard is present and the digest matches.
- CAS slice `0x04`: kind, little-endian `u32` raw chunk length, chunk, CSPRNG tail padding. Its locator bytes are random. The 16-byte object ID is the truncated HMAC-SHA384 over object size, chunk length, and raw chunk under the channel CAS key; decryption and whole-file HMAC are still verified.

Deltas are capped at 32 MiB and checkpoints / shared-folder bundles at 192 MiB before sharding (accommodating up to eight 12 MiB Base64-encoded attachments in a shared-folder bundle), with an aggregate per-pass reassembly budget of 256 MiB (`MAX_BATCH_REASSEMBLED_BYTES`). Current pools cap enumeration at 8,192 objects. Fault-isolated batch openers (`open_personal_objects_isolated`, `open_shared_folder_objects_isolated`, and `merge_sync_frames_isolated`) plan complete groups using lightweight authenticated shard headers (retaining no 512 KiB slices for incomplete or poisoned multi-shard groups, ordering checkpoints ahead of deltas, and deferring excess complete groups via `budget_deferred_object_ids` into bounded multi-pass merges), separate permanently invalid shards or malformed complete groups (`skipped_invalid`, marked settled so poisoned shards from revoked shared-folder members cannot block valid merges or outbound pushes), and leave in-flight partial multi-shard groups pending until sibling shards land. Background files must remain stable across observations; concurrent disappearance is skipped, transient I/O is retried, and persistent invalid input is reported without secret detail.

### Four forward-compatibility hooks

1. Channel/payload `object_bytes: u32` fields, including `SyncChannelSecrets` and `BootstrapPayload`, are cryptographically bound to framing and directory derivation.
2. `SyncDeviceMetadata.max_supported_object_bytes` advertises the largest supported object size.
3. `SyncControlNotice::ChannelUpgradeNotice { next_object_bytes, cutover_epoch }` communicates an authenticated future cutover.
4. `CloudSyncState.required_upgrade_object_bytes` persists the outbound-write pause until an appropriate client is used.

These are the only forward-compatibility mechanisms. They do not enable legacy readers or alternative current sizes. Probe candidates are 1, 2, 4, and 8 MiB solely to distinguish a newer channel during connection.

### Quantization and write-first maintenance

The initial pool has eight uniform objects and at least three decoys. Because random chaff cannot later be authenticated, each device stores IDs it minted in DEK-encrypted `CloudSyncState.local_chaff_ids`, keyed by channel. Only this provable local set is eligible for trimming; unknown peer objects are preserved and counted. Maintenance returns created/removed IDs so local state follows disk changes atomically.

Compaction:

1. Build the merged checkpoint and next Setup Capsule (`capsule_seq + 1`) under fresh random object IDs. Compaction reuses the cached password-bound inner box and changes only the fresh outer salt/nonce/padding/filename, requiring no password.
2. Write and fsync all replacement snapshot, capsule, needed CAS, and two fresh decoy objects before deletion. Commit the new authenticated checkpoint/capsule state.
3. Delete superseded shards/capsule, selected known local decoys, and eligible unreferenced old CAS slices. Never delete unknown arrivals as chaff.
4. Re-quantize to `total_files % 8 == 0` with at least three decoys, persist local chaff maintenance, and leave incomplete remote groups pending.

Foreground and background sync serialize through `sync_lock` before taking the session lock. Background calls deliberately do not touch idle activity and atomically advance `vault_generation` when the visible vault changes.

## 5. Unlock slots, biometrics, and Step-Up

Every human/YubiKey slot requires `FACTOR_KEYFILE` plus an optional additive `FACTOR_YUBIKEY`; a missing device-key flag, symlinked `.key` path (`symlink_metadata`), or all-zero factor fails before slot acceptance. The raw Device Key is 64 nonzero bytes, canonically stored as Base64 text in the keychain/file representation. Its digest and domain-separated HKDF combiner feed the Argon2id possession secret. YubiKey OTP HMAC-SHA1 and FIDO2 hmac-secret add hardware presence; they never replace `.key`.

Biometric enrollment creates an independent slot using a random OS-held 32-byte secret plus a separate private device `.bio` half, not the human Master Password. Persistent biometric unlock requires the enrolled provider, both halves, and any configured YubiKey. Soft lock is available only when policy permits (`biometric_enrolled && !lock_requires_password`) and at least one active vault slot remains enrolled in `state_dir` `.bio` files, drops the open vault, and retains only an authenticated in-memory capsule under a locked random key. `biometric_resume` verifies on-disk `.bio` and required profile `.key` presence before invoking OS presence checks, cold-locking immediately if device credentials were wiped externally. Session inactivity auto-lock (`DEFAULT_IDLE_TIMEOUT_SECS = 1200`, configurable via `SetSessionTimeouts` including `0` for manual-only) lazily queries OS-wide user-input idle time via `SystemIdleProvider` (`IOHIDSystem` `HIDIdleTime` on macOS, `GetLastInputInfo` on Windows, `xprintidle` / `Mutter.IdleMonitor` on Linux) so the timer starts only once activity on the machine ceases; fixed wall-clock lifetime (`DEFAULT_MAX_LIFETIME_SECS = 0`) is disabled by default unless explicitly configured. Three failed resumes or an explicitly configured hard lifetime expiry cold-lock; credential rotation, relevant revocation, hard lock, and shutdown clear the capsule.

`StepUpAuth::HumanCredentials` first runs Distress pre-screening (cold-locking an unlocked session if the Distress PIN is submitted in a security modal), then selects a non-biometric human/YubiKey slot and calls `Vault::verify_slot` with the supplied password, device factor, and hardware response. This is the daemon path corresponding to core's current-slot `reverify_current_slot` semantics. `StepUpAuth::Biometric` chooses an enrolled biometric slot, loads its split secret, and cryptographically re-derives/compares the open DEK, including hardware if enrolled; presence alone is insufficient. Failed non-distress verification leaves the existing unlocked session intact.

Explicit Lookout scans and all KDBX/1PUX/CSV exports require Step-Up and never run merely because a view changed. Password rotation, recovery-kit actions, Distress configuration, slot enrollment/revocation, shared-folder member invites/revocations (`InviteFolderMemberToPath`, `RevokeFolderMemberToPath`), and personal-to-shared promotions (`UpdateItem` or `UpdateFileMetadata` transitioning `folder_id` from `None` to `Some`) require the non-biometric human path (`DaemonErrorKind::StepUpRequired`). KDBX archives require a minimum 12-character password. CSV is explicitly a limited table with omissions disclosed; descriptive spreadsheet-formula cells are neutralized without silently changing passwords. Exports preserve active attachments whose parent item is excluded (such as trashed parents) as standalone files and use private no-clobber publication outside synced/state/runtime directories.

### Velocity Guard and Activity Telemetry

`HarvestMonitor` enforces a single burst rule across secret-bearing reads only (`GetItem { reveal: true }`, `CopyItemSecret`, `RevealItemSecret`, `GenerateTotp`, `GetPasswordHistory`, `GetFileBytes`, `SaveFileToPath`): **10 distinct logical secret targets (`Item` or standalone `File`, with attached files grouped under their parent item) within 10 seconds**. Non-secret reads (`ListItems`, `GetItem { reveal: false }`, `ListFiles`), Step-Up-authorized bulk workflows (`AuditLookout`, `StartBreachAudit`, `ExportVaultToPath`), background sync, and `WatchVaultActivity` are excluded. Target #10 is blocked **before** decrypting its record or file chunks; bounded encrypted `HarvestIncident` forensics for the 9 prior targets are recorded in `SlotsManifest.security_state`, the session cold-locks (`Vault` and `SoftCapsule` dropped), `VaultActivityNotifier` (held outside `Session`'s mutex) wakes long-polling `WatchVaultActivity` listeners with `{ unlocked: false, seq: 0, locked_by_harvest_guard: true }`, and the desktop scrubs DOM/clipboard state and surfaces `"Locked automatically due to rapid bulk secret access"`. Every permitted secret read increments `VaultActivityNotifier.seq` without allowing `WatchVaultActivity` or background breach scans to extend `idle_timeout`. TOTP is obtained only on explicit reveal/copy gestures.

## 6. Immutable `CYQ1` and two-layer bootstrap

The Recovery Kit binary payload is exactly 37 bytes:

```text
0..1       version = 0x01
1..33      recovery_seed: 32 nonzero CSPRNG bytes
33..37     little-endian IEEE CRC-32 over bytes 0..33
```

The payload becomes 60 uppercase no-padding Base32 characters. Compact QR text is `CYQ1` plus those 60 characters; grouped display text is `CYQ1-` plus twelve five-character groups (76 characters). The pure-Rust ISO/IEC 18004 encoder produces a 41x41 Version 6-M QR matrix, with independent round-trip/mask tests. Canonical decoding and CRC validation happen before disk/KDF work. Paper contains no password-derived bytes, AEAD tag, or password-verifying oracle.

`HKDF-SHA384(recovery_seed, info = coyote:v1:cnsa2:sync-root-key)` derives the sync root; the blind channel additionally binds object size. The Setup Capsule has:

- **Inner `sealed_capsule_box`:** validated KDF parameters, fresh nonce, and AES-256-GCM ciphertext of `BootstrapPayload`. The key derives from one Argon2id run over current Master Password with `sync_root_key` as the Argon secret, followed by `sync-capsule-kek` HKDF. AAD binds `sync-capsule-inner`, blind channel, and object size.
- **Outer 512 KiB object:** root-key-derived, single-use locator/body subkeys, fresh salt/nonce/padding, and an authenticated `capsule_seq` locator. It contains no plaintext JSON envelope visible to the sync provider.

`BootstrapPayload` has `format_revision = 1`, `object_bytes`, `sync_epoch`, `channel_root_secret`, `epoch_key`, `recovery_seed`, 96-byte `hybrid_identity_seed`, `channel_created_at_unix`, and `capsule_updated_at_unix`. Its bounded serialization exists only inside authenticated plaintext.

`ConnectVaultDataFolder` / `coyote connect` validates the kit, resolves the current channel, selects the highest-sequence capsule, runs Argon2id once, verifies payload/seed identity, creates a fresh local cache/DEK and fresh device-key slot, then merges checkpoints/deltas and fetches CAS slices. It never adds a local recovery slot. Biometric enrollment cancellation does not invalidate a successfully connected vault.

Password rotation preserves `recovery_seed`, rewraps human/YubiKey slots under the new password, and rebuilds the inner box under the new password while retaining biometric slots. A new outer filename is written before the old is removed, so the old password stops working with the unchanged kit. Compaction only rewraps the cached inner box. `RotateRecoveryKit` requires human verification, mints a new seed/channel, publishes the new pool, updates the profile/session channel, and purges the old channel only after successful cutover.

## 7. Emergency Distress PIN

Enrollment requires human verification, rejects a PIN equal to the Master Password, and rejects password rotation/add-slot collisions with the enrolled PIN. `identity_commitment` is computed read-only from the authenticated identity envelope shape before slot unlock. The enrollment filename is a 16-byte truncated HMAC-SHA384 locator under `coyote:v1:cnsa2:distress-locator`, stored as `state_dir/distress/<locator>.bin`.

The encrypted enrollment contains the identity commitment, validated KDF parameters with a freshly sampled Argon2id salt per enrollment, a 48-byte verifier, known slots, and known keyfile paths. Enrollment and replacement stage and `fsync` the encrypted temp file before updating the 256-bit `distress_pepper` (encoded as canonical 43-character unpadded Base64 `STANDARD_NO_PAD` in the OS keychain, or a private `0600` fallback only when no active keyring exists), rolling back to any prior pepper/enrollment if atomic replacement or read-back verification fails. `VerifyDistressPin` (`coyote distress verify`) requires an active unlocked session and performs a rate-limited (`5` checks per `60s`), single-input, non-destructive constant-time verifier check without taking a Master Password input or running `check_and_execute_distress`, making accidental duress wipes during verification impossible.

On a match, before normal slot authentication (including unlocked human Step-Up prompts and standalone CLI unlock):

1. Cold-lock and pause the watcher, collecting active device-key paths. When triggered from a standalone CLI process, send `Lock { hard: true }` to any live daemon on `runtime_dir` strictly after verifier match and retain retry artifacts if `ColdLocked` is not confirmed.
2. Delete and verify removal of keychain slot keys via `try_has_slot_key -> Result<bool>` and biometric split-secret files; zero-wipe/unlink known/default/request `.key` files outside every `data_dir` (resolving symlinked `.key` files strictly when their target is a regular `.key` outside `data_dir`). Clear local relay credentials.
3. Unconditionally shred local SQLite cache unlock headers (`vault_header` and `vault_key_slots.wrapped_dek` overwrite with `PRAGMA secure_delete = ON` and WAL truncation), defeating both surviving credentials and off-machine physical `.key` backups on the seized machine.
4. Preserve the pepper/verifier for retry unless both header shredding and external daemon cold-lock succeed; once proven, self-destruct them.
5. Return opaque `VaultError::AuthenticationFailed`. Desktop unlock failure scrubs active clipboard state and does not re-poll lock-screen Device Key/Biometric pills.

The blind pool in `data_dir` is never deleted by distress execution, preserving clean-device recovery with folder + kit + current password.

## 8. Daemon IPC and command surface

IPC uses Unix domain sockets or Windows loopback TCP with `TCP_NODELAY`. A private `0600` bootstrap authenticates the per-user endpoint and IPC key. Each connection has a fresh UUID and monotonic sequence; request/response envelopes use fresh HKDF-SHA384/AES-256-GCM subkeys bound to direction, connection, sequence, and format. Requests cap at 4 MiB, responses at 32 MiB (sizing `GetFileBytes` AEAD JSON responses for 12 MiB files), and concurrent clients at 16. The 4-byte little-endian frame length and JSON envelope share one zeroizing write buffer. Request protocol revision is `1`.

`DaemonRequest` is `#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]`. Current variant families are:

- Profiles/session: `Status`, `ListProfiles`, `InspectProfile`, `InspectRecoveryQr`, `GenerateRecoveryQr`, `CreateVault`, `ConnectVaultDataFolder`, `UnlockWithFactors`, `UnlockWithBiometric`, `Lock`, `SetSoftLockPolicy`, `SetSessionTimeouts`, `Shutdown`.
- Items/secrets/Trash: `ListItems`, `GetItem`, `AddItem`, `UpdateItem`, `DeleteItem`, `GenerateTotp`, `GetPasswordHistory`, `ClearPasswordHistory`, `CopyItemSecret`, `RevealItemSecret`, `TrashItem`, `RestoreItem`, `EmptyTrash`, `SetItemFavorite`.
- Files: `ListFiles`, `AddFileFromPath`, `SaveFileToPath`, `GetFileBytes`, `UpdateFileMetadata`, `ReplaceFileFromPath`, `DeleteFile`, `TrashFile`, `RestoreFile`.
- Slots/coercion: `ListSlots`, `AddUnlockSlot`, `RotateMasterPassword`, `RevokeSlot`, `EnrollBiometricSlot`, `RevokeBiometricSlot`, `SetDistressPin`, `VerifyDistressPin`, `ClearDistressPin`, `ExportDeviceKeyBackup`.
- Sharing/folders: `ExportPubkey`, `ListSharedFolders`, `CreateSharedFolder`, `InviteFolderMemberToPath`, `AcceptFolderInviteFromPath`, `RevokeFolderMemberToPath`, `ListPersonalFolders`, `CreatePersonalFolder`, `RenamePersonalFolder`, `DeletePersonalFolder`.
- Sync/security/migration/integrations: `SyncDataDirectory`, `SetRelayToken`, `ClearRelayToken`, `CompactDataDirectory`, `CompactTombstones`, `GenerateSshKey`, `InspectSshKey`, `AuditLookout`, `SnoozeLookoutNudge`, `AcknowledgeHarvestIncident`, `ExportVaultToPath`, `Import1PuxFromPath`, `RotateRecoveryKit`, `WatchVaultActivity`, `GetIntegrationCapabilities`, `UpdateIntegrationSettings`, `FetchAliasOptions`, `CreateRandomAlias`, `CreateCustomAlias`, `StartBreachAudit`, `GetBreachAuditStatus`, `CancelBreachAudit`.

Responses are tagged `result` and likewise reject unknown fields. They include `Status`, profile/inspection/recovery views, created/connected/unlocked/locked state, item/file/slot/folder views and mutations, TOTP/history/secret values, Lookout/import/export reports, `VaultActivity`, declarative `IntegrationCapabilities` (projecting booleans without raw API keys or relay tokens), `AliasOptions`, `AliasCreated`, `BreachAuditStatus`, sync/compaction reports, public keys, `Ack`, `Shutdown`, and structured `Error`. `DaemonErrorKind` is `Authentication`, `InvalidInput`, `Unavailable`, `Internal`, `UpdateRequired`, `HarvestLocked`, or `StepUpRequired`. Secret-bearing request/response fields are zeroized on drop; redacted views (including unrevealed `SecureNote` bodies, preserved across metadata edits via `keep_existing_notes`) expose presence rather than secrets until explicitly requested, and `SecureNote` reveal/copy accesses count as `SecretReveal` in `HarvestMonitor`.

The CLI's default feature is `kdbx-import`; `fido2-hid` is opt-in on daemon and CLI. The package name for feature-boundary checks is `coyote-vault-cli`. Global non-secret options are `--profile`/`-p`, `--key-file`/`-k`, `--yubikey`, `--yubikey-serial`, `--fido2-pin-stdin`, `--target-slot-id`, `--runtime-dir`, `--state-dir`, plus a hidden cache override for integration testing. Top-level commands are `notice`, `profiles`, `init`, `connect`, `keyfile`, `import-kdbx`, `import-1pux`, `slot`, `sync`, `folder`, `personal-folder`, `file`, `biometric`, `distress`, `daemon`, `add`, `update`, `list`, `get`, `totp`, `history`, `delete`, `trash`, `rotate-password`, `recovery-kit`, `rotate-recovery-kit`, `lookout`, `export`, and `export-pubkey`. Standalone CLI mutations coordinate with a live `coyoted` on `runtime_dir`, routing over IPC when that profile is unlocked and hard-locking stale soft-locked capsules on credential/slot/distress mutations.

Secrets are read via `rpassword` or an explicitly selected zeroizing `--stdin` flow, never flags/environment variables. `coyote get` redacts by default. `SaveFileToPath` and CLI file/JSON outputs propagate profile-registry errors and reject `state_dir`, `runtime_dir`, and active or registered `data_dir` roots. Import KDBX is feature-gated; 1PUX import pre-validates items and attachment paths before committing personal folders, and KDBX/1PUX/CSV export retain their documented format boundaries.

Before any password prompt, CLI export validates format, parent/no-overwrite rules, cache sidecars, keyfiles, state/runtime/data-folder containment, and target-profile readiness; biometric availability/enrollment is checked before a biometric flow. An explicit `--profile` that differs from the daemon's active profile is unlocked/switched before Step-Up, export, Lookout, or import. `.key` backup and 1PUX input validation likewise run before unlock prompts, and KDBX archive-password policy is checked before vault KDF.

## 9. Desktop UX and zero-knowledge WebView

The desktop maintains a collapsible navigation sidebar, deterministic middle-pane item list (sortable by title, modified time, category, or exact byte size `size_desc`/`size_asc`), and read-only right-hand Inspector with elevated grouped field cards; edit mode is a deliberate transition (including when restoring an entry from Password History). Dark, Light, and System (`Auto`) appearance modes (`theme_mode` in `desktop-prefs.json`) switch live from a header segmented control or Desktop Preferences and track OS color-scheme changes. Trash, folders/tags, linked items, pre-indexed conjunctive Vault & Quick Access (`⌘K`) search (indexing titles, URL hosts/full URLs, usernames, tags, folders, types, and custom-field labels while badging expired cards/API credentials live and excluding expired credentials from Quick Access by default unless `is:expired` is queried), visual item creation, generators, explicit Large Type, and inline encrypted attachments up to 12 MB share this layout rather than exposing raw database forms.

`ui/app.js` builds dynamic DOM with `createElement`/`textContent` (using standard `system-ui` 100-step CSS font weights so macOS `WKWebView` CoreText never queries private `.SFNS` variation names), has single top-level function declarations, literal form bindings, and no duplicate HTML IDs. UI assets reject HTML-string parsing/evaluation APIs, remote URL literals including SVG namespaces, native browser prompts, and the former audit-product name. Unrevealed stored secrets (including redacted `SecureNote` bodies, Large Type secret views, and `CYQ1` recovery backup codes) copy through concealed native pasteboard writes (`copy_item_secret` / `copy_secret`, failing closed rather than degrading to unconcealed `pbcopy` or cloud-roamed clipboard history) guarded by `clipboard_lock_epoch` and retry-preserving `clear_active_clipboard_with` so failed clears never disarm active scrub timers; public copies disarm active secret timers only after a successful write, and Linux clipboard, file-dialog, and folder-reveal helpers (`wl-copy`, `xclip`, `xsel`, `zenity`, `kdialog`, `xdg-open`, including `/run/current-system/sw/bin` NixOS store targets) resolve strictly from trusted system directories. Explicitly generated/revealed values are scrubbed from DOM on hide, lock, close, and relevant navigation. Onboarding copy uses OS-neutral system credential-store wording while post-creation recovery callouts adapt dynamically to macOS Keychain, Windows Credential Store (DPAPI), Linux Secret Service, or disk `.key` mode. Vault creation onboarding prompts users to optionally set an Emergency Distress PIN (`Skip for now` supported), and `Preferences` (`⌘,` / `Ctrl+,`) provides a single-input non-destructive `Verify Remembered PIN…` check while hiding all `[data-vault-only]` sections whenever the vault is locked.

The Tauri runtime embeds `ui/` assets via `custom-protocol`, sets `contentProtected: true` on main and auxiliary windows, and registers a native Menu Bar / System Tray icon (`tray-icon` feature, static tooltip `"Coyote"`, private `0700` `$XDG_RUNTIME_DIR/coyote-tray` staging directory on Linux: `Quick Access`, `Open Coyote`, `Preferences…`, `Lock Vault`, `Quit Coyote Completely`). Startup pre-renders procedural `64x64` RGBA Coyote emblem frames and parks a background thread on `WatchVaultActivity`, driving a `0%`-idle-CPU `2s` `#F59E0B` outer `3 px` amber ring cue via `run_on_main_thread` whenever a secret is read (`12` frames @ `83 ms` / `2000 ms` hold with `icon_templated` idle restoration on macOS; `8` frames @ `125 ms` / `2000 ms` hold over `#1E293B` on Windows; `3` frames @ `300 ms` / `2100 ms` hold pulsing `255 -> 150 -> 75` over `#1E293B` on Linux) and snapping back to idle immediately on expiry or lock. Triggering `Quick Access` from the menu bar/tray opens a dedicated floating `quick-access` `WebviewWindow` (`?window=quick-access`)—keeping the 3-pane `main` window hidden—where selecting an item opens a focused single-item card with concealed secret copy, `Open in Browser` (`open_item_url`, validated through `normalize_browser_url` in Rust without `http://`/`https://` literals in `ui/`), `Mini Window` (`open_mini_item_window`, spawning a compact floating `mini-item` card window), and `Open in App` (`open_item_in_main_window`). Single-file desktop installers are produced across all three desktop platforms: signed/notarized/stapled macOS `.dmg` bundles (`scripts/package-macos-dmg.sh`), per-user Windows NSIS `-setup.exe` installers (`scripts/package-windows-installer.ps1`), and Linux Debian `.deb` packages (`scripts/package-linux-deb.sh`), each bundling `coyote-desktop`, `coyoted`, and `coyote` side-by-side. When `keep_in_background` is enabled (default `true`), closing the window or pressing `Cmd+Q` / `Ctrl+Q` uniformly hides Coyote into the background across macOS (`ActivationPolicy::Accessory`, restored to `Regular` on reopen/tray open), Windows, and Linux without D-Bus AppIndicator gating: by default (`lock_on_window_close = false`), Coyote scrubs transient revealed DOM secrets while keeping the daemon session unlocked until OS-wide system inactivity reaches `auto_lock_seconds` (default 20 minutes, with optional `fixed_lock_seconds` off by default); opting into `lock_on_window_close = true` or clicking `Lock Vault` locks `coyoted` and scrubs active clipboards, while explicit full-quit actions (`Quit Coyote Completely`, `⌥⌘Q`, window close when `keep_in_background = false`, or process exit) execute `shutdown_daemon_and_scrub_on_exit`—scrubbing concealed clipboards (backed on macOS by a startup-prewarmed JXA pasteboard worker with `35 ms` tray-animation initial yield and on Windows by `ExcludeClipboardContentFromMonitorProcessing` + `Clipboard Viewer Ignore` + `DWORD(0)` history/cloud flags), sending `DaemonRequest::Shutdown`, reaping the spawned `coyoted` child, and blocking respawn during teardown. `coyoted` parks its main, auto-lock, and auto-sync loops on `Condvar` (`0%` idle CPU, 60s cached OS provider probes, single-pass status posture, and automatic self-termination if unseated by a newer `coyoted.auth`). `Preferences -> Integrations` renders SimpleLogin BYOK alias settings (`RootCerts::PlatformVerifier` TLS verification, auto-saving newly typed SimpleLogin keys on `Load Mailboxes`, default hostname redaction, scheme-free custom host input normalized to `https://` in Rust) and HIBP online `k`-anonymity / local raw-dump / paced BYOK email breach settings strictly from `IntegrationCapabilities`; Login Composer provides a keyboard-trapped `Alias` popover (`Escape` closes popover before `#item-form`, redirecting to Integrations without losing unsaved drafts when unconfigured), and `Lookout` provides an opt-in `Check Data Breaches` button with a cancellable progress pill excluding trashed items. CSP defaults to none and separately constrains scripts, styles, forms, frames, objects, media, and connections to required local resources. Blocking work uses `spawn_blocking`. The bridge owns path validation and native dialogs but not vault keys/database state, and runs `scrub_if_session_ended` across human-authenticated security and shared-boundary commands.

`#vault-switcher` is hidden/inert while locked. Async workspace refreshes (`list_items`, `list_files`, `list_folders`, `list_personal_folders`, `list_slots`) are guarded by `workspaceEpoch` and monotonic per-resource sequence counters so delayed responses never repopulate locked or switched profiles. Arrow navigation cannot replace an open editor. Shared-vault member invites, revocations, and personal-to-shared promotions reuse `#current-auth-fields` inside `#shared-step-up-modal` and `#revoke-member-form`. Background `vault_generation` refreshes preserve an open form, scrub the Inspector if the viewed item was deleted or crossed the Trash boundary, use generation/session checks for Inspector updates, and re-render Lookout without auto-running its Step-Up scan. Lock/harvest transitions (including Distress entry inside an unlocked security modal) return `#current-auth-fields` to `#auth-fields-parking`, scrub secrets, modals, Large Type, recovery material, and clipboard state, and transition immediately to the Lock view. Biometric unlock UI appears only when available and enrolled under policy, and harvest lock requires human credentials. `apps/coyote-desktop/tests/ui_smoke.test.mjs` supplies structural and workflow coverage in addition to Tauri's native tests.

## 10. Verification source of truth

Run @.agents/skills/verify-and-commit/scripts/full-check.sh before implementation commits. It covers root and isolated-desktop formatting, Clippy default/all-feature/minimal-CLI matrices, release tests, rustdoc warnings, packaging, both deny/audit scopes, frontend syntax/wordlist validation, and UI smoke tests. Follow @.agents/skills/update-architecture-state/SKILL.md for any behavior change described here and @.agents/skills/security-audit/SKILL.md for security reviews.
