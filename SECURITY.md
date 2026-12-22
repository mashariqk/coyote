# Security Policy

## Supported Versions

Coyote is pre-1.0 software. Security fixes are provided for the `0.2.x` series and the current `main` branch.

## Private Vulnerability Disclosure

Use [GitHub Private Vulnerability Reporting](https://github.com/mashariqk/coyote/security/advisories/new) for all suspected vulnerabilities. Do not open public GitHub issues for suspected cryptographic flaws, memory-safety defects, keyfile or YubiKey bypasses, authentication failures, or parser vulnerabilities.

Include reproduction steps, affected version and build edition, operating system, and whether hardware authentication is involved. Do not include real vaults, passwords, keyfiles, PINs, or other secrets in a report.

## Scope and Build-Edition Security Boundaries

`vault-core` forbids unsafe Rust and uses 64 KiB page-isolated RAM pinning, deterministic zeroization, single-use HKDF-SHA384 + AES-256-GCM subkeys, hybrid X25519 + ML-KEM-1024 identities, and 64-row quantized encrypted chaff. SQLite stores no public keys, slot labels, JSON KDF/hardware configuration, or plaintext item revisions: public keys are derived after authentication, slot metadata uses an encrypted 512-byte-padded manifest, and revisions are encrypted with their records. One-, two-, and six-block chaff covers shared-folder traffic.

Phase 2 personal sync uses field-level Hybrid Logical Clocks and CRDT tombstones without changing unlock slots. Shared folders use anonymous hybrid-PQC grants, page-locked folder encryption keys, an owner-only SHA-384 epoch hash chain, static-static X25519 + HKDF-SHA384 owner grant authenticators, grant-hash-bound encryption, explicit invite acceptance, and folder-scope isolation. Blind `SyncChannelId` values use HKDF-SHA384 over vault or folder secrets; shared-folder IDs bind the folder UUID and secret epoch-1 anchor, remaining stable across epoch rotation while hiding folder names and member fingerprints. The daemon's zero-trust `SyncTransport` isolates malformed, stale, and unauthenticated peer bundles, skips each device's own outbox, and orders grant-carrying shared-folder bundles by epoch before member-only updates.

Rich item types, TOTP seeds, and custom fields remain inside the same authenticated, padded `VaultRecord` encryption; default logins omit every new field to preserve their existing minimal ciphertext. Redacted daemon views expose only presence booleans and safe previews, while non-destructive updates preserve clean stored secrets inside `coyoted`. TOTP uses bounded otpauth/Base32 parsing and RFC 6238 HMAC-SHA1/SHA256/SHA512 with 6–8 digits and 15–300-second periods. KDBX `otp`, KeePassXC legacy TOTP, and KeePass TimeOtp fields migrate only after successful validation; malformed fields remain in notes to prevent data loss.

Password history is encrypted and CRDT-convergent, capped at 20 deterministic newest-first entries. Concurrent password rotations preserve the losing password, and `history_cleared_hlc` establishes a tombstone-like floor that prevents peers from resurrecting cleared history. Clearing uses the normal covered-write chaff churn and `PRAGMA wal_checkpoint(TRUNCATE)` so superseded historical ciphertexts do not linger in the database WAL. Remote HLC validation and all sync mutations use a candidate clock committed only after complete wire validation and SQLite commit.

Phase 2.5 adds encrypted standalone files and login attachments. `vault_blocks` stores fixed 64 KiB encrypted chunks in 16-block buckets, guarded by an identity-bound encrypted `BlocksManifest`; every vault starts with 16 chaff blocks. File keys remain page-locked, whole-file SHA-384 is verified after all block tags, deleted blocks are replaced with fresh chaff, and sync never exports local keys or block IDs. KDBX attachments up to 4 MiB are imported automatically, with larger attachments reported and skipped. Its schema and adversarial tests enforce these boundaries.

Phase 3 leaves `FORMAT_VERSION = 1` and all four SQLite tables unchanged. `vault-daemon` is the only component that performs OS keychain, biometric, IPC, or desktop-facing path operations; `vault-core` remains pure Rust, headless, and transport-agnostic. Local IPC requires a `0600` per-user capability, then authenticates every request and response with fresh single-use HKDF-SHA384 + AES-256-GCM subkeys, connection IDs, and monotonic sequence numbers. Frames are capped at 16 MiB, socket operations have bounded timeouts, and authentication failures remain opaque. The optional `coyote-sync-relay` boundary uses a permission-checked helper binary, bounded length-prefixed stdio frames, timeouts, and closed error codes; tokens require a fully unlocked session and use the separate `coyote.vault.relay-token.v1` OS-keychain service without slot-key newline canonicalization.

Soft-lock resume (Mode A) seals credentials in memory under a page-locked key and drops the open vault on idle. Biometric failure three times, hard lock, or maximum session lifetime destroys that capsule. Persistent biometric unlock (Mode B) enrolls an independent slot using a random OS-held secret plus a separate `0600` device keyfile; it never stores the human master password in the OS provider. Mode B OS-held random secrets reside in the logged-in user's OS credential store (`security` Keychain on macOS, `CurrentUser` DPAPI on Windows, and `secret-tool` Secret Service on Linux). `coyoted` separately enforces interactive presence verification in user space through `LocalAuthentication`, `KeyCredentialManager`, or `fprintd-verify`/`pkcheck` before reading or unsealing those secrets. A local attacker who obtains only one factor cannot unlock the vault, but an attacker controlling the entire logged-in OS session, biometric prompt path, and device-factor directory remains outside the platform's protection boundary.

Every human and YubiKey slot permanently requires both the Master Password and a nonzero 512-bit (`64-byte`) device key. YubiKey HMAC-SHA1/FIDO2 responses are additive hardware-presence factors, never substitutes for the key. Device keys use the per-slot OS keychain service (`coyote.vault.slot-key.v1`), or explicit `0600` `.key` files. Slot parsing rejects a missing device-key flag before any KDF, and there is no key-removal operation. Keychain deletion is limited to failed-bootstrap rollback, secondary-slot revocation, and irreversible distress execution. Password verification for security mutations always targets a non-biometric human slot, even after a biometric session.

A single immutable 37-byte `CYQ1` Recovery Kit covers both local `.vault` recovery and Cloud Sync bootstrap. It contains a version byte, a 256-bit recovery seed, and CRC-32 for scan/typing errors, encoded as 60 uppercase Base32 characters with grouped `CYQ1-...` text. The paper contains no password-derived bytes and never changes when the Master Password changes; it remains a sensitive recovery secret. Local and cloud recovery capsules separately combine the current password with domain-separated seed subkeys using Argon2id, HKDF-SHA384, and AES-256-GCM. Local recovery authenticates the DEK capsule against the identity commitment and mints a fresh device key only after authentication. Cloud bootstrap authenticates a root-key-wrapped outer object before opening its password-bound inner box. Password rotation atomically re-wraps every human/YubiKey slot plus both recovery capsules and rejects the old password without invalidating the printed kit. Compaction re-wraps only the cached sealed inner box, never storing the plaintext password or derived capsule key. Rotating the kit changes the seed, re-wraps local recovery, and cuts sync over to a new channel. ISO/IEC 18004 Version 6-M encoding is tested by an independent matrix reader across all eight masks.

Cloud sync stores flat `<blind_channel_id>/<object_id>.bin` pools. Every object is exactly 32 KiB, magic-free, and encrypted under fresh salt/nonce material. Capsules, personal/shared shards, CAS chunks, and pure random chaff are indistinguishable by size; pools quantize to multiples of 16 with at least four chaff objects. Shards reassemble only after complete arrival and constant-time whole-payload SHA-384 verification. Password rotation and compaction rotate capsule filenames, delete the old capsule, and churn chaff without exposing record counts or attachment presence.

The optional Emergency Distress PIN uses a keychain-peppered Argon2id verifier and an identity-derived locator that survives vault moves. A match cold-locks the session, deletes local slot keys, biometric secrets/files, and known `.key` files, clears local relay/auto-sync state, and self-destructs its enrollment. Remote sync objects are never modified. Optional header shredding randomizes all wrapped header and slot DEKs, making local recovery impossible even with a valid password, YubiKey, or `CYQ1`; restoration then requires an off-device vault backup or Cloud Sync plus the Recovery Kit on a safe device. Distress status is exposed only while unlocked.

The Tauri desktop process never holds `Vault`, DEKs, or a direct SQLite handle. It communicates only through `DaemonClient`, uses path-based file/sync requests, enforces a restrictive CSP, and avoids HTML-string injection APIs. Its Cargo workspace and lockfile are isolated from the root CLI/daemon supply chain. macOS Touch ID uses Keychain and LocalAuthentication through system tools; Windows Hello uses KeyCredentialManager challenge-response and CurrentUser DPAPI; Linux uses Secret Service with fingerprint or Polkit presence where available. These integrations rely on the security of the respective OS account, secure prompt path, and system keychain.

Optional `vault-cli` build tiers have different parser and hardware dependencies:

- **Standard (`default = ["kdbx-import"]`):** Includes the pure-Rust KDBX migration parser stack and does not require C USB HID libraries.
- **Full Hardware (`--all-features` / `-fido2`):** Adds direct CTAP2 USB HID `hmac-secret` support through `hidapi` and `ring` in `vault-cli`.
- **Minimal Pure-Core (`--no-default-features`):** Removes both the `keepass` migration parser stack and `ctap-hid-fido2` (`hidapi` and `ring`).

A vulnerability in an optional parser or hardware dependency should identify the affected build edition. Disabling that feature removes the associated code path from the binary.

## Verification Before Execution

Download `SHA256SUMS.txt` and the selected archive from the same GitHub Release, then verify the checksum and build provenance:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify coyote-v0.2.2-x86_64-unknown-linux-musl.tar.gz -R mashariqk/coyote
```

On macOS, also verify the archive before clearing any Gatekeeper quarantine attribute. Never run a binary whose checksum or provenance verification fails.
