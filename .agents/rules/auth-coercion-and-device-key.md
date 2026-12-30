---
trigger: model_decision
description: "Use for unlock slots, Device Keys, keychains, biometrics, YubiKeys, rotation, Velocity Guard, Step-Up, or Distress PIN."
---

# Authentication, Device Key, Velocity Guard & Distress PIN

Read @docs/architecture/CURRENT_ARCHITECTURE.md and @docs/architecture/DECISIONS.md before changing slot composition or coercion workflows.

- **Universal 512-bit `.key`:** Every human and YubiKey slot cryptographically binds a nonzero 64-byte Device Key with its Master Password, plus YubiKey OTP HMAC-SHA1 or FIDO2 hmac-secret where enrolled. Never make `.key` optional, removable after hardware enrollment, or exportable into `data_dir`.
- **Slot separation:** Biometric slots use an independent random OS-held secret plus a separate private device-file half; they never store the human Master Password in the OS provider. Revoke only the selected secondary slot and never remove the last human slot.
- **Distress execution (`check_and_execute_distress`):**
  - Run before ordinary slot authentication on each password submission and before human Step-Up verification.
  - Locate enrollment through an HMAC-SHA384-derived `identity_commitment` locator. Verify using a 256-bit OS-keychain `distress_pepper` and validated production Argon2id costs; a private `0600` fallback exists only when no active keyring is available.
  - Cold-lock, pause watching, destroy and verify removal of keychain/device/biometric credentials, wipe `<state_dir>/emergency-recovery/active.bin` + `coyote-emergency-ceremony` keychain keys + `guardian_claim_timers`, clear local relay credentials, never touch `data_dir`, and execute two-stage SQLite cache shredding: Stage 1 (`shred_slot_keys_and_manifests_at_path`) unconditionally destroys all `vault_key_slots` wrapped DEKs and header manifests immediately while preserving `identity_commitment` for retry locator lookup; Stage 2 (`shred_unlock_headers_at_path`) randomizes remaining header commitments and self-destructs pepper/verifier artifacts strictly once `stage1_shredded` and external daemon cold-lock are proven. Always return opaque `VaultError::AuthenticationFailed`.
  - `VerifyDistressPin` runs only on an active unlocked session as a rate-limited (`5` per `60s`), single-input check without Master Password confirmation or `check_and_execute_distress` screening so verifying a remembered PIN can never lock or wipe a vault.
  - Failed unlock UI must not refresh Device Key/Biometric status pills or otherwise visually distinguish distress execution.
- **Velocity Guard:** Enforce the `10` distinct secret-bearing targets (`Item` or standalone `File`; attached files grouped under parent item) within `10s` monotonic sliding window on secret reads only. Block target #10 before decrypting/returning its secret, record bounded encrypted forensics for the 9 prior targets, notify `WatchVaultActivity` listeners, scrub clipboard/DOM state, and require a fresh cold unlock. TOTP display/copy must be explicit, not automatic on selection.
- **Step-Up gates:** Lookout and all export formats require explicit user initiation and either non-biometric human credential verification or cryptographic biometric split-secret slot verification. Credential rotation, recovery operations, Distress configuration, and slot enrollment/revocation use the human path. Soft-lock possession or a presence-only biometric prompt is never enough.
