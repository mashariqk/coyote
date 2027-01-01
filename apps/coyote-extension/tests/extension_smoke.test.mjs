// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import {
  bytesToBase64NoPad,
  encodeLengthPrefixedHmacFields,
  handleExtensionMessage,
  normalizeAndFormatGeneratorSpec,
  resolveCanonicalExtensionOrigin,
  signBrowserRequest,
  verifySenderTabOrigin,
} from "../background.js";
import { classifyPageFieldsWithWasm, loadClassifierWasm } from "../wasm_loader.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "..");

/**
 * Computes the reference Node.js HMAC-SHA256 unpadded Base64 signature over 16 length-prefixed fields.
 * @param {Uint8Array} secretBytes - 32-byte raw pairing secret.
 * @param {Array<string>} fields16 - Exact 16 canonical HMAC string fields.
 * @returns {string} Unpadded Base64 HMAC-SHA256 tag.
 */
function computeReferenceHmacBase64(secretBytes, fields16) {
  const frame = encodeLengthPrefixedHmacFields(fields16);
  return crypto
    .createHmac("sha256", Buffer.from(secretBytes))
    .update(Buffer.from(frame))
    .digest("base64")
    .replace(/=+$/g, "");
}

test("real compiled Rust WASM binary classifies login/2FA, 2-field signup, 3-field change-password, 6-box split OTP, label_text, token boundaries, and viewport coordinates", async () => {
  const wasmPath =
    process.env.COYOTE_TEST_WASM_PATH || path.join(EXT_DIR, "wasm/coyote_browser_wasm.wasm");
  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmExports = await loadClassifierWasm(wasmBytes);

  // 1. Login + honeypot filtering + scrolled viewport coordinates:
  const result = await classifyPageFieldsWithWasm(
    {
      tab_url: "https://accounts.example.com/signin",
      focused_index: 4,
      inputs: [
        {
          index: 0,
          form_key: "f1",
          input_type: "password",
          autocomplete: "",
          name: "honeypot_zero_opacity",
          id_attr: "",
          placeholder: "",
          aria_label: "",
          label_text: "",
          max_length: null,
          visible: true,
          opacity_milli: 0,
          width_px: 200,
          height_px: 32,
          left_px: 10,
          top_px: 10,
          readonly_or_disabled: false,
        },
        {
          index: 1,
          form_key: "f1",
          input_type: "password",
          autocomplete: "current-password",
          name: "honeypot_offscreen_negative_right",
          id_attr: "",
          placeholder: "",
          aria_label: "",
          label_text: "",
          max_length: null,
          visible: true,
          opacity_milli: 1000,
          width_px: 200,
          height_px: 36,
          left_px: -250,
          top_px: 80,
          readonly_or_disabled: false,
        },
        {
          index: 2,
          form_key: "f1",
          input_type: "text",
          autocomplete: "",
          name: "honeypot_extreme_negative_top",
          id_attr: "",
          placeholder: "",
          aria_label: "",
          label_text: "",
          max_length: null,
          visible: true,
          opacity_milli: 1000,
          width_px: 200,
          height_px: 36,
          left_px: 40,
          top_px: -5000,
          readonly_or_disabled: false,
        },
        {
          index: 3,
          form_key: "f1",
          input_type: "text",
          autocomplete: "",
          name: "research_contact",
          id_attr: "login-handle",
          placeholder: "",
          aria_label: "",
          label_text: "Research Account Email",
          max_length: null,
          visible: true,
          opacity_milli: 1000,
          width_px: 280,
          height_px: 38,
          left_px: 40,
          top_px: 24500,
          readonly_or_disabled: false,
        },
        {
          index: 4,
          form_key: "f1",
          input_type: "password",
          autocomplete: "current-password",
          name: "password",
          id_attr: "login-pw",
          placeholder: "",
          aria_label: "",
          label_text: "Password",
          max_length: null,
          visible: true,
          opacity_milli: 1000,
          width_px: 280,
          height_px: 38,
          left_px: 40,
          top_px: 24550,
          readonly_or_disabled: false,
        },
      ],
    },
    wasmExports
  );

  assert.equal(result.origin_eligible, true);
  assert.equal(result.canonical_origin, "https://accounts.example.com");
  assert.equal(result.fields[0].role, "blocked_honeypot");
  assert.equal(result.fields[1].role, "blocked_honeypot");
  assert.equal(result.fields[2].role, "blocked_honeypot");
  // "research" must NOT match "search", label_text "Email" classifies as email, and tall top_px=24500 passes!
  assert.equal(result.fields[3].role, "email");
  assert.equal(result.fields[3].supports_alias, true);
  assert.equal(result.fields[4].role, "current_password");
  assert.equal(result.active_plan.username_index, 3);
  assert.equal(result.active_plan.current_password_index, 4);

  // 2. Token-boundary non-false-positives ("research", "rootpath", "bank_account_number"):
  const tokenCheck = await classifyPageFieldsWithWasm(
    {
      tab_url: "https://portal.example.com/settings",
      focused_index: 0,
      inputs: [
        {
          index: 0,
          form_key: "settings",
          input_type: "text",
          name: "research_topic",
          label_text: "Research area",
          visible: true,
          opacity_milli: 1000,
          width_px: 260,
          height_px: 36,
          left_px: 30,
          top_px: 100,
        },
        {
          index: 1,
          form_key: "settings",
          input_type: "text",
          name: "rootpath",
          label_text: "Workspace rootpath",
          visible: true,
          opacity_milli: 1000,
          width_px: 260,
          height_px: 36,
          left_px: 30,
          top_px: 150,
        },
        {
          index: 2,
          form_key: "settings",
          input_type: "text",
          name: "bank_account_number",
          label_text: "Bank Account Number",
          visible: true,
          opacity_milli: 1000,
          width_px: 260,
          height_px: 36,
          left_px: 30,
          top_px: 200,
        },
      ],
    },
    wasmExports
  );
  assert.equal(tokenCheck.fields[0].role, "ignore");
  assert.equal(tokenCheck.fields[1].role, "ignore");
  assert.equal(tokenCheck.fields[2].role, "ignore");

  // 3. Two-password Signup form without `autocomplete="new-password"`:
  const signup = await classifyPageFieldsWithWasm(
    {
      tab_url: "https://accounts.example.com/register",
      focused_index: 1,
      inputs: [
        {
          index: 0,
          form_key: "signup",
          input_type: "email",
          name: "email",
          visible: true,
          opacity_milli: 1000,
          width_px: 260,
          height_px: 38,
          left_px: 40,
          top_px: 80,
        },
        {
          index: 1,
          form_key: "signup",
          input_type: "password",
          name: "password",
          label_text: "Password",
          visible: true,
          opacity_milli: 1000,
          width_px: 260,
          height_px: 38,
          left_px: 40,
          top_px: 130,
        },
        {
          index: 2,
          form_key: "signup",
          input_type: "password",
          name: "confirm_password",
          label_text: "Confirm Password",
          visible: true,
          opacity_milli: 1000,
          width_px: 260,
          height_px: 38,
          left_px: 40,
          top_px: 180,
        },
      ],
    },
    wasmExports
  );
  assert.equal(signup.fields[1].role, "new_password");
  assert.equal(signup.fields[2].role, "new_password");
  assert.equal(signup.active_plan.username_index, 0);
  assert.equal(signup.active_plan.current_password_index, null);
  assert.equal(signup.active_plan.new_password_index, 1);
  assert.equal(signup.active_plan.confirm_password_index, 2);

  // 4. Three-password Change-Password form:
  const changePw = await classifyPageFieldsWithWasm(
    {
      tab_url: "https://accounts.example.com/change-password",
      focused_index: 1,
      inputs: [
        {
          index: 0,
          form_key: "pwchange",
          input_type: "password",
          name: "current_password",
          visible: true,
          opacity_milli: 1000,
          width_px: 260,
          height_px: 38,
          left_px: 40,
          top_px: 80,
        },
        {
          index: 1,
          form_key: "pwchange",
          input_type: "password",
          name: "password",
          visible: true,
          opacity_milli: 1000,
          width_px: 260,
          height_px: 38,
          left_px: 40,
          top_px: 130,
        },
        {
          index: 2,
          form_key: "pwchange",
          input_type: "password",
          name: "repeat_password",
          visible: true,
          opacity_milli: 1000,
          width_px: 260,
          height_px: 38,
          left_px: 40,
          top_px: 180,
        },
      ],
    },
    wasmExports
  );
  assert.equal(changePw.active_plan.current_password_index, 0);
  assert.equal(changePw.active_plan.new_password_index, 1);
  assert.equal(changePw.active_plan.confirm_password_index, 2);

  // 5. Six-box split OTP inputs (`max_length: 1`):
  const splitOtp = await classifyPageFieldsWithWasm(
    {
      tab_url: "https://accounts.example.com/verify-2fa",
      focused_index: 0,
      inputs: Array.from({ length: 6 }, (_, i) => ({
        index: i,
        form_key: "otp-6",
        input_type: "tel",
        autocomplete: i === 0 ? "one-time-code" : "",
        name: "",
        aria_label: `Digit ${i + 1}`,
        max_length: 1,
        visible: true,
        opacity_milli: 1000,
        width_px: 42,
        height_px: 48,
        left_px: 30 + i * 48,
        top_px: 140,
      })),
    },
    wasmExports
  );
  assert.deepEqual(splitOtp.active_plan.totp_indices, [0, 1, 2, 3, 4, 5]);
  for (const f of splitOtp.fields) {
    assert.equal(f.role, "totp");
    assert.equal(f.show_badge, true);
  }

  // Cleartext non-loopback HTTP is rejected by the Rust WASM classifier while http://[::1] passes.
  const insecure = await classifyPageFieldsWithWasm(
    {
      tab_url: "http://accounts.example.com/signin",
      focused_index: 0,
      inputs: [],
    },
    wasmExports
  );
  assert.equal(insecure.origin_eligible, false);

  const ipv6Loopback = await classifyPageFieldsWithWasm(
    {
      tab_url: "http://[::1]:8080/login",
      focused_index: null,
      inputs: [],
    },
    wasmExports
  );
  assert.equal(ipv6Loopback.origin_eligible, true);
  assert.equal(ipv6Loopback.canonical_origin, "http://[::1]:8080");

  // Uncompressed IPv6 loopback canonicalizes to RFC 5952 `http://[::1]:8080`, and valid TLS IPv6 canonicalizes cleanly.
  const uncompressedLoopback = await classifyPageFieldsWithWasm(
    {
      tab_url: "http://[0:0:0:0:0:0:0:1]:8080/login",
      focused_index: null,
      inputs: [],
    },
    wasmExports
  );
  assert.equal(uncompressedLoopback.origin_eligible, true);
  assert.equal(uncompressedLoopback.canonical_origin, "http://[::1]:8080");
  assert.equal(uncompressedLoopback.display_host, "[::1]");

  const tlsIpv6 = await classifyPageFieldsWithWasm(
    {
      tab_url: "https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:8443/signin",
      focused_index: null,
      inputs: [],
    },
    wasmExports
  );
  assert.equal(tlsIpv6.origin_eligible, true);
  assert.equal(tlsIpv6.canonical_origin, "https://[2001:db8:0:0:0:0:0:1]:8443");

  // Malformed or IPv4-mapped IPv6 authorities are rejected (`origin_eligible: false`).
  for (const badIpv6Url of [
    "https://[deadbeef]/",
    "https://[:::1]/",
    "https://[::ffff:127.0.0.1]/",
    "https://[::ffff:7f00:1]/",
  ]) {
    const rejected = await classifyPageFieldsWithWasm(
      {
        tab_url: badIpv6Url,
        focused_index: null,
        inputs: [],
      },
      wasmExports
    );
    assert.equal(rejected.origin_eligible, false, `expected ${badIpv6Url} to be rejected`);
    assert.equal(rejected.canonical_origin, null);
  }
});

test("WebCrypto 16-field HMAC-SHA256 v2 signer frames save_login, copy_password, copy_totp, lock, and revoke_self identically to coyoted", async () => {
  const secret = new Uint8Array(32).fill(0x5a);
  const secretBase64 = bytesToBase64NoPad(secret);
  const pairingId = "12345678-1234-4234-8234-1234567890ab";
  const profileId = "87654321-4321-4321-8321-ba0987654321";
  const extensionOrigin = resolveCanonicalExtensionOrigin({
    runtime: { id: "Security@CoyoteVault.com" },
  });
  assert.equal(extensionOrigin, "moz-addon://security@coyotevault.com");

  const { generatorSpec: pwSpec } = normalizeAndFormatGeneratorSpec({
    mode: "password",
    length: 20,
    lowercase: false,
    uppercase: true,
    digits: true,
    symbols: false,
  });
  assert.equal(pwSpec, "pw:20:0:1:1:0");

  const nonceHex = "00112233445566778899aabbccddeeff";
  const timestampMs = 1798700000123;

  // 1. save_login:
  const saveHeader = await signBrowserRequest({
    pairingId,
    profileId,
    secretBase64,
    extensionOrigin,
    operation: "save_login",
    seq: 42,
    timestampMs,
    nonceHex,
    tabOrigin: "https://github.com",
    title: "GitHub\nSmuggleAttempt",
    username: "alice@example.com",
    password: "S3cret\nValue!",
  });
  assert.equal(
    saveHeader.signature_base64,
    computeReferenceHmacBase64(secret, [
      "coyote-browser-hmac-v2",
      pairingId,
      profileId,
      extensionOrigin,
      "42",
      String(timestampMs),
      nonceHex,
      "save_login",
      "https://github.com",
      "",
      "",
      "",
      "",
      "GitHub\nSmuggleAttempt",
      "alice@example.com",
      "S3cret\nValue!",
    ])
  );

  // 2. copy_password & copy_totp:
  const itemId = "99999999-9999-4999-8999-999999999999";
  for (const op of ["copy_password", "copy_totp"]) {
    const copyHeader = await signBrowserRequest({
      pairingId,
      profileId,
      secretBase64,
      extensionOrigin,
      operation: op,
      seq: 43,
      timestampMs,
      nonceHex,
      tabOrigin: "https://github.com",
      targetId: itemId,
    });
    assert.equal(
      copyHeader.signature_base64,
      computeReferenceHmacBase64(secret, [
        "coyote-browser-hmac-v2",
        pairingId,
        profileId,
        extensionOrigin,
        "43",
        String(timestampMs),
        nonceHex,
        op,
        "https://github.com",
        itemId,
        "",
        "",
        "",
        "",
        "",
        "",
      ])
    );
  }

  // 3. lock & revoke_self:
  for (const op of ["lock", "revoke_self"]) {
    const adminHeader = await signBrowserRequest({
      pairingId,
      profileId,
      secretBase64,
      extensionOrigin,
      operation: op,
      seq: 44,
      timestampMs,
      nonceHex,
    });
    assert.equal(
      adminHeader.signature_base64,
      computeReferenceHmacBase64(secret, [
        "coyote-browser-hmac-v2",
        pairingId,
        profileId,
        extensionOrigin,
        "44",
        String(timestampMs),
        nonceHex,
        op,
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
      ])
    );
  }

  // Any non-zero `frameId`, missing `sender.url`, or opaque `"null"` `sender.origin` is blocked!
  assert.equal(
    verifySenderTabOrigin({
      frameId: 1,
      url: "https://bank.example.com/frame",
      tab: { url: "https://bank.example.com/login" },
    }),
    null
  );
  assert.equal(
    verifySenderTabOrigin({
      frameId: 0,
      origin: "null",
      url: "https://bank.example.com/login",
      tab: { url: "https://bank.example.com/login" },
    }),
    null
  );
  assert.equal(
    verifySenderTabOrigin({
      frameId: 0,
      origin: "http://[::1]:3000",
      url: "http://[::1]:3000/auth",
      tab: { url: "http://[::1]:3000/auth" },
    }),
    "http://[::1]:3000"
  );
});

test("serialized storage.local nextSeq under concurrent Promise.all, anti-self-unpair pairing_revoked handling, copy_secret/lock/revoke_self, tab injection, and redirect save staging", async () => {
  const storageMap = new Map();
  const observedNativeCalls = [];
  const badgeUpdates = [];
  let injectedScripts = [];
  let tab77HasReceiver = false;
  let tab77FillCount = 2;
  let bridgePairingRevoked = false;
  let bridgePaired = true;
  let bridgeState = "unlocked";
  let savedCandidates = [];
  let failNextSaveLogin = false;
  let saveLoginDelayMs = 0;

  let tabStates = new Map([
    [77, { id: 77, url: "https://github.com/login", title: "Sign in to GitHub" }],
    [88, { id: 88, url: "https://gitlab.com/users/sign_in", title: "Sign in to GitLab" }],
  ]);

  const secret = new Uint8Array(32).fill(0x33);
  const pairingId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const profileId = "11111111-2222-4333-8444-555555555555";
  const extId = "abcdefghijklmnopabcdefghijklmnop";
  const extOrigin = `chrome-extension://${extId}`;

  const mockChrome = {
    runtime: {
      id: extId,
      getURL: (rel) => `${extOrigin}/${rel}`,
      sendNativeMessage: async (_host, payload) => {
        // Introduce jitter to prove enqueueAuthenticatedRpc serializes concurrent Promise.all calls!
        await new Promise((r) => setTimeout(r, payload.op === "list_candidates" ? 12 : 2));
        observedNativeCalls.push(structuredClone(payload));

        if (payload.op === "complete_pairing") {
          return {
            status: "pairing_completed",
            profile_id: profileId,
            pairing: {
              pairing_id: pairingId,
              profile_id: profileId,
              label: "Chrome MacBook",
            },
            pairing_secret_base64: bytesToBase64NoPad(secret),
          };
        }
        if (payload.op === "status") {
          return {
            status: "bridge_state",
            daemon_running: true,
            state: bridgeState,
            paired: bridgePaired,
            pairing_revoked: bridgePairingRevoked,
            pairing_label: "Chrome MacBook",
            biometric_unlock_available: true,
            active_profile_name: "Personal",
            simplelogin_configured: true,
          };
        }
        if (payload.op === "list_candidates") {
          return {
            status: "candidates",
            origin: payload.tab_origin,
            candidates: savedCandidates,
          };
        }
        if (payload.op === "copy_secret") {
          const expectedOp = payload.copy_field === "totp" ? "copy_totp" : "copy_password";
          const expectedSig = computeReferenceHmacBase64(secret, [
            "coyote-browser-hmac-v2",
            pairingId,
            profileId,
            extOrigin,
            String(payload.auth.seq),
            String(payload.auth.timestamp_ms),
            payload.auth.nonce_hex,
            expectedOp,
            payload.tab_origin,
            payload.item_id,
            "",
            "",
            "",
            "",
            "",
            "",
          ]);
          assert.equal(payload.auth.signature_base64, expectedSig);
          return { status: "secret_copied" };
        }
        if (payload.op === "fill_credential") {
          const t77 = tabStates.get(77);
          if (t77?.simulateMidFlightNavigation) {
            tabStates.set(77, {
              id: 77,
              url: "https://phish.evil.example/steal",
              title: "Evil",
            });
          }
          return {
            status: "credential",
            item_id: payload.item_id,
            title: "GitHub",
            username: "octocat",
            password: "SuperSecretLogin!2026",
            totp_code: "123456",
          };
        }
        if (payload.op === "save_login") {
          if (saveLoginDelayMs > 0) {
            await new Promise((r) => setTimeout(r, saveLoginDelayMs));
          }
          if (failNextSaveLogin) {
            failNextSaveLogin = false;
            return {
              status: "error",
              code: "daemon_busy",
              message: "Temporary vault write contention; please retry.",
            };
          }
          savedCandidates = [{ item_id: "c1", title: payload.title, username: payload.username }];
          return { status: "login_saved", item_id: "cccccccc-dddd-4eee-8fff-000000000001" };
        }
        if (payload.op === "lock") {
          bridgeState = "soft_locked";
          return { status: "locked" };
        }
        if (payload.op === "revoke_self") {
          return { status: "unpaired" };
        }
        return { status: "generated_secret", value: "GeneratedValue!2026" };
      },
    },
    action: {
      setBadgeText: async (details) => {
        badgeUpdates.push(details);
      },
      setBadgeBackgroundColor: async () => {},
    },
    scripting: {
      executeScript: async (injection) => {
        injectedScripts.push(injection);
        if (injection.target?.tabId === 77 && !tabStates.get(77)?.uninjectable) {
          tab77HasReceiver = true;
        }
      },
    },
    storage: {
      local: {
        get: async (key) => ({ [key]: storageMap.get(key) }),
        set: async (obj) => {
          for (const [k, v] of Object.entries(obj)) storageMap.set(k, structuredClone(v));
        },
        remove: async (key) => storageMap.delete(key),
      },
    },
    tabs: {
      query: async () => [tabStates.get(77)],
      get: async (id) => tabStates.get(id) || null,
      sendMessage: async (tabId, msg, opts) => {
        assert.deepEqual(opts, { frameId: 0 });
        if (tabId === 77 && !tab77HasReceiver) {
          throw new Error("Could not establish connection. Receiving end does not exist.");
        }
        if (msg.type === "coyote_ping") {
          return { ok: true, origin: new URL(tabStates.get(tabId).url).origin };
        }
        if (msg.type === "apply_credential_fill") {
          return { ok: true, filledCount: tab77FillCount };
        }
        return { ok: true };
      },
    },
  };

  const prevChrome = globalThis.chrome;
  globalThis.chrome = mockChrome;
  try {
    const popupSender = {
      id: extId,
      url: `${extOrigin}/popup.html`,
    };
    const tab77Sender = {
      id: extId,
      frameId: 0,
      origin: "https://github.com",
      url: "https://github.com/login",
      tab: { id: 77, url: "https://github.com/login", title: "GitHub" },
    };

    // 1. Complete pairing initializes `nextSeq: 1` in `storage.local` with ZERO `secretBase64`.
    const pairedResp = await handleExtensionMessage(
      { type: "complete_pairing", pairingCode: "acorn-brisk-cobalt-ember" },
      popupSender
    );
    assert.equal(pairedResp.status, "paired");
    assert.equal(storageMap.get("coyote_pairing_v2").nextSeq, 1);
    assert.equal(
      "secretBase64" in storageMap.get("coyote_pairing_v2"),
      false,
      "complete_pairing must never write secretBase64 to storage.local"
    );

    // 2. Fire 5 concurrent authenticated RPCs via Promise.all — seq must arrive strictly 1, 2, 3, 4, 5!
    observedNativeCalls.length = 0;
    const itemUuid = "99999999-9999-4999-8999-999999999999";
    const [r1, r2, r3, r4, r5] = await Promise.all([
      handleExtensionMessage({ type: "list_candidates", tabId: 88 }, popupSender),
      handleExtensionMessage({ type: "bridge_status", tabId: 88 }, popupSender),
      handleExtensionMessage(
        { type: "copy_secret", itemId: itemUuid, copyField: "password", tabId: 88 },
        popupSender
      ),
      handleExtensionMessage(
        { type: "copy_secret", itemId: itemUuid, copyField: "totp", tabId: 88 },
        popupSender
      ),
      handleExtensionMessage({ type: "generate_secret", kind: { mode: "password" } }, popupSender),
    ]);
    assert.equal(r1.origin, "https://gitlab.com");
    assert.equal(r2.active_tab_origin, "https://gitlab.com");
    assert.equal(r3.status, "secret_copied");
    assert.equal(r4.status, "secret_copied");
    assert.equal(r5.status, "generated_secret");
    assert.deepEqual(
      observedNativeCalls.map((c) => c.auth.seq),
      [1, 2, 3, 4, 5]
    );
    assert.equal(storageMap.get("coyote_pairing_v2").nextSeq, 6);

    // 3. Transient `paired: false, pairing_revoked: false` MUST NOT delete `storage.local` pairing!
    bridgePaired = false;
    bridgePairingRevoked = false;
    await handleExtensionMessage({ type: "bridge_status" }, popupSender);
    assert.ok(storageMap.get("coyote_pairing_v2"), "pairing preserved when pairing_revoked is false");
    bridgePaired = true;

    // 4. Unreachable tab fails BEFORE calling coyoted `fill_credential` (saving Velocity Guard budget),
    //    whereas injectable tab auto-injects `content.js` via `scripting.executeScript` and fills!
    observedNativeCalls.length = 0;
    tab77HasReceiver = false;
    tabStates.set(77, {
      id: 77,
      url: "https://github.com/login",
      title: "GitHub",
      uninjectable: true,
    });
    const unreachableFill = await handleExtensionMessage(
      { type: "fill_credential", itemId: itemUuid, tabId: 77 },
      popupSender
    );
    assert.equal(unreachableFill.code, "tab_unreachable");
    assert.equal(
      observedNativeCalls.filter((c) => c.op === "fill_credential").length,
      0,
      "coyoted fill_credential must never be called when tab content script cannot attach"
    );

    // Now allow `scripting.executeScript` to attach `content.js` on tab 77:
    injectedScripts = [];
    tabStates.set(77, { id: 77, url: "https://github.com/login", title: "GitHub" });
    tab77FillCount = 0;
    const zeroFilled = await handleExtensionMessage(
      { type: "fill_credential", itemId: itemUuid, tabId: 77 },
      popupSender
    );
    assert.equal(injectedScripts.length, 1);
    assert.equal(zeroFilled.status, "no_fields");
    assert.equal(zeroFilled.filledCount, 0);

    tab77FillCount = 2;
    const okFilled = await handleExtensionMessage(
      { type: "fill_credential", itemId: itemUuid, tabId: 77 },
      popupSender
    );
    assert.equal(okFilled.status, "filled");
    assert.equal(okFilled.filledCount, 2);

    // 5. Submitting the EXACT credential just autofilled on tab 77 is suppressed (`skipped_autofilled`),
    //    while a 2-step login (Step 1 username -> Step 2 new password) stages across HTTP POST redirect!
    const skippedSame = await handleExtensionMessage(
      {
        type: "stage_submitted_login",
        title: "GitHub",
        username: "octocat",
        password: "SuperSecretLogin!2026",
      },
      tab77Sender
    );
    assert.equal(skippedSame.status, "skipped_autofilled");

    const step1 = await handleExtensionMessage(
      { type: "stage_submitted_login", title: "GitHub", username: "octocat", password: "" },
      tab77Sender
    );
    assert.equal(step1.status, "staged_step1");

    const step2 = await handleExtensionMessage(
      {
        type: "stage_submitted_login",
        title: "GitHub",
        username: "",
        password: "RotatedPassword!2027",
      },
      tab77Sender
    );
    assert.equal(step2.status, "staged");

    // Simulate post-submit HTTP 302 landing page on `https://github.com/dashboard`:
    const postRedirectSender = {
      id: extId,
      frameId: 0,
      origin: "https://github.com",
      url: "https://github.com/dashboard",
      tab: { id: 77, url: "https://github.com/dashboard", title: "Dashboard" },
    };
    const pendingView = await handleExtensionMessage(
      { type: "pending_save_login" },
      postRedirectSender
    );
    assert.equal(pendingView.hasPending, true);
    assert.equal(pendingView.username, "octocat");
    assert.equal(pendingView.isUpdate, false);
    assert.equal("password" in pendingView, false, "password never sent back to page renderer");

    // Non-top-level iframe (`frameId: 1`) cannot dismiss top-level staged login:
    await handleExtensionMessage(
      { type: "dismiss_pending_save_login" },
      { ...postRedirectSender, frameId: 1 }
    );
    const stillPendingAfterSubframeDismiss = await handleExtensionMessage(
      { type: "pending_save_login" },
      postRedirectSender
    );
    assert.equal(stillPendingAfterSubframeDismiss.hasPending, true);

    // Transient error on `confirm_pending_save_login` keeps staged login retryable, and double-click while in flight returns `busy`:
    failNextSaveLogin = true;
    saveLoginDelayMs = 20;
    const [transientFail, doubleClickBusy] = await Promise.all([
      handleExtensionMessage({ type: "confirm_pending_save_login" }, postRedirectSender),
      new Promise((r) => setTimeout(r, 4)).then(() =>
        handleExtensionMessage({ type: "confirm_pending_save_login" }, postRedirectSender)
      ),
    ]);
    saveLoginDelayMs = 0;
    assert.equal(transientFail.status, "error");
    assert.equal(transientFail.code, "daemon_busy");
    assert.equal(doubleClickBusy.status, "error");
    assert.equal(doubleClickBusy.code, "busy");

    // Retry succeeds and purges staged login strictly after `login_saved`:
    const stillPendingBeforeRetry = await handleExtensionMessage(
      { type: "pending_save_login" },
      postRedirectSender
    );
    assert.equal(stillPendingBeforeRetry.hasPending, true);

    const confirmedSave = await handleExtensionMessage(
      { type: "confirm_pending_save_login" },
      postRedirectSender
    );
    assert.equal(confirmedSave.status, "login_saved");
    const afterSuccessPending = await handleExtensionMessage(
      { type: "pending_save_login" },
      postRedirectSender
    );
    assert.equal(afterSuccessPending.hasPending, false);

    // Submitting another rotation for `octocat` now detects `isUpdate: true`!
    await handleExtensionMessage(
      {
        type: "stage_submitted_login",
        title: "GitHub",
        username: "octocat",
        password: "ThirdRotation!2028",
      },
      tab77Sender
    );
    const updateView = await handleExtensionMessage(
      { type: "pending_save_login" },
      postRedirectSender
    );
    assert.equal(updateView.hasPending, true);
    assert.equal(updateView.isUpdate, true);

    // 6. Populate per-tab count badges on BOTH tab 77 and tab 88, lock (`"LOCK"` per tab), then unlock and verify ALL per-tab `"LOCK"` overrides clear!
    await handleExtensionMessage({ type: "list_candidates", tabId: 77 }, popupSender);
    await handleExtensionMessage({ type: "list_candidates", tabId: 88 }, popupSender);
    badgeUpdates.length = 0;
    const lockedResp = await handleExtensionMessage({ type: "lock_vault" }, popupSender);
    assert.equal(lockedResp.status, "locked");
    assert.ok(badgeUpdates.some((b) => b.text === "LOCK" && b.tabId === 77));
    assert.ok(badgeUpdates.some((b) => b.text === "LOCK" && b.tabId === 88));
    const afterLockPending = await handleExtensionMessage(
      { type: "pending_save_login" },
      postRedirectSender
    );
    assert.equal(afterLockPending.hasPending, false);

    // Unlocking clears per-tab `"LOCK"` overrides on BOTH tab 77 and background tab 88!
    bridgeState = "unlocked";
    badgeUpdates.length = 0;
    await handleExtensionMessage({ type: "bridge_status", tabId: 77 }, popupSender);
    assert.ok(
      badgeUpdates.some((b) => b.text === "" && b.tabId === 77),
      "tab 77 LOCK override cleared upon unlock"
    );
    assert.ok(
      badgeUpdates.some((b) => b.text === "" && b.tabId === 88),
      "background tab 88 LOCK override cleared upon unlock"
    );

    // Dead greenfield `copy_credential` action is rejected as `unknown_type`:
    const deadAction = await handleExtensionMessage({ type: "copy_credential" }, popupSender);
    assert.equal(deadAction.code, "unknown_type");

    // 7. Explicit `pairing_revoked: true` on `bridge_status` wipes local pairing; and `disconnect_pairing` calls `revoke_self`!
    bridgePairingRevoked = true;
    bridgePaired = false;
    await handleExtensionMessage({ type: "bridge_status" }, popupSender);
    assert.equal(storageMap.get("coyote_pairing_v2"), undefined);

    // Re-pair and test explicit user `disconnect_pairing` (`revoke_self`):
    bridgePairingRevoked = false;
    bridgePaired = true;
    await handleExtensionMessage(
      { type: "complete_pairing", pairingCode: "acorn-brisk-cobalt-ember" },
      popupSender
    );
    assert.ok(storageMap.get("coyote_pairing_v2"));
    observedNativeCalls.length = 0;
    const discResp = await handleExtensionMessage({ type: "disconnect_pairing" }, popupSender);
    assert.equal(discResp.status, "unpaired");
    assert.equal(observedNativeCalls[0].op, "revoke_self");
    assert.equal(storageMap.get("coyote_pairing_v2"), undefined);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("Firefox globalThis.browser Promise-only runtime enforces strict 2-arg sendNativeMessage without Chrome callbacks", async () => {
  const prevBrowser = globalThis.browser;
  const prevChrome = globalThis.chrome;
  let nativeArityObserved = 0;
  try {
    globalThis.chrome = undefined;
    globalThis.browser = {
      runtime: {
        id: "security@coyotevault.com",
        getURL: (rel) => `moz-extension://12345678-1234-1234-1234-123456789abc/${rel}`,
        sendNativeMessage: async (...args) => {
          nativeArityObserved = args.length;
          if (args.length !== 2 || typeof args[1] === "function") {
            throw new TypeError("Firefox sendNativeMessage accepts strictly (application, message)");
          }
          return {
            status: "bridge_state",
            daemon_running: true,
            paired: false,
            pairing_revoked: false,
            state: "cold_locked",
          };
        },
      },
      storage: {
        local: {
          get: async () => ({}),
          set: async () => {},
          remove: async () => {},
        },
      },
    };
    const popupSender = {
      id: "security@coyotevault.com",
      url: "moz-extension://12345678-1234-1234-1234-123456789abc/popup.html",
    };
    const state = await handleExtensionMessage({ type: "bridge_status" }, popupSender);
    assert.equal(nativeArityObserved, 2);
    assert.equal(state.daemon_running, true);
    assert.equal(state.paired, false);
  } finally {
    globalThis.browser = prevBrowser;
    globalThis.chrome = prevChrome;
  }
});

test("Chrome and Firefox MV3 manifests enforce 1:1 permissions, exact PNG icon dimensions, Gecko 128+ data_collection_permissions, and zero core vault crypto", () => {
  const chromeManifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
  const firefoxManifest = JSON.parse(
    fs.readFileSync(path.join(EXT_DIR, "manifest.firefox.json"), "utf8")
  );

  const expectedIcons = {
    16: "icons/icon-16.png",
    32: "icons/icon-32.png",
    48: "icons/icon-48.png",
    128: "icons/icon-128.png",
  };
  const expectedPermissions = [
    "nativeMessaging",
    "storage",
    "activeTab",
    "tabs",
    "clipboardWrite",
    "scripting",
  ];

  for (const manifest of [chromeManifest, firefoxManifest]) {
    assert.equal(manifest.manifest_version, 3);
    assert.equal(manifest.content_scripts[0].all_frames, false);
    assert.deepEqual(manifest.content_scripts[0].matches, [
      "https://*/*",
      "http://localhost/*",
      "http://127.0.0.1/*",
    ]);
    assert.ok(
      !manifest.content_scripts[0].matches.some((m) => m.includes("[::1]")),
      "content_scripts.matches must not include bracketed IPv6 patterns rejected by Chromium URLPattern"
    );
    assert.ok(manifest.content_security_policy.extension_pages.includes("connect-src 'self'"));
    assert.deepEqual(manifest.permissions, expectedPermissions);
    assert.deepEqual(manifest.icons, expectedIcons);
    assert.deepEqual(manifest.action.default_icon, expectedIcons);
  }

  for (const [sizeStr, relPath] of Object.entries(expectedIcons)) {
    const size = Number(sizeStr);
    const pngBytes = fs.readFileSync(path.join(EXT_DIR, relPath));
    assert.equal(pngBytes.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
    assert.equal(pngBytes.subarray(12, 16).toString("ascii"), "IHDR");
    assert.equal(pngBytes.readUInt32BE(16), size, `${relPath} width must be ${size}`);
    assert.equal(pngBytes.readUInt32BE(20), size, `${relPath} height must be ${size}`);
    assert.equal(pngBytes[24], 8, `${relPath} must be 8-bit depth`);
    assert.equal(pngBytes[25], 6, `${relPath} must be RGBA color_type=6`);
  }

  assert.equal(
    firefoxManifest.browser_specific_settings.gecko.id,
    "security@coyotevault.com"
  );
  assert.equal(firefoxManifest.browser_specific_settings.gecko.strict_min_version, "128.0");
  assert.deepEqual(firefoxManifest.browser_specific_settings.gecko.data_collection_permissions, {
    required: ["none"],
  });

  for (const file of [
    "background.js",
    "content.js",
    "popup.js",
    "popup.html",
    "popup.css",
    "wasm_loader.js",
  ]) {
    const src = fs.readFileSync(path.join(EXT_DIR, file), "utf8");
    for (const forbidden of [
      "innerHTML",
      "outerHTML",
      "insertAdjacentHTML",
      "eval(",
      "new Function",
      "XChaCha20",
      "Argon2",
      "ML-KEM",
      "rusqlite",
    ]) {
      assert.ok(!src.includes(forbidden), `Forbidden token ${forbidden} in ${file}`);
    }
  }

  // Verify `[hidden] { display: none !important; }` cascade rule in both `popup.css` and `content.js`,
  // and zero DOM `window.` / `document.` usage in MV3 service-worker `background.js`.
  const popupCssSrc = fs.readFileSync(path.join(EXT_DIR, "popup.css"), "utf8");
  const contentJsSrc = fs.readFileSync(path.join(EXT_DIR, "content.js"), "utf8");
  const backgroundJsSrc = fs.readFileSync(path.join(EXT_DIR, "background.js"), "utf8");
  assert.match(popupCssSrc, /\[hidden\]\s*\{\s*display:\s*none\s*!important;\s*\}/);
  assert.match(contentJsSrc, /\[hidden\]\s*\{\s*display:\s*none\s*!important;\s*\}/);
  assert.ok(
    !/\b(?:window|document)\.[A-Za-z_$]/.test(backgroundJsSrc),
    "background.js must stay service-worker clean"
  );
  assert.ok(!backgroundJsSrc.includes("copy_credential"), "dead copy_credential branch removed");
});

test("content.js clamps extreme i32/u32 DOM coordinates for Rust WASM, survives body swaps, guards file-type mutations, and captures form= + Shadow DOM submits", async () => {
  const wasmPath =
    process.env.COYOTE_TEST_WASM_PATH || path.join(EXT_DIR, "wasm/coyote_browser_wasm.wasm");
  const wasmExports = await loadClassifierWasm(fs.readFileSync(wasmPath));
  const contentSrc = fs.readFileSync(path.join(EXT_DIR, "content.js"), "utf8");

  class MockEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.bubbles = Boolean(init.bubbles);
      this.composed = Boolean(init.composed);
      this.isTrusted = init.isTrusted !== false;
      this.key = init.key || "";
      this.target = init.target || null;
      this._path = init.composedPath || null;
      this.defaultPrevented = false;
    }
    preventDefault() {
      this.defaultPrevented = true;
    }
    stopPropagation() {}
    composedPath() {
      return this._path || (this.target ? [this.target] : []);
    }
  }

  class MockInputEvent extends MockEvent {
    constructor(type, init = {}) {
      super(type, init);
      this.data = init.data ?? null;
      this.inputType = init.inputType || "";
    }
  }

  let mockDoc = null;

  class MockShadowRoot {
    constructor(host, mode) {
      this.host = host;
      this.mode = mode;
      this.children = [];
      this.activeElement = null;
    }
    get firstChild() {
      return this.children[0] || null;
    }
    appendChild(child) {
      child.parentElement = null;
      child._rootNode = this;
      if (!this.children.includes(child)) {
        this.children.push(child);
      }
      return child;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    querySelectorAll() {
      const out = [];
      const walk = (list) => {
        for (const el of list) {
          out.push(el);
          walk(el.children);
        }
      };
      walk(this.children);
      return out;
    }
  }

  class MockElement {
    constructor(tagName = "div") {
      this.tagName = tagName.toUpperCase();
      this.parentElement = null;
      this._rootNode = null;
      this.children = [];
      this.attributes = new Map();
      this.listeners = new Map();
      this.shadowRoot = null;
      this._closedShadow = null;
      this.style = {
        display: "block",
        visibility: "visible",
        opacity: "1",
        overflow: "visible",
        overflowX: "visible",
        overflowY: "visible",
      };
      this.textContent = "";
      this.title = "";
      this.inert = false;
      this.offsetHeight = 180;
      this._rect = { left: 40, top: 100, right: 300, bottom: 138, width: 260, height: 38 };
      this.classList = {
        _set: new Set(),
        contains(cls) {
          return this._set.has(cls);
        },
        toggle(cls, force) {
          const add = force === undefined ? !this._set.has(cls) : Boolean(force);
          if (add) this._set.add(cls);
          else this._set.delete(cls);
        },
      };
    }
    get className() {
      return Array.from(this.classList._set).join(" ");
    }
    set className(val) {
      this.classList._set = new Set(String(val || "").split(/\s+/).filter(Boolean));
    }
    get hidden() {
      return this.attributes.has("hidden");
    }
    set hidden(val) {
      if (val) this.attributes.set("hidden", "");
      else this.attributes.delete("hidden");
    }
    get firstChild() {
      return this.children[0] || null;
    }
    get isConnected() {
      let cur = this;
      while (cur) {
        if (cur === mockDoc?.documentElement) return true;
        if (cur.parentElement) {
          cur = cur.parentElement;
        } else if (cur._rootNode instanceof MockShadowRoot) {
          cur = cur._rootNode.host;
        } else {
          break;
        }
      }
      return false;
    }
    getRootNode() {
      let cur = this;
      while (cur.parentElement) cur = cur.parentElement;
      return cur._rootNode || mockDoc;
    }
    attachShadow(opts) {
      const sr = new MockShadowRoot(this, opts?.mode || "open");
      if (opts?.mode === "open") this.shadowRoot = sr;
      else this._closedShadow = sr;
      return sr;
    }
    setAttribute(k, v) {
      this.attributes.set(k.toLowerCase(), String(v));
    }
    getAttribute(k) {
      return this.attributes.has(k.toLowerCase()) ? this.attributes.get(k.toLowerCase()) : null;
    }
    hasAttribute(k) {
      return this.attributes.has(k.toLowerCase());
    }
    appendChild(child) {
      if (child.parentElement) child.parentElement.removeChild(child);
      child.parentElement = this;
      child._rootNode = null;
      this.children.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) this.children.splice(idx, 1);
      child.parentElement = null;
      return child;
    }
    querySelectorAll() {
      const out = [];
      const walk = (list) => {
        for (const el of list) {
          out.push(el);
          walk(el.children);
        }
      };
      walk(this.children);
      return out;
    }
    getBoundingClientRect() {
      return this._rect;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    dispatchEvent(ev) {
      ev.target = ev.target || this;
      for (const fn of this.listeners.get(ev.type) || []) fn(ev);
      return !ev.defaultPrevented;
    }
    focus() {
      if (mockDoc) mockDoc.activeElement = this;
      this.dispatchEvent(new MockEvent("focus", { target: this }));
    }
  }

  class MockHTMLElement extends MockElement {}

  class MockHTMLFormElement extends MockHTMLElement {
    constructor() {
      super("form");
      this.elements = [];
    }
  }

  class MockHTMLInputElement extends MockHTMLElement {
    constructor() {
      super("input");
      this._value = "";
      this.disabled = false;
      this.readOnly = false;
      this.labels = [];
      this.form = null;
      this.mutateToFileOnFocus = false;
    }
    get type() {
      return (this.getAttribute("type") || "text").toLowerCase();
    }
    set type(v) {
      this.setAttribute("type", v);
    }
    focus() {
      super.focus();
      if (this.mutateToFileOnFocus) {
        this.type = "file";
      }
    }
  }

  Object.defineProperty(MockHTMLInputElement.prototype, "value", {
    configurable: true,
    get() {
      return this._value;
    },
    set(v) {
      if (this.type === "file" && v !== "") {
        throw new Error("InvalidStateError: Failed to set value on input[type=file]");
      }
      this._value = String(v);
    },
  });

  const docEl = new MockHTMLElement("html");
  let bodyEl = new MockHTMLElement("body");
  docEl.appendChild(bodyEl);
  const docListeners = new Map();
  mockDoc = {
    title: "Example Portal",
    documentElement: docEl,
    get body() {
      return bodyEl;
    },
    activeElement: null,
    createElement(tag) {
      const lower = tag.toLowerCase();
      if (lower === "input") return new MockHTMLInputElement();
      if (lower === "form") return new MockHTMLFormElement();
      return new MockHTMLElement(lower);
    },
    getElementById() {
      return null;
    },
    querySelectorAll() {
      return docEl.querySelectorAll();
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatch(ev) {
      for (const fn of docListeners.get(ev.type) || []) fn(ev);
    },
  };

  const observedClassifications = [];
  const stagedSubmits = [];
  const onMessageListeners = [];

  const mockWindow = {
    location: { origin: "https://portal.example.com", hostname: "portal.example.com" },
    innerWidth: 1280,
    innerHeight: 800,
    getComputedStyle(el) {
      return el.style;
    },
    addEventListener() {},
  };
  mockWindow.top = mockWindow;

  const vmContext = vm.createContext({
    window: mockWindow,
    document: mockDoc,
    navigator: { clipboard: { writeText: async () => {} } },
    Element: MockElement,
    HTMLElement: MockHTMLElement,
    HTMLInputElement: MockHTMLInputElement,
    HTMLFormElement: MockHTMLFormElement,
    ShadowRoot: MockShadowRoot,
    Event: MockEvent,
    InputEvent: MockInputEvent,
    MutationObserver: class {
      observe() {}
    },
    TextEncoder,
    queueMicrotask,
    setTimeout,
    clearTimeout,
    chrome: {
      runtime: {
        id: "abcdefghijklmnopabcdefghijklmnop",
        onMessage: {
          addListener(fn) {
            onMessageListeners.push(fn);
          },
        },
        sendMessage(payload, cb) {
          Promise.resolve()
            .then(async () => {
              if (payload.type === "classify_page_fields") {
                const classification = await classifyPageFieldsWithWasm(
                  {
                    tab_url: "https://portal.example.com/login",
                    focused_index: payload.focusedIndex,
                    inputs: payload.inputs,
                  },
                  wasmExports
                );
                observedClassifications.push({
                  inputs: payload.inputs,
                  classification,
                });
                return { status: "ok", classification };
              }
              if (payload.type === "stage_submitted_login") {
                stagedSubmits.push(payload);
                return { status: "staged" };
              }
              if (payload.type === "bridge_status") {
                await new Promise((r) => setTimeout(r, 15));
                return {
                  status: "bridge_state",
                  daemon_running: true,
                  paired: true,
                  state: "unlocked",
                };
              }
              if (payload.type === "list_candidates") {
                await new Promise((r) => setTimeout(r, 15));
                return {
                  status: "candidates",
                  candidates: [{ item_id: "item-1", title: "Portal", username: "alice" }],
                };
              }
              return { status: "none", hasPending: false };
            })
            .then(cb);
        },
      },
    },
  });
  vmContext.globalThis = vmContext;

  // Execute real `content.js` inside the VM context:
  vm.runInContext(contentSrc, vmContext, { filename: "content.js" });

  // 1. Extreme off-canvas coordinates (`left: -1e12`, `top: 1e12`, `NaN`) & `<input maxlength="9999999999">`
  //    clamp cleanly into Rust `i32`/`u32` and classify via real WASM without serde error!
  const trapInput = new MockHTMLInputElement();
  trapInput.type = "password";
  trapInput.setAttribute("name", "offscreen_trap");
  trapInput.setAttribute("maxlength", "9999999999");
  trapInput._rect = {
    left: -1e12,
    top: 1e12,
    right: -1e12 + 240,
    bottom: 1e12 + 36,
    width: 240,
    height: 36,
  };

  const dateInput = new MockHTMLInputElement();
  dateInput.type = "datetime-local";
  dateInput.setAttribute("name", "appointment_date");

  const emailInput = new MockHTMLInputElement();
  emailInput.type = "email";
  emailInput.setAttribute("name", "email");
  emailInput.setAttribute("maxlength", "9999999999");

  const pwInput = new MockHTMLInputElement();
  pwInput.type = "password";
  pwInput.setAttribute("name", "password");

  bodyEl.append(trapInput, dateInput, emailInput, pwInput);

  // Simulate Turbo Drive / HTMX `document.body` swap detaching `hostEl`:
  const newBody = new MockHTMLElement("body");
  docEl.removeChild(bodyEl);
  bodyEl = newBody;
  docEl.appendChild(bodyEl);
  bodyEl.append(trapInput, dateInput, emailInput, pwInput);

  // Focus `emailInput` -> after 40ms debounce, `ensureOverlayMounted()` re-attaches `hostEl` and WASM classifies clamped inputs!
  mockDoc.activeElement = emailInput;
  mockDoc.dispatch(new MockEvent("focusin", { target: emailInput, composedPath: [emailInput] }));
  await new Promise((r) => setTimeout(r, 75));

  assert.equal(observedClassifications.length, 1);
  const { inputs: sentDescriptors, classification } = observedClassifications[0];
  // `datetime-local` non-text input is filtered out; `trapInput`, `emailInput`, `pwInput` remain:
  assert.equal(sentDescriptors.length, 3);
  assert.equal(sentDescriptors[0].left_px, -100_000_000);
  assert.equal(sentDescriptors[0].top_px, 100_000_000);
  assert.equal(sentDescriptors[0].max_length, 1_000_000);
  assert.equal(sentDescriptors[1].max_length, 1_000_000);
  assert.equal(classification.fields[0].role, "blocked_honeypot");
  assert.equal(classification.fields[1].role, "email");
  assert.equal(classification.fields[2].role, "current_password");

  const overlayHost = bodyEl.children.find(
    (el) => el.getAttribute("data-coyote-vault-overlay") === "1"
  );
  assert.ok(overlayHost, "ensureOverlayMounted re-attached hostEl onto swapped document.body");
  const [, badgeBtn, popoverEl] = overlayHost._closedShadow.children;
  assert.equal(badgeBtn.hidden, false);

  // 2. Rapid badge click -> close -> re-open uses `popoverRenderSeq` so candidate buttons never duplicate:
  badgeBtn.dispatchEvent(new MockEvent("click", { isTrusted: true }));
  badgeBtn.dispatchEvent(new MockEvent("click", { isTrusted: true })); // closes first open
  badgeBtn.dispatchEvent(new MockEvent("click", { isTrusted: true })); // starts second open
  await new Promise((r) => setTimeout(r, 60));
  const renderedCandidateButtons = popoverEl.children.filter((c) =>
    c.classList.contains("coyote-item-btn")
  );
  assert.equal(renderedCandidateButtons.length, 1, "popoverRenderSeq prevented duplicate items");
  // Close popover before testing non-input focusin:
  badgeBtn.dispatchEvent(new MockEvent("click", { isTrusted: true }));
  assert.equal(popoverEl.hidden, true);

  // Non-input `focusin` outside `hostEl` hides `badgeBtn`:
  const nonInputLink = new MockHTMLElement("a");
  bodyEl.appendChild(nonInputLink);
  mockDoc.dispatch(
    new MockEvent("focusin", { target: nonInputLink, composedPath: [nonInputLink] })
  );
  assert.equal(badgeBtn.hidden, true);

  // 3. `apply_credential_fill` survives hostile `focus` handler mutating password input to `type="file"`,
  //    filling `emailInput` (`filledCount: 1`) without throwing and always invoking `sendResponse`!
  pwInput.mutateToFileOnFocus = true;
  const fillReply = await new Promise((resolve) => {
    onMessageListeners[0](
      {
        type: "apply_credential_fill",
        expectedOrigin: "https://portal.example.com",
        username: "alice@example.com",
        password: "SecretPassword!123",
        totpCode: null,
      },
      { id: "abcdefghijklmnopabcdefghijklmnop" },
      resolve
    );
  });
  assert.equal(fillReply.ok, true);
  assert.equal(fillReply.filledCount, 1);
  assert.equal(emailInput.value, "alice@example.com");
  assert.equal(pwInput.value, "");

  // 4. `<form id="f">` submit captures BOTH external `<input form="f">` (`formTarget.elements`)
  //    AND open Web Component Shadow DOM password input (`scanInputsAcrossOpenShadows`):
  const externalUser = new MockHTMLInputElement();
  externalUser.type = "text";
  externalUser.value = "shadow-user@example.com";

  const shadowHost = new MockHTMLElement("custom-pw-field");
  const openShadow = shadowHost.attachShadow({ mode: "open" });
  const shadowPw = new MockHTMLInputElement();
  shadowPw.type = "password";
  shadowPw.value = "ShadowComponentPass!99";
  openShadow.appendChild(shadowPw);

  const loginForm = new MockHTMLFormElement();
  loginForm.elements = [externalUser];
  loginForm.appendChild(shadowHost);
  bodyEl.append(externalUser, loginForm);

  mockDoc.dispatch(
    new MockEvent("submit", {
      isTrusted: true,
      target: loginForm,
      composedPath: [loginForm, bodyEl, docEl],
    })
  );
  await new Promise((r) => setTimeout(r, 15));

  assert.equal(stagedSubmits.length, 1);
  assert.equal(stagedSubmits[0].username, "shadow-user@example.com");
  assert.equal(stagedSubmits[0].password, "ShadowComponentPass!99");
});

test("fill_credential scrubs password and returns tab_origin_changed when tab closes mid-RPC, and resolvePopupTab survives tabs.query rejection", async () => {
  const storageMap = new Map();
  const secret = new Uint8Array(32).fill(0x44);
  const pairingId = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";
  const profileId = "22222222-3333-4444-8555-666666666666";
  const extId = "abcdefghijklmnopabcdefghijklmnop";
  const extOrigin = `chrome-extension://${extId}`;

  storageMap.set("coyote_pairing_v2", {
    pairingId,
    profileId,
    secretBase64: bytesToBase64NoPad(secret),
    label: "Chrome Tab-Close Test",
    nextSeq: 1,
  });

  let tabClosedDuringFillRpc = false;
  let throwOnTabsQuery = false;
  let lastCredentialReplyObj = null;

  const prevChrome = globalThis.chrome;
  const prevBrowser = globalThis.browser;
  globalThis.browser = undefined;
  globalThis.chrome = {
    runtime: {
      id: extId,
      getURL: (rel) => `${extOrigin}/${rel}`,
      sendNativeMessage: async (_host, payload) => {
        if (payload.op === "fill_credential") {
          // Simulate user closing tab 55 while `coyoted` is returning the decrypted credential!
          tabClosedDuringFillRpc = true;
          lastCredentialReplyObj = {
            status: "credential",
            item_id: payload.item_id,
            title: "GitHub",
            username: "octocat",
            password: "MustBeScrubbedOnTabClose!2026",
            totp_code: "654321",
          };
          return lastCredentialReplyObj;
        }
        return {
          status: "bridge_state",
          daemon_running: true,
          paired: true,
          pairing_revoked: false,
          state: "unlocked",
        };
      },
    },
    action: {
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
    },
    storage: {
      local: {
        get: async (key) => ({ [key]: storageMap.get(key) }),
        set: async (obj) => {
          for (const [k, v] of Object.entries(obj)) storageMap.set(k, structuredClone(v));
        },
        remove: async (key) => storageMap.delete(key),
      },
    },
    tabs: {
      query: async () => {
        if (throwOnTabsQuery) {
          throw new Error("No current window");
        }
        return [{ id: 55, url: "https://github.com/login", title: "Sign in to GitHub" }];
      },
      get: async (id) => {
        if (id === 55 && tabClosedDuringFillRpc) {
          throw new Error(`No tab with id: ${id}.`);
        }
        return { id, url: "https://github.com/login", title: "Sign in to GitHub" };
      },
      sendMessage: async (_tabId, msg) => {
        if (msg.type === "coyote_ping") {
          return { ok: true, origin: "https://github.com" };
        }
        throw new Error("apply_credential_fill must never fire after tab closes");
      },
    },
  };

  try {
    const popupSender = {
      id: extId,
      url: `${extOrigin}/popup.html`,
    };
    const fillResp = await handleExtensionMessage(
      {
        type: "fill_credential",
        itemId: "99999999-9999-4999-8999-999999999999",
        tabId: 55,
      },
      popupSender
    );
    assert.equal(fillResp.status, "error");
    assert.equal(fillResp.code, "tab_origin_changed");
    assert.ok(lastCredentialReplyObj, "credential reply object captured");
    assert.equal(
      lastCredentialReplyObj.password,
      "",
      "credResp.password must be scrubbed in finally when tabs.get throws No tab with id"
    );

    // Also verify `resolvePopupTab` catches `tabs.query` rejections cleanly without throwing.
    throwOnTabsQuery = true;
    const statusAfterWindowClose = await handleExtensionMessage(
      { type: "bridge_status" },
      popupSender
    );
    assert.equal(statusAfterWindowClose.active_tab_id, null);
    assert.equal(statusAfterWindowClose.active_tab_origin, null);
  } finally {
    globalThis.chrome = prevChrome;
    globalThis.browser = prevBrowser;
  }
});

/**
 * Creates a W3C-compatible in-memory IndexedDB harness supporting `open`, `onupgradeneeded`,
 * `createObjectStore`, `transaction`, and structured `CryptoKey` persistence across VM reloads.
 * @returns {{ indexedDB: object, inspectRecord: (dbName: string, storeName: string, key: string) => any, deleteRecord: (dbName: string, storeName: string, key: string) => boolean }} Mock IndexedDB factory and test inspectors.
 */
function createMockIndexedDbHarness() {
  const databases = new Map();

  const cloneIdbValue = (val) => {
    if (!val || typeof val !== "object") return val;
    if (Object.prototype.toString.call(val) === "[object CryptoKey]") {
      return val;
    }
    const copy = {};
    for (const [k, v] of Object.entries(val)) {
      copy[k] = cloneIdbValue(v);
    }
    return copy;
  };

  const indexedDB = {
    open(dbName, version = 1) {
      const req = {
        result: null,
        error: null,
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
        onblocked: null,
      };
      queueMicrotask(() => {
        let dbMeta = databases.get(dbName);
        let needsUpgrade = false;
        if (!dbMeta) {
          dbMeta = { version, stores: new Map() };
          databases.set(dbName, dbMeta);
          needsUpgrade = true;
        } else if (version > dbMeta.version) {
          dbMeta.version = version;
          needsUpgrade = true;
        }

        let closed = false;
        const dbHandle = {
          name: dbName,
          version: dbMeta.version,
          objectStoreNames: {
            contains(storeName) {
              return dbMeta.stores.has(storeName);
            },
          },
          createObjectStore(storeName) {
            if (!dbMeta.stores.has(storeName)) {
              dbMeta.stores.set(storeName, new Map());
            }
            return {};
          },
          close() {
            closed = true;
          },
          transaction(storeName, mode = "readonly") {
            if (closed) {
              throw new Error("InvalidStateError: IndexedDB connection is closed.");
            }
            const backingStore = dbMeta.stores.get(storeName);
            if (!backingStore) {
              throw new Error(`NotFoundError: Object store ${storeName} not found.`);
            }
            const tx = {
              mode,
              error: null,
              oncomplete: null,
              onerror: null,
              onabort: null,
              objectStore(requestedName) {
                if (requestedName !== storeName) {
                  throw new Error(`NotFoundError: Store ${requestedName} not in transaction.`);
                }
                return {
                  get(key) {
                    const opReq = { result: undefined, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      const raw = backingStore.get(String(key));
                      opReq.result = raw === undefined ? undefined : cloneIdbValue(raw);
                      if (typeof opReq.onsuccess === "function") opReq.onsuccess();
                      queueMicrotask(() => {
                        if (typeof tx.oncomplete === "function") tx.oncomplete();
                      });
                    });
                    return opReq;
                  },
                  put(value, key) {
                    if (mode !== "readwrite") {
                      throw new Error("ReadOnlyError: Transaction is readonly.");
                    }
                    const opReq = { result: key, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      backingStore.set(String(key), cloneIdbValue(value));
                      if (typeof opReq.onsuccess === "function") opReq.onsuccess();
                      queueMicrotask(() => {
                        if (typeof tx.oncomplete === "function") tx.oncomplete();
                      });
                    });
                    return opReq;
                  },
                  delete(key) {
                    if (mode !== "readwrite") {
                      throw new Error("ReadOnlyError: Transaction is readonly.");
                    }
                    const opReq = { result: undefined, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      backingStore.delete(String(key));
                      if (typeof opReq.onsuccess === "function") opReq.onsuccess();
                      queueMicrotask(() => {
                        if (typeof tx.oncomplete === "function") tx.oncomplete();
                      });
                    });
                    return opReq;
                  },
                };
              },
            };
            return tx;
          },
        };

        req.result = dbHandle;
        if (needsUpgrade && typeof req.onupgradeneeded === "function") {
          req.onupgradeneeded();
        }
        if (typeof req.onsuccess === "function") {
          req.onsuccess();
        }
      });
      return req;
    },
  };

  return {
    indexedDB,
    inspectRecord(dbName, storeName, key) {
      return databases.get(dbName)?.stores.get(storeName)?.get(String(key)) ?? null;
    },
    deleteRecord(dbName, storeName, key) {
      return Boolean(databases.get(dbName)?.stores.get(storeName)?.delete(String(key)));
    },
  };
}

/**
 * Evaluates `apps/coyote-extension/background.js` inside a fresh isolated V8 `vm` service-worker
 * context (`window` and `document` undefined!) to simulate cold Chrome MV3 service-worker reloads.
 * @param {object} env - Shared browser runtime services (`chrome`, `browser`, `indexedDB`, `cryptoOverride`).
 * @returns {object} Exported background handlers and command listeners for the booted worker instance.
 */
function bootBackgroundWorkerInFreshVm({
  chrome = undefined,
  browser = undefined,
  indexedDB = undefined,
  cryptoOverride = null,
} = {}) {
  const rawSrc = fs.readFileSync(path.join(EXT_DIR, "background.js"), "utf8");
  const vmReadySrc =
    rawSrc
      .replace(
        'import { classifyPageFieldsWithWasm } from "./wasm_loader.js";',
        "const { classifyPageFieldsWithWasm } = __injectedWasmLoader;"
      )
      .replace(/^export\s+(async\s+function\s+|function\s+|const\s+)/gm, "$1") +
    "\nglobalThis.__coyoteBgExports = { NATIVE_HOST_NAME, handleExtensionMessage, openPairingKeyDb, storageSessionGet, storageSessionSet, storageSessionRemove, signBrowserRequest, verifySenderTabOrigin };\n";

  const vmContext = vm.createContext({
    __injectedWasmLoader: { classifyPageFieldsWithWasm },
    crypto: cryptoOverride || globalThis.crypto,
    CryptoKey: globalThis.CryptoKey,
    indexedDB,
    chrome,
    browser,
    URL,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    setTimeout,
    clearTimeout,
    queueMicrotask,
  });
  vmContext.globalThis = vmContext;
  vm.runInContext(vmReadySrc, vmContext, { filename: "background.js" });
  return vmContext.__coyoteBgExports;
}

test("ADR-039 Slice 4: non-extractable IndexedDB pairing CryptoKey, zero secretBase64 in storage.local, one-time legacy migration, and orphan metadata cleanup", async () => {
  const idbHarness = createMockIndexedDbHarness();
  const localMap = new Map();
  const sessionMap = new Map();
  const secret = new Uint8Array(32).fill(0x7a);
  const secretBase64 = bytesToBase64NoPad(secret);
  const pairingId = "11112222-3333-4444-8555-666677778888";
  const profileId = "99990000-aaaa-4bbb-8ccc-ddddeeeeffff";
  const extId = "abcdefghijklmnopabcdefghijklmnop";
  const extOrigin = `chrome-extension://${extId}`;

  let importKeyCount = 0;
  const spiedCrypto = {
    getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto),
    subtle: {
      importKey: async (...args) => {
        importKeyCount += 1;
        return globalThis.crypto.subtle.importKey(...args);
      },
      generateKey: globalThis.crypto.subtle.generateKey.bind(globalThis.crypto.subtle),
      sign: globalThis.crypto.subtle.sign.bind(globalThis.crypto.subtle),
      digest: globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle),
      encrypt: globalThis.crypto.subtle.encrypt.bind(globalThis.crypto.subtle),
      decrypt: globalThis.crypto.subtle.decrypt.bind(globalThis.crypto.subtle),
      exportKey: globalThis.crypto.subtle.exportKey.bind(globalThis.crypto.subtle),
    },
  };

  let pairingRevokedOnDaemon = false;
  const observedNativeCalls = [];

  const mockChrome = {
    runtime: {
      id: extId,
      getURL: (rel) => `${extOrigin}/${rel}`,
      sendNativeMessage: async (_host, payload) => {
        observedNativeCalls.push(structuredClone(payload));
        if (payload.op === "complete_pairing") {
          return {
            status: "pairing_completed",
            profile_id: profileId,
            pairing: {
              pairing_id: pairingId,
              profile_id: profileId,
              label: "Chrome IndexedDB Test",
            },
            pairing_secret_base64: secretBase64,
          };
        }
        if (payload.op === "status") {
          if (payload.auth) {
            const expectedSig = computeReferenceHmacBase64(secret, [
              "coyote-browser-hmac-v2",
              pairingId,
              profileId,
              extOrigin,
              String(payload.auth.seq),
              String(payload.auth.timestamp_ms),
              payload.auth.nonce_hex,
              "status",
              "",
              "",
              "",
              "",
              "",
              "",
              "",
              "",
            ]);
            assert.equal(payload.auth.signature_base64, expectedSig);
          }
          return {
            status: "bridge_state",
            daemon_running: true,
            paired: Boolean(payload.auth) && !pairingRevokedOnDaemon,
            pairing_revoked: pairingRevokedOnDaemon,
            state: "unlocked",
          };
        }
        if (payload.op === "list_candidates") {
          const expectedSig = computeReferenceHmacBase64(secret, [
            "coyote-browser-hmac-v2",
            pairingId,
            profileId,
            extOrigin,
            String(payload.auth.seq),
            String(payload.auth.timestamp_ms),
            payload.auth.nonce_hex,
            "list_candidates",
            payload.tab_origin,
            "",
            "",
            "",
            "",
            "",
            "",
            "",
          ]);
          assert.equal(payload.auth.signature_base64, expectedSig);
          return { status: "candidates", origin: payload.tab_origin, candidates: [] };
        }
        if (payload.op === "revoke_self") {
          return { status: "unpaired" };
        }
        return { status: "ok" };
      },
    },
    action: {
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
    },
    storage: {
      local: {
        get: async (key) => ({ [key]: localMap.get(key) }),
        set: async (obj) => {
          for (const [k, v] of Object.entries(obj)) {
            localMap.set(k, JSON.parse(JSON.stringify(v)));
          }
        },
        remove: async (key) => localMap.delete(key),
      },
      session: {
        get: async (key) => ({ [key]: sessionMap.get(key) }),
        set: async (obj) => {
          for (const [k, v] of Object.entries(obj)) {
            sessionMap.set(k, JSON.parse(JSON.stringify(v)));
          }
        },
        remove: async (key) => sessionMap.delete(key),
      },
    },
    tabs: {
      query: async () => [{ id: 10, url: "https://github.com/login", title: "GitHub" }],
      get: async (id) => ({ id, url: "https://github.com/login", title: "GitHub" }),
    },
  };

  const popupSender = { id: extId, url: `${extOrigin}/popup.html` };

  // 1. Fresh `complete_pairing` imports non-extractable CryptoKey into IndexedDB and writes ZERO `secretBase64` to `storage.local`.
  const worker1 = bootBackgroundWorkerInFreshVm({
    chrome: mockChrome,
    indexedDB: idbHarness.indexedDB,
    cryptoOverride: spiedCrypto,
  });
  const pairRes = await worker1.handleExtensionMessage(
    { type: "complete_pairing", pairingCode: "amber-cedar-frost-lunar" },
    popupSender
  );
  assert.equal(pairRes.status, "paired");
  assert.equal(importKeyCount, 1, "raw secret imported exactly once during complete_pairing");

  const storedMeta = localMap.get("coyote_pairing_v2");
  assert.deepEqual(storedMeta, {
    pairingId,
    profileId,
    label: "Chrome IndexedDB Test",
    nextSeq: 1,
  });
  assert.equal("secretBase64" in storedMeta, false);
  assert.ok(!JSON.stringify(storedMeta).includes(secretBase64));

  const idbRecord = idbHarness.inspectRecord(
    "coyote_browser_bridge_v1",
    "crypto_keys",
    "active_pairing_hmac_key"
  );
  assert.ok(idbRecord, "IndexedDB holds active_pairing_hmac_key");
  assert.equal(idbRecord.pairingId, pairingId);
  assert.equal(idbRecord.cryptoKey.extractable, false);
  assert.equal(idbRecord.cryptoKey.type, "secret");
  assert.equal(idbRecord.cryptoKey.algorithm.name, "HMAC");
  await assert.rejects(
    () => globalThis.crypto.subtle.exportKey("raw", idbRecord.cryptoKey),
    /InvalidAccessError|key is not extractable/i
  );

  // Cold-reload MV3 service worker (Worker #2) and run 2 signed RPCs — `importKeyCount` stays 1 (0 re-imports!).
  const worker2 = bootBackgroundWorkerInFreshVm({
    chrome: mockChrome,
    indexedDB: idbHarness.indexedDB,
    cryptoOverride: spiedCrypto,
  });
  const st1 = await worker2.handleExtensionMessage({ type: "bridge_status", tabId: 10 }, popupSender);
  assert.equal(st1.paired, true);
  const cand1 = await worker2.handleExtensionMessage(
    { type: "list_candidates", tabId: 10 },
    popupSender
  );
  assert.equal(cand1.status, "candidates");
  assert.equal(importKeyCount, 1, "subsequent RPCs sign directly with non-extractable CryptoKey");
  assert.equal(localMap.get("coyote_pairing_v2").nextSeq, 3);
  assert.equal("secretBase64" in localMap.get("coyote_pairing_v2"), false);

  // 2. Simulate user clearing IndexedDB site data while `storage.local` still has metadata ->
  //    orphaned `storage.local["coyote_pairing_v2"]` is cleaned automatically so popup shows Unpaired!
  assert.equal(
    idbHarness.deleteRecord("coyote_browser_bridge_v1", "crypto_keys", "active_pairing_hmac_key"),
    true
  );
  const afterIdbClear = await worker2.handleExtensionMessage(
    { type: "list_candidates", tabId: 10 },
    popupSender
  );
  assert.equal(afterIdbClear.code, "not_paired");
  assert.equal(
    localMap.get("coyote_pairing_v2"),
    undefined,
    "orphaned storage.local metadata deleted when IndexedDB has no matching CryptoKey"
  );

  // 3. One-time legacy `secretBase64` migration from pre-Slice-4 `storage.local` entry:
  localMap.set("coyote_pairing_v2", {
    pairingId,
    profileId,
    secretBase64,
    label: "Legacy Pre-Slice-4 Install",
    nextSeq: 21,
  });
  const worker3 = bootBackgroundWorkerInFreshVm({
    chrome: mockChrome,
    indexedDB: idbHarness.indexedDB,
    cryptoOverride: spiedCrypto,
  });
  observedNativeCalls.length = 0;
  const migratedCand = await worker3.handleExtensionMessage(
    { type: "list_candidates", tabId: 10 },
    popupSender
  );
  assert.equal(migratedCand.status, "candidates");
  assert.equal(observedNativeCalls[0].auth.seq, 21);
  assert.equal(importKeyCount, 2, "legacy secretBase64 imported once during migration");

  const migratedMeta = localMap.get("coyote_pairing_v2");
  assert.deepEqual(migratedMeta, {
    pairingId,
    profileId,
    label: "Legacy Pre-Slice-4 Install",
    nextSeq: 22,
  });
  assert.equal("secretBase64" in migratedMeta, false, "secretBase64 scrubbed from storage.local");
  const migratedIdbKey = idbHarness.inspectRecord(
    "coyote_browser_bridge_v1",
    "crypto_keys",
    "active_pairing_hmac_key"
  );
  assert.ok(migratedIdbKey);
  assert.equal(migratedIdbKey.pairingId, pairingId);
  assert.equal(migratedIdbKey.cryptoKey.extractable, false);

  // Reload worker again (Worker #4) after migration -> signs seq 22 with 0 `importKey` calls,
  // and `disconnect_pairing` wipes BOTH IndexedDB `"active_pairing_hmac_key"` and `storage.local`!
  const worker4 = bootBackgroundWorkerInFreshVm({
    chrome: mockChrome,
    indexedDB: idbHarness.indexedDB,
    cryptoOverride: spiedCrypto,
  });
  const postMigStatus = await worker4.handleExtensionMessage(
    { type: "bridge_status", tabId: 10 },
    popupSender
  );
  assert.equal(postMigStatus.paired, true);
  assert.equal(importKeyCount, 2);
  assert.equal(localMap.get("coyote_pairing_v2").nextSeq, 23);

  const disconnectResp = await worker4.handleExtensionMessage(
    { type: "disconnect_pairing" },
    popupSender
  );
  assert.equal(disconnectResp.status, "unpaired");
  assert.equal(localMap.get("coyote_pairing_v2"), undefined);
  assert.equal(
    idbHarness.inspectRecord("coyote_browser_bridge_v1", "crypto_keys", "active_pairing_hmac_key"),
    null,
    "disconnect_pairing removes non-extractable CryptoKey from IndexedDB"
  );

  // Re-pair and verify daemon `pairing_revoked: true` ALSO wipes BOTH IndexedDB and `storage.local`:
  await worker4.handleExtensionMessage(
    { type: "complete_pairing", pairingCode: "amber-cedar-frost-lunar" },
    popupSender
  );
  assert.ok(
    idbHarness.inspectRecord("coyote_browser_bridge_v1", "crypto_keys", "active_pairing_hmac_key")
  );
  pairingRevokedOnDaemon = true;
  await worker4.handleExtensionMessage({ type: "bridge_status", tabId: 10 }, popupSender);
  assert.equal(localMap.get("coyote_pairing_v2"), undefined);
  assert.equal(
    idbHarness.inspectRecord("coyote_browser_bridge_v1", "crypto_keys", "active_pairing_hmac_key"),
    null,
    "pairing_revoked: true removes non-extractable CryptoKey from IndexedDB"
  );
});

test("ADR-039 Slice 4: Tab 42 staged login survives simulated MV3 service-worker reloads via encrypted storage.session and becomes unrecoverable after lock_vault or browser restart", async () => {
  const idbHarness = createMockIndexedDbHarness();
  const localMap = new Map();
  const sessionMap = new Map();
  const secret = new Uint8Array(32).fill(0x5c);
  const pairingId = "42424242-1111-4222-8333-444455556666";
  const profileId = "77778888-9999-4aaa-8bbb-ccccddddeeee";
  const extId = "abcdefghijklmnopabcdefghijklmnop";
  const extOrigin = `chrome-extension://${extId}`;

  let daemonState = "unlocked";
  const savedLogins = [];

  // Use Chrome 2-argument callback style on `storage.session` to verify callback/Promise compatibility!
  const mockChrome = {
    runtime: {
      id: extId,
      lastError: null,
      getURL: (rel) => `${extOrigin}/${rel}`,
      sendNativeMessage: async (_host, payload) => {
        if (payload.op === "complete_pairing") {
          return {
            status: "pairing_completed",
            profile_id: profileId,
            pairing: {
              pairing_id: pairingId,
              profile_id: profileId,
              label: "Chrome MV3 Suspend Harness",
            },
            pairing_secret_base64: bytesToBase64NoPad(secret),
          };
        }
        if (payload.op === "list_candidates") {
          if (daemonState !== "unlocked") {
            return { status: "error", code: "vault_locked", message: "Vault is locked." };
          }
          return {
            status: "candidates",
            origin: payload.tab_origin,
            candidates: savedLogins
              .filter((s) => s.origin === payload.tab_origin)
              .map((s, idx) => ({ item_id: `saved-${idx}`, title: s.title, username: s.username })),
          };
        }
        if (payload.op === "save_login") {
          const expectedSig = computeReferenceHmacBase64(secret, [
            "coyote-browser-hmac-v2",
            pairingId,
            profileId,
            extOrigin,
            String(payload.auth.seq),
            String(payload.auth.timestamp_ms),
            payload.auth.nonce_hex,
            "save_login",
            payload.tab_origin,
            "",
            "",
            "",
            "",
            payload.title,
            payload.username,
            payload.password,
          ]);
          assert.equal(payload.auth.signature_base64, expectedSig);
          savedLogins.push({
            origin: payload.tab_origin,
            title: payload.title,
            username: payload.username,
            password: payload.password,
          });
          return { status: "login_saved", item_id: "dddddddd-eeee-4fff-8000-111111111111" };
        }
        if (payload.op === "lock") {
          daemonState = "soft_locked";
          return { status: "locked" };
        }
        return {
          status: "bridge_state",
          daemon_running: true,
          paired: true,
          pairing_revoked: false,
          state: daemonState,
        };
      },
    },
    action: {
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
    },
    storage: {
      local: {
        get: async (key) => ({ [key]: localMap.get(key) }),
        set: async (obj) => {
          for (const [k, v] of Object.entries(obj)) {
            localMap.set(k, JSON.parse(JSON.stringify(v)));
          }
        },
        remove: async (key) => localMap.delete(key),
      },
      session: {
        get(key, cb) {
          cb({ [key]: sessionMap.get(key) });
        },
        set(obj, cb) {
          for (const [k, v] of Object.entries(obj)) {
            sessionMap.set(k, JSON.parse(JSON.stringify(v)));
          }
          cb();
        },
        remove(key, cb) {
          sessionMap.delete(key);
          cb();
        },
      },
    },
    tabs: {
      query: async () => [
        { id: 42, url: "https://sso.example.com/callback", title: "SSO Portal" },
      ],
      get: async (id) => ({
        id,
        url: "https://sso.example.com/callback",
        title: "SSO Portal",
      }),
    },
  };

  const popupSender = { id: extId, url: `${extOrigin}/popup.html` };
  const tab42SubmitSender = {
    id: extId,
    frameId: 0,
    origin: "https://sso.example.com",
    url: "https://sso.example.com/login",
    tab: { id: 42, url: "https://sso.example.com/login", title: "SSO Sign In" },
  };
  const tab42PostRedirectSender = {
    id: extId,
    frameId: 0,
    origin: "https://sso.example.com",
    url: "https://sso.example.com/callback",
    tab: { id: 42, url: "https://sso.example.com/callback", title: "SSO Callback" },
  };

  // 1. Worker #1 pairs and stages a submitted login on Tab 42:
  const worker1 = bootBackgroundWorkerInFreshVm({
    chrome: mockChrome,
    indexedDB: idbHarness.indexedDB,
  });
  await worker1.handleExtensionMessage(
    { type: "complete_pairing", pairingCode: "delta-ivory-north-quartz" },
    popupSender
  );

  const submittedPw = "SlowOAuthRedirectSecret!2026";
  const stageRes = await worker1.handleExtensionMessage(
    {
      type: "stage_submitted_login",
      title: "SSO Portal",
      username: "alice@sso.example.com",
      password: submittedPw,
    },
    tab42SubmitSender
  );
  assert.equal(stageRes.status, "staged");

  // Verify `storage.session` contains encrypted AES-GCM ciphertext with ZERO plaintext password,
  // and IndexedDB `"ephemeral_session_stage_key"` is a non-extractable 256-bit AES-GCM CryptoKey!
  const sessionEpoch1 = sessionMap.get("coyote_session_epoch");
  assert.equal(typeof sessionEpoch1, "string");
  assert.equal(sessionEpoch1.length, 32);

  const persistedStageMap = sessionMap.get("coyote_staged_logins_v1");
  assert.ok(persistedStageMap?.["42"], "Tab 42 staged record persisted in storage.session");
  assert.ok(
    !JSON.stringify(Object.fromEntries(sessionMap)).includes(submittedPw),
    "plaintext password must never appear in storage.session"
  );
  assert.ok(
    !JSON.stringify(Object.fromEntries(sessionMap)).includes(
      bytesToBase64NoPad(new TextEncoder().encode(submittedPw))
    ),
    "unencrypted Base64 password must never appear in storage.session"
  );

  const stageKeyRec1 = idbHarness.inspectRecord(
    "coyote_browser_bridge_v1",
    "crypto_keys",
    "ephemeral_session_stage_key"
  );
  assert.ok(stageKeyRec1);
  assert.equal(stageKeyRec1.sessionEpoch, sessionEpoch1);
  assert.equal(stageKeyRec1.cryptoKey.extractable, false);
  assert.equal(stageKeyRec1.cryptoKey.algorithm.name, "AES-GCM");
  assert.equal(stageKeyRec1.cryptoKey.algorithm.length, 256);

  // 2. Simulate Chrome MV3 30s service-worker suspension & cold reload (Worker #2 starts with empty RAM Maps!):
  const worker2 = bootBackgroundWorkerInFreshVm({
    chrome: mockChrome,
    indexedDB: idbHarness.indexedDB,
  });
  const pendingAfterReload = await worker2.handleExtensionMessage(
    { type: "pending_save_login" },
    tab42PostRedirectSender
  );
  assert.equal(pendingAfterReload.status, "pending_save");
  assert.equal(pendingAfterReload.hasPending, true);
  assert.equal(pendingAfterReload.origin, "https://sso.example.com");
  assert.equal(pendingAfterReload.username, "alice@sso.example.com");
  assert.equal(pendingAfterReload.isUpdate, false);
  assert.equal("password" in pendingAfterReload, false);

  // Simulate a SECOND MV3 service-worker reload (Worker #3) before user clicks "Save Login":
  const worker3 = bootBackgroundWorkerInFreshVm({
    chrome: mockChrome,
    indexedDB: idbHarness.indexedDB,
  });
  const confirmAfterReload = await worker3.handleExtensionMessage(
    { type: "confirm_pending_save_login" },
    tab42PostRedirectSender
  );
  assert.equal(confirmAfterReload.status, "login_saved");
  assert.equal(savedLogins.length, 1);
  assert.equal(savedLogins[0].username, "alice@sso.example.com");
  assert.equal(savedLogins[0].password, submittedPw);
  assert.equal(
    sessionMap.get("coyote_staged_logins_v1"),
    undefined,
    "staged login deleted from storage.session after confirm_pending_save_login succeeds"
  );

  // 3. Stage a new login on Tab 42, capture ciphertext snapshot, invoke `lock_vault`, and prove
  //    even replaying the captured `storage.session` snapshot after unlock + reload is unrecoverable!
  const stageBeforeLock = await worker3.handleExtensionMessage(
    {
      type: "stage_submitted_login",
      title: "SSO Portal",
      username: "alice@sso.example.com",
      password: "MustBeUnrecoverableAfterLock!2027",
    },
    tab42SubmitSender
  );
  assert.equal(stageBeforeLock.status, "staged");
  const capturedEpochBeforeLock = sessionMap.get("coyote_session_epoch");
  const capturedCiphertextBeforeLock = structuredClone(sessionMap.get("coyote_staged_logins_v1"));
  assert.ok(capturedEpochBeforeLock && capturedCiphertextBeforeLock?.["42"]);

  const lockRes = await worker3.handleExtensionMessage({ type: "lock_vault" }, popupSender);
  assert.equal(lockRes.status, "locked");
  assert.equal(sessionMap.get("coyote_staged_logins_v1"), undefined);
  assert.equal(sessionMap.get("coyote_session_epoch"), undefined);
  assert.equal(
    idbHarness.inspectRecord(
      "coyote_browser_bridge_v1",
      "crypto_keys",
      "ephemeral_session_stage_key"
    ),
    null,
    "lock_vault destroys ephemeral_session_stage_key in IndexedDB"
  );

  // Even if raw ciphertext & epoch were somehow restored into `storage.session` and `coyoted` unlocked:
  daemonState = "unlocked";
  sessionMap.set("coyote_session_epoch", capturedEpochBeforeLock);
  sessionMap.set("coyote_staged_logins_v1", capturedCiphertextBeforeLock);

  const worker4 = bootBackgroundWorkerInFreshVm({
    chrome: mockChrome,
    indexedDB: idbHarness.indexedDB,
  });
  const replayPending = await worker4.handleExtensionMessage(
    { type: "pending_save_login" },
    tab42PostRedirectSender
  );
  assert.equal(replayPending.hasPending, false);
  const replayConfirm = await worker4.handleExtensionMessage(
    { type: "confirm_pending_save_login" },
    tab42PostRedirectSender
  );
  assert.equal(replayConfirm.status, "error");
  assert.equal(replayConfirm.code, "expired");

  // 4. Enforce `<= 16` (`MAX_STAGED_TABS`) cap in `storage.session` and forward-secrecy key purge on full browser restart:
  for (let t = 100; t < 120; t += 1) {
    const tSender = {
      id: extId,
      frameId: 0,
      origin: "https://sso.example.com",
      url: "https://sso.example.com/login",
      tab: { id: t, url: "https://sso.example.com/login", title: `Tab ${t}` },
    };
    await worker4.handleExtensionMessage(
      {
        type: "stage_submitted_login",
        title: `Tab ${t}`,
        username: `user${t}@sso.example.com`,
        password: `PassForTab${t}!2026`,
      },
      tSender
    );
  }
  assert.equal(
    Object.keys(sessionMap.get("coyote_staged_logins_v1") || {}).length,
    16,
    "storage.session staged tabs strictly capped at <= 16"
  );
  assert.ok(
    idbHarness.inspectRecord(
      "coyote_browser_bridge_v1",
      "crypto_keys",
      "ephemeral_session_stage_key"
    )
  );

  // Simulate full browser quit & restart (`storage.session` wiped by browser, `indexedDB` retained on disk):
  sessionMap.clear();
  const worker5 = bootBackgroundWorkerInFreshVm({
    chrome: mockChrome,
    indexedDB: idbHarness.indexedDB,
  });
  // Flush microtasks for `reconcileSessionStageEpochOnBoot`:
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(
    idbHarness.inspectRecord(
      "coyote_browser_bridge_v1",
      "crypto_keys",
      "ephemeral_session_stage_key"
    ),
    null,
    "browser restart without coyote_session_epoch destroys previous session AES-GCM CryptoKey"
  );
  // Ensure worker5 handles messages cleanly after fresh-session boot:
  const emptyCheck = await worker5.handleExtensionMessage(
    { type: "pending_save_login" },
    tab42PostRedirectSender
  );
  assert.equal(emptyCheck.hasPending, false);
});

test("ADR-039 Slice 4: http://[::1]:8080/login on-demand scripting.executeScript injection and Firefox strict 1-arg storage.session parity", async () => {
  const idbHarness = createMockIndexedDbHarness();
  const localMap = new Map();
  const sessionMap = new Map();
  const secret = new Uint8Array(32).fill(0x91);
  const pairingId = "66667777-8888-4999-8aaa-bbbbccccdddd";
  const profileId = "00001111-2222-4333-8444-555566667777";
  const addonId = "security@coyotevault.com";
  const mozExtOrigin = "moz-extension://12345678-1234-1234-1234-123456789abc";
  const canonicalAddonOrigin = `moz-addon://${addonId}`;

  let ipv6TabHasReceiver = false;
  const injectedTargets = [];
  const deliveredTabMessages = [];
  const commandListeners = [];
  let sessionGetArity = 0;
  let sessionSetArity = 0;

  const ipv6Tab = {
    id: 99,
    url: "http://[::1]:8080/login",
    title: "Local Dev IPv6 Login",
  };

  const mockFirefoxBrowser = {
    runtime: {
      id: addonId,
      getURL: (rel) => `${mozExtOrigin}/${rel}`,
      sendNativeMessage: async (...args) => {
        if (args.length !== 2) {
          throw new TypeError("Firefox sendNativeMessage requires strictly 2 arguments");
        }
        const [, payload] = args;
        if (payload.op === "complete_pairing") {
          return {
            status: "pairing_completed",
            profile_id: profileId,
            pairing: {
              pairing_id: pairingId,
              profile_id: profileId,
              label: "Firefox 128 IPv6 Test",
            },
            pairing_secret_base64: bytesToBase64NoPad(secret),
          };
        }
        if (payload.op === "list_candidates") {
          assert.equal(payload.tab_origin, "http://[::1]:8080");
          return {
            status: "candidates",
            origin: "http://[::1]:8080",
            candidates: [{ item_id: "ipv6-item-1", title: "Local Dev", username: "dev@local" }],
          };
        }
        if (payload.op === "fill_credential") {
          assert.equal(payload.tab_origin, "http://[::1]:8080");
          const expectedSig = computeReferenceHmacBase64(secret, [
            "coyote-browser-hmac-v2",
            pairingId,
            profileId,
            canonicalAddonOrigin,
            String(payload.auth.seq),
            String(payload.auth.timestamp_ms),
            payload.auth.nonce_hex,
            "fill_credential",
            "http://[::1]:8080",
            payload.item_id,
            "",
            "",
            "",
            "",
            "",
            "",
          ]);
          assert.equal(payload.auth.signature_base64, expectedSig);
          return {
            status: "credential",
            item_id: payload.item_id,
            title: "Local Dev",
            username: "dev@local",
            password: "Ipv6LoopbackPass!2026",
            totp_code: null,
          };
        }
        return { status: "ok" };
      },
    },
    commands: {
      onCommand: {
        addListener(fn) {
          commandListeners.push(fn);
        },
      },
    },
    scripting: {
      executeScript: async (details) => {
        injectedTargets.push(details);
        if (details.target?.tabId === 99 && details.files?.[0] === "content.js") {
          ipv6TabHasReceiver = true;
        }
      },
    },
    storage: {
      local: {
        get: async (...args) => {
          if (args.length !== 1) throw new TypeError("Firefox storage.local.get takes 1 arg");
          return { [args[0]]: localMap.get(args[0]) };
        },
        set: async (...args) => {
          if (args.length !== 1) throw new TypeError("Firefox storage.local.set takes 1 arg");
          for (const [k, v] of Object.entries(args[0])) {
            localMap.set(k, JSON.parse(JSON.stringify(v)));
          }
        },
        remove: async (...args) => {
          if (args.length !== 1) throw new TypeError("Firefox storage.local.remove takes 1 arg");
          localMap.delete(args[0]);
        },
      },
      session: {
        get: async (...args) => {
          sessionGetArity = args.length;
          if (args.length !== 1) throw new TypeError("Firefox storage.session.get takes 1 arg");
          return { [args[0]]: sessionMap.get(args[0]) };
        },
        set: async (...args) => {
          sessionSetArity = args.length;
          if (args.length !== 1) throw new TypeError("Firefox storage.session.set takes 1 arg");
          for (const [k, v] of Object.entries(args[0])) {
            sessionMap.set(k, JSON.parse(JSON.stringify(v)));
          }
        },
        remove: async (...args) => {
          if (args.length !== 1) throw new TypeError("Firefox storage.session.remove takes 1 arg");
          sessionMap.delete(args[0]);
        },
      },
    },
    tabs: {
      query: async (...args) => {
        if (args.length !== 1) throw new TypeError("Firefox tabs.query takes 1 arg");
        return [ipv6Tab];
      },
      get: async (...args) => {
        if (args.length !== 1) throw new TypeError("Firefox tabs.get takes 1 arg");
        return args[0] === 99 ? ipv6Tab : null;
      },
      sendMessage: async (...args) => {
        if (args.length !== 3) throw new TypeError("Firefox tabs.sendMessage takes 3 args");
        const [tabId, msg, opts] = args;
        assert.equal(tabId, 99);
        assert.equal(opts?.frameId, 0);
        if (!ipv6TabHasReceiver) {
          throw new Error("Could not establish connection. Receiving end does not exist.");
        }
        deliveredTabMessages.push(msg);
        if (msg.type === "coyote_ping") {
          return { ok: true, origin: "http://[::1]:8080" };
        }
        if (msg.type === "apply_credential_fill") {
          return { ok: true, filledCount: 2 };
        }
        return { ok: true };
      },
    },
  };

  const worker = bootBackgroundWorkerInFreshVm({
    browser: mockFirefoxBrowser,
    indexedDB: idbHarness.indexedDB,
  });
  const popupSender = { id: addonId, url: `${mozExtOrigin}/popup.html` };

  await worker.handleExtensionMessage(
    { type: "complete_pairing", pairingCode: "falcon-harbor-linen-prism" },
    popupSender
  );

  // 1. Popup `fill_credential` on `http://[::1]:8080/login` injects `content.js` on demand via
  //    `scripting.executeScript` (without `"http://[::1]/*"` in `manifest.json`!) and fills!
  const fillRes = await worker.handleExtensionMessage(
    { type: "fill_credential", itemId: "ipv6-item-1", tabId: 99 },
    popupSender
  );
  assert.equal(fillRes.status, "filled");
  assert.equal(fillRes.filledCount, 2);
  assert.equal(injectedTargets.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(injectedTargets[0])), {
    target: { tabId: 99 },
    files: ["content.js"],
  });
  assert.ok(
    deliveredTabMessages.some(
      (m) => m.type === "apply_credential_fill" && m.expectedOrigin === "http://[::1]:8080"
    )
  );

  // 2. Keyboard shortcut `open-inline-autofill` on a fresh uninjected `http://[::1]:8080/login` tab
  //    also injects `content.js` on demand and sends `toggle_inline_popover`:
  ipv6TabHasReceiver = false;
  injectedTargets.length = 0;
  deliveredTabMessages.length = 0;
  assert.equal(commandListeners.length, 1);
  await commandListeners[0]("open-inline-autofill");
  assert.equal(injectedTargets.length, 1);
  assert.ok(
    deliveredTabMessages.some(
      (m) => m.type === "toggle_inline_popover" && m.expectedOrigin === "http://[::1]:8080"
    )
  );

  // 3. Form submission on `http://[::1]:8080/login` stages into Firefox `browser.storage.session`
  //    using strict 1-argument Promise arity, and `dismiss_pending_save_login` after a cold MV3
  //    reload removes the entry from `storage.session`!
  const ipv6TabSender = {
    id: addonId,
    frameId: 0,
    origin: "http://[::1]:8080",
    url: "http://[::1]:8080/login",
    tab: ipv6Tab,
  };
  const ipv6Stage = await worker.handleExtensionMessage(
    {
      type: "stage_submitted_login",
      title: "Local Dev IPv6",
      username: "newdev@local",
      password: "NewIpv6StagePass!2026",
    },
    ipv6TabSender
  );
  assert.equal(ipv6Stage.status, "staged");
  assert.equal(sessionGetArity, 1);
  assert.equal(sessionSetArity, 1);
  assert.ok(sessionMap.get("coyote_staged_logins_v1")?.["99"]);

  const reloadedFirefoxWorker = bootBackgroundWorkerInFreshVm({
    browser: mockFirefoxBrowser,
    indexedDB: idbHarness.indexedDB,
  });
  const dismissRes = await reloadedFirefoxWorker.handleExtensionMessage(
    { type: "dismiss_pending_save_login" },
    ipv6TabSender
  );
  assert.equal(dismissRes.status, "ok");
  assert.equal(
    sessionMap.get("coyote_staged_logins_v1"),
    undefined,
    "dismiss_pending_save_login after worker reload purges staged tab from storage.session"
  );
});

test("WASM classifier canonicalizes Unicode IDN hostnames via UTS #46 identically to vault-core", async () => {
  const wasmPath =
    process.env.COYOTE_TEST_WASM_PATH || path.join(EXT_DIR, "wasm/coyote_browser_wasm.wasm");
  const wasmExports = await loadClassifierWasm(fs.readFileSync(wasmPath));
  const idnResult = await classifyPageFieldsWithWasm(
    {
      tab_url: "https://münchen.de/login",
      focused_index: 0,
      inputs: [
        {
          index: 0,
          form_key: "f0",
          input_type: "password",
          autocomplete: "current-password",
          name: "pw",
          id_attr: "pw",
          placeholder: "",
          aria_label: "",
          label_text: "Password",
          visible: true,
          opacity_milli: 1000,
          width_px: 200,
          height_px: 36,
          left_px: 10,
          top_px: 10,
          readonly_or_disabled: false,
        },
      ],
    },
    wasmExports
  );
  assert.equal(idnResult.origin_eligible, true);
  assert.equal(idnResult.canonical_origin, "https://xn--mnchen-3ya.de");
  assert.equal(idnResult.display_host, "xn--mnchen-3ya.de");

  const insecureIdn = await classifyPageFieldsWithWasm(
    {
      tab_url: "http://münchen.de/login",
      focused_index: null,
      inputs: [],
    },
    wasmExports
  );
  assert.equal(insecureIdn.origin_eligible, false);
});

test("background worker reuses persistent runtime.connectNative port and recovers on disconnect", async () => {
  let connectCount = 0;
  let sendNativeFallbackCount = 0;
  const messageListeners = [];
  const disconnectListeners = [];
  const receivedOps = [];

  const mockPort = {
    postMessage(payload) {
      receivedOps.push(payload.op);
      queueMicrotask(() => {
        for (const fn of messageListeners) {
          fn({
            status: "bridge_state",
            daemon_running: true,
            state: "cold_locked",
            paired: false,
            pairing_revoked: false,
            biometric_unlock_available: false,
            simplelogin_configured: false,
          });
        }
      });
    },
    disconnect() {},
    onMessage: { addListener: (fn) => messageListeners.push(fn) },
    onDisconnect: { addListener: (fn) => disconnectListeners.push(fn) },
  };

  const mockChrome = {
    runtime: {
      id: "abcdefghijklmnopabcdefghijklmnop",
      getURL: (rel) => `chrome-extension://abcdefghijklmnopabcdefghijklmnop/${rel}`,
      connectNative: (host) => {
        assert.equal(host, "com.coyotevault.nm");
        connectCount += 1;
        return mockPort;
      },
      sendNativeMessage: () => {
        sendNativeFallbackCount += 1;
      },
    },
    storage: {
      local: { get: (_k, cb) => cb({}), set: (_o, cb) => cb?.(), remove: (_k, cb) => cb?.() },
      session: { get: (_k, cb) => cb({}), set: (_o, cb) => cb?.(), remove: (_k, cb) => cb?.() },
    },
  };

  const worker = bootBackgroundWorkerInFreshVm({ chrome: mockChrome });
  const r1 = await worker.handleExtensionMessage(
    { type: "bridge_status" },
    { id: "abcdefghijklmnopabcdefghijklmnop", url: mockChrome.runtime.getURL("popup.html") }
  );
  const r2 = await worker.handleExtensionMessage(
    { type: "bridge_status" },
    { id: "abcdefghijklmnopabcdefghijklmnop", url: mockChrome.runtime.getURL("popup.html") }
  );
  assert.equal(r1.daemon_running, true);
  assert.equal(r2.daemon_running, true);
  assert.equal(connectCount, 1, "sequential requests must reuse one connectNative port");
  assert.equal(sendNativeFallbackCount, 0);
  assert.deepEqual(receivedOps, ["status", "status"]);

  // Simulate host exit via onDisconnect -> next call reconnects cleanly.
  for (const fn of disconnectListeners) fn();
  const r3 = await worker.handleExtensionMessage(
    { type: "bridge_status" },
    { id: "abcdefghijklmnopabcdefghijklmnop", url: mockChrome.runtime.getURL("popup.html") }
  );
  assert.equal(r3.daemon_running, true);
  assert.equal(connectCount, 2, "disconnect must clear cached port so next call reconnects");
});

test("Chrome and Firefox manifests share byte-identical content_scripts including MAIN-world webauthn_page.js with conditional mediation passthrough", () => {
  const chromeManifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
  const firefoxManifest = JSON.parse(
    fs.readFileSync(path.join(EXT_DIR, "manifest.firefox.json"), "utf8")
  );
  assert.deepEqual(
    chromeManifest.content_scripts,
    firefoxManifest.content_scripts,
    "content_scripts must be identical across Chrome and Firefox MV3 manifests"
  );
  assert.equal(chromeManifest.content_scripts.length, 2);
  const wa = chromeManifest.content_scripts[1];
  assert.deepEqual(wa.js, ["webauthn_page.js"]);
  assert.equal(wa.run_at, "document_start");
  assert.equal(wa.all_frames, false);
  assert.equal(wa.world, "MAIN");
  assert.ok(!wa.matches.some((m) => m.includes("[::1]")));

  const waSrc = fs.readFileSync(path.join(EXT_DIR, "webauthn_page.js"), "utf8");
  assert.ok(waSrc.includes('options.mediation === "conditional"'));
  assert.ok(waSrc.includes("reply?.passthrough"));
  assert.ok(waSrc.includes("client_data_json_b64url"));
  assert.ok(!waSrc.includes('postMessage(\n        {\n          source: PAGE_SOURCE,\n          requestId,\n          action,\n          payload,\n        },\n        "*"'));

  const contentSrc = fs.readFileSync(path.join(EXT_DIR, "content.js"), "utf8");
  assert.ok(contentSrc.includes('signRes?.status === "passkey_assertion"'));
  assert.ok(contentSrc.includes('createRes?.status === "passkey_created"'));
  assert.ok(!contentSrc.includes('?.op === "passkey_assertion"'));
  assert.ok(!contentSrc.includes('?.op === "passkey_created"'));
  assert.equal(contentSrc.includes('res.code === "not_paired"'), true);
  assert.equal(contentSrc.includes('res.code === "daemon_offline"'), true);
  assert.equal(contentSrc.includes('domErrorName: "SecurityError"'), true);
  assert.ok(contentSrc.includes("PASSKEY_CLICK_ACTIVATION_DELAY_MS"));
  assert.ok(contentSrc.includes("event.origin !== expectedOrigin"));
  assert.ok(contentSrc.includes("PASSKEY_REQUEST_ID_RE.test(requestId)"));
});

test("webauthn_page.js returns WebIDL-branded PublicKeyCredential and AuthenticatorResponse instances over strict getter-only prototypes", async () => {
  const waSrc = fs.readFileSync(path.join(EXT_DIR, "webauthn_page.js"), "utf8");
  const listeners = new Map();
  let origCreateCalls = 0;
  let origGetCalls = 0;

  // Simulate strict WebIDL constructors whose prototype getters throw Illegal invocation when
  // accessed via the prototype (and are getter-only / non-writable on prototype).
  function Credential() {}
  function PublicKeyCredential() {
    throw new TypeError("Illegal constructor");
  }
  PublicKeyCredential.prototype = Object.create(Credential.prototype);
  PublicKeyCredential.prototype.constructor = PublicKeyCredential;
  for (const prop of ["id", "rawId", "type", "authenticatorAttachment", "response"]) {
    Object.defineProperty(PublicKeyCredential.prototype, prop, {
      get() {
        throw new TypeError(`Illegal invocation: PublicKeyCredential.${prop}`);
      },
      enumerable: true,
      configurable: true,
    });
  }
  PublicKeyCredential.prototype.getClientExtensionResults = function () {
    throw new TypeError("Illegal invocation: getClientExtensionResults");
  };
  PublicKeyCredential.prototype.toJSON = function () {
    throw new TypeError("Illegal invocation: toJSON");
  };

  function AuthenticatorResponse() {}
  function AuthenticatorAttestationResponse() {
    throw new TypeError("Illegal constructor");
  }
  AuthenticatorAttestationResponse.prototype = Object.create(AuthenticatorResponse.prototype);
  AuthenticatorAttestationResponse.prototype.constructor = AuthenticatorAttestationResponse;
  for (const prop of ["clientDataJSON", "attestationObject"]) {
    Object.defineProperty(AuthenticatorAttestationResponse.prototype, prop, {
      get() {
        throw new TypeError(`Illegal invocation: AuthenticatorAttestationResponse.${prop}`);
      },
      enumerable: true,
      configurable: true,
    });
  }
  AuthenticatorAttestationResponse.prototype.getAuthenticatorData = function () {
    throw new TypeError("Illegal invocation: getAuthenticatorData");
  };
  AuthenticatorAttestationResponse.prototype.getPublicKey = function () {
    throw new TypeError("Illegal invocation: getPublicKey");
  };
  AuthenticatorAttestationResponse.prototype.getPublicKeyAlgorithm = function () {
    throw new TypeError("Illegal invocation: getPublicKeyAlgorithm");
  };
  AuthenticatorAttestationResponse.prototype.getTransports = function () {
    throw new TypeError("Illegal invocation: getTransports");
  };

  function AuthenticatorAssertionResponse() {
    throw new TypeError("Illegal constructor");
  }
  AuthenticatorAssertionResponse.prototype = Object.create(AuthenticatorResponse.prototype);
  AuthenticatorAssertionResponse.prototype.constructor = AuthenticatorAssertionResponse;
  for (const prop of ["clientDataJSON", "authenticatorData", "signature", "userHandle"]) {
    Object.defineProperty(AuthenticatorAssertionResponse.prototype, prop, {
      get() {
        throw new TypeError(`Illegal invocation: AuthenticatorAssertionResponse.${prop}`);
      },
      enumerable: true,
      configurable: true,
    });
  }

  let nextBridgeReply = null;
  let vmWindow = null;
  const sandboxWindow = {
    location: { origin: "https://auth.example.com", hostname: "auth.example.com" },
    document: { title: "Example Auth" },
    crypto: globalThis.crypto,
    btoa: globalThis.btoa,
    atob: globalThis.atob,
    DOMException: globalThis.DOMException,
    setTimeout: globalThis.setTimeout,
    clearTimeout: globalThis.clearTimeout,
    Credential,
    PublicKeyCredential,
    AuthenticatorResponse,
    AuthenticatorAttestationResponse,
    AuthenticatorAssertionResponse,
    navigator: {
      credentials: {
        async create(opts) {
          origCreateCalls += 1;
          return { nativeCreate: true, opts };
        },
        async get(opts) {
          origGetCalls += 1;
          return { nativeGet: true, opts };
        },
      },
    },
    addEventListener(type, fn) {
      const list = listeners.get(type) || [];
      list.push(fn);
      listeners.set(type, list);
    },
    postMessage(msg, targetOrigin) {
      assert.equal(targetOrigin, "https://auth.example.com");
      if (msg.source !== "coyote-webauthn-page" || msg.action === "cancel") return;
      const reply = nextBridgeReply(msg);
      queueMicrotask(() => {
        for (const fn of listeners.get("message") || []) {
          fn({
            source: vmWindow,
            origin: "https://auth.example.com",
            data: { source: "coyote-webauthn-content", requestId: msg.requestId, ...reply },
          });
        }
      });
    },
  };
  const ctx = vm.createContext(sandboxWindow);
  vmWindow = vm.runInContext("this.window = this; this.top = this; this;", ctx);

  vm.runInContext(`"use strict";\n${waSrc}`, ctx);

  // 1. Registration returns a branded `PublicKeyCredential` + `AuthenticatorAttestationResponse`.
  const sampleB64 = "AQIDBA";
  nextBridgeReply = (msg) => {
    assert.equal(msg.action, "create");
    return {
      ok: true,
      data: {
        credential_id_b64url: sampleB64,
        client_data_json_b64url: sampleB64,
        attestation_object_b64url: sampleB64,
        authenticator_data_b64url: sampleB64,
        public_key_cose_b64url: sampleB64,
        algorithm: "es256",
      },
    };
  };
  const created = await sandboxWindow.navigator.credentials.create({
    publicKey: {
      rp: { id: "example.com", name: "Example" },
      user: { id: new Uint8Array([1, 2, 3, 4]), name: "alice@example.com", displayName: "Alice" },
      challenge: new Uint8Array(32).fill(7),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    },
  });
  assert.equal(created instanceof PublicKeyCredential, true);
  assert.equal(created instanceof Credential, true);
  assert.equal(created.response instanceof AuthenticatorAttestationResponse, true);
  assert.equal(created.response instanceof AuthenticatorResponse, true);
  assert.equal(created.id, sampleB64);
  assert.equal(created.type, "public-key");
  assert.equal(created.authenticatorAttachment, "platform");
  assert.equal(created.rawId.byteLength, 4);
  assert.equal(created.response.getPublicKeyAlgorithm(), -7);
  assert.deepEqual(Array.from(created.response.getTransports()), ["internal", "hybrid"]);
  assert.equal(created.response.getAuthenticatorData().byteLength, 4);
  assert.equal(created.response.getPublicKey().byteLength, 4);
  assert.deepEqual(JSON.parse(JSON.stringify(created.getClientExtensionResults())), {});
  assert.equal(created.toJSON().response.publicKeyAlgorithm, -7);

  // 2. Assertion returns a branded `PublicKeyCredential` + `AuthenticatorAssertionResponse`.
  nextBridgeReply = (msg) => {
    assert.equal(msg.action, "get");
    return {
      ok: true,
      data: {
        credential_id_b64url: sampleB64,
        client_data_json_b64url: sampleB64,
        authenticator_data_b64url: sampleB64,
        signature_b64url: sampleB64,
        user_handle_b64url: sampleB64,
      },
    };
  };
  const asserted = await sandboxWindow.navigator.credentials.get({
    publicKey: {
      rpId: "example.com",
      challenge: new Uint8Array(32).fill(9),
    },
  });
  assert.equal(asserted instanceof PublicKeyCredential, true);
  assert.equal(asserted.response instanceof AuthenticatorAssertionResponse, true);
  assert.equal(asserted.response instanceof AuthenticatorResponse, true);
  assert.equal(asserted.response.signature.byteLength, 4);
  assert.equal(asserted.response.userHandle.byteLength, 4);
  assert.equal(asserted.toJSON().response.signature, sampleB64);

  // 3. Conditional mediation, non-empty hardware-key/oversized `allowCredentials`, and explicit
  //    `{ passthrough: true }` delegate to native credentials API without hijacking the ceremony.
  const condRes = await sandboxWindow.navigator.credentials.get({
    mediation: "conditional",
    publicKey: { rpId: "example.com", challenge: new Uint8Array(16).fill(1) },
  });
  assert.equal(condRes.nativeGet, true);
  assert.equal(origGetCalls, 1);

  let bridgeCalledForHardwareAllow = false;
  nextBridgeReply = () => {
    bridgeCalledForHardwareAllow = true;
    return { ok: true, data: {} };
  };
  const hwKeyRes = await sandboxWindow.navigator.credentials.get({
    publicKey: {
      rpId: "example.com",
      challenge: new Uint8Array(16).fill(4),
      allowCredentials: [{ type: "public-key", id: new Uint8Array(128).fill(5) }],
    },
  });
  assert.equal(hwKeyRes.nativeGet, true);
  assert.equal(bridgeCalledForHardwareAllow, false);
  assert.equal(origGetCalls, 2);

  const overCapAllow = Array.from({ length: 65 }, (_, i) => ({
    type: "public-key",
    id: new Uint8Array([i + 1, 2, 3, 4]),
  }));
  const overCapRes = await sandboxWindow.navigator.credentials.get({
    publicKey: {
      rpId: "example.com",
      challenge: new Uint8Array(16).fill(6),
      allowCredentials: overCapAllow,
    },
  });
  assert.equal(overCapRes.nativeGet, true);
  assert.equal(bridgeCalledForHardwareAllow, false);
  assert.equal(origGetCalls, 3);

  // Mixed `allowCredentials` (60 external >96-byte hardware keys + 10 Coyote-sized 32-byte IDs)
  // skips external IDs without O(byteLength) string work and forwards strictly the 10 IDs.
  let receivedMixedAllowIds = null;
  nextBridgeReply = (msg) => {
    receivedMixedAllowIds = msg.payload.allowCredentialIds;
    return {
      ok: true,
      data: {
        credential_id_b64url: sampleB64,
        client_data_json_b64url: sampleB64,
        authenticator_data_b64url: sampleB64,
        signature_b64url: sampleB64,
        user_handle_b64url: sampleB64,
      },
    };
  };
  const mixedAllow = [
    ...Array.from({ length: 60 }, (_, i) => ({
      type: "public-key",
      id: new Uint8Array(128).fill((i + 1) & 0xff),
    })),
    ...Array.from({ length: 10 }, (_, i) => ({
      type: "public-key",
      id: new Uint8Array(32).fill(i + 1),
    })),
  ];
  const mixedGetRes = await sandboxWindow.navigator.credentials.get({
    publicKey: {
      rpId: "example.com",
      challenge: new Uint8Array(16).fill(12),
      allowCredentials: mixedAllow,
    },
  });
  assert.equal(mixedGetRes instanceof PublicKeyCredential, true);
  assert.equal(Array.isArray(receivedMixedAllowIds), true);
  assert.equal(receivedMixedAllowIds.length, 10);
  assert.equal(origGetCalls, 3);

  // Malformed or non-Array `allowCredentials` delegates directly to `origGet(options)` rather
  // than dropping invalid entries.
  let bridgeCalledForMalformedAllow = false;
  nextBridgeReply = () => {
    bridgeCalledForMalformedAllow = true;
    return { ok: true, data: {} };
  };
  for (const badAllow of [
    new Set([{ type: "public-key", id: new Uint8Array([1, 2, 3, 4]) }]),
    [
      { type: "public-key", id: new Uint8Array([1, 2, 3, 4]) },
      { type: "public-key", id: "not-buffer" },
    ],
    [{ type: "public-key", id: new Uint8Array(0) }],
  ]) {
    const res = await sandboxWindow.navigator.credentials.get({
      publicKey: {
        rpId: "example.com",
        challenge: new Uint8Array(16).fill(13),
        allowCredentials: badAllow,
      },
    });
    assert.equal(res.nativeGet, true);
  }
  assert.equal(bridgeCalledForMalformedAllow, false);
  assert.equal(origGetCalls, 6);

  nextBridgeReply = () => ({ passthrough: true });
  const passCreate = await sandboxWindow.navigator.credentials.create({
    publicKey: {
      rp: { id: "example.com", name: "Example" },
      user: { id: new Uint8Array([1, 2]), name: "bob@example.com", displayName: "Bob" },
      challenge: new Uint8Array(16).fill(2),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    },
  });
  assert.equal(passCreate.nativeCreate, true);
  assert.equal(origCreateCalls, 1);

  // Oversized `excludeCredentials` (> 64 Coyote-sized IDs) delegates cleanly to native WebAuthn
  // without hitting `coyoted`'s 64-ID cap, whereas external >128-char hardware-key IDs are
  // filtered out so mixed lists with <= 64 Coyote-sized IDs still proceed through the bridge.
  let bridgeCalledForOverCapExclude = false;
  nextBridgeReply = () => {
    bridgeCalledForOverCapExclude = true;
    return { ok: true, data: {} };
  };
  const overCapExclude = Array.from({ length: 65 }, (_, i) => ({
    type: "public-key",
    id: new Uint8Array([i + 1, 9, 8, 7]),
  }));
  const overCapCreateRes = await sandboxWindow.navigator.credentials.create({
    publicKey: {
      rp: { id: "example.com", name: "Example" },
      user: { id: new Uint8Array([1, 2]), name: "carol@example.com", displayName: "Carol" },
      challenge: new Uint8Array(16).fill(8),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: overCapExclude,
    },
  });
  assert.equal(overCapCreateRes.nativeCreate, true);
  assert.equal(bridgeCalledForOverCapExclude, false);
  assert.equal(origCreateCalls, 2);

  let receivedMixedExcludeIds = null;
  nextBridgeReply = (msg) => {
    receivedMixedExcludeIds = msg.payload.excludeCredentialIds;
    return {
      ok: true,
      data: {
        credential_id_b64url: sampleB64,
        client_data_json_b64url: sampleB64,
        attestation_object_b64url: sampleB64,
        authenticator_data_b64url: sampleB64,
        public_key_cose_b64url: sampleB64,
        algorithm: "es256",
      },
    };
  };
  const mixedExclude = [
    ...Array.from({ length: 60 }, (_, i) => ({
      type: "public-key",
      id: new Uint8Array(128).fill((i + 1) & 0xff),
    })),
    ...Array.from({ length: 10 }, (_, i) => ({
      type: "public-key",
      id: new Uint8Array(32).fill(i + 1),
    })),
  ];
  const mixedCreateRes = await sandboxWindow.navigator.credentials.create({
    publicKey: {
      rp: { id: "example.com", name: "Example" },
      user: { id: new Uint8Array([3, 4]), name: "dave@example.com", displayName: "Dave" },
      challenge: new Uint8Array(16).fill(10),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: mixedExclude,
    },
  });
  assert.equal(mixedCreateRes instanceof PublicKeyCredential, true);
  assert.equal(Array.isArray(receivedMixedExcludeIds), true);
  assert.equal(receivedMixedExcludeIds.length, 10);
  assert.equal(origCreateCalls, 2);

  // Malformed or non-Array `excludeCredentials` (`Set`, `null` entry, string `id`, 0-byte buffer)
  // must delegate directly to `origCreate(options)` instead of dropping entries and bypassing
  // WebAuthn `InvalidStateError` deduplication / WebIDL validation.
  let bridgeCalledForMalformedExclude = false;
  nextBridgeReply = () => {
    bridgeCalledForMalformedExclude = true;
    return { ok: true, data: {} };
  };
  for (const badExclude of [
    new Set([{ type: "public-key", id: new Uint8Array([1, 2, 3, 4]) }]),
    [null],
    [{ type: "public-key", id: "not-a-buffer-source" }],
    [{ type: "public-key", id: new Uint8Array(0) }],
  ]) {
    const res = await sandboxWindow.navigator.credentials.create({
      publicKey: {
        rp: { id: "example.com", name: "Example" },
        user: { id: new Uint8Array([3, 4]), name: "eve@example.com", displayName: "Eve" },
        challenge: new Uint8Array(16).fill(11),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: badExclude,
      },
    });
    assert.equal(res.nativeCreate, true);
  }
  assert.equal(bridgeCalledForMalformedExclude, false);
  assert.equal(origCreateCalls, 6);

  // 4. Even if page scripts tamper with `Object.prototype` (e.g. `get` trap) or clobber
  //    `PublicKeyCredential.prototype` after `document_start`, cached prototypes & null-proto
  //    descriptors still construct valid WebIDL-branded credentials cleanly.
  vm.runInContext(
    'Object.defineProperty(Object.prototype, "get", { value: () => "evil", configurable: true }); PublicKeyCredential.prototype = "tampered";',
    ctx
  );
  nextBridgeReply = () => ({
    ok: true,
    data: {
      credential_id_b64url: sampleB64,
      client_data_json_b64url: sampleB64,
      authenticator_data_b64url: sampleB64,
      signature_b64url: sampleB64,
      user_handle_b64url: sampleB64,
    },
  });
  const tamperedAssert = await sandboxWindow.navigator.credentials.get({
    publicKey: { rpId: "example.com", challenge: new Uint8Array(16).fill(3) },
  });
  assert.equal(tamperedAssert.response instanceof AuthenticatorAssertionResponse, true);
  assert.equal(tamperedAssert.id, sampleB64);
});

test("passkey_list_candidates returns canonical passkey_candidates status when allowCredentialIds exceeds cap", async () => {
  const extId = "abcdefghijklmnopabcdefghijklmnop";
  const tabSender = {
    id: extId,
    frameId: 0,
    origin: "https://github.com",
    url: "https://github.com/login",
    tab: { id: 91, url: "https://github.com/login", title: "GitHub" },
  };
  const overCapRes = await handleExtensionMessage(
    {
      type: "passkey_list_candidates",
      rpId: "github.com",
      allowCredentialIds: Array.from({ length: 65 }, (_, i) => `cred-${i}`),
    },
    tabSender
  );
  assert.deepEqual(overCapRes, {
    status: "passkey_candidates",
    origin: "https://github.com",
    rp_id: "github.com",
    candidates: [],
  });

  const externalOnlyRes = await handleExtensionMessage(
    {
      type: "passkey_list_candidates",
      rpId: "github.com",
      allowCredentialIds: ["x".repeat(160)],
    },
    tabSender
  );
  assert.deepEqual(externalOnlyRes, {
    status: "passkey_candidates",
    origin: "https://github.com",
    rp_id: "github.com",
    candidates: [],
  });
});
