// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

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

test("real compiled Rust WASM binary classifies login/2FA fields and blocks zero-opacity & negative-edge honeypots", async () => {
  const wasmPath =
    process.env.COYOTE_TEST_WASM_PATH || path.join(EXT_DIR, "wasm/coyote_browser_wasm.wasm");
  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmExports = await loadClassifierWasm(wasmBytes);

  const result = await classifyPageFieldsWithWasm(
    {
      tab_url: "https://accounts.example.com/signin",
      focused_index: 3,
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
          input_type: "email",
          autocomplete: "email",
          name: "email",
          id_attr: "login-email",
          placeholder: "",
          aria_label: "",
          max_length: null,
          visible: true,
          opacity_milli: 1000,
          width_px: 280,
          height_px: 38,
          left_px: 40,
          top_px: 120,
          readonly_or_disabled: false,
        },
        {
          index: 3,
          form_key: "f1",
          input_type: "password",
          autocomplete: "current-password",
          name: "password",
          id_attr: "login-pw",
          placeholder: "",
          aria_label: "",
          max_length: null,
          visible: true,
          opacity_milli: 1000,
          width_px: 280,
          height_px: 38,
          left_px: 40,
          top_px: 170,
          readonly_or_disabled: false,
        },
      ],
    },
    wasmExports
  );

  assert.equal(result.origin_eligible, true);
  assert.equal(result.canonical_origin, "https://accounts.example.com");
  assert.equal(result.fields[0].role, "blocked_honeypot");
  assert.equal(result.fields[0].show_badge, false);
  assert.equal(result.fields[1].role, "blocked_honeypot");
  assert.equal(result.fields[1].show_badge, false);
  assert.equal(result.fields[2].role, "email");
  assert.equal(result.fields[2].supports_alias, true);
  assert.equal(result.fields[3].role, "current_password");
  assert.equal(result.active_plan.username_index, 2);
  assert.equal(result.active_plan.current_password_index, 3);

  // Cleartext non-loopback HTTP is rejected by the Rust WASM classifier.
  const insecure = await classifyPageFieldsWithWasm(
    {
      tab_url: "http://accounts.example.com/signin",
      focused_index: 0,
      inputs: [],
    },
    wasmExports
  );
  assert.equal(insecure.origin_eligible, false);
});

test("WebCrypto 16-field length-prefixed HMAC-SHA256 v2 signer matches coyoted framing and frameId=0 rules", async () => {
  const secret = new Uint8Array(32).fill(0x5a);
  const secretBase64 = bytesToBase64NoPad(secret);
  const pairingId = "12345678-1234-4234-8234-1234567890ab";
  const profileId = "87654321-4321-4321-8321-ba0987654321";
  const extensionOrigin = resolveCanonicalExtensionOrigin({
    runtime: { id: "Coyote-Vault@Coyote.Security" },
  });
  assert.equal(extensionOrigin, "moz-addon://coyote-vault@coyote.security");

  const { generatorSpec: pwSpec } = normalizeAndFormatGeneratorSpec({
    mode: "password",
    length: 20,
    lowercase: false,
    uppercase: true,
    digits: true,
    symbols: false,
  });
  assert.equal(pwSpec, "pw:20:0:1:1:0");

  const header = await signBrowserRequest({
    pairingId,
    profileId,
    secretBase64,
    extensionOrigin,
    operation: "save_login",
    seq: 42,
    timestampMs: 1798700000123,
    nonceHex: "00112233445566778899aabbccddeeff",
    tabOrigin: "https://github.com",
    title: "GitHub\nSmuggleAttempt",
    username: "alice@example.com",
    password: "S3cret\nValue!",
  });

  const expectedFrame = encodeLengthPrefixedHmacFields([
    "coyote-browser-hmac-v2",
    pairingId,
    profileId,
    extensionOrigin,
    "42",
    "1798700000123",
    "00112233445566778899aabbccddeeff",
    "save_login",
    "https://github.com",
    "",
    "",
    "",
    "",
    "GitHub\nSmuggleAttempt",
    "alice@example.com",
    "S3cret\nValue!",
  ]);
  const nodeExpected = crypto
    .createHmac("sha256", Buffer.from(secret))
    .update(Buffer.from(expectedFrame))
    .digest("base64")
    .replace(/=+$/g, "");
  assert.equal(header.signature_base64, nodeExpected);
  assert.equal(header.seq, 42);

  // Any non-zero `frameId` (even same-origin iframe), missing `sender.url`, or opaque `"null"` `sender.origin` is blocked!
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
      url: "",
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
      origin: "https://bank.example.com",
      url: "https://bank.example.com/login",
      tab: { url: "https://bank.example.com/login" },
    }),
    "https://bank.example.com"
  );
});

test("handleExtensionMessage enforces sender.id, strict popup.html URL, tabs.get navigation TOCTOU, and frameId:0", async () => {
  const storageMap = new Map();
  let currentTabState = {
    id: 77,
    url: "https://github.com/login",
    title: "Sign in to GitHub",
  };
  let lastSentTabMessage = null;

  const secret = new Uint8Array(32).fill(0x33);
  const mockChrome = {
    runtime: {
      id: "abcdefghijklmnopabcdefghijklmnop",
      getURL: (rel) => `chrome-extension://abcdefghijklmnopabcdefghijklmnop/${rel}`,
      sendNativeMessage: async (_host, payload) => {
        if (payload.op === "complete_pairing") {
          return {
            status: "pairing_completed",
            profile_id: "11111111-2222-4333-8444-555555555555",
            pairing: {
              pairing_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
              profile_id: "11111111-2222-4333-8444-555555555555",
              label: "Chrome MacBook",
            },
            pairing_secret_base64: bytesToBase64NoPad(secret),
          };
        }
        if (payload.op === "fill_credential") {
          // Simulate tab navigating to an attacker domain while daemon RPC was in flight!
          if (currentTabState.simulateMidFlightNavigation) {
            currentTabState = {
              id: 77,
              url: "https://phish.evil.example/steal",
              title: "Evil",
            };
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
        return { status: "generated_secret", value: "GeneratedValue!2026" };
      },
    },
    storage: {
      local: {
        get: async (key) => ({ [key]: storageMap.get(key) }),
        set: async (obj) => {
          for (const [k, v] of Object.entries(obj)) storageMap.set(k, v);
        },
        remove: async (key) => storageMap.delete(key),
      },
    },
    tabs: {
      query: async () => [{ id: 77, url: "https://github.com/login", title: "GitHub" }],
      get: async () => currentTabState,
      sendMessage: async (tabId, msg, opts) => {
        lastSentTabMessage = { tabId, msg, opts };
      },
    },
  };

  const prevChrome = globalThis.chrome;
  globalThis.chrome = mockChrome;
  try {
    // 1. Foreign extension sender is rejected immediately.
    const foreign = await handleExtensionMessage(
      { type: "unlock_biometric" },
      { id: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", url: "chrome-extension://other/popup.html" }
    );
    assert.equal(foreign.code, "forbidden_sender");

    // 2. Tabless non-popup sender (`options.html` or `about:blank`) cannot pair, unlock, or generate secrets!
    const spoofedPopup = {
      id: "abcdefghijklmnopabcdefghijklmnop",
      url: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/background.html",
    };
    assert.equal(
      (await handleExtensionMessage({ type: "complete_pairing", pairingCode: "a-b-c-d" }, spoofedPopup))
        .code,
      "forbidden"
    );
    assert.equal(
      (await handleExtensionMessage({ type: "unlock_biometric" }, spoofedPopup)).code,
      "forbidden"
    );
    assert.equal(
      (await handleExtensionMessage({ type: "generate_secret" }, spoofedPopup)).code,
      "forbidden"
    );

    // 3. Genuine popup caller completes pairing and stores `profileId`.
    const realPopupSender = {
      id: "abcdefghijklmnopabcdefghijklmnop",
      url: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
    };
    const pairedResp = await handleExtensionMessage(
      { type: "complete_pairing", pairingCode: "acorn-brisk-cobalt-ember" },
      realPopupSender
    );
    assert.equal(pairedResp.status, "paired");
    assert.equal(pairedResp.profile_id, "11111111-2222-4333-8444-555555555555");

    // 4. Mid-flight tab navigation aborts fill with `tab_origin_changed` and NEVER sends secrets to the tab!
    currentTabState.simulateMidFlightNavigation = true;
    const navAborted = await handleExtensionMessage(
      { type: "fill_credential", itemId: "99999999-9999-4999-8999-999999999999" },
      realPopupSender
    );
    assert.equal(navAborted.code, "tab_origin_changed");
    assert.equal(lastSentTabMessage, null);

    // 5. Intact top-level tab origin delivers fill strictly with `{ frameId: 0 }`.
    currentTabState = { id: 77, url: "https://github.com/login", title: "GitHub" };
    const filled = await handleExtensionMessage(
      { type: "fill_credential", itemId: "99999999-9999-4999-8999-999999999999" },
      realPopupSender
    );
    assert.equal(filled.status, "filled");
    assert.deepEqual(lastSentTabMessage.opts, { frameId: 0 });
    assert.equal(lastSentTabMessage.msg.expectedOrigin, "https://github.com");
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
        id: "coyote-vault@coyote.security",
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
            state: "cold_locked",
          };
        },
      },
      storage: {
        session: {
          get: async () => ({}),
          set: async () => {},
          remove: async () => {},
        },
      },
    };
    const popupSender = {
      id: "coyote-vault@coyote.security",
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

test("Chrome and Firefox MV3 manifests enforce all_frames:false, connect-src 'self', and zero core vault crypto", () => {
  const chromeManifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
  const firefoxManifest = JSON.parse(
    fs.readFileSync(path.join(EXT_DIR, "manifest.firefox.json"), "utf8")
  );

  for (const manifest of [chromeManifest, firefoxManifest]) {
    assert.equal(manifest.manifest_version, 3);
    assert.equal(manifest.content_scripts[0].all_frames, false);
    assert.ok(manifest.content_security_policy.extension_pages.includes("connect-src 'self'"));
  }
  assert.equal(
    firefoxManifest.browser_specific_settings.gecko.id,
    "coyote-vault@coyote.security"
  );

  for (const file of ["background.js", "content.js", "popup.js", "popup.html", "wasm_loader.js"]) {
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
});
