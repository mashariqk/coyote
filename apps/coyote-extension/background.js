// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Coyote Vault Manifest V3 Background Worker (Chrome Service Worker & Firefox Event Page).
 *
 * Security invariants:
 * - Holds zero vault databases, zero vault encryption keys, and zero core cipher or KDF logic,
 *   and makes zero external network requests (`connect-src 'self'` strictly for packaged `.wasm`).
 * - Signs every paired Native Messaging request to `com.coyote.vault.nm` with WebCrypto
 *   `HMAC-SHA256` (`coyote-browser-hmac-v2`) using 16 little-endian `u32`-length-prefixed fields
 *   bound to `(pairing_id, profile_id, canonical_extension_origin, seq, timestamp_ms, nonce_hex, ...)`
 *   with a strictly serialized `+1` sequence counter persisted in `storage.local`.
 * - Derives autofill `tab_origin` exclusively from browser-verified top-level `frameId === 0`
 *   senders and probes content-script liveness before decrypting credentials so unreachable tabs
 *   never consume a `10-in-10s` Velocity Guard slot.
 */

import { classifyPageFieldsWithWasm } from "./wasm_loader.js";

export const NATIVE_HOST_NAME = "com.coyote.vault.nm";
const PAIRING_STORAGE_KEY = "coyote_pairing_v2";
const MAX_STAGED_TABS = 16;
const STAGED_LOGIN_TTL_MS = 60_000;

let rpcMutexTail = Promise.resolve();
let standaloneFallbackSeq = 0;

/**
 * Volatile per-boot 32-byte salt used to hash recently autofilled `(origin, username, password)`
 * tuples so autofilled passwords are never retained in plaintext RAM.
 */
const ephemeralAutofillSalt = (() => {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytes;
})();

/** @type {Map<number, { origin: string, digestHex: string, expiresAt: number, timerId: any }>} */
const recentAutofillsByTab = new Map();

/**
 * @type {Map<number, {
 *   origin: string,
 *   hostname: string,
 *   title: string,
 *   step1Username: string,
 *   username: string,
 *   passwordBytes: Uint8Array,
 *   hasCompleteLogin: boolean,
 *   savingInFlight?: boolean,
 *   expiresAt: number,
 *   timerId: any
 * }>}
 */
const stagedLoginsByTab = new Map();

/** @type {Set<number>} */
const badgedTabIds = new Set();

let badgeShowingLocked = false;

/**
 * Resolves the active WebExtension API namespace (`browser` on Firefox, `chrome` on Chromium).
 * @returns {object | null} WebExtension API object or `null` in headless unit tests.
 */
function extApi() {
  return globalThis.browser || globalThis.chrome || null;
}

/**
 * Serializes all authenticated Native Messaging operations through a single FIFO Promise mutex
 * so concurrent popup and content-script requests never race `nextSeq` in `storage.local` or
 * arrive out of order at `coyoted`.
 * @template T
 * @param {() => Promise<T>} taskFn - Async operation to execute inside the mutex.
 * @returns {Promise<T>} Result of `taskFn`.
 */
function enqueueAuthenticatedRpc(taskFn) {
  const run = rpcMutexTail.then(taskFn, taskFn);
  rpcMutexTail = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

/**
 * Computes the canonical lowercase caller extension origin matching `coyote-nm-host` `argv`:
 * - Chromium: `chrome-extension://<32-char-id>`
 * - Firefox: `moz-addon://<gecko-addon-id>` (or `moz-extension://<uuid>` if `runtime.id` is a UUID)
 * @param {object | null} [apiOverride] - Optional mocked extension API for tests.
 * @returns {string} Canonical extension origin without trailing slash.
 */
export function resolveCanonicalExtensionOrigin(apiOverride = null) {
  const api = apiOverride || extApi();
  const runtimeId = String(api?.runtime?.id || "").trim().toLowerCase();
  const locProtocol = globalThis.location?.protocol || "";
  if (locProtocol === "moz-extension:" || runtimeId.includes("@") || runtimeId.startsWith("{")) {
    if (runtimeId.includes("@") || runtimeId.startsWith("{")) {
      return `moz-addon://${runtimeId}`;
    }
    return `moz-extension://${runtimeId}`;
  }
  return `chrome-extension://${runtimeId}`;
}

/**
 * Decodes an unpadded or padded Base64 string into a `Uint8Array`.
 * @param {string} base64Text - Base64 input string.
 * @returns {Uint8Array} Decoded raw bytes.
 */
export function base64ToBytes(base64Text) {
  const normalized = base64Text.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Decodes a 64-character hexadecimal secret string into a 32-byte `Uint8Array`.
 * @param {string} hexText - 64-character hex string.
 * @returns {Uint8Array} Decoded 32-byte array.
 */
function hexToBytes(hexText) {
  const clean = hexText.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Encodes a `Uint8Array` into unpadded standard Base64 (`STANDARD_NO_PAD`).
 * @param {Uint8Array} bytes - Raw byte array.
 * @returns {string} Unpadded Base64 string.
 */
export function bytesToBase64NoPad(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/=+$/g, "");
}

/**
 * Formats a `Uint8Array` as a lowercase hexadecimal string.
 * @param {Uint8Array} bytes - Byte buffer.
 * @returns {string} Lowercase hex representation.
 */
function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Samples 16 CSPRNG bytes and formats them as a 32-character lowercase hexadecimal nonce.
 * @returns {string} 32-character lowercase hex string.
 */
export function generateNonceHex32() {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

/**
 * Normalizes a generator specification object and formats its canonical `coyote-browser-hmac-v2`
 * field #12 string matching `coyote_vault_daemon::browser_bridge::canonical_generator_spec`.
 * @param {object} rawKind - Generator kind object (`mode: "password" | "passphrase"`).
 * @returns {{ normalizedKind: object, generatorSpec: string }} Normalized wire object and canonical HMAC string.
 */
export function normalizeAndFormatGeneratorSpec(rawKind) {
  if (rawKind && rawKind.mode === "passphrase") {
    const wordCount = Number(rawKind.word_count) || 5;
    const capitalize = rawKind.capitalize !== false;
    const includeDigit = rawKind.include_digit !== false;
    return {
      normalizedKind: {
        mode: "passphrase",
        word_count: wordCount,
        capitalize,
        include_digit: includeDigit,
      },
      generatorSpec: `pp:${wordCount}:2d:${capitalize ? 1 : 0}:${includeDigit ? 1 : 0}`,
    };
  }
  const length = Number(rawKind?.length) || 24;
  const lowercase = rawKind?.lowercase !== false;
  const uppercase = rawKind?.uppercase !== false;
  const digits = rawKind?.digits !== false;
  const symbols = rawKind?.symbols !== false;
  return {
    normalizedKind: {
      mode: "password",
      length,
      uppercase,
      lowercase,
      digits,
      symbols,
    },
    generatorSpec: `pw:${length}:${lowercase ? 1 : 0}:${uppercase ? 1 : 0}:${digits ? 1 : 0}:${symbols ? 1 : 0}`,
  };
}

/**
 * Encodes 16 ordered strings into canonical `u32` little-endian length-prefixed framing
 * (`u32_le(byte_len) || utf8_bytes`), matching `compute_browser_request_hmac` byte-for-byte.
 * @param {Array<string>} fields - Exact 16-element array of canonical string fields.
 * @returns {Uint8Array} Coalesced frame buffer (caller must `.fill(0)` after signing).
 */
export function encodeLengthPrefixedHmacFields(fields) {
  const encoder = new TextEncoder();
  const encodedParts = fields.map((field) => encoder.encode(String(field ?? "")));
  let totalBytes = 0;
  for (const part of encodedParts) {
    totalBytes += 4 + part.byteLength;
  }
  const frame = new Uint8Array(totalBytes);
  const view = new DataView(frame.buffer);
  let offset = 0;
  for (const part of encodedParts) {
    view.setUint32(offset, part.byteLength, true);
    offset += 4;
    frame.set(part, offset);
    offset += part.byteLength;
    part.fill(0);
  }
  return frame;
}

/**
 * Signs a Native Messaging request envelope using WebCrypto `HMAC-SHA256` (`coyote-browser-hmac-v2`)
 * over all 16 length-prefixed request fields, matching `compute_browser_request_hmac` in Rust.
 * @param {object} params - Signing parameters.
 * @param {string} params.pairingId - Paired browser UUID.
 * @param {string} params.profileId - Bound vault profile UUID.
 * @param {string} [params.secretBase64] - 32-byte unpadded Base64 HMAC secret.
 * @param {string} [params.secretHex] - Optional 64-hex HMAC secret alternative for tests.
 * @param {string} params.extensionOrigin - Canonical lowercase extension origin.
 * @param {string} params.operation - Canonical operation name.
 * @param {number} [params.seq] - Monotonic sequence number (`>= 1`).
 * @param {number} [params.timestampMs] - Signed Unix timestamp in milliseconds.
 * @param {string} [params.nonceHex] - 32-character lowercase hex nonce.
 * @param {string} [params.tabOrigin] - Verified tab origin (or `""`).
 * @param {string} [params.targetId] - Target item UUID (or `""`).
 * @param {string} [params.searchQuery] - Candidate filter query (or `""`).
 * @param {string} [params.generatorSpec] - Canonical generator spec (or `""`).
 * @param {string} [params.aliasKind] - Requested alias kind `"word"` or `"uuid"` (or `""`).
 * @param {string} [params.title] - Login title on `save_login` (or `""`).
 * @param {string} [params.username] - Login username on `save_login` (or `""`).
 * @param {string} [params.password] - Login password on `save_login` (or `""`).
 * @returns {Promise<object>} `NmAuthHeader` `{ pairing_id, seq, timestamp_ms, nonce_hex, signature_base64 }`.
 */
export async function signBrowserRequest({
  pairingId,
  profileId,
  secretBase64 = "",
  secretHex = "",
  extensionOrigin,
  operation,
  seq,
  timestampMs = Date.now(),
  nonceHex = generateNonceHex32(),
  tabOrigin = "",
  targetId = "",
  searchQuery = "",
  generatorSpec = "",
  aliasKind = "",
  title = "",
  username = "",
  password = "",
}) {
  const effectiveSeq =
    typeof seq === "number" && Number.isSafeInteger(seq) && seq >= 1
      ? seq
      : (standaloneFallbackSeq += 1);
  const rawKey = secretBase64 ? base64ToBytes(secretBase64) : hexToBytes(secretHex);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  rawKey.fill(0);

  const cleanPairingId = String(pairingId).trim().toLowerCase();
  const cleanProfileId = String(profileId).trim().toLowerCase();
  const cleanNonce = String(nonceHex).trim().toLowerCase();
  const frame = encodeLengthPrefixedHmacFields([
    "coyote-browser-hmac-v2",
    cleanPairingId,
    cleanProfileId,
    extensionOrigin,
    String(effectiveSeq),
    String(timestampMs),
    cleanNonce,
    operation,
    tabOrigin,
    targetId,
    searchQuery,
    generatorSpec,
    aliasKind,
    title,
    username,
    password,
  ]);
  try {
    const sigBuf = await crypto.subtle.sign("HMAC", cryptoKey, frame);
    return {
      pairing_id: cleanPairingId,
      seq: effectiveSeq,
      timestamp_ms: timestampMs,
      nonce_hex: cleanNonce,
      signature_base64: bytesToBase64NoPad(new Uint8Array(sigBuf)),
    };
  } finally {
    frame.fill(0);
  }
}

/**
 * Verifies that a content-script `sender` is strictly the top-level document (`frameId === 0`)
 * with both `sender.url` and `sender.tab.url` present on the same HTTPS or loopback HTTP origin,
 * and (when `sender.origin` is provided by the browser) `sender.origin === frameUrl.origin`.
 * @param {object} sender - WebExtension `runtime.MessageSender`.
 * @returns {string | null} Verified canonical origin (`scheme + "//" + host`) or `null`.
 */
export function verifySenderTabOrigin(sender) {
  if (sender?.frameId !== 0) {
    return null;
  }
  const rawSenderUrl = typeof sender?.url === "string" ? sender.url : "";
  const rawTopTabUrl = typeof sender?.tab?.url === "string" ? sender.tab.url : "";
  if (!rawSenderUrl || !rawTopTabUrl) {
    return null;
  }
  let frameUrl;
  let topUrl;
  try {
    frameUrl = new URL(rawSenderUrl);
    topUrl = new URL(rawTopTabUrl);
  } catch (_err) {
    return null;
  }
  if (!frameUrl.origin || frameUrl.origin === "null" || frameUrl.origin !== topUrl.origin) {
    return null;
  }
  if (typeof sender.origin === "string" && sender.origin !== frameUrl.origin) {
    return null;
  }
  const isSecure = frameUrl.protocol === "https:";
  const isLoopbackHttp =
    frameUrl.protocol === "http:" &&
    (frameUrl.hostname === "localhost" ||
      frameUrl.hostname === "127.0.0.1" ||
      frameUrl.hostname === "[::1]");
  if (!isSecure && !isLoopbackHttp) {
    return null;
  }
  return frameUrl.origin;
}

/**
 * Loads stored pairing credentials (`{ pairingId, profileId, secretBase64, label, nextSeq }`) from `storage.local`.
 * @returns {Promise<object | null>} Stored pairing record or `null`.
 */
async function loadStoredPairing() {
  const api = extApi();
  if (!api?.storage?.local) return null;
  const data = await api.storage.local.get(PAIRING_STORAGE_KEY);
  const entry = data?.[PAIRING_STORAGE_KEY];
  if (!entry?.pairingId || !entry?.profileId || !entry?.secretBase64) return null;
  return entry;
}

/**
 * Persists pairing credentials inside extension-isolated `storage.local`.
 * @param {object | null} record - Pairing record or `null` to clear.
 * @returns {Promise<void>} Resolves once persisted.
 */
async function saveStoredPairing(record) {
  const api = extApi();
  if (!api?.storage?.local) return;
  if (!record) {
    await api.storage.local.remove(PAIRING_STORAGE_KEY);
  } else {
    await api.storage.local.set({ [PAIRING_STORAGE_KEY]: record });
  }
}

/**
 * Updates the browser toolbar action badge consistently across Chrome (`chrome.action`) and
 * Firefox (`browser.action`).
 * @param {{ mode: "clear" | "locked" | "count", count?: number, tabId?: number | null }} spec - Badge state.
 * @returns {void}
 */
function updateToolbarBadge(spec) {
  const api = extApi();
  const actionApi = api?.action;
  if (!actionApi?.setBadgeText) {
    badgeShowingLocked = spec.mode === "locked";
    if (spec.mode !== "locked") {
      badgedTabIds.clear();
    }
    return;
  }

  const safeCall = (fn, arg) => {
    if (typeof fn !== "function") return;
    try {
      const maybe = fn.call(actionApi, arg);
      if (maybe && typeof maybe.catch === "function") {
        maybe.catch(() => {});
      }
    } catch (_err) {
      // Ignore badge update failures on closed tabs or headless mocks.
    }
  };

  if (spec.mode === "clear") {
    badgeShowingLocked = false;
    safeCall(actionApi.setBadgeText, { text: "" });
    for (const id of badgedTabIds) {
      safeCall(actionApi.setBadgeText, { text: "", tabId: id });
    }
    badgedTabIds.clear();
    return;
  }

  if (spec.mode === "locked") {
    badgeShowingLocked = true;
    safeCall(actionApi.setBadgeBackgroundColor, { color: "#334155" });
    safeCall(actionApi.setBadgeText, { text: "LOCK" });
    for (const id of badgedTabIds) {
      safeCall(actionApi.setBadgeText, { text: "LOCK", tabId: id });
    }
    return;
  }

  if (badgeShowingLocked) {
    badgeShowingLocked = false;
    safeCall(actionApi.setBadgeText, { text: "" });
    for (const id of badgedTabIds) {
      safeCall(actionApi.setBadgeText, { text: "", tabId: id });
    }
    badgedTabIds.clear();
  }

  if (spec.mode === "count") {
    const n = typeof spec.count === "number" && spec.count > 0 ? spec.count : 0;
    const text = n === 0 ? "" : n > 99 ? "99+" : String(n);
    safeCall(actionApi.setBadgeBackgroundColor, { color: "#d4af37" });
    if (typeof spec.tabId === "number") {
      badgedTabIds.add(spec.tabId);
      safeCall(actionApi.setBadgeText, { text, tabId: spec.tabId });
      safeCall(actionApi.setBadgeText, { text: "" });
    } else {
      safeCall(actionApi.setBadgeText, { text });
    }
  }
}

/**
 * Computes an ephemeral salted SHA-256 hex digest for `(origin, username, password)` so recently
 * autofilled credentials can be suppressed on form submit without storing plaintext passwords.
 * @param {string} origin - Verified canonical origin.
 * @param {string} username - Username string.
 * @param {string} password - Password string.
 * @returns {Promise<string>} 64-character hex digest.
 */
async function computeAutofillDigest(origin, username, password) {
  const encoder = new TextEncoder();
  const payload = encoder.encode(`${origin}\0${username.trim()}\0${password}`);
  const combined = new Uint8Array(ephemeralAutofillSalt.byteLength + payload.byteLength);
  combined.set(ephemeralAutofillSalt, 0);
  combined.set(payload, ephemeralAutofillSalt.byteLength);
  payload.fill(0);
  try {
    const digest = await crypto.subtle.digest("SHA-256", combined);
    return bytesToHex(new Uint8Array(digest));
  } finally {
    combined.fill(0);
  }
}

/**
 * Records a 60-second autofill suppression digest for `tabId` (bounded to `MAX_STAGED_TABS`).
 * @param {number} tabId - Browser tab ID.
 * @param {string} origin - Canonical origin.
 * @param {string} username - Filled username.
 * @param {string} password - Filled password.
 * @returns {Promise<void>}
 */
async function recordRecentAutofill(tabId, origin, username, password) {
  if (typeof tabId !== "number" || !password) return;
  const existing = recentAutofillsByTab.get(tabId);
  if (existing?.timerId) {
    clearTimeout(existing.timerId);
  }
  if (!recentAutofillsByTab.has(tabId) && recentAutofillsByTab.size >= MAX_STAGED_TABS) {
    const oldestKey = recentAutofillsByTab.keys().next().value;
    if (oldestKey !== undefined) {
      const oldest = recentAutofillsByTab.get(oldestKey);
      if (oldest?.timerId) clearTimeout(oldest.timerId);
      recentAutofillsByTab.delete(oldestKey);
    }
  }
  const digestHex = await computeAutofillDigest(origin, username || "", password);
  const timerId = setTimeout(() => {
    recentAutofillsByTab.delete(tabId);
  }, STAGED_LOGIN_TTL_MS);
  if (typeof timerId?.unref === "function") {
    timerId.unref();
  }
  recentAutofillsByTab.set(tabId, {
    origin,
    digestHex,
    expiresAt: Date.now() + STAGED_LOGIN_TTL_MS,
    timerId,
  });
}

/**
 * Zeroizes and deletes any staged login submission and autofill fingerprint for `tabId`.
 * @param {number} tabId - Browser tab ID.
 * @param {boolean} [alsoClearAutofill] - Whether to also remove `recentAutofillsByTab` entry.
 * @returns {void}
 */
function purgeStagedTab(tabId, alsoClearAutofill = false) {
  const entry = stagedLoginsByTab.get(tabId);
  if (entry) {
    if (entry.timerId) clearTimeout(entry.timerId);
    if (entry.passwordBytes instanceof Uint8Array) {
      entry.passwordBytes.fill(0);
    }
    entry.step1Username = "";
    entry.username = "";
    stagedLoginsByTab.delete(tabId);
  }
  if (alsoClearAutofill) {
    const af = recentAutofillsByTab.get(tabId);
    if (af?.timerId) clearTimeout(af.timerId);
    recentAutofillsByTab.delete(tabId);
  }
}

/**
 * Purges and zeroizes all staged login forms and autofill digests across every tab (invoked on
 * lock, unpair, harvest lock, or revocations).
 * @returns {void}
 */
function clearAllVolatileTabState() {
  for (const tabId of Array.from(stagedLoginsByTab.keys())) {
    purgeStagedTab(tabId, true);
  }
  for (const [tabId, entry] of recentAutofillsByTab.entries()) {
    if (entry?.timerId) clearTimeout(entry.timerId);
    recentAutofillsByTab.delete(tabId);
  }
}

/**
 * Sends a single one-shot JSON request to `coyote-nm-host` via `runtime.sendNativeMessage`,
 * respecting Firefox's strict 2-argument Promise API and Chrome's `runtime.lastError`.
 * @param {object} nmPayload - Serialized `NmRequest` object.
 * @returns {Promise<object>} Parsed `NmResponse` object.
 */
async function sendNativeHostRequest(nmPayload) {
  const api = extApi();
  if (!api?.runtime?.sendNativeMessage) {
    return {
      status: "error",
      code: "native_messaging_unavailable",
      message: "Browser Native Messaging permission is unavailable.",
    };
  }
  try {
    if (globalThis.browser?.runtime?.sendNativeMessage) {
      try {
        const resp = await globalThis.browser.runtime.sendNativeMessage(
          NATIVE_HOST_NAME,
          nmPayload
        );
        return (
          resp || {
            status: "error",
            code: "empty_response",
            message: "Empty reply from Coyote Native Messaging host.",
          }
        );
      } catch (err) {
        return {
          status: "error",
          code: "native_host_missing",
          message:
            err?.message ||
            "Coyote Native Messaging host is not registered. Register manifests in Coyote Preferences -> Integrations.",
        };
      }
    }
    return await new Promise((resolve) => {
      let settled = false;
      const finish = (resp) => {
        if (settled) return;
        settled = true;
        const lastErr = globalThis.chrome?.runtime?.lastError;
        if (lastErr && !resp) {
          resolve({
            status: "error",
            code: "native_host_missing",
            message:
              lastErr.message ||
              "Coyote Native Messaging host is not registered. Register manifests in Coyote Preferences -> Integrations.",
          });
          return;
        }
        resolve(
          resp || {
            status: "error",
            code: "empty_response",
            message: "Empty reply from Coyote Native Messaging host.",
          }
        );
      };
      try {
        const maybePromise = api.runtime.sendNativeMessage(NATIVE_HOST_NAME, nmPayload, finish);
        if (maybePromise && typeof maybePromise.then === "function") {
          maybePromise.then(finish).catch((err) =>
            finish({
              status: "error",
              code: "native_host_missing",
              message: err?.message || "Unable to reach Coyote Native Messaging host.",
            })
          );
        }
      } catch (err) {
        finish({
          status: "error",
          code: "native_host_missing",
          message: err?.message || "Unable to spawn Coyote Native Messaging host.",
        });
      }
    });
  } catch (error) {
    return {
      status: "error",
      code: "native_host_error",
      message: error?.message || "Native Messaging transport error.",
    };
  }
}

/**
 * Sends a message strictly to top-level `frameId: 0` of `tabId` across Firefox and Chrome,
 * distinguishing missing content-script receivers (`transportError: true`) from normal responses.
 * @param {number} tabId - Target browser tab ID.
 * @param {object} payload - Message payload.
 * @returns {Promise<{ transportError: boolean, response: any, errorMessage?: string }>} Delivery outcome.
 */
async function sendTabFrameZeroMessage(tabId, payload) {
  const api = extApi();
  if (typeof api?.tabs?.sendMessage !== "function") {
    return { transportError: true, response: null, errorMessage: "tabs.sendMessage unavailable" };
  }
  if (globalThis.browser?.tabs?.sendMessage) {
    try {
      const response = await globalThis.browser.tabs.sendMessage(tabId, payload, { frameId: 0 });
      return { transportError: false, response };
    } catch (err) {
      return {
        transportError: true,
        response: null,
        errorMessage: err?.message || "No content script receiver in tab",
      };
    }
  }
  return new Promise((resolve) => {
    let settled = false;
    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      resolve(outcome);
    };
    try {
      if (api.tabs.sendMessage.length >= 4) {
        api.tabs.sendMessage(tabId, payload, { frameId: 0 }, (resp) => {
          const lastErr = globalThis.chrome?.runtime?.lastError;
          if (lastErr) {
            finish({ transportError: true, response: null, errorMessage: lastErr.message });
          } else {
            finish({ transportError: false, response: resp });
          }
        });
        return;
      }
      const maybe = api.tabs.sendMessage(tabId, payload, { frameId: 0 });
      if (maybe && typeof maybe.then === "function") {
        maybe
          .then((resp) => {
            const lastErr = globalThis.chrome?.runtime?.lastError;
            if (lastErr) {
              finish({ transportError: true, response: null, errorMessage: lastErr.message });
            } else {
              finish({ transportError: false, response: resp });
            }
          })
          .catch((err) =>
            finish({
              transportError: true,
              response: null,
              errorMessage: err?.message || "No content script receiver in tab",
            })
          );
      } else {
        finish({ transportError: false, response: maybe });
      }
    } catch (err) {
      finish({
        transportError: true,
        response: null,
        errorMessage: err?.message || "Unable to message tab",
      });
    }
  });
}

/**
 * Probes `{ type: "coyote_ping" }` on `{ frameId: 0 }` of `tabId` and injects `content.js` via
 * `scripting.executeScript` when missing (e.g., tabs opened before extension install or `http://[::1]`).
 * @param {number} tabId - Target browser tab ID.
 * @returns {Promise<{ ready: boolean, message?: string }>} Content-script readiness status.
 */
async function ensureTabContentScriptReady(tabId) {
  const api = extApi();
  const initialPing = await sendTabFrameZeroMessage(tabId, { type: "coyote_ping" });
  if (!initialPing.transportError && initialPing.response?.ok !== false) {
    return { ready: true };
  }
  if (typeof api?.scripting?.executeScript === "function") {
    try {
      await api.scripting.executeScript({
        target: { tabId },
        files: ["content.js"],
      });
      const retryPing = await sendTabFrameZeroMessage(tabId, { type: "coyote_ping" });
      if (!retryPing.transportError && retryPing.response?.ok !== false) {
        return { ready: true };
      }
    } catch (_err) {
      // Restricted browser page or tab closed mid-injection.
    }
  }
  return {
    ready: false,
    message:
      "Coyote could not attach to this tab. Reload the page so autofill can connect, then try again.",
  };
}

/**
 * Resolves and origin-verifies the target tab for popup operations, honoring an explicit
 * popup-supplied `requestedTabId` via `tabs.get(requestedTabId)` so multi-window setups always
 * target the popup's own browser window.
 * @param {number | null | undefined} [requestedTabId] - Optional tab ID from `popup.js`.
 * @returns {Promise<{ tabId: number | null, origin: string | null, title: string }>} Verified tab info.
 */
async function resolvePopupTab(requestedTabId = null) {
  const api = extApi();
  if (
    typeof requestedTabId === "number" &&
    Number.isInteger(requestedTabId) &&
    requestedTabId >= 0 &&
    typeof api?.tabs?.get === "function"
  ) {
    try {
      const targetTab = await api.tabs.get(requestedTabId);
      if (!targetTab) {
        return { tabId: null, origin: null, title: "" };
      }
      const verified = targetTab.url
        ? verifySenderTabOrigin({ frameId: 0, url: targetTab.url, tab: targetTab })
        : null;
      return {
        tabId: targetTab.id ?? requestedTabId,
        origin: verified,
        title: targetTab.title || "",
      };
    } catch (_err) {
      return { tabId: null, origin: null, title: "" };
    }
  }

  if (!api?.tabs?.query) {
    return { tabId: null, origin: null, title: "" };
  }
  let tabs = null;
  try {
    tabs = await api.tabs.query({ active: true, currentWindow: true });
  } catch (_err) {
    tabs = null;
  }
  const active = Array.isArray(tabs) ? tabs[0] : null;
  if (!active?.url) {
    return { tabId: active?.id ?? null, origin: null, title: active?.title || "" };
  }
  const verified = verifySenderTabOrigin({ frameId: 0, url: active.url, tab: active });
  return {
    tabId: active.id ?? null,
    origin: verified,
    title: active.title || "",
  };
}

/**
 * Executes a serialized, HMAC-signed Native Messaging RPC using persistent `nextSeq` in
 * `storage.local` (`coyote_pairing_v2`).
 * @param {object} hmacFields - Operation and payload fields bound into `signBrowserRequest`.
 * @param {(auth: object) => object} buildPayload - Callback building `NmRequest` with `auth`.
 * @returns {Promise<object>} `NmResponse` from `coyote-nm-host`.
 */
function callAuthenticatedNative(hmacFields, buildPayload) {
  return enqueueAuthenticatedRpc(async () => {
    const pairing = await loadStoredPairing();
    if (!pairing) {
      updateToolbarBadge({ mode: "clear" });
      return {
        status: "error",
        code: "not_paired",
        message: "Pair this browser extension in Coyote Vault Preferences -> Integrations.",
      };
    }
    const seq =
      Number.isSafeInteger(pairing.nextSeq) && pairing.nextSeq >= 1 ? pairing.nextSeq : 1;
    await saveStoredPairing({
      ...pairing,
      nextSeq: seq + 1,
    });
    const extensionOrigin = resolveCanonicalExtensionOrigin();
    const auth = await signBrowserRequest({
      pairingId: pairing.pairingId,
      profileId: pairing.profileId,
      secretBase64: pairing.secretBase64,
      extensionOrigin,
      seq,
      ...hmacFields,
    });
    const resp = await sendNativeHostRequest(buildPayload(auth));
    if (resp?.code === "harvest_locked") {
      clearAllVolatileTabState();
      updateToolbarBadge({ mode: "locked" });
    }
    return resp;
  });
}

/**
 * Verifies whether `sender` is the extension's own `popup.html` page.
 * @param {object} sender - WebExtension `MessageSender`.
 * @param {object | null} api - Active WebExtension runtime API.
 * @returns {boolean} `true` strictly for the extension's top-level `popup.html` caller.
 */
function verifyIsPopupCaller(sender, api) {
  if (sender?.tab || typeof sender?.url !== "string") {
    return false;
  }
  if (typeof api?.runtime?.getURL !== "function") {
    return false;
  }
  const popupPrefix = api.runtime.getURL("popup.html");
  return Boolean(popupPrefix) && sender.url.startsWith(popupPrefix);
}

/**
 * Routes a concealed clipboard secret copy (`password` or `totp`) directly through `coyoted`
 * (`NmRequest::CopySecret`) so secrets are written to the 30s auto-clearing OS clipboard
 * without surviving in extension UI memory or failing on popup `pagehide`.
 * @param {object} message - Incoming message `{ itemId, copyField, tabId? }`.
 * @param {object} sender - WebExtension `MessageSender`.
 * @param {boolean} isPopupCaller - Whether `sender` is `popup.html`.
 * @returns {Promise<object>} `NmResponse` (`{ status: "secret_copied" }` or error).
 */
async function handleConcealedCopySecret(message, sender, isPopupCaller) {
  const itemId = String(message.itemId || "").trim();
  if (!itemId) {
    return { status: "error", code: "invalid_item", message: "Missing login item ID." };
  }
  const copyField = message.copyField === "totp" ? "totp" : message.copyField === "password" ? "password" : "";
  if (!copyField) {
    return {
      status: "error",
      code: "invalid_copy_field",
      message: "Copy field must be password or totp.",
    };
  }
  const origin = isPopupCaller
    ? (await resolvePopupTab(message.tabId)).origin
    : verifySenderTabOrigin(sender);
  if (!origin) {
    return {
      status: "error",
      code: "ineligible_tab",
      message: "Switch to a secure TLS login tab to copy credentials.",
    };
  }
  const hmacOp = copyField === "totp" ? "copy_totp" : "copy_password";
  return callAuthenticatedNative(
    {
      operation: hmacOp,
      tabOrigin: origin,
      targetId: itemId,
    },
    (auth) => ({
      op: "copy_secret",
      auth,
      tab_origin: origin,
      item_id: itemId,
      copy_field: copyField,
    })
  );
}

/**
 * Handles internal messages from `popup.js` and `content.js`.
 * @param {object} message - Extension message object `{ type, ... }`.
 * @param {object} sender - WebExtension `MessageSender`.
 * @returns {Promise<object>} Structured response for the UI/content caller.
 */
export async function handleExtensionMessage(message, sender) {
  if (!message || typeof message.type !== "string") {
    return { status: "error", code: "invalid_message", message: "Invalid extension message." };
  }
  const api = extApi();
  if (api?.runtime?.id && sender?.id !== api.runtime.id) {
    return {
      status: "error",
      code: "forbidden_sender",
      message: "Rejected message from foreign extension sender.",
    };
  }

  const isPopupCaller = verifyIsPopupCaller(sender, api);

  switch (message.type) {
    case "classify_page_fields": {
      const verifiedOrigin = verifySenderTabOrigin(sender);
      const tabUrl = verifiedOrigin ? sender.url : "";
      const classification = await classifyPageFieldsWithWasm({
        tab_url: tabUrl,
        focused_index: typeof message.focusedIndex === "number" ? message.focusedIndex : null,
        inputs: Array.isArray(message.inputs) ? message.inputs : [],
      });
      return { status: "ok", classification };
    }

    case "bridge_status": {
      const senderOrigin = isPopupCaller ? null : verifySenderTabOrigin(sender);
      if (!isPopupCaller && senderOrigin === null) {
        return {
          status: "error",
          code: "forbidden",
          message: "Bridge status requires the toolbar popup or a verified top-level TLS tab.",
        };
      }
      const resp = await enqueueAuthenticatedRpc(async () => {
        const pairing = await loadStoredPairing();
        const extensionOrigin = resolveCanonicalExtensionOrigin();
        let auth = null;
        if (pairing) {
          const seq =
            Number.isSafeInteger(pairing.nextSeq) && pairing.nextSeq >= 1 ? pairing.nextSeq : 1;
          await saveStoredPairing({
            ...pairing,
            nextSeq: seq + 1,
          });
          auth = await signBrowserRequest({
            pairingId: pairing.pairingId,
            profileId: pairing.profileId,
            secretBase64: pairing.secretBase64,
            extensionOrigin,
            operation: "status",
            seq,
          });
        }
        const nativeResp = await sendNativeHostRequest({ op: "status", auth });
        // Strictly preserve local pairing across transient watcher_paused, clock-skew, or lock
        // states; clear local storage ONLY when coyoted explicitly confirms `pairing_revoked === true`.
        if (
          nativeResp?.status === "bridge_state" &&
          pairing &&
          nativeResp.pairing_revoked === true
        ) {
          await saveStoredPairing(null);
          clearAllVolatileTabState();
        }
        return nativeResp;
      });

      const tabInfo = isPopupCaller
        ? await resolvePopupTab(message.tabId)
        : {
            tabId: sender?.tab?.id ?? null,
            origin: senderOrigin,
            title: sender?.tab?.title || "",
          };

      if (!resp?.daemon_running || !resp?.paired || resp?.pairing_revoked === true) {
        updateToolbarBadge({ mode: "clear" });
      } else if (resp.state !== "unlocked") {
        clearAllVolatileTabState();
        updateToolbarBadge({ mode: "locked" });
      } else {
        if (resp.status === "bridge_state" && badgeShowingLocked) {
          updateToolbarBadge({ mode: "clear" });
        }
        if (!tabInfo.origin) {
          updateToolbarBadge({ mode: "count", count: 0, tabId: tabInfo.tabId });
        }
      }

      return {
        ...resp,
        active_tab_origin: tabInfo.origin,
        active_tab_id: tabInfo.tabId,
        active_tab_title: tabInfo.title,
      };
    }

    case "complete_pairing": {
      if (!isPopupCaller) {
        return {
          status: "error",
          code: "forbidden",
          message: "Pairing is restricted to the toolbar popup.",
        };
      }
      const code = String(message.pairingCode || "").trim();
      const label = String(message.browserLabel || "").trim() || null;
      return enqueueAuthenticatedRpc(async () => {
        const resp = await sendNativeHostRequest({
          op: "complete_pairing",
          pairing_code: code,
          browser_label: label,
        });
        const boundProfileId = resp?.profile_id || resp?.pairing?.profile_id || "";
        if (
          resp?.status === "pairing_completed" &&
          resp.pairing?.pairing_id &&
          boundProfileId &&
          resp.pairing_secret_base64
        ) {
          await saveStoredPairing({
            pairingId: resp.pairing.pairing_id,
            profileId: boundProfileId,
            secretBase64: resp.pairing_secret_base64,
            label: resp.pairing.label,
            nextSeq: 1,
          });
          return { status: "paired", profile_id: boundProfileId, pairing: resp.pairing };
        }
        return resp;
      });
    }

    case "disconnect_pairing":
    case "unpair_local": {
      if (!isPopupCaller) {
        return { status: "error", code: "forbidden", message: "Forbidden caller." };
      }
      clearAllVolatileTabState();
      return enqueueAuthenticatedRpc(async () => {
        const pairing = await loadStoredPairing();
        if (pairing && message.type === "disconnect_pairing") {
          const seq =
            Number.isSafeInteger(pairing.nextSeq) && pairing.nextSeq >= 1 ? pairing.nextSeq : 1;
          const extensionOrigin = resolveCanonicalExtensionOrigin();
          const auth = await signBrowserRequest({
            pairingId: pairing.pairingId,
            profileId: pairing.profileId,
            secretBase64: pairing.secretBase64,
            extensionOrigin,
            operation: "revoke_self",
            seq,
          });
          await sendNativeHostRequest({ op: "revoke_self", auth });
        }
        await saveStoredPairing(null);
        updateToolbarBadge({ mode: "clear" });
        return { status: message.type === "unpair_local" ? "ok" : "unpaired" };
      });
    }

    case "lock_vault": {
      if (!isPopupCaller) {
        return {
          status: "error",
          code: "forbidden",
          message: "Locking is restricted to the toolbar popup.",
        };
      }
      clearAllVolatileTabState();
      const resp = await callAuthenticatedNative({ operation: "lock" }, (auth) => ({
        op: "lock",
        auth,
      }));
      if (resp?.status === "locked") {
        updateToolbarBadge({ mode: "locked" });
      }
      return resp;
    }

    case "unlock_biometric": {
      if (!isPopupCaller && verifySenderTabOrigin(sender) === null) {
        return {
          status: "error",
          code: "forbidden",
          message: "Biometric unlock requires the toolbar popup or a verified top-level TLS tab.",
        };
      }
      const resp = await callAuthenticatedNative({ operation: "unlock_biometric" }, (auth) => ({
        op: "unlock_biometric",
        auth,
      }));
      if (resp?.state === "unlocked") {
        updateToolbarBadge({ mode: "count", count: 0 });
      }
      return resp;
    }

    case "list_candidates": {
      const tabInfo = isPopupCaller
        ? await resolvePopupTab(message.tabId)
        : {
            tabId: sender?.tab?.id ?? null,
            origin: verifySenderTabOrigin(sender),
            title: "",
          };
      if (!tabInfo.origin) {
        updateToolbarBadge({ mode: "count", count: 0, tabId: tabInfo.tabId });
        return {
          status: "candidates",
          origin: "",
          candidates: [],
          ineligible_reason: "Autofill is enabled only on secure TLS pages (or localhost).",
        };
      }
      const searchQuery =
        typeof message.searchQuery === "string" && message.searchQuery.trim()
          ? message.searchQuery.trim()
          : null;
      const resp = await callAuthenticatedNative(
        {
          operation: "list_candidates",
          tabOrigin: tabInfo.origin,
          searchQuery: searchQuery || "",
        },
        (auth) => ({
          op: "list_candidates",
          auth,
          tab_origin: tabInfo.origin,
          search_query: searchQuery,
        })
      );
      if (resp?.status === "candidates" && !searchQuery) {
        const len = Array.isArray(resp.candidates) ? resp.candidates.length : 0;
        updateToolbarBadge({ mode: "count", count: len, tabId: tabInfo.tabId });
      }
      return resp;
    }

    case "copy_secret": {
      if (!isPopupCaller && verifySenderTabOrigin(sender) === null) {
        return {
          status: "error",
          code: "forbidden",
          message: "Copying credentials requires the toolbar popup or a verified top-level TLS tab.",
        };
      }
      return handleConcealedCopySecret(message, sender, isPopupCaller);
    }

    case "fill_credential": {
      const itemId = String(message.itemId || "").trim();
      if (!itemId) {
        return { status: "error", code: "invalid_item", message: "Missing login item ID." };
      }
      if (isPopupCaller) {
        const activeTab = await resolvePopupTab(message.tabId);
        if (!activeTab.origin || activeTab.tabId === null) {
          return {
            status: "error",
            code: "ineligible_tab",
            message: "Switch to a secure TLS login tab to fill credentials.",
          };
        }

        // Probe (and on-demand inject) `content.js` BEFORE calling `coyoted` so an unreachable
        // tab never consumes a `10-in-10s` Velocity Guard secret-access slot!
        const readiness = await ensureTabContentScriptReady(activeTab.tabId);
        if (!readiness.ready) {
          return {
            status: "error",
            code: "tab_unreachable",
            message: readiness.message,
          };
        }

        const credResp = await callAuthenticatedNative(
          {
            operation: "fill_credential",
            tabOrigin: activeTab.origin,
            targetId: itemId,
          },
          (auth) => ({
            op: "fill_credential",
            auth,
            tab_origin: activeTab.origin,
            item_id: itemId,
          })
        );
        try {
          if (credResp?.status !== "credential") {
            return credResp;
          }

          // Re-verify active tab URL and any in-flight `pendingUrl` navigation right before injecting.
          let freshTab = null;
          if (typeof api?.tabs?.get === "function") {
            try {
              freshTab = await api.tabs.get(activeTab.tabId);
            } catch (_err) {
              freshTab = null;
            }
          }
          const freshOrigin = freshTab?.url
            ? verifySenderTabOrigin({ frameId: 0, url: freshTab.url, tab: freshTab })
            : null;
          if (!freshTab || freshOrigin !== activeTab.origin) {
            return {
              status: "error",
              code: "tab_origin_changed",
              message: "Active tab navigated before autofill completed; fill aborted.",
            };
          }
          if (typeof freshTab.pendingUrl === "string" && freshTab.pendingUrl.length > 0) {
            const pendingOrigin = verifySenderTabOrigin({
              frameId: 0,
              url: freshTab.pendingUrl,
              tab: { url: freshTab.pendingUrl },
            });
            if (pendingOrigin !== activeTab.origin) {
              return {
                status: "error",
                code: "tab_origin_changed",
                message: "Active tab is navigating to a different origin; fill aborted.",
              };
            }
          }

          await recordRecentAutofill(
            activeTab.tabId,
            activeTab.origin,
            credResp.username || "",
            credResp.password || ""
          );
          const applyRes = await sendTabFrameZeroMessage(activeTab.tabId, {
            type: "apply_credential_fill",
            expectedOrigin: activeTab.origin,
            username: credResp.username,
            password: credResp.password,
            totpCode: credResp.totp_code || null,
          });
          credResp.password = "";

          if (applyRes.transportError || applyRes.response?.ok === false) {
            return {
              status: "error",
              code: "fill_failed",
              message: "Unable to populate fields on the active tab.",
            };
          }
          if (
            typeof applyRes.response?.filledCount === "number" &&
            applyRes.response.filledCount === 0
          ) {
            return {
              status: "no_fields",
              code: "no_fillable_fields",
              filledCount: 0,
              message:
                "No visible login or 2FA fields were found on this page. Focus the login input or use Copy Pass.",
            };
          }
          return {
            status: "filled",
            item_id: itemId,
            filledCount:
              typeof applyRes.response?.filledCount === "number"
                ? applyRes.response.filledCount
                : 1,
          };
        } finally {
          if (credResp && typeof credResp === "object") {
            credResp.password = "";
          }
        }
      }

      const senderOrigin = verifySenderTabOrigin(sender);
      if (!senderOrigin) {
        return {
          status: "error",
          code: "cross_origin_blocked",
          message: "Autofill is blocked inside untrusted, non-top-level, or non-TLS frames.",
        };
      }
      const credResp = await callAuthenticatedNative(
        {
          operation: "fill_credential",
          tabOrigin: senderOrigin,
          targetId: itemId,
        },
        (auth) => ({
          op: "fill_credential",
          auth,
          tab_origin: senderOrigin,
          item_id: itemId,
        })
      );
      if (credResp?.status === "credential" && typeof sender?.tab?.id === "number") {
        await recordRecentAutofill(
          sender.tab.id,
          senderOrigin,
          credResp.username || "",
          credResp.password || ""
        );
      }
      return credResp;
    }

    case "generate_secret": {
      if (!isPopupCaller && verifySenderTabOrigin(sender) === null) {
        return {
          status: "error",
          code: "forbidden",
          message: "Secret generation requires the toolbar popup or a verified top-level TLS tab.",
        };
      }
      const { normalizedKind, generatorSpec } = normalizeAndFormatGeneratorSpec(message.kind);
      return callAuthenticatedNative(
        {
          operation: "generate_secret",
          generatorSpec,
        },
        (auth) => ({
          op: "generate_secret",
          auth,
          kind: normalizedKind,
        })
      );
    }

    case "create_alias": {
      const origin = isPopupCaller
        ? (await resolvePopupTab(message.tabId)).origin
        : verifySenderTabOrigin(sender);
      if (!origin) {
        return {
          status: "error",
          code: "ineligible_tab",
          message: "Open a secure TLS website tab to create a domain-scoped email alias.",
        };
      }
      const kind = message.aliasKind === "uuid" ? "uuid" : "word";
      return callAuthenticatedNative(
        {
          operation: "create_alias",
          tabOrigin: origin,
          aliasKind: kind,
        },
        (auth) => ({
          op: "create_alias",
          auth,
          tab_origin: origin,
          kind,
        })
      );
    }

    case "save_login": {
      const tabInfo = isPopupCaller
        ? await resolvePopupTab(message.tabId)
        : {
            tabId: sender?.tab?.id ?? null,
            origin: verifySenderTabOrigin(sender),
            title: "",
          };
      if (!tabInfo.origin) {
        return {
          status: "error",
          code: "ineligible_tab",
          message: "Cannot save credentials from an untrusted or non-TLS origin.",
        };
      }
      const cleanTitle = String(message.title || "").slice(0, 256);
      const cleanUsername = String(message.username || "").slice(0, 512);
      const rawPassword = String(message.password || "");
      if (typeof tabInfo.tabId === "number") {
        purgeStagedTab(tabInfo.tabId);
      }
      return callAuthenticatedNative(
        {
          operation: "save_login",
          tabOrigin: tabInfo.origin,
          title: cleanTitle,
          username: cleanUsername,
          password: rawPassword,
        },
        (auth) => ({
          op: "save_login",
          auth,
          tab_origin: tabInfo.origin,
          title: cleanTitle,
          username: cleanUsername,
          password: rawPassword,
        })
      );
    }

    case "stage_submitted_login": {
      const senderOrigin = verifySenderTabOrigin(sender);
      const tabId = sender?.tab?.id;
      if (!senderOrigin || typeof tabId !== "number") {
        return { status: "error", code: "forbidden", message: "Untrusted form submission sender." };
      }
      const pairing = await loadStoredPairing();
      if (!pairing) {
        return { status: "ignored" };
      }
      let hostname = senderOrigin;
      try {
        hostname = new URL(senderOrigin).hostname || senderOrigin;
      } catch (_err) {
        // Keep origin string fallback.
      }
      const cleanTitle = String(message.title || hostname).slice(0, 256);
      const cleanUsername = String(message.username || "").trim().slice(0, 512);
      const rawPassword = typeof message.password === "string" ? message.password : "";

      const prior = stagedLoginsByTab.get(tabId);
      // Step-1 username-only submission (multi-step login wizard):
      if (!rawPassword) {
        if (!cleanUsername) {
          return { status: "ignored" };
        }
        purgeStagedTab(tabId);
        if (stagedLoginsByTab.size >= MAX_STAGED_TABS) {
          const oldestKey = stagedLoginsByTab.keys().next().value;
          if (oldestKey !== undefined) purgeStagedTab(oldestKey);
        }
        const timerId = setTimeout(() => purgeStagedTab(tabId), STAGED_LOGIN_TTL_MS);
        if (typeof timerId?.unref === "function") timerId.unref();
        stagedLoginsByTab.set(tabId, {
          origin: senderOrigin,
          hostname,
          title: cleanTitle,
          step1Username: cleanUsername,
          username: "",
          passwordBytes: new Uint8Array(0),
          hasCompleteLogin: false,
          expiresAt: Date.now() + STAGED_LOGIN_TTL_MS,
          timerId,
        });
        return { status: "staged_step1" };
      }

      const effectiveUsername =
        cleanUsername ||
        (prior && prior.origin === senderOrigin && Date.now() < prior.expiresAt
          ? prior.step1Username
          : "");

      // Skip staging when the submitted credentials match what Coyote just autofilled in this tab!
      const recentAf = recentAutofillsByTab.get(tabId);
      if (recentAf && recentAf.origin === senderOrigin && Date.now() < recentAf.expiresAt) {
        const subDigest = await computeAutofillDigest(
          senderOrigin,
          effectiveUsername,
          rawPassword
        );
        if (subDigest === recentAf.digestHex) {
          purgeStagedTab(tabId);
          return { status: "skipped_autofilled" };
        }
      }

      purgeStagedTab(tabId);
      if (stagedLoginsByTab.size >= MAX_STAGED_TABS) {
        const oldestKey = stagedLoginsByTab.keys().next().value;
        if (oldestKey !== undefined) purgeStagedTab(oldestKey);
      }
      const encoder = new TextEncoder();
      const passwordBytes = encoder.encode(rawPassword);
      const timerId = setTimeout(() => purgeStagedTab(tabId), STAGED_LOGIN_TTL_MS);
      if (typeof timerId?.unref === "function") timerId.unref();
      stagedLoginsByTab.set(tabId, {
        origin: senderOrigin,
        hostname,
        title: cleanTitle,
        step1Username: effectiveUsername,
        username: effectiveUsername,
        passwordBytes,
        hasCompleteLogin: true,
        expiresAt: Date.now() + STAGED_LOGIN_TTL_MS,
        timerId,
      });
      return { status: "staged" };
    }

    case "pending_save_login": {
      const senderOrigin = verifySenderTabOrigin(sender);
      const tabId = sender?.tab?.id;
      if (!senderOrigin || typeof tabId !== "number") {
        return { status: "none", hasPending: false };
      }
      const entry = stagedLoginsByTab.get(tabId);
      if (!entry || !entry.hasCompleteLogin || Date.now() >= entry.expiresAt) {
        if (entry && Date.now() >= entry.expiresAt) {
          purgeStagedTab(tabId);
        }
        return { status: "none", hasPending: false };
      }

      const candResp = await callAuthenticatedNative(
        {
          operation: "list_candidates",
          tabOrigin: entry.origin,
          searchQuery: "",
        },
        (auth) => ({
          op: "list_candidates",
          auth,
          tab_origin: entry.origin,
          search_query: null,
        })
      );
      if (candResp?.status !== "candidates") {
        purgeStagedTab(tabId);
        return { status: "none", hasPending: false };
      }
      const existingList = Array.isArray(candResp.candidates) ? candResp.candidates : [];
      const isUpdate = Boolean(
        entry.username &&
          existingList.some(
            (c) =>
              typeof c.username === "string" &&
              c.username.trim().toLowerCase() === entry.username.toLowerCase()
          )
      );
      return {
        status: "pending_save",
        hasPending: true,
        origin: entry.origin,
        hostname: entry.hostname,
        username: entry.username,
        isUpdate,
      };
    }

    case "confirm_pending_save_login": {
      const senderOrigin = verifySenderTabOrigin(sender);
      const tabId = sender?.tab?.id;
      if (!senderOrigin || typeof tabId !== "number") {
        return { status: "error", code: "forbidden", message: "Untrusted confirmation sender." };
      }
      const entry = stagedLoginsByTab.get(tabId);
      if (!entry || !entry.hasCompleteLogin || Date.now() >= entry.expiresAt) {
        purgeStagedTab(tabId);
        return {
          status: "error",
          code: "expired",
          message: "Staged login prompt expired.",
        };
      }
      if (entry.savingInFlight) {
        return {
          status: "error",
          code: "busy",
          message: "Save already in progress.",
        };
      }
      entry.savingInFlight = true;
      const savedOrigin = entry.origin;
      const savedTitle = entry.title;
      const savedUsername = entry.username;
      const pwCopy = new Uint8Array(entry.passwordBytes);
      const decoder = new TextDecoder("utf-8", { fatal: false });
      let decodedPw = decoder.decode(pwCopy);
      pwCopy.fill(0);
      try {
        const res = await callAuthenticatedNative(
          {
            operation: "save_login",
            tabOrigin: savedOrigin,
            title: savedTitle,
            username: savedUsername,
            password: decodedPw,
          },
          (auth) => ({
            op: "save_login",
            auth,
            tab_origin: savedOrigin,
            title: savedTitle,
            username: savedUsername,
            password: decodedPw,
          })
        );
        if (res?.status === "login_saved") {
          if (stagedLoginsByTab.get(tabId) === entry) {
            purgeStagedTab(tabId);
          }
        }
        return res;
      } finally {
        decodedPw = "";
        entry.savingInFlight = false;
      }
    }

    case "dismiss_pending_save_login": {
      const tabId = sender?.tab?.id;
      if (typeof tabId === "number" && sender?.frameId === 0) {
        purgeStagedTab(tabId);
      }
      return { status: "ok" };
    }

    default:
      return { status: "error", code: "unknown_type", message: "Unsupported extension action." };
  }
}

const runtimeApi = extApi();
if (runtimeApi?.runtime?.onMessage) {
  runtimeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    handleExtensionMessage(message, sender)
      .then((result) => sendResponse(result))
      .catch((error) =>
        sendResponse({
          status: "error",
          code: "internal_error",
          message: error?.message || "Extension background worker error.",
        })
      );
    return true;
  });
}

if (runtimeApi?.tabs?.onRemoved) {
  runtimeApi.tabs.onRemoved.addListener((tabId) => {
    purgeStagedTab(tabId, true);
    badgedTabIds.delete(tabId);
  });
}

if (runtimeApi?.commands?.onCommand) {
  runtimeApi.commands.onCommand.addListener(async (command) => {
    try {
      if (command !== "open-inline-autofill") return;
      const activeTab = await resolvePopupTab(null);
      if (activeTab.tabId !== null && activeTab.origin) {
        const readiness = await ensureTabContentScriptReady(activeTab.tabId);
        if (!readiness.ready) return;
        await sendTabFrameZeroMessage(activeTab.tabId, {
          type: "toggle_inline_popover",
          expectedOrigin: activeTab.origin,
        });
      }
    } catch (_err) {
      // Tab closed or restricted page changed mid-shortcut; swallow safely.
    }
  });
}
