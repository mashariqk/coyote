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
 *   with a monotonic sequence number advancing across service-worker and daemon restarts.
 * - Derives autofill `tab_origin` exclusively from browser-verified top-level `frameId === 0`
 *   senders and re-verifies tab origin via `tabs.get` immediately before injecting credentials.
 */

import { classifyPageFieldsWithWasm } from "./wasm_loader.js";

export const NATIVE_HOST_NAME = "com.coyote.vault.nm";
const PAIRING_STORAGE_KEY = "coyote_pairing_v2";
const SEQ_SESSION_KEY = "coyote_browser_seq_v2";

let lastAuthSeq = 0;
let seqHydratedFromSession = false;

/**
 * Resolves the active WebExtension API namespace (`browser` on Firefox, `chrome` on Chromium).
 * @returns {object | null} WebExtension API object or `null` in headless unit tests.
 */
function extApi() {
  return globalThis.browser || globalThis.chrome || null;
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
 * Samples 16 CSPRNG bytes and formats them as a 32-character lowercase hexadecimal nonce.
 * @returns {string} 32-character lowercase hex string.
 */
export function generateNonceHex32() {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  let hex = "";
  for (let i = 0; i < buf.length; i += 1) {
    hex += buf[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Allocates the next strictly increasing IEEE-754 safe-integer request sequence number (`>= 1`),
 * seeded from `Date.now() * 1000` and hydrated/persisted in `storage.session` when available so
 * MV3 service-worker restarts never regress below `coyoted`'s persisted `highest_seq`.
 * @returns {Promise<number>} Monotonic request sequence integer.
 */
async function nextMonotonicSeq() {
  const api = extApi();
  if (!seqHydratedFromSession) {
    seqHydratedFromSession = true;
    if (api?.storage?.session?.get) {
      try {
        const stored = await api.storage.session.get(SEQ_SESSION_KEY);
        const prev = Number(stored?.[SEQ_SESSION_KEY]) || 0;
        if (Number.isSafeInteger(prev) && prev > lastAuthSeq) {
          lastAuthSeq = prev;
        }
      } catch (_err) {
        // Ignore if `storage.session` is unavailable in the host browser.
      }
    }
  }
  const candidate = Math.max(lastAuthSeq + 1, Date.now() * 1000);
  lastAuthSeq = candidate;
  if (api?.storage?.session?.set) {
    try {
      const maybe = api.storage.session.set({ [SEQ_SESSION_KEY]: candidate });
      if (maybe && typeof maybe.catch === "function") {
        maybe.catch(() => {});
      }
    } catch (_err) {
      // Best-effort session persistence; `Date.now() * 1000` remains monotonic across restarts.
    }
  }
  return candidate;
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
  const effectiveSeq = typeof seq === "number" && seq >= 1 ? seq : await nextMonotonicSeq();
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
 * Loads stored pairing credentials (`{ pairingId, profileId, secretBase64, label }`) from `storage.local`.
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
 * Sends a single one-shot JSON request to `coyote-nm-host` via `runtime.sendNativeMessage`.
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
 * Queries the active tab URL in the current browser window for popup operations.
 * @returns {Promise<{ tabId: number | null, origin: string | null, title: string }>} Active tab summary.
 */
async function resolveActivePopupTab() {
  const api = extApi();
  if (!api?.tabs?.query) {
    return { tabId: null, origin: null, title: "" };
  }
  const tabs = await api.tabs.query({ active: true, currentWindow: true });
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
 * Executes an authenticated Native Messaging call using the stored profile-bound HMAC credentials.
 * @param {object} hmacFields - Operation and payload fields bound into `signBrowserRequest`.
 * @param {(auth: object) => object} buildPayload - Callback building `NmRequest` with `auth`.
 * @returns {Promise<object>} `NmResponse` from `coyote-nm-host`.
 */
async function callAuthenticatedNative(hmacFields, buildPayload) {
  const pairing = await loadStoredPairing();
  if (!pairing) {
    return {
      status: "error",
      code: "not_paired",
      message: "Pair this browser extension in Coyote Vault Preferences -> Integrations.",
    };
  }
  const extensionOrigin = resolveCanonicalExtensionOrigin();
  const auth = await signBrowserRequest({
    pairingId: pairing.pairingId,
    profileId: pairing.profileId,
    secretBase64: pairing.secretBase64,
    extensionOrigin,
    ...hmacFields,
  });
  return sendNativeHostRequest(buildPayload(auth));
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
      const pairing = await loadStoredPairing();
      const extensionOrigin = resolveCanonicalExtensionOrigin();
      let auth = null;
      if (pairing) {
        auth = await signBrowserRequest({
          pairingId: pairing.pairingId,
          profileId: pairing.profileId,
          secretBase64: pairing.secretBase64,
          extensionOrigin,
          operation: "status",
        });
      }
      const resp = await sendNativeHostRequest({ op: "status", auth });
      if (resp?.status === "bridge_state" && pairing && !resp.paired && resp.daemon_running) {
        // Pairing was revoked or wiped by Distress PIN in `coyoted`; clear stale local storage.
        await saveStoredPairing(null);
      }
      const tabInfo = isPopupCaller
        ? await resolveActivePopupTab()
        : { tabId: sender?.tab?.id ?? null, origin: senderOrigin, title: "" };
      return { ...resp, active_tab_origin: tabInfo.origin, active_tab_id: tabInfo.tabId };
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
        });
        return { status: "paired", profile_id: boundProfileId, pairing: resp.pairing };
      }
      return resp;
    }

    case "unpair_local": {
      if (!isPopupCaller) {
        return { status: "error", code: "forbidden", message: "Forbidden caller." };
      }
      await saveStoredPairing(null);
      return { status: "ok" };
    }

    case "unlock_biometric": {
      if (!isPopupCaller && verifySenderTabOrigin(sender) === null) {
        return {
          status: "error",
          code: "forbidden",
          message: "Biometric unlock requires the toolbar popup or a verified top-level TLS tab.",
        };
      }
      return callAuthenticatedNative({ operation: "unlock_biometric" }, (auth) => ({
        op: "unlock_biometric",
        auth,
      }));
    }

    case "list_candidates": {
      const origin = isPopupCaller
        ? (await resolveActivePopupTab()).origin
        : verifySenderTabOrigin(sender);
      if (!origin) {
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
      return callAuthenticatedNative(
        {
          operation: "list_candidates",
          tabOrigin: origin,
          searchQuery: searchQuery || "",
        },
        (auth) => ({
          op: "list_candidates",
          auth,
          tab_origin: origin,
          search_query: searchQuery,
        })
      );
    }

    case "fill_credential": {
      const itemId = String(message.itemId || "").trim();
      if (!itemId) {
        return { status: "error", code: "invalid_item", message: "Missing login item ID." };
      }
      if (isPopupCaller) {
        const activeTab = await resolveActivePopupTab();
        if (!activeTab.origin || activeTab.tabId === null) {
          return {
            status: "error",
            code: "ineligible_tab",
            message: "Switch to a secure TLS login tab to fill credentials.",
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
        if (credResp?.status !== "credential") {
          return credResp;
        }
        if (message.copyField === "username") {
          return { status: "copied_value", value: credResp.username };
        }
        if (message.copyField === "password") {
          return { status: "copied_value", value: credResp.password };
        }
        if (message.copyField === "totp") {
          return credResp.totp_code
            ? { status: "copied_value", value: credResp.totp_code }
            : {
                status: "error",
                code: "no_totp",
                message: "No 2FA code configured on this item.",
              };
        }

        // Re-verify active tab URL and any in-flight `pendingUrl` navigation right before injecting.
        const freshTab =
          typeof api?.tabs?.get === "function" ? await api.tabs.get(activeTab.tabId) : null;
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

        await api.tabs.sendMessage(
          activeTab.tabId,
          {
            type: "apply_credential_fill",
            expectedOrigin: activeTab.origin,
            username: credResp.username,
            password: credResp.password,
            totpCode: credResp.totp_code || null,
          },
          { frameId: 0 }
        );
        return { status: "filled", item_id: itemId };
      }

      const senderOrigin = verifySenderTabOrigin(sender);
      if (!senderOrigin) {
        return {
          status: "error",
          code: "cross_origin_blocked",
          message: "Autofill is blocked inside untrusted, non-top-level, or non-TLS frames.",
        };
      }
      return callAuthenticatedNative(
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
        ? (await resolveActivePopupTab()).origin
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
      const origin = isPopupCaller
        ? (await resolveActivePopupTab()).origin
        : verifySenderTabOrigin(sender);
      if (!origin) {
        return {
          status: "error",
          code: "ineligible_tab",
          message: "Cannot save credentials from an untrusted or non-TLS origin.",
        };
      }
      const cleanTitle = String(message.title || "").slice(0, 256);
      const cleanUsername = String(message.username || "").slice(0, 512);
      const rawPassword = String(message.password || "");
      return callAuthenticatedNative(
        {
          operation: "save_login",
          tabOrigin: origin,
          title: cleanTitle,
          username: cleanUsername,
          password: rawPassword,
        },
        (auth) => ({
          op: "save_login",
          auth,
          tab_origin: origin,
          title: cleanTitle,
          username: cleanUsername,
          password: rawPassword,
        })
      );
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

if (runtimeApi?.commands?.onCommand) {
  runtimeApi.commands.onCommand.addListener(async (command) => {
    if (command !== "open-inline-autofill") return;
    const activeTab = await resolveActivePopupTab();
    if (activeTab.tabId !== null && activeTab.origin) {
      try {
        await runtimeApi.tabs.sendMessage(
          activeTab.tabId,
          {
            type: "toggle_inline_popover",
            expectedOrigin: activeTab.origin,
          },
          { frameId: 0 }
        );
      } catch (_err) {
        // Content script not attached on restricted browser pages.
      }
    }
  });
}
