// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Coyote Vault Manifest V3 Background Worker (Chrome Service Worker & Firefox Event Page).
 *
 * Security invariants:
 * - Holds zero vault databases, zero vault encryption keys, and zero core cipher or KDF logic,
 *   and makes zero external network requests (`connect-src 'self'` strictly for packaged `.wasm`).
 * - Imports pairing secrets into non-extractable WebCrypto `HMAC-SHA256` `CryptoKey` handles
 *   (`extractable: false`) persisted in IndexedDB (`coyote_browser_bridge_v1` / `crypto_keys`) while
 *   storing strictly non-secret metadata (`{ pairingId, profileId, label, nextSeq }`) in `storage.local`.
 * - Signs every paired Native Messaging request to `com.coyotevault.nm` with WebCrypto
 *   `HMAC-SHA256` (`coyote-browser-hmac-v2`) using 16 little-endian `u32`-length-prefixed fields
 *   bound to `(pairing_id, profile_id, canonical_extension_origin, seq, timestamp_ms, nonce_hex, ...)`
 *   with a strictly serialized `+1` sequence counter persisted in `storage.local`.
 * - Survives MV3 service-worker idle suspension across 60-second login/OAuth redirects by sealing
 *   staged `passwordBytes` into RAM-only `storage.session` under an ephemeral non-extractable
 *   `AES-GCM` 256-bit `CryptoKey` bound to `"coyote_session_epoch"` and destroyed on lock/unpair.
 * - Derives autofill `tab_origin` exclusively from browser-verified top-level `frameId === 0`
 *   senders and probes content-script liveness before decrypting credentials so unreachable tabs
 *   never consume a `10-in-10s` Velocity Guard slot.
 */

import { classifyPageFieldsWithWasm } from "./wasm_loader.js";

export const NATIVE_HOST_NAME = "com.coyotevault.nm";
const PAIRING_STORAGE_KEY = "coyote_pairing_v2";
const PAIRING_KEY_DB_NAME = "coyote_browser_bridge_v1";
const PAIRING_KEY_DB_VERSION = 1;
const CRYPTO_KEYS_STORE = "crypto_keys";
const ACTIVE_PAIRING_HMAC_KEY_ID = "active_pairing_hmac_key";
const EPHEMERAL_SESSION_STAGE_KEY_ID = "ephemeral_session_stage_key";
const SESSION_EPOCH_STORAGE_KEY = "coyote_session_epoch";
const STAGED_LOGINS_SESSION_KEY = "coyote_staged_logins_v1";
const MAX_STAGED_TABS = 16;
const STAGED_LOGIN_TTL_MS = 60_000;

let rpcMutexTail = Promise.resolve();
let sessionStageMutexTail = Promise.resolve();
let volatileStateWipeEpoch = 0;
let standaloneFallbackSeq = 0;

/**
 * Ephemeral in-memory `CryptoKey` fallback map used strictly in headless Node.js unit tests where
 * `globalThis.indexedDB` is absent (`secretBase64` is never written to `storage.local`).
 * @type {Map<string, any>}
 */
const ephemeralKeyFallbackMap = new Map();

/**
 * Volatile per-boot 32-byte salt used to hash recently autofilled `(origin, username, password)`
 * tuples so autofilled passwords are never retained in plaintext RAM.
 */
const ephemeralAutofillSalt = (() => {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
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
 * Serializes all `storage.session` and ephemeral session-stage `AES-GCM` `CryptoKey` operations
 * through a single FIFO Promise queue so concurrent tab submissions, MV3 worker hydrations, and
 * lock/unpair wipes never race.
 * @template T
 * @param {() => Promise<T>} taskFn - Async operation to execute inside the session-stage mutex.
 * @returns {Promise<T>} Result of `taskFn`.
 */
function enqueueSessionStageOp(taskFn) {
  const run = sessionStageMutexTail.then(taskFn, taskFn);
  sessionStageMutexTail = run.then(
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
  const binary = globalThis.atob(padded);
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
  return globalThis.btoa(binary).replace(/=+$/g, "");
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
  globalThis.crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

/**
 * Checks whether `candidate` is a valid non-extractable WebCrypto `HMAC` signing `CryptoKey`.
 * @param {any} candidate - Candidate key object.
 * @returns {boolean} `true` strictly for non-extractable `HMAC` `CryptoKey` objects with `"sign"` usage.
 */
function isValidHmacCryptoKey(candidate) {
  if (!candidate || typeof candidate !== "object") {
    return false;
  }
  if (typeof globalThis.CryptoKey === "function" && !(candidate instanceof globalThis.CryptoKey)) {
    if (Object.prototype.toString.call(candidate) !== "[object CryptoKey]") {
      return false;
    }
  }
  return (
    candidate.type === "secret" &&
    candidate.extractable === false &&
    candidate.algorithm?.name === "HMAC" &&
    Array.isArray(candidate.usages) &&
    candidate.usages.includes("sign")
  );
}

/**
 * Checks whether `candidate` is a valid non-extractable WebCrypto `AES-GCM` `CryptoKey`.
 * @param {any} candidate - Candidate key object.
 * @returns {boolean} `true` strictly for non-extractable `AES-GCM` `CryptoKey` objects with `"encrypt"` and `"decrypt"` usages.
 */
function isValidAesGcmCryptoKey(candidate) {
  if (!candidate || typeof candidate !== "object") {
    return false;
  }
  if (typeof globalThis.CryptoKey === "function" && !(candidate instanceof globalThis.CryptoKey)) {
    if (Object.prototype.toString.call(candidate) !== "[object CryptoKey]") {
      return false;
    }
  }
  return (
    candidate.type === "secret" &&
    candidate.extractable === false &&
    candidate.algorithm?.name === "AES-GCM" &&
    Array.isArray(candidate.usages) &&
    candidate.usages.includes("encrypt") &&
    candidate.usages.includes("decrypt")
  );
}

/**
 * Checks whether `globalThis.indexedDB` is available in the current runtime.
 * @returns {boolean} `true` when IndexedDB is present.
 */
function hasIndexedDb() {
  return typeof globalThis.indexedDB !== "undefined" && globalThis.indexedDB !== null;
}

/**
 * Opens the extension-isolated IndexedDB key database (`"coyote_browser_bridge_v1"`, object store
 * `"crypto_keys"`) holding non-extractable WebCrypto `CryptoKey` handles.
 * @returns {Promise<IDBDatabase>} Open IndexedDB handle.
 */
export function openPairingKeyDb() {
  return new Promise((resolve, reject) => {
    if (!hasIndexedDb()) {
      reject(new Error("IndexedDB is unavailable in this runtime."));
      return;
    }
    let req;
    try {
      req = globalThis.indexedDB.open(PAIRING_KEY_DB_NAME, PAIRING_KEY_DB_VERSION);
    } catch (err) {
      reject(err);
      return;
    }
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(CRYPTO_KEYS_STORE)) {
        db.createObjectStore(CRYPTO_KEYS_STORE);
      }
    };
    req.onsuccess = () => {
      resolve(req.result);
    };
    req.onerror = () => {
      reject(req.error || new Error("Failed to open Coyote IndexedDB key store."));
    };
    req.onblocked = () => {
      reject(new Error("Coyote IndexedDB key store open was blocked."));
    };
  });
}

/**
 * Reads a structured-cloned record from the `"crypto_keys"` IndexedDB store.
 * @param {string} recordKey - Object store key (`"active_pairing_hmac_key"` or `"ephemeral_session_stage_key"`).
 * @returns {Promise<any | null>} Stored key record or `null`.
 */
async function idbGetCryptoRecord(recordKey) {
  const db = await openPairingKeyDb();
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      try {
        if (typeof db.close === "function") db.close();
      } catch (_closeErr) {
        // Ignore close errors.
      }
      if (err) reject(err);
      else resolve(value ?? null);
    };
    try {
      const tx = db.transaction(CRYPTO_KEYS_STORE, "readonly");
      const store = tx.objectStore(CRYPTO_KEYS_STORE);
      const req = store.get(recordKey);
      req.onsuccess = () => finish(null, req.result ?? null);
      req.onerror = () => finish(req.error || new Error("IndexedDB key read failed."), null);
      tx.onabort = () => finish(tx.error || new Error("IndexedDB key read aborted."), null);
      tx.onerror = () => finish(tx.error || new Error("IndexedDB key read tx error."), null);
    } catch (err) {
      finish(err, null);
    }
  });
}

/**
 * Persists a structured-cloned record inside the `"crypto_keys"` IndexedDB store.
 * @param {string} recordKey - Object store key.
 * @param {any} value - Record containing a non-extractable `CryptoKey`.
 * @returns {Promise<void>} Resolves once committed.
 */
async function idbPutCryptoRecord(recordKey, value) {
  const db = await openPairingKeyDb();
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      try {
        if (typeof db.close === "function") db.close();
      } catch (_closeErr) {
        // Ignore close errors.
      }
      if (err) reject(err);
      else resolve();
    };
    try {
      const tx = db.transaction(CRYPTO_KEYS_STORE, "readwrite");
      const store = tx.objectStore(CRYPTO_KEYS_STORE);
      const req = store.put(value, recordKey);
      req.onerror = () => finish(req.error || new Error("IndexedDB key write failed."));
      tx.oncomplete = () => finish(null);
      tx.onabort = () => finish(tx.error || new Error("IndexedDB key write aborted."));
      tx.onerror = () => finish(tx.error || new Error("IndexedDB key write tx error."));
    } catch (err) {
      finish(err);
    }
  });
}

/**
 * Deletes `recordKey` from the `"crypto_keys"` IndexedDB store.
 * @param {string} recordKey - Object store key.
 * @returns {Promise<void>} Resolves once committed.
 */
async function idbDeleteCryptoRecord(recordKey) {
  const db = await openPairingKeyDb();
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      try {
        if (typeof db.close === "function") db.close();
      } catch (_closeErr) {
        // Ignore close errors.
      }
      if (err) reject(err);
      else resolve();
    };
    try {
      const tx = db.transaction(CRYPTO_KEYS_STORE, "readwrite");
      const store = tx.objectStore(CRYPTO_KEYS_STORE);
      const req = store.delete(recordKey);
      req.onerror = () => finish(req.error || new Error("IndexedDB key delete failed."));
      tx.oncomplete = () => finish(null);
      tx.onabort = () => finish(tx.error || new Error("IndexedDB key delete aborted."));
      tx.onerror = () => finish(tx.error || new Error("IndexedDB key delete tx error."));
    } catch (err) {
      finish(err);
    }
  });
}

/**
 * Reads a `CryptoKey` record from IndexedDB when available, falling back strictly to the ephemeral
 * in-memory `ephemeralKeyFallbackMap` in headless Node.js tests without `globalThis.indexedDB`.
 * @param {string} recordKey - Store key.
 * @returns {Promise<any | null>} Stored record or `null`.
 */
async function readCryptoKeyRecord(recordKey) {
  if (hasIndexedDb()) {
    return idbGetCryptoRecord(recordKey);
  }
  return ephemeralKeyFallbackMap.get(recordKey) ?? null;
}

/**
 * Writes a `CryptoKey` record to IndexedDB when available, or to `ephemeralKeyFallbackMap` in
 * headless Node.js unit tests without `globalThis.indexedDB`.
 * @param {string} recordKey - Store key.
 * @param {any} value - Record containing a non-extractable `CryptoKey`.
 * @returns {Promise<void>} Resolves once stored.
 */
async function writeCryptoKeyRecord(recordKey, value) {
  if (hasIndexedDb()) {
    ephemeralKeyFallbackMap.delete(recordKey);
    await idbPutCryptoRecord(recordKey, value);
    return;
  }
  ephemeralKeyFallbackMap.set(recordKey, value);
}

/**
 * Deletes `recordKey` from both `ephemeralKeyFallbackMap` and IndexedDB (when available).
 * @param {string} recordKey - Store key.
 * @returns {Promise<void>} Resolves once removed.
 */
async function deleteCryptoKeyRecord(recordKey) {
  ephemeralKeyFallbackMap.delete(recordKey);
  if (hasIndexedDb()) {
    try {
      await idbDeleteCryptoRecord(recordKey);
    } catch (_err) {
      // Best-effort cleanup if IndexedDB was already cleared or blocked.
    }
  }
}

/**
 * Decodes a 32-byte Base64 pairing secret, imports it into WebCrypto as a non-extractable
 * `HMAC-SHA256` signing `CryptoKey` (`extractable: false`), and zeroizes `rawBytes` in `finally`.
 * @param {string} secretBase64 - 32-byte Base64 pairing secret.
 * @returns {Promise<CryptoKey>} Non-extractable `HMAC-SHA256` `CryptoKey`.
 */
async function importPairingHmacKey(secretBase64) {
  const rawBytes = base64ToBytes(secretBase64);
  try {
    if (rawBytes.byteLength !== 32) {
      throw new Error(`Invalid pairing secret length (${rawBytes.byteLength} bytes).`);
    }
    return await globalThis.crypto.subtle.importKey(
      "raw",
      rawBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
  } finally {
    rawBytes.fill(0);
  }
}

/**
 * Invokes `get`, `set`, or `remove` on a WebExtension storage area (`local` or `session`),
 * enforcing strict 1-argument Promise arity on Firefox (`globalThis.browser`) while supporting
 * both callback (`chrome.runtime.lastError`) and Promise APIs on Chromium (`globalThis.chrome`).
 * @param {object} area - WebExtension `StorageArea`.
 * @param {boolean} isFirefoxBrowser - Whether `area` belongs to `globalThis.browser`.
 * @param {"get" | "set" | "remove"} methodName - Storage method to invoke.
 * @param {string | Array<string> | object} arg - Single storage argument.
 * @returns {Promise<any>} Resolved storage response.
 */
async function invokeExtensionStorageMethod(area, isFirefoxBrowser, methodName, arg) {
  const fn = area?.[methodName];
  if (typeof fn !== "function") {
    throw new Error(`Storage method ${methodName} is unavailable.`);
  }
  if (isFirefoxBrowser) {
    return await fn.call(area, arg);
  }
  if (fn.length >= 2) {
    return await new Promise((resolve, reject) => {
      let settled = false;
      const finish = (val) => {
        if (settled) return;
        settled = true;
        const lastErr = globalThis.chrome?.runtime?.lastError;
        if (lastErr) {
          reject(new Error(lastErr.message || `chrome.storage ${methodName} failed.`));
        } else {
          resolve(val);
        }
      };
      try {
        const maybe = fn.call(area, arg, finish);
        if (maybe && typeof maybe.then === "function") {
          maybe.then(finish).catch((err) => {
            if (!settled) {
              settled = true;
              reject(err);
            }
          });
        }
      } catch (err) {
        if (!settled) {
          settled = true;
          reject(err);
        }
      }
    });
  }
  return await fn.call(area, arg);
}

/**
 * Resolves `storage.local` alongside whether the active namespace is `globalThis.browser`.
 * @returns {{ area: object, isFirefox: boolean } | null} Local storage descriptor or `null`.
 */
function resolveLocalStorageArea() {
  if (globalThis.browser?.storage?.local) {
    return { area: globalThis.browser.storage.local, isFirefox: true };
  }
  if (globalThis.chrome?.storage?.local) {
    return { area: globalThis.chrome.storage.local, isFirefox: false };
  }
  return null;
}

/**
 * Resolves RAM-only `storage.session` alongside whether the active namespace is `globalThis.browser`.
 * @returns {{ area: object, isFirefox: boolean } | null} Session storage descriptor or `null`.
 */
function resolveSessionStorageArea() {
  if (globalThis.browser?.storage?.session) {
    return { area: globalThis.browser.storage.session, isFirefox: true };
  }
  if (globalThis.chrome?.storage?.session) {
    return { area: globalThis.chrome.storage.session, isFirefox: false };
  }
  return null;
}

/**
 * Checks whether RAM-only `storage.session` is available in the current WebExtension runtime.
 * @returns {boolean} `true` when `storage.session` is supported.
 */
function hasStorageSession() {
  const desc = resolveSessionStorageArea();
  return Boolean(
    desc &&
      typeof desc.area.get === "function" &&
      typeof desc.area.set === "function" &&
      typeof desc.area.remove === "function"
  );
}

/**
 * Reads `key` from `storage.local` across Firefox Promise and Chromium callback/Promise APIs.
 * @param {string} key - Storage key.
 * @returns {Promise<object>} Key-value result object.
 */
async function storageLocalGet(key) {
  const desc = resolveLocalStorageArea();
  if (!desc) return {};
  return (await invokeExtensionStorageMethod(desc.area, desc.isFirefox, "get", key)) || {};
}

/**
 * Writes `items` into `storage.local` across Firefox Promise and Chromium callback/Promise APIs.
 * @param {object} items - Key-value pairs to store.
 * @returns {Promise<void>}
 */
async function storageLocalSet(items) {
  const desc = resolveLocalStorageArea();
  if (!desc) return;
  await invokeExtensionStorageMethod(desc.area, desc.isFirefox, "set", items);
}

/**
 * Removes `key` from `storage.local` across Firefox Promise and Chromium callback/Promise APIs.
 * @param {string} key - Storage key to delete.
 * @returns {Promise<void>}
 */
async function storageLocalRemove(key) {
  const desc = resolveLocalStorageArea();
  if (!desc) return;
  await invokeExtensionStorageMethod(desc.area, desc.isFirefox, "remove", key);
}

/**
 * Reads `key` from RAM-only `storage.session`, enforcing strict 1-arg Promise arity on
 * `globalThis.browser.storage.session` and degrading gracefully to `{}` when unavailable.
 * @param {string} key - Session storage key.
 * @returns {Promise<object>} Key-value result object (or `{}` if unavailable).
 */
export async function storageSessionGet(key) {
  const desc = resolveSessionStorageArea();
  if (!desc || typeof desc.area.get !== "function") return {};
  try {
    return (await invokeExtensionStorageMethod(desc.area, desc.isFirefox, "get", key)) || {};
  } catch (_err) {
    return {};
  }
}

/**
 * Writes `items` into RAM-only `storage.session`, enforcing strict 1-arg Promise arity on
 * `globalThis.browser.storage.session` and degrading gracefully to in-memory-only when unavailable.
 * @param {object} items - Key-value pairs to store in `storage.session`.
 * @returns {Promise<boolean>} `true` if persisted to `storage.session`; `false` if unavailable.
 */
export async function storageSessionSet(items) {
  const desc = resolveSessionStorageArea();
  if (!desc || typeof desc.area.set !== "function") return false;
  try {
    await invokeExtensionStorageMethod(desc.area, desc.isFirefox, "set", items);
    return true;
  } catch (_err) {
    return false;
  }
}

/**
 * Removes `key` from RAM-only `storage.session`, enforcing strict 1-arg Promise arity on
 * `globalThis.browser.storage.session` and degrading gracefully when unavailable.
 * @param {string} key - Session storage key to remove.
 * @returns {Promise<boolean>} `true` if removed; `false` if unavailable.
 */
export async function storageSessionRemove(key) {
  const desc = resolveSessionStorageArea();
  if (!desc || typeof desc.area.remove !== "function") return false;
  try {
    await invokeExtensionStorageMethod(desc.area, desc.isFirefox, "remove", key);
    return true;
  } catch (_err) {
    return false;
  }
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
 * @param {CryptoKey | null} [params.cryptoKey] - Non-extractable WebCrypto `HMAC-SHA256` signing key.
 * @param {string} [params.secretBase64] - Optional 32-byte unpadded Base64 HMAC secret for standalone tests.
 * @param {string} [params.secretHex] - Optional 64-hex HMAC secret alternative for standalone tests.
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
  cryptoKey = null,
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
  let signingKey = isValidHmacCryptoKey(cryptoKey) ? cryptoKey : null;
  if (!signingKey) {
    if (!secretBase64 && !secretHex) {
      throw new Error("Missing pairing HMAC CryptoKey for signBrowserRequest.");
    }
    const rawKey = secretBase64 ? base64ToBytes(secretBase64) : hexToBytes(secretHex);
    try {
      signingKey = await globalThis.crypto.subtle.importKey(
        "raw",
        rawKey,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
    } finally {
      rawKey.fill(0);
    }
  }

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
    const sigBuf = await globalThis.crypto.subtle.sign("HMAC", signingKey, frame);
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
 * Persists strictly non-secret pairing metadata (`{ pairingId, profileId, label, nextSeq }`)
 * inside extension-isolated `storage.local` (`secretBase64` is never written to `storage.local`).
 * @param {{ pairingId: string, profileId: string, label?: string | null, nextSeq?: number }} metadata - Non-secret pairing metadata.
 * @returns {Promise<void>} Resolves once persisted.
 */
async function saveStoredPairingMetadata({ pairingId, profileId, label = null, nextSeq = 1 }) {
  if (!resolveLocalStorageArea()) return;
  const normalizedSeq =
    typeof nextSeq === "number" && Number.isSafeInteger(nextSeq) && nextSeq >= 1 ? nextSeq : 1;
  await storageLocalSet({
    [PAIRING_STORAGE_KEY]: {
      pairingId: String(pairingId),
      profileId: String(profileId),
      label: label ?? null,
      nextSeq: normalizedSeq,
    },
  });
}

/**
 * Deletes both the non-extractable pairing `CryptoKey` from IndexedDB (plus in-memory fallback)
 * and the `storage.local[PAIRING_STORAGE_KEY]` metadata record.
 * @returns {Promise<void>} Resolves once cleared.
 */
async function clearStoredPairing() {
  await deleteCryptoKeyRecord(ACTIVE_PAIRING_HMAC_KEY_ID);
  try {
    await storageLocalRemove(PAIRING_STORAGE_KEY);
  } catch (_err) {
    // Ignore teardown storage errors.
  }
}

/**
 * Loads stored pairing metadata from `storage.local` alongside its non-extractable `CryptoKey`
 * from IndexedDB (`"coyote_browser_bridge_v1"` / `"crypto_keys"` / `"active_pairing_hmac_key"`),
 * transparently migrating any legacy `secretBase64` entry once and cleaning up orphaned metadata
 * if IndexedDB no longer holds a matching `CryptoKey`.
 * @returns {Promise<{ pairingId: string, profileId: string, label: string | null, nextSeq: number, cryptoKey: CryptoKey } | null>} Active pairing or `null`.
 */
async function loadStoredPairing() {
  if (!resolveLocalStorageArea()) return null;
  const data = await storageLocalGet(PAIRING_STORAGE_KEY);
  const entry = data?.[PAIRING_STORAGE_KEY];
  if (!entry || typeof entry !== "object") return null;
  if (!entry.pairingId || !entry.profileId) {
    await clearStoredPairing();
    return null;
  }
  const pairingId = String(entry.pairingId);
  const profileId = String(entry.profileId);
  const label = entry.label ?? null;
  const nextSeq =
    typeof entry.nextSeq === "number" && Number.isSafeInteger(entry.nextSeq) && entry.nextSeq >= 1
      ? entry.nextSeq
      : 1;

  if (typeof entry.secretBase64 === "string" && entry.secretBase64.length > 0) {
    try {
      const migratedKey = await importPairingHmacKey(entry.secretBase64);
      entry.secretBase64 = "";
      await writeCryptoKeyRecord(ACTIVE_PAIRING_HMAC_KEY_ID, {
        pairingId,
        cryptoKey: migratedKey,
      });
      await saveStoredPairingMetadata({ pairingId, profileId, label, nextSeq });
      return { pairingId, profileId, label, nextSeq, cryptoKey: migratedKey };
    } catch (_err) {
      entry.secretBase64 = "";
      await clearStoredPairing();
      return null;
    }
  }

  let storedKeyRecord = null;
  try {
    storedKeyRecord = await readCryptoKeyRecord(ACTIVE_PAIRING_HMAC_KEY_ID);
  } catch (_err) {
    storedKeyRecord = null;
  }
  if (
    !storedKeyRecord ||
    storedKeyRecord.pairingId !== pairingId ||
    !isValidHmacCryptoKey(storedKeyRecord.cryptoKey)
  ) {
    await clearStoredPairing();
    return null;
  }
  if ("secretBase64" in entry) {
    await saveStoredPairingMetadata({ pairingId, profileId, label, nextSeq });
  }
  return {
    pairingId,
    profileId,
    label,
    nextSeq,
    cryptoKey: storedKeyRecord.cryptoKey,
  };
}

/**
 * Loads the active pairing without blocking `rpcMutexTail` on steady-state reads, while routing
 * one-time legacy `secretBase64` migration or orphan cleanup through `enqueueAuthenticatedRpc` so
 * `nextSeq` updates never race.
 * @returns {Promise<{ pairingId: string, profileId: string, label: string | null, nextSeq: number, cryptoKey: CryptoKey } | null>} Active pairing or `null`.
 */
async function loadStoredPairingSafe() {
  if (!resolveLocalStorageArea()) return null;
  const data = await storageLocalGet(PAIRING_STORAGE_KEY);
  const entry = data?.[PAIRING_STORAGE_KEY];
  if (!entry || typeof entry !== "object") return null;
  if (!entry.pairingId || !entry.profileId || "secretBase64" in entry) {
    return enqueueAuthenticatedRpc(() => loadStoredPairing());
  }
  let storedKeyRecord = null;
  try {
    storedKeyRecord = await readCryptoKeyRecord(ACTIVE_PAIRING_HMAC_KEY_ID);
  } catch (_err) {
    storedKeyRecord = null;
  }
  if (
    !storedKeyRecord ||
    storedKeyRecord.pairingId !== String(entry.pairingId) ||
    !isValidHmacCryptoKey(storedKeyRecord.cryptoKey)
  ) {
    return enqueueAuthenticatedRpc(() => loadStoredPairing());
  }
  const nextSeq =
    typeof entry.nextSeq === "number" && Number.isSafeInteger(entry.nextSeq) && entry.nextSeq >= 1
      ? entry.nextSeq
      : 1;
  return {
    pairingId: String(entry.pairingId),
    profileId: String(entry.profileId),
    label: entry.label ?? null,
    nextSeq,
    cryptoKey: storedKeyRecord.cryptoKey,
  };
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
    const digest = await globalThis.crypto.subtle.digest("SHA-256", combined);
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
 * Builds the canonical `AES-GCM` additional authenticated data (AAD) binding a staged login
 * ciphertext in `storage.session` to `(sessionEpoch, tabId, origin, hostname, title, step1Username, username, hasCompleteLogin, expiresAtMs)`.
 * @param {string} sessionEpoch - Active random browser-session epoch marker.
 * @param {object} meta - Staged tab metadata.
 * @returns {Uint8Array} UTF-8 AAD byte buffer (caller zeroizes in `finally`).
 */
function encodeSessionStageAad(sessionEpoch, meta) {
  const encoder = new TextEncoder();
  return encoder.encode(
    [
      "coyote-session-stage-v1",
      sessionEpoch,
      String(meta.tabId),
      String(meta.origin || ""),
      String(meta.hostname || ""),
      String(meta.title || ""),
      String(meta.step1Username || ""),
      String(meta.username || ""),
      meta.hasCompleteLogin ? "1" : "0",
      String(meta.expiresAtMs),
    ].join("\0")
  );
}

/**
 * Validates, prunes expired (`<= nowMs` or `> nowMs + STAGED_LOGIN_TTL_MS`), and enforces the
 * `<= MAX_STAGED_TABS` (`16`) ceiling on serialized `storage.session` staged-login records.
 * @param {any} rawMap - Candidate map stored under `STAGED_LOGINS_SESSION_KEY`.
 * @param {number} [nowMs] - Current Unix timestamp in milliseconds.
 * @returns {{ cleanedMap: Record<string, any>, mutated: boolean }} Pruned map and mutation flag.
 */
function pruneStagedSessionRecords(rawMap, nowMs = Date.now()) {
  if (!rawMap || typeof rawMap !== "object" || Array.isArray(rawMap)) {
    return { cleanedMap: {}, mutated: Boolean(rawMap) };
  }
  let mutated = false;
  const validEntries = [];
  for (const [key, rec] of Object.entries(rawMap)) {
    const tabIdNum = Number(key);
    if (
      !rec ||
      typeof rec !== "object" ||
      !Number.isInteger(tabIdNum) ||
      tabIdNum < 0 ||
      rec.tabId !== tabIdNum ||
      typeof rec.origin !== "string" ||
      !rec.origin ||
      typeof rec.expiresAtMs !== "number" ||
      !Number.isFinite(rec.expiresAtMs) ||
      rec.expiresAtMs <= nowMs ||
      rec.expiresAtMs > nowMs + STAGED_LOGIN_TTL_MS + 1_000 ||
      typeof rec.ivBase64 !== "string" ||
      !rec.ivBase64 ||
      typeof rec.sealedPasswordBase64 !== "string"
    ) {
      mutated = true;
      continue;
    }
    validEntries.push([String(tabIdNum), rec]);
  }
  if (validEntries.length > MAX_STAGED_TABS) {
    mutated = true;
    validEntries.sort((a, b) => a[1].expiresAtMs - b[1].expiresAtMs);
    validEntries.splice(0, validEntries.length - MAX_STAGED_TABS);
  }
  const cleanedMap = {};
  for (const [k, v] of validEntries) {
    cleanedMap[k] = v;
  }
  return { cleanedMap, mutated };
}

/**
 * Ensures an active browser-session `AES-GCM` 256-bit non-extractable `CryptoKey` exists under
 * `"ephemeral_session_stage_key"` in IndexedDB matching `"coyote_session_epoch"` in `storage.session`,
 * rotating both whenever `storage.session` has no epoch marker (browser restart or post-lock wipe).
 * @returns {Promise<{ sessionEpoch: string, cryptoKey: CryptoKey }>} Active session epoch and key.
 */
async function ensureSessionStageCryptoKey() {
  const epochData = await storageSessionGet(SESSION_EPOCH_STORAGE_KEY);
  const existingEpoch =
    typeof epochData?.[SESSION_EPOCH_STORAGE_KEY] === "string"
      ? epochData[SESSION_EPOCH_STORAGE_KEY]
      : "";
  if (existingEpoch.length >= 32) {
    let existingRecord = null;
    try {
      existingRecord = await readCryptoKeyRecord(EPHEMERAL_SESSION_STAGE_KEY_ID);
    } catch (_err) {
      existingRecord = null;
    }
    if (
      existingRecord &&
      existingRecord.sessionEpoch === existingEpoch &&
      isValidAesGcmCryptoKey(existingRecord.cryptoKey)
    ) {
      return { sessionEpoch: existingEpoch, cryptoKey: existingRecord.cryptoKey };
    }
  }

  const freshEpoch = generateNonceHex32();
  const freshKey = await globalThis.crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  await writeCryptoKeyRecord(EPHEMERAL_SESSION_STAGE_KEY_ID, {
    sessionEpoch: freshEpoch,
    cryptoKey: freshKey,
  });
  await storageSessionRemove(STAGED_LOGINS_SESSION_KEY);
  await storageSessionSet({ [SESSION_EPOCH_STORAGE_KEY]: freshEpoch });
  return { sessionEpoch: freshEpoch, cryptoKey: freshKey };
}

/**
 * Reconciles `"ephemeral_session_stage_key"` in IndexedDB against `"coyote_session_epoch"` in
 * `storage.session` on worker boot: destroys stale keys from prior browser runs when `storage.session`
 * was wiped by browser quit, while preserving and pruning active staged tabs across MV3 idle reloads.
 * @returns {Promise<void>}
 */
function reconcileSessionStageEpochOnBoot() {
  if (!hasStorageSession()) return Promise.resolve();
  return enqueueSessionStageOp(async () => {
    const epochData = await storageSessionGet(SESSION_EPOCH_STORAGE_KEY);
    const existingEpoch =
      typeof epochData?.[SESSION_EPOCH_STORAGE_KEY] === "string"
        ? epochData[SESSION_EPOCH_STORAGE_KEY]
        : "";
    if (existingEpoch.length < 32) {
      await deleteCryptoKeyRecord(EPHEMERAL_SESSION_STAGE_KEY_ID);
      await storageSessionRemove(STAGED_LOGINS_SESSION_KEY);
      return;
    }
    const rawStageData = await storageSessionGet(STAGED_LOGINS_SESSION_KEY);
    const rawMap = rawStageData?.[STAGED_LOGINS_SESSION_KEY];
    if (!rawMap) return;
    const { cleanedMap, mutated } = pruneStagedSessionRecords(rawMap, Date.now());
    if (mutated) {
      if (Object.keys(cleanedMap).length === 0) {
        await storageSessionRemove(STAGED_LOGINS_SESSION_KEY);
      } else {
        await storageSessionSet({ [STAGED_LOGINS_SESSION_KEY]: cleanedMap });
      }
    }
  });
}

/**
 * Seals `entry.passwordBytes` under the ephemeral session `AES-GCM` 256-bit `CryptoKey` and writes
 * the bounded (`<= 16` tabs, `60,000 ms` TTL) record into RAM-only `storage.session`.
 * @param {number} tabId - Browser tab ID.
 * @param {object} entry - In-memory `stagedLoginsByTab` record.
 * @param {number} startWipeEpoch - Snapshot of `volatileStateWipeEpoch` captured before staging.
 * @returns {Promise<void>}
 */
async function persistStagedTabToSession(tabId, entry, startWipeEpoch) {
  if (!hasStorageSession()) return;
  await enqueueSessionStageOp(async () => {
    if (startWipeEpoch !== volatileStateWipeEpoch || stagedLoginsByTab.get(tabId) !== entry) {
      return;
    }
    let sessionEpoch;
    let cryptoKey;
    try {
      ({ sessionEpoch, cryptoKey } = await ensureSessionStageCryptoKey());
    } catch (_err) {
      return;
    }
    if (startWipeEpoch !== volatileStateWipeEpoch || stagedLoginsByTab.get(tabId) !== entry) {
      return;
    }
    const recordMeta = {
      tabId,
      origin: entry.origin,
      hostname: entry.hostname,
      title: entry.title,
      step1Username: entry.step1Username,
      username: entry.username,
      hasCompleteLogin: Boolean(entry.hasCompleteLogin),
      expiresAtMs: entry.expiresAt,
    };
    const iv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(iv);
    const aad = encodeSessionStageAad(sessionEpoch, recordMeta);
    const ptCopy = new Uint8Array(entry.passwordBytes);
    let sealedPasswordBase64 = "";
    try {
      const ctBuf = await globalThis.crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        cryptoKey,
        ptCopy
      );
      sealedPasswordBase64 = bytesToBase64NoPad(new Uint8Array(ctBuf));
    } catch (_err) {
      return;
    } finally {
      ptCopy.fill(0);
      aad.fill(0);
    }
    if (startWipeEpoch !== volatileStateWipeEpoch || stagedLoginsByTab.get(tabId) !== entry) {
      return;
    }
    const nowMs = Date.now();
    if (entry.expiresAt <= nowMs) {
      return;
    }
    const rawStageData = await storageSessionGet(STAGED_LOGINS_SESSION_KEY);
    const { cleanedMap } = pruneStagedSessionRecords(
      rawStageData?.[STAGED_LOGINS_SESSION_KEY],
      nowMs
    );
    delete cleanedMap[String(tabId)];
    const existingKeys = Object.keys(cleanedMap);
    if (existingKeys.length >= MAX_STAGED_TABS) {
      existingKeys.sort((a, b) => cleanedMap[a].expiresAtMs - cleanedMap[b].expiresAtMs);
      while (existingKeys.length >= MAX_STAGED_TABS) {
        const evictKey = existingKeys.shift();
        if (evictKey !== undefined) {
          delete cleanedMap[evictKey];
        }
      }
    }
    cleanedMap[String(tabId)] = {
      ...recordMeta,
      ivBase64: bytesToBase64NoPad(iv),
      sealedPasswordBase64,
    };
    await storageSessionSet({ [STAGED_LOGINS_SESSION_KEY]: cleanedMap });
  });
}

/**
 * Resolves the active staged login for `tabId` from in-memory `stagedLoginsByTab`, or hydrates and
 * decrypts it from `storage.session` after an MV3 service-worker suspension/reload.
 * @param {number} tabId - Browser tab ID.
 * @returns {Promise<object | null>} Hydrated staged login entry or `null` if absent/expired/unrecoverable.
 */
async function getOrHydrateStagedTab(tabId) {
  const inMem = stagedLoginsByTab.get(tabId);
  if (inMem) {
    if (Date.now() >= inMem.expiresAt) {
      await purgeStagedTab(tabId);
      return null;
    }
    return inMem;
  }
  if (!hasStorageSession()) {
    return null;
  }
  const startWipeEpoch = volatileStateWipeEpoch;
  return enqueueSessionStageOp(async () => {
    if (startWipeEpoch !== volatileStateWipeEpoch) {
      return null;
    }
    const raced = stagedLoginsByTab.get(tabId);
    if (raced) {
      return Date.now() < raced.expiresAt ? raced : null;
    }
    const epochData = await storageSessionGet(SESSION_EPOCH_STORAGE_KEY);
    const sessionEpoch =
      typeof epochData?.[SESSION_EPOCH_STORAGE_KEY] === "string"
        ? epochData[SESSION_EPOCH_STORAGE_KEY]
        : "";
    if (sessionEpoch.length < 32) {
      await deleteCryptoKeyRecord(EPHEMERAL_SESSION_STAGE_KEY_ID);
      await storageSessionRemove(STAGED_LOGINS_SESSION_KEY);
      return null;
    }
    const rawStageData = await storageSessionGet(STAGED_LOGINS_SESSION_KEY);
    const rawMap = rawStageData?.[STAGED_LOGINS_SESSION_KEY];
    if (!rawMap || typeof rawMap !== "object") {
      return null;
    }
    const nowMs = Date.now();
    const { cleanedMap, mutated } = pruneStagedSessionRecords(rawMap, nowMs);
    if (mutated) {
      if (Object.keys(cleanedMap).length === 0) {
        await storageSessionRemove(STAGED_LOGINS_SESSION_KEY);
      } else {
        await storageSessionSet({ [STAGED_LOGINS_SESSION_KEY]: cleanedMap });
      }
    }
    const sealed = cleanedMap[String(tabId)];
    if (!sealed) {
      return null;
    }
    let keyRecord = null;
    try {
      keyRecord = await readCryptoKeyRecord(EPHEMERAL_SESSION_STAGE_KEY_ID);
    } catch (_err) {
      keyRecord = null;
    }
    if (
      !keyRecord ||
      keyRecord.sessionEpoch !== sessionEpoch ||
      !isValidAesGcmCryptoKey(keyRecord.cryptoKey)
    ) {
      await deleteCryptoKeyRecord(EPHEMERAL_SESSION_STAGE_KEY_ID);
      await storageSessionRemove(STAGED_LOGINS_SESSION_KEY);
      await storageSessionRemove(SESSION_EPOCH_STORAGE_KEY);
      return null;
    }
    const iv = base64ToBytes(sealed.ivBase64);
    const ciphertext = base64ToBytes(sealed.sealedPasswordBase64);
    const aad = encodeSessionStageAad(sessionEpoch, sealed);
    let passwordBytes;
    try {
      const plainBuf = await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        keyRecord.cryptoKey,
        ciphertext
      );
      passwordBytes = new Uint8Array(plainBuf);
    } catch (_err) {
      delete cleanedMap[String(tabId)];
      if (Object.keys(cleanedMap).length === 0) {
        await storageSessionRemove(STAGED_LOGINS_SESSION_KEY);
      } else {
        await storageSessionSet({ [STAGED_LOGINS_SESSION_KEY]: cleanedMap });
      }
      return null;
    } finally {
      iv.fill(0);
      ciphertext.fill(0);
      aad.fill(0);
    }
    if (startWipeEpoch !== volatileStateWipeEpoch || Date.now() >= sealed.expiresAtMs) {
      passwordBytes.fill(0);
      return null;
    }
    if (!stagedLoginsByTab.has(tabId) && stagedLoginsByTab.size >= MAX_STAGED_TABS) {
      const oldestKey = stagedLoginsByTab.keys().next().value;
      if (oldestKey !== undefined) {
        purgeStagedTabMemoryOnly(oldestKey, false);
      }
    }
    const remainingMs = Math.max(1, sealed.expiresAtMs - Date.now());
    const hydratedEntry = {
      origin: sealed.origin,
      hostname: sealed.hostname || sealed.origin,
      title: sealed.title || sealed.hostname || sealed.origin,
      step1Username: sealed.step1Username || "",
      username: sealed.username || "",
      passwordBytes,
      hasCompleteLogin: Boolean(sealed.hasCompleteLogin),
      expiresAt: sealed.expiresAtMs,
      timerId: null,
    };
    const timerId = setTimeout(() => {
      if (stagedLoginsByTab.get(tabId) === hydratedEntry) {
        void purgeStagedTab(tabId);
      }
    }, remainingMs);
    if (typeof timerId?.unref === "function") timerId.unref();
    hydratedEntry.timerId = timerId;
    stagedLoginsByTab.set(tabId, hydratedEntry);
    return hydratedEntry;
  });
}

/**
 * Synchronously zeroizes and deletes any in-memory staged login and optional autofill digest for `tabId`.
 * @param {number} tabId - Browser tab ID.
 * @param {boolean} [alsoClearAutofill] - Whether to also remove `recentAutofillsByTab` entry.
 * @returns {void}
 */
function purgeStagedTabMemoryOnly(tabId, alsoClearAutofill = false) {
  const entry = stagedLoginsByTab.get(tabId);
  if (entry) {
    if (entry.timerId) clearTimeout(entry.timerId);
    if (typeof entry.passwordBytes?.fill === "function") {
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
 * Zeroizes and deletes any staged login submission (and optional autofill fingerprint) for `tabId`
 * from both in-memory `stagedLoginsByTab` and encrypted `storage.session`.
 * @param {number} tabId - Browser tab ID.
 * @param {boolean} [alsoClearAutofill] - Whether to also remove `recentAutofillsByTab` entry.
 * @returns {Promise<void>}
 */
async function purgeStagedTab(tabId, alsoClearAutofill = false) {
  purgeStagedTabMemoryOnly(tabId, alsoClearAutofill);
  if (!hasStorageSession()) return;
  await enqueueSessionStageOp(async () => {
    if (stagedLoginsByTab.has(tabId)) {
      return;
    }
    const rawStageData = await storageSessionGet(STAGED_LOGINS_SESSION_KEY);
    const rawMap = rawStageData?.[STAGED_LOGINS_SESSION_KEY];
    if (!rawMap || typeof rawMap !== "object") {
      return;
    }
    const { cleanedMap, mutated } = pruneStagedSessionRecords(rawMap, Date.now());
    const tabKey = String(tabId);
    if (!(tabKey in cleanedMap) && !mutated) {
      return;
    }
    delete cleanedMap[tabKey];
    if (Object.keys(cleanedMap).length === 0) {
      await storageSessionRemove(STAGED_LOGINS_SESSION_KEY);
    } else {
      await storageSessionSet({ [STAGED_LOGINS_SESSION_KEY]: cleanedMap });
    }
  });
}

/**
 * Purges and zeroizes all staged login forms and autofill digests across every tab from both
 * in-memory Maps and `storage.session`, and destroys `"ephemeral_session_stage_key"` in IndexedDB
 * so any prior session ciphertext is cryptographically unrecoverable (invoked on lock, harvest
 * lock, unpair, or pairing revocations).
 * @returns {Promise<void>}
 */
async function clearAllVolatileTabState() {
  volatileStateWipeEpoch += 1;
  for (const tabId of Array.from(stagedLoginsByTab.keys())) {
    purgeStagedTabMemoryOnly(tabId, true);
  }
  for (const [tabId, entry] of recentAutofillsByTab.entries()) {
    if (entry?.timerId) clearTimeout(entry.timerId);
    recentAutofillsByTab.delete(tabId);
  }
  ephemeralKeyFallbackMap.delete(EPHEMERAL_SESSION_STAGE_KEY_ID);
  await enqueueSessionStageOp(async () => {
    await deleteCryptoKeyRecord(EPHEMERAL_SESSION_STAGE_KEY_ID);
    if (hasStorageSession()) {
      await storageSessionRemove(STAGED_LOGINS_SESSION_KEY);
      await storageSessionRemove(SESSION_EPOCH_STORAGE_KEY);
    }
  });
}

const NATIVE_PORT_REQUEST_TIMEOUT_MS = 45_000;
let persistentNativePortState = null;

/**
 * Tears down any cached persistent Native Messaging port and resolves queued callers belonging
 * strictly to that port instance so stale disconnects never disrupt a replacement port.
 * @param {string} code - Stable snake_case error code.
 * @param {string} message - User-safe error description.
 * @param {object|null} [targetState] - Specific port state to tear down, or `null` for active port.
 * @returns {void}
 */
function resetPersistentNativePort(code, message, targetState = null) {
  const state = targetState || persistentNativePortState;
  if (!state) {
    return;
  }
  if (persistentNativePortState === state) {
    persistentNativePortState = null;
  }
  if (state.port && typeof state.port.disconnect === "function") {
    try {
      state.port.disconnect();
    } catch {
      // Already disconnected.
    }
  }
  const waiters = state.pending.splice(0, state.pending.length);
  for (const waiter of waiters) {
    if (waiter.timerId !== null) {
      clearTimeout(waiter.timerId);
    }
    waiter.resolve({ status: "error", code, message });
  }
}

/**
 * Ensures a warm persistent `runtime.connectNative` port exists for `api` when supported,
 * scoping FIFO response matching and disconnect cleanup strictly per port instance across both
 * Chrome and Firefox MV3.
 * @param {object} api - Browser extension runtime namespace (`browser` or `chrome`).
 * @returns {object|null} Connected port state (`{ port, api, pending }`), or `null` when unavailable.
 */
function ensurePersistentNativePort(api) {
  if (!api?.runtime || typeof api.runtime.connectNative !== "function") {
    return null;
  }
  if (persistentNativePortState && persistentNativePortState.api === api) {
    return persistentNativePortState;
  }
  resetPersistentNativePort("native_host_reset", "Native Messaging port reset.");
  let port;
  try {
    port = api.runtime.connectNative(NATIVE_HOST_NAME);
  } catch {
    return null;
  }
  if (!port || typeof port.postMessage !== "function") {
    return null;
  }
  const state = { port, api, pending: [] };
  persistentNativePortState = state;
  port.onMessage.addListener((resp) => {
    const waiter = state.pending.shift();
    if (!waiter) {
      return;
    }
    if (waiter.timerId !== null) {
      clearTimeout(waiter.timerId);
    }
    waiter.resolve(
      resp || {
        status: "error",
        code: "empty_response",
        message: "Empty reply from Coyote Native Messaging host.",
      }
    );
  });
  port.onDisconnect.addListener(() => {
    const lastErr = globalThis.chrome?.runtime?.lastError || port.error;
    const message =
      lastErr?.message ||
      "Coyote Native Messaging host disconnected. Ensure Coyote Vault is running.";
    resetPersistentNativePort("native_host_missing", message, state);
  });
  return state;
}

/**
 * Sends a single JSON request to `coyote-nm-host`, reusing a persistent `runtime.connectNative`
 * port with bounded per-request timeout when available and falling back seamlessly to
 * `runtime.sendNativeMessage` otherwise (respecting Firefox's strict 2-argument Promise API and
 * Chrome's `runtime.lastError`).
 * @param {object} nmPayload - Serialized `NmRequest` object.
 * @returns {Promise<object>} Parsed `NmResponse` object.
 */
async function sendNativeHostRequest(nmPayload) {
  if (new TextEncoder().encode(JSON.stringify(nmPayload)).byteLength > 65_536) {
    return {
      status: "error",
      code: "request_too_large",
      message: "Request exceeds Native Messaging size limit (64 KiB).",
    };
  }
  const api = extApi();
  const state = ensurePersistentNativePort(api);
  if (state) {
    return await new Promise((resolve) => {
      const waiter = { resolve, timerId: null };
      waiter.timerId = setTimeout(() => {
        resetPersistentNativePort(
          "native_host_timeout",
          "Coyote Native Messaging host timed out waiting for a reply.",
          state
        );
      }, NATIVE_PORT_REQUEST_TIMEOUT_MS);
      state.pending.push(waiter);
      try {
        state.port.postMessage(nmPayload);
      } catch (err) {
        const idx = state.pending.indexOf(waiter);
        if (idx !== -1) {
          state.pending.splice(idx, 1);
        }
        if (waiter.timerId !== null) {
          clearTimeout(waiter.timerId);
        }
        resetPersistentNativePort(
          "native_host_missing",
          err?.message || "Unable to post message to Coyote Native Messaging host.",
          state
        );
        resolve({
          status: "error",
          code: "native_host_missing",
          message:
            err?.message ||
            "Coyote Native Messaging host is not registered. Register manifests in Coyote Preferences -> Integrations.",
        });
      }
    });
  }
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
    const extensionOrigin = resolveCanonicalExtensionOrigin();
    const candidatePayload = buildPayload({
      pairing_id: pairing.pairingId,
      profile_id: pairing.profileId,
      extension_origin: extensionOrigin,
      timestamp_ms: Date.now(),
      seq,
      nonce_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      hmac_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    });
    const estBytes = new TextEncoder().encode(JSON.stringify(candidatePayload)).byteLength;
    if (estBytes > 65_536) {
      return {
        status: "error",
        code: "request_too_large",
        message: "Request exceeds Native Messaging size limit (64 KiB).",
      };
    }
    await saveStoredPairingMetadata({
      pairingId: pairing.pairingId,
      profileId: pairing.profileId,
      label: pairing.label,
      nextSeq: seq + 1,
    });
    const auth = await signBrowserRequest({
      pairingId: pairing.pairingId,
      profileId: pairing.profileId,
      cryptoKey: pairing.cryptoKey,
      extensionOrigin,
      seq,
      ...hmacFields,
    });
    const resp = await sendNativeHostRequest(buildPayload(auth));
    if (resp?.code === "harvest_locked") {
      await clearAllVolatileTabState();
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
          await saveStoredPairingMetadata({
            pairingId: pairing.pairingId,
            profileId: pairing.profileId,
            label: pairing.label,
            nextSeq: seq + 1,
          });
          auth = await signBrowserRequest({
            pairingId: pairing.pairingId,
            profileId: pairing.profileId,
            cryptoKey: pairing.cryptoKey,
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
          await clearStoredPairing();
          await clearAllVolatileTabState();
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
        await clearAllVolatileTabState();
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
          const pairingId = String(resp.pairing.pairing_id);
          const cryptoKey = await importPairingHmacKey(resp.pairing_secret_base64);
          resp.pairing_secret_base64 = "";
          await writeCryptoKeyRecord(ACTIVE_PAIRING_HMAC_KEY_ID, {
            pairingId,
            cryptoKey,
          });
          await saveStoredPairingMetadata({
            pairingId,
            profileId: boundProfileId,
            label: resp.pairing.label ?? null,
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
      await clearAllVolatileTabState();
      return enqueueAuthenticatedRpc(async () => {
        const pairing = await loadStoredPairing();
        if (pairing && message.type === "disconnect_pairing") {
          const seq =
            Number.isSafeInteger(pairing.nextSeq) && pairing.nextSeq >= 1 ? pairing.nextSeq : 1;
          const extensionOrigin = resolveCanonicalExtensionOrigin();
          const auth = await signBrowserRequest({
            pairingId: pairing.pairingId,
            profileId: pairing.profileId,
            cryptoKey: pairing.cryptoKey,
            extensionOrigin,
            operation: "revoke_self",
            seq,
          });
          await sendNativeHostRequest({ op: "revoke_self", auth });
        }
        await clearStoredPairing();
        await clearAllVolatileTabState();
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
      await clearAllVolatileTabState();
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
        await purgeStagedTab(tabInfo.tabId);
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

    case "passkey_list_candidates": {
      const tabOrigin = verifySenderTabOrigin(sender);
      if (!tabOrigin) {
        return {
          status: "error",
          code: "ineligible_tab",
          message: "Cannot query passkeys from an untrusted or non-TLS origin.",
        };
      }
      const cleanRpId = String(message.rpId || "").trim().slice(0, 253);
      const rawAllowIds = Array.isArray(message.allowCredentialIds)
        ? message.allowCredentialIds
        : null;
      if (rawAllowIds && rawAllowIds.length > 64) {
        return {
          status: "passkey_candidates",
          origin: tabOrigin,
          rp_id: cleanRpId,
          candidates: [],
        };
      }
      const cleanAllowIds = rawAllowIds
        ? rawAllowIds
            .map((v) => String(v || "").trim())
            .filter((s) => s.length > 0 && s.length <= 128 && !s.includes(","))
        : [];
      if (rawAllowIds && rawAllowIds.length > 0 && cleanAllowIds.length === 0) {
        return {
          status: "passkey_candidates",
          origin: tabOrigin,
          rp_id: cleanRpId,
          candidates: [],
        };
      }
      return callAuthenticatedNative(
        {
          operation: "list_passkey_candidates",
          tabOrigin,
          searchQuery: cleanRpId,
          generatorSpec: cleanAllowIds.join(","),
        },
        (auth) => ({
          op: "list_passkey_candidates",
          auth,
          tab_origin: tabOrigin,
          rp_id: cleanRpId || null,
          allow_credential_ids: cleanAllowIds,
        })
      );
    }

    case "passkey_create": {
      const tabOrigin = verifySenderTabOrigin(sender);
      if (!tabOrigin) {
        return {
          status: "error",
          code: "ineligible_tab",
          message: "Cannot create passkeys from an untrusted or non-TLS origin.",
        };
      }
      const cleanRpId = String(message.rpId || "").trim().slice(0, 253);
      const cleanRpName = String(message.rpName || "").slice(0, 256);
      const cleanUserHandle = String(message.userHandleB64Url || "").trim().slice(0, 128);
      const cleanUserName = String(message.userName || "").slice(0, 256);
      const cleanUserDisplayName = String(message.userDisplayName || "")
        .replace(/\0/g, "")
        .slice(0, 256);
      const cleanChallenge = String(message.challengeB64Url || "").trim().slice(0, 256);
      const cleanAlg = message.algorithm === "eddsa" ? "eddsa" : "es256";
      const rawExcludeIds = Array.isArray(message.excludeCredentialIds)
        ? message.excludeCredentialIds
        : [];
      if (rawExcludeIds.length > 64) {
        return {
          status: "error",
          code: "invalid_request",
          message: "Too many excludeCredentials entries.",
        };
      }
      const cleanExcludeIds = rawExcludeIds
        .map((v) => String(v || "").trim())
        .filter((s) => s.length > 0 && s.length <= 128 && !s.includes(",") && !s.includes("\0"));
      return callAuthenticatedNative(
        {
          operation: "create_passkey",
          tabOrigin,
          searchQuery: cleanRpId,
          generatorSpec: cleanChallenge,
          aliasKind: cleanUserHandle,
          title: cleanRpName,
          username: cleanUserName,
          password: `${cleanUserDisplayName}\0${cleanAlg}\0${cleanExcludeIds.join(",")}`,
        },
        (auth) => ({
          op: "create_passkey",
          auth,
          tab_origin: tabOrigin,
          rp_id: cleanRpId,
          rp_name: cleanRpName,
          user_handle_b64url: cleanUserHandle,
          user_name: cleanUserName,
          user_display_name: cleanUserDisplayName,
          challenge_b64url: cleanChallenge,
          algorithm: cleanAlg,
          exclude_credential_ids: cleanExcludeIds,
        })
      );
    }

    case "passkey_get_assertion": {
      const tabOrigin = verifySenderTabOrigin(sender);
      if (!tabOrigin) {
        return {
          status: "error",
          code: "ineligible_tab",
          message: "Cannot sign passkey assertions from an untrusted or non-TLS origin.",
        };
      }
      const cleanItemId = String(message.itemId || "").trim();
      const cleanRpId = String(message.rpId || "").trim().slice(0, 253);
      const cleanChallenge = String(message.challengeB64Url || "").trim().slice(0, 256);
      return callAuthenticatedNative(
        {
          operation: "get_passkey_assertion",
          tabOrigin,
          targetId: cleanItemId,
          searchQuery: cleanRpId,
          generatorSpec: cleanChallenge,
        },
        (auth) => ({
          op: "get_passkey_assertion",
          auth,
          tab_origin: tabOrigin,
          item_id: cleanItemId,
          rp_id: cleanRpId,
          challenge_b64url: cleanChallenge,
        })
      );
    }

    case "stage_submitted_login": {
      const senderOrigin = verifySenderTabOrigin(sender);
      const tabId = sender?.tab?.id;
      if (!senderOrigin || typeof tabId !== "number") {
        return { status: "error", code: "forbidden", message: "Untrusted form submission sender." };
      }
      const pairing = await loadStoredPairingSafe();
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
      if (new TextEncoder().encode(rawPassword).byteLength > 16_384) {
        return { status: "ignored" };
      }

      const prior = await getOrHydrateStagedTab(tabId);
      // Step-1 username-only submission (multi-step login wizard):
      if (!rawPassword) {
        if (!cleanUsername) {
          return { status: "ignored" };
        }
        const startWipeEpoch = volatileStateWipeEpoch;
        await purgeStagedTab(tabId);
        if (stagedLoginsByTab.size >= MAX_STAGED_TABS) {
          const oldestKey = stagedLoginsByTab.keys().next().value;
          if (oldestKey !== undefined) await purgeStagedTab(oldestKey);
        }
        const step1Entry = {
          origin: senderOrigin,
          hostname,
          title: cleanTitle,
          step1Username: cleanUsername,
          username: "",
          passwordBytes: new Uint8Array(0),
          hasCompleteLogin: false,
          expiresAt: Date.now() + STAGED_LOGIN_TTL_MS,
          timerId: null,
        };
        const timerId = setTimeout(() => {
          if (stagedLoginsByTab.get(tabId) === step1Entry) {
            void purgeStagedTab(tabId);
          }
        }, STAGED_LOGIN_TTL_MS);
        if (typeof timerId?.unref === "function") timerId.unref();
        step1Entry.timerId = timerId;
        stagedLoginsByTab.set(tabId, step1Entry);
        await persistStagedTabToSession(tabId, step1Entry, startWipeEpoch);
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
          await purgeStagedTab(tabId);
          return { status: "skipped_autofilled" };
        }
      }

      const startWipeEpoch = volatileStateWipeEpoch;
      await purgeStagedTab(tabId);
      if (stagedLoginsByTab.size >= MAX_STAGED_TABS) {
        const oldestKey = stagedLoginsByTab.keys().next().value;
        if (oldestKey !== undefined) await purgeStagedTab(oldestKey);
      }
      const encoder = new TextEncoder();
      const passwordBytes = encoder.encode(rawPassword);
      const stagedEntry = {
        origin: senderOrigin,
        hostname,
        title: cleanTitle,
        step1Username: effectiveUsername,
        username: effectiveUsername,
        passwordBytes,
        hasCompleteLogin: true,
        expiresAt: Date.now() + STAGED_LOGIN_TTL_MS,
        timerId: null,
      };
      const timerId = setTimeout(() => {
        if (stagedLoginsByTab.get(tabId) === stagedEntry) {
          void purgeStagedTab(tabId);
        }
      }, STAGED_LOGIN_TTL_MS);
      if (typeof timerId?.unref === "function") timerId.unref();
      stagedEntry.timerId = timerId;
      stagedLoginsByTab.set(tabId, stagedEntry);
      await persistStagedTabToSession(tabId, stagedEntry, startWipeEpoch);
      return { status: "staged" };
    }

    case "pending_save_login": {
      const senderOrigin = verifySenderTabOrigin(sender);
      const tabId = sender?.tab?.id;
      if (!senderOrigin || typeof tabId !== "number") {
        return { status: "none", hasPending: false };
      }
      const entry = await getOrHydrateStagedTab(tabId);
      if (!entry || !entry.hasCompleteLogin || Date.now() >= entry.expiresAt) {
        if (entry && Date.now() >= entry.expiresAt) {
          await purgeStagedTab(tabId);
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
        await purgeStagedTab(tabId);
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
      const entry = await getOrHydrateStagedTab(tabId);
      if (!entry || !entry.hasCompleteLogin || Date.now() >= entry.expiresAt) {
        await purgeStagedTab(tabId);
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
            await purgeStagedTab(tabId);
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
        await purgeStagedTab(tabId);
      }
      return { status: "ok" };
    }

    default:
      return { status: "error", code: "unknown_type", message: "Unsupported extension action." };
  }
}

const runtimeApi = extApi();
void reconcileSessionStageEpochOnBoot();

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
    void purgeStagedTab(tabId, true);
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
