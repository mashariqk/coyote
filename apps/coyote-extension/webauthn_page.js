// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Coyote Vault WebAuthn Main-World Bridge (Chrome & Firefox MV3, top-level frame only).
 *
 * Intercepts `navigator.credentials.create({ publicKey })` and
 * `navigator.credentials.get({ publicKey })` exclusively on top-level frames and forwards raw
 * ceremony options to `content.js` via correlation-ID `window.postMessage`.
 *
 * Security invariants:
 * - Zero cryptographic operations or vault keys inside page context.
 * - Conditional mediation (`mediation === "conditional"`) passes directly to native WebAuthn.
 * - Falls back seamlessly to native browser/hardware WebAuthn whenever `content.js` replies
 *   `{ passthrough: true }` (unpaired extension or user chose "Use Browser / Security Key").
 * - Reconstructs credential responses using the exact canonical `clientDataJSON` bytes produced
 *   by `coyoted` from the browser-verified top-level tab origin.
 */

(() => {
  if (
    window.top !== window ||
    globalThis.__coyoteWebAuthnBridgeInstalled ||
    !globalThis.navigator?.credentials ||
    typeof globalThis.navigator.credentials.create !== "function" ||
    typeof globalThis.navigator.credentials.get !== "function"
  ) {
    return;
  }
  globalThis.__coyoteWebAuthnBridgeInstalled = true;

  const PAGE_SOURCE = "coyote-webauthn-page";
  const CONTENT_SOURCE = "coyote-webauthn-content";
  const REQUEST_TIMEOUT_MS = 120_000;
  const origCreate = globalThis.navigator.credentials.create.bind(globalThis.navigator.credentials);
  const origGet = globalThis.navigator.credentials.get.bind(globalThis.navigator.credentials);
  const objectCreate = Object.create;
  const objectDefineProperties = Object.defineProperties;
  const objectEntries = Object.entries;
  const defaultObjectProto = Object.prototype;
  // Snapshot native WebIDL prototypes at `document_start` before page scripts execute.
  const nativePublicKeyCredentialProto =
    typeof globalThis.PublicKeyCredential === "function" &&
    globalThis.PublicKeyCredential.prototype &&
    typeof globalThis.PublicKeyCredential.prototype === "object"
      ? globalThis.PublicKeyCredential.prototype
      : defaultObjectProto;
  const nativeAttestationResponseProto =
    typeof globalThis.AuthenticatorAttestationResponse === "function" &&
    globalThis.AuthenticatorAttestationResponse.prototype &&
    typeof globalThis.AuthenticatorAttestationResponse.prototype === "object"
      ? globalThis.AuthenticatorAttestationResponse.prototype
      : defaultObjectProto;
  const nativeAssertionResponseProto =
    typeof globalThis.AuthenticatorAssertionResponse === "function" &&
    globalThis.AuthenticatorAssertionResponse.prototype &&
    typeof globalThis.AuthenticatorAssertionResponse.prototype === "object"
      ? globalThis.AuthenticatorAssertionResponse.prototype
      : defaultObjectProto;
  const pending = new Map();

  function bytesToBase64Url(input) {
    if (!input) return "";
    let view;
    if (input instanceof ArrayBuffer) {
      view = new Uint8Array(input);
    } else if (ArrayBuffer.isView(input)) {
      view = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    } else {
      return "";
    }
    let binary = "";
    for (let i = 0; i < view.length; i += 1) {
      binary += String.fromCharCode(view[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function base64UrlToBuffer(b64url) {
    const padded = String(b64url || "")
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .padEnd(Math.ceil(String(b64url || "").length / 4) * 4, "=");
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function randomRequestId() {
    const arr = new Uint8Array(16);
    globalThis.crypto.getRandomValues(arr);
    return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function selectAlgorithm(pubKeyCredParams) {
    if (!Array.isArray(pubKeyCredParams) || pubKeyCredParams.length === 0) {
      return "es256";
    }
    let allowsEs256 = false;
    let allowsEdDsa = false;
    for (const param of pubKeyCredParams) {
      if (param?.type === "public-key") {
        if (param.alg === -7) allowsEs256 = true;
        if (param.alg === -8) allowsEdDsa = true;
      }
    }
    if (allowsEs256) return "es256";
    if (allowsEdDsa) return "eddsa";
    return null;
  }

  function getOrigin() {
    const origin = globalThis.location?.origin;
    return typeof origin === "string" && origin !== "null" && origin.length > 0
      ? origin
      : null;
  }

  function callContentBridge(action, payload, signal) {
    const targetOrigin = getOrigin();
    if (!targetOrigin) {
      return Promise.resolve({ passthrough: true });
    }
    return new Promise((resolve) => {
      if (signal?.aborted) {
        resolve({ ok: false, domErrorName: "AbortError", message: "Passkey request aborted." });
        return;
      }
      const requestId = randomRequestId();
      const cleanup = () => {
        clearTimeout(timer);
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
        pending.delete(requestId);
      };
      const onAbort = () => {
        if (!pending.has(requestId)) return;
        cleanup();
        window.postMessage(
          { source: PAGE_SOURCE, requestId, action: "cancel", payload: {} },
          targetOrigin
        );
        resolve({ ok: false, domErrorName: "AbortError", message: "Passkey request aborted." });
      };
      const timer = setTimeout(() => {
        if (pending.has(requestId)) {
          cleanup();
          window.postMessage(
            { source: PAGE_SOURCE, requestId, action: "cancel", payload: {} },
            targetOrigin
          );
          resolve({ ok: false, domErrorName: "NotAllowedError", message: "Passkey request timed out." });
        }
      }, REQUEST_TIMEOUT_MS);
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }
      pending.set(requestId, (reply) => {
        cleanup();
        resolve(reply);
      });
      window.postMessage(
        {
          source: PAGE_SOURCE,
          requestId,
          action,
          payload,
        },
        targetOrigin
      );
    });
  }

  window.addEventListener("message", (event) => {
    const expectedOrigin = getOrigin();
    if (
      !expectedOrigin ||
      event.source !== window ||
      event.origin !== expectedOrigin ||
      !event.data ||
      event.data.source !== CONTENT_SOURCE
    ) {
      return;
    }
    const { requestId } = event.data;
    if (typeof requestId !== "string" || !pending.has(requestId)) {
      return;
    }
    const handler = pending.get(requestId);
    pending.delete(requestId);
    handler(event.data);
  });

  function defineWebIdlProps(target, descriptors) {
    const props = objectCreate(null);
    for (const [key, value] of objectEntries(descriptors)) {
      const desc = objectCreate(null);
      desc.value = value;
      desc.enumerable = true;
      desc.configurable = true;
      desc.writable = false;
      props[key] = desc;
    }
    objectDefineProperties(target, props);
    return target;
  }

  function buildAttestationCredential(data) {
    const rawId = base64UrlToBuffer(data.credential_id_b64url);
    const clientDataJSON = base64UrlToBuffer(data.client_data_json_b64url);
    const attestationObject = base64UrlToBuffer(data.attestation_object_b64url);
    const authenticatorData = base64UrlToBuffer(data.authenticator_data_b64url);
    const publicKeyCose = base64UrlToBuffer(data.public_key_cose_b64url);
    const coseAlg = data.algorithm === "eddsa" ? -8 : -7;
    const response = defineWebIdlProps(objectCreate(nativeAttestationResponseProto), {
      clientDataJSON,
      attestationObject,
      getAuthenticatorData: () => authenticatorData,
      getPublicKey: () => publicKeyCose,
      getPublicKeyAlgorithm: () => coseAlg,
      getTransports: () => ["internal", "hybrid"],
    });
    return defineWebIdlProps(objectCreate(nativePublicKeyCredentialProto), {
      id: data.credential_id_b64url,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: data.credential_id_b64url,
        rawId: data.credential_id_b64url,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: {
          clientDataJSON: data.client_data_json_b64url,
          attestationObject: data.attestation_object_b64url,
          authenticatorData: data.authenticator_data_b64url,
          publicKey: data.public_key_cose_b64url,
          publicKeyAlgorithm: coseAlg,
          transports: ["internal", "hybrid"],
        },
        clientExtensionResults: {},
      }),
    });
  }

  function buildAssertionCredential(data) {
    const rawId = base64UrlToBuffer(data.credential_id_b64url);
    const clientDataJSON = base64UrlToBuffer(data.client_data_json_b64url);
    const authenticatorData = base64UrlToBuffer(data.authenticator_data_b64url);
    const signature = base64UrlToBuffer(data.signature_b64url);
    const userHandle = data.user_handle_b64url ? base64UrlToBuffer(data.user_handle_b64url) : null;
    const response = defineWebIdlProps(objectCreate(nativeAssertionResponseProto), {
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle,
    });
    return defineWebIdlProps(objectCreate(nativePublicKeyCredentialProto), {
      id: data.credential_id_b64url,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: data.credential_id_b64url,
        rawId: data.credential_id_b64url,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: {
          clientDataJSON: data.client_data_json_b64url,
          authenticatorData: data.authenticator_data_b64url,
          signature: data.signature_b64url,
          userHandle: data.user_handle_b64url || null,
        },
        clientExtensionResults: {},
      }),
    });
  }

  globalThis.navigator.credentials.create = async function coyoteCredentialsCreate(options) {
    if (!options?.publicKey || options.signal?.aborted) {
      return origCreate(options);
    }
    const pk = options.publicKey;
    const algorithm = selectAlgorithm(pk.pubKeyCredParams);
    if (!algorithm) {
      return origCreate(options);
    }
    if (pk.excludeCredentials != null && !Array.isArray(pk.excludeCredentials)) {
      return origCreate(options);
    }
    const rawExclude = Array.isArray(pk.excludeCredentials) ? pk.excludeCredentials : null;
    if (rawExclude && rawExclude.length > 4096) {
      return origCreate(options);
    }
    const excludeCredentialIds = [];
    if (rawExclude) {
      for (const entry of rawExclude) {
        const rawId = entry && typeof entry === "object" ? entry.id : null;
        const isBuf = rawId instanceof ArrayBuffer || ArrayBuffer.isView(rawId);
        if (!isBuf || rawId.byteLength === 0) {
          return origCreate(options);
        }
        // > 96 raw bytes always encodes to > 128 Base64URL chars (external hardware key; cannot
        // match a Coyote passkey credential ID of 16..=64 bytes). Skip without O(byteLength) work.
        if (rawId.byteLength > 96) {
          continue;
        }
        const encoded = bytesToBase64Url(rawId);
        if (
          encoded.length === 0 ||
          encoded.length > 128 ||
          encoded.includes(",") ||
          encoded.includes("\0")
        ) {
          return origCreate(options);
        }
        excludeCredentialIds.push(encoded);
        if (excludeCredentialIds.length > 64) {
          return origCreate(options);
        }
      }
    }
    const reply = await callContentBridge(
      "create",
      {
        rpId: String(pk.rp?.id || globalThis.location.hostname || ""),
        rpName: String(pk.rp?.name || globalThis.document?.title || globalThis.location.hostname || ""),
        userHandleB64Url: bytesToBase64Url(pk.user?.id),
        userName: String(pk.user?.name || ""),
        userDisplayName: String(pk.user?.displayName || pk.user?.name || ""),
        challengeB64Url: bytesToBase64Url(pk.challenge),
        algorithm,
        excludeCredentialIds,
      },
      options.signal
    );
    if (reply?.passthrough) {
      return origCreate(options);
    }
    if (!reply?.ok || !reply.data) {
      throw new DOMException(
        reply?.message || "Passkey registration cancelled.",
        reply?.domErrorName || "NotAllowedError"
      );
    }
    return buildAttestationCredential(reply.data);
  };

  globalThis.navigator.credentials.get = async function coyoteCredentialsGet(options) {
    if (
      !options?.publicKey ||
      options.mediation === "conditional" ||
      options.signal?.aborted
    ) {
      return origGet(options);
    }
    const pk = options.publicKey;
    if (pk.allowCredentials != null && !Array.isArray(pk.allowCredentials)) {
      return origGet(options);
    }
    const rawAllow = Array.isArray(pk.allowCredentials) ? pk.allowCredentials : null;
    if (rawAllow && rawAllow.length > 4096) {
      return origGet(options);
    }
    const allowCredentialIds = [];
    if (rawAllow) {
      for (const entry of rawAllow) {
        const rawId = entry && typeof entry === "object" ? entry.id : null;
        const isBuf = rawId instanceof ArrayBuffer || ArrayBuffer.isView(rawId);
        if (!isBuf || rawId.byteLength === 0) {
          return origGet(options);
        }
        // > 96 raw bytes always encodes to > 128 Base64URL chars (external hardware key; cannot
        // match a Coyote passkey credential ID of 16..=64 bytes). Skip without O(byteLength) work.
        if (rawId.byteLength > 96) {
          continue;
        }
        const encoded = bytesToBase64Url(rawId);
        if (
          encoded.length === 0 ||
          encoded.length > 128 ||
          encoded.includes(",") ||
          encoded.includes("\0")
        ) {
          return origGet(options);
        }
        allowCredentialIds.push(encoded);
        if (allowCredentialIds.length > 64) {
          return origGet(options);
        }
      }
      if (rawAllow.length > 0 && allowCredentialIds.length === 0) {
        return origGet(options);
      }
    }
    const reply = await callContentBridge(
      "get",
      {
        rpId: String(pk.rpId || globalThis.location.hostname || ""),
        challengeB64Url: bytesToBase64Url(pk.challenge),
        allowCredentialIds,
      },
      options.signal
    );
    if (reply?.passthrough) {
      return origGet(options);
    }
    if (!reply?.ok || !reply.data) {
      throw new DOMException(
        reply?.message || "Passkey authentication cancelled.",
        reply?.domErrorName || "NotAllowedError"
      );
    }
    return buildAssertionCredential(reply.data);
  };
})();
