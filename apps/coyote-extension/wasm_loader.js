// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Loads and invokes the zero-encryption pure-Rust `coyote_browser_wasm.wasm` DOM form classifier
 * and honeypot filter inside the extension background worker or Node.js test harness.
 */

let cachedInstancePromise = null;

/**
 * Instantiates `coyote_browser_wasm.wasm` from either a `Uint8Array`/`ArrayBuffer` (in tests) or
 * the packaged extension asset URL `wasm/coyote_browser_wasm.wasm`.
 * @param {BufferSource | null} [preloadedBytes] - Optional preloaded `.wasm` bytes for Node.js tests.
 * @returns {Promise<WebAssembly.Exports>} Exported WASM functions and linear memory.
 */
export async function loadClassifierWasm(preloadedBytes = null) {
  if (preloadedBytes) {
    const { instance } = await WebAssembly.instantiate(preloadedBytes, {});
    return instance.exports;
  }
  if (!cachedInstancePromise) {
    cachedInstancePromise = (async () => {
      const api = globalThis.browser || globalThis.chrome;
      const wasmUrl = api.runtime.getURL("wasm/coyote_browser_wasm.wasm");
      const response = await fetch(wasmUrl);
      if (typeof WebAssembly.instantiateStreaming === "function") {
        try {
          const streamed = await WebAssembly.instantiateStreaming(response.clone(), {});
          return streamed.instance.exports;
        } catch (_err) {
          // Fallback when extension protocol omits `application/wasm` MIME header.
        }
      }
      const bytes = await response.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      return instance.exports;
    })().catch((err) => {
      cachedInstancePromise = null;
      throw err;
    });
  }
  return cachedInstancePromise;
}

/**
 * Evaluates a `PageClassificationRequest` through `coyote_wasm_classify_forms` using the fixed
 * 64 KiB linear-memory scratch buffer.
 * @param {object} requestPayload - `{ tab_url, focused_index, inputs }` descriptor payload.
 * @param {WebAssembly.Exports | null} [explicitExports] - Optional pre-instantiated WASM exports.
 * @returns {Promise<object>} Parsed `PageClassificationResult` from Rust.
 */
export async function classifyPageFieldsWithWasm(requestPayload, explicitExports = null) {
  const exports = explicitExports || (await loadClassifierWasm());
  const ptr = exports.coyote_wasm_scratch_ptr() >>> 0;
  const cap = exports.coyote_wasm_scratch_cap() >>> 0;
  if (!ptr || !cap) {
    throw new Error("WASM classifier scratch buffer unavailable");
  }
  const encoder = new TextEncoder();
  const encoded = encoder.encode(JSON.stringify(requestPayload));
  if (encoded.byteLength === 0 || encoded.byteLength > cap) {
    throw new Error("Form classification payload exceeds 64 KiB WASM boundary");
  }
  const memIn = new Uint8Array(exports.memory.buffer, ptr, cap);
  memIn.set(encoded, 0);
  const outLen = exports.coyote_wasm_classify_forms(encoded.byteLength) >>> 0;
  if (outLen === 0 || outLen > cap) {
    throw new Error("WASM form classifier rejected payload");
  }
  const memOut = new Uint8Array(exports.memory.buffer, ptr, outLen);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const jsonText = decoder.decode(memOut);
  return JSON.parse(jsonText);
}
