// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Pure stateless OpenSSH algorithm and WebAuthn Passkey metadata formatting helpers
 * for Coyote Desktop.
 *
 * Never caches `window`, `document`, or DOM elements at module evaluation time.
 */

/**
 * Formats an internal OpenSSH key generation algorithm identifier (`ed25519`, `ecdsa_p256`, or
 * `ecdsa_p384`) as a display label.
 * @param {string} algorithm - SSH algorithm code selected in `#ssh-algorithm`.
 * @returns {string} Human-readable OpenSSH algorithm name.
 */
export function sshAlgorithmLabel(algorithm) {
  if (algorithm === "ecdsa_p256") return "ECDSA P-256";
  if (algorithm === "ecdsa_p384") return "ECDSA P-384";
  return "Ed25519";
}

/**
 * Infers the `#ssh-algorithm` selector value (`ed25519`, `ecdsa_p256`, or `ecdsa_p384`) from an
 * OpenSSH public-key type prefix such as `ssh-ed25519` or `ecdsa-sha2-nistp256`.
 * @param {string|null|undefined} keyType - OpenSSH key type header string.
 * @returns {string} Matching internal algorithm identifier.
 */
export function sshAlgorithmFromKeyType(keyType) {
  const normalized = String(keyType || "").trim().toLocaleLowerCase();
  if (normalized.startsWith("ecdsa-sha2-nistp256")) return "ecdsa_p256";
  if (normalized.startsWith("ecdsa-sha2-nistp384")) return "ecdsa_p384";
  return "ed25519";
}

/**
 * Formats a compact Passkey badge summary (`RP ID · algorithm`) for Inspector and list views.
 * @param {{passkey_rp_id?: string|null, passkey_algorithm?: string|null}} item - Item summary/detail metadata.
 * @returns {string} Display label describing the enrolled WebAuthn Passkey.
 */
export function formatPasskeySummaryLabel(item) {
  const rp = String(item?.passkey_rp_id || "").trim();
  const algRaw = String(item?.passkey_algorithm || "").toLowerCase();
  const alg = algRaw === "eddsa" ? "EdDSA" : "ES256";
  return rp ? `${rp} · ${alg}` : alg;
}
