// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Pure stateless entropy estimation and generator label formatting helpers for
 * Coyote Desktop's password and EFF diceware passphrase generator.
 *
 * Never caches `window`, `document`, or DOM elements at module evaluation time.
 */

/**
 * Estimates character-pool entropy in bits for a generated password candidate without storing
 * or transmitting the password string.
 * @param {string} candidate - Password string to score locally.
 * @returns {number} Rounded approximate entropy estimate in bits.
 */
export function estimatePasswordEntropyBits(candidate) {
  const value = String(candidate || "");
  if (!value) return 0;
  let pool = 0;
  if (/[a-z]/.test(value)) pool += 26;
  if (/[A-Z]/.test(value)) pool += 26;
  if (/[0-9]/.test(value)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(value)) pool += 32;
  return Math.round(value.length * Math.log2(Math.max(pool, 1)));
}

/**
 * Classifies an entropy bit estimate into a calm human strength label (`Weak`, `Fair`, `Strong`,
 * or `Very strong`).
 * @param {number} bits - Estimated entropy in bits.
 * @returns {string} Human-readable strength label.
 */
export function formatStrengthLabel(bits) {
  if (bits >= 80) return "Very strong";
  if (bits >= 60) return "Strong";
  if (bits >= 40) return "Fair";
  return "Weak";
}
