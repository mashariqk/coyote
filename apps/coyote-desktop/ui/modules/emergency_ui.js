// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Pure stateless Trusted Contact Emergency Recovery (`ADR-036`) formatting and
 * quorum-slot helpers for Coyote Desktop.
 *
 * Never caches `window`, `document`, or DOM elements at module evaluation time.
 */

/**
 * Formats a hexadecimal public-key fingerprint into space-separated 4-character verification groups.
 * @param {string|null|undefined} raw - Hex fingerprint string.
 * @returns {string} Space-grouped fingerprint string or empty string.
 */
export function formatGroupedFingerprint(raw) {
  const cleaned = String(raw || "").trim().replace(/\s+/g, "");
  if (!cleaned) return "";
  const groups = cleaned.match(/.{1,4}/g);
  return groups ? groups.join(" ") : cleaned;
}

/**
 * Formats a non-negative countdown duration in seconds into a calm `"Xh Ym"` (or `"Ym Zs"` under
 * 1 hour) readout for the guardian waiting-timer banner.
 * @param {number} seconds - Remaining seconds until timer unlock.
 * @returns {string} Human-readable countdown duration string.
 */
export function formatWaitingCountdown(seconds) {
  const clamped = Math.max(0, Math.floor(Number(seconds) || 0));
  const hours = Math.floor(clamped / 3600);
  const minutes = Math.floor((clamped % 3600) / 60);
  const secs = clamped % 60;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${secs}s`;
  return `${secs}s`;
}

/**
 * Creates a clean 8-slot array of contact draft slots for `#emergency-setup-modal`.
 * Inputs: None.
 * @returns {Array<{label: string, fingerprint: string, publicKey: Object|null, verified: boolean}>} Fresh contact slot descriptors (`8` slots).
 */
export function createBlankEmergencySlots() {
  return Array.from({ length: 8 }, () => ({
    label: "",
    fingerprint: "",
    publicKey: null,
    verified: false
  }));
}
