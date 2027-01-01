// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Pure stateless Lookout breach-audit phase labels and finding-filter helpers for
 * Coyote Desktop.
 *
 * Never caches `window`, `document`, or DOM elements at module evaluation time.
 */

/**
 * Translates a background `BreachAuditPhase` identifier into a live progress caption for
 * `#breach-audit-pill`.
 * @param {string} phase - Daemon breach-audit phase string.
 * @returns {string} Human-readable progress status caption.
 */
export function breachPhaseLabel(phase) {
  return ({
    checking_passwords: "Checking passwords via k-anonymity / local dump…",
    checking_site_catalog: "Checking login domains against site breach catalog…",
    checking_accounts: "Checking account email addresses (paced)…",
    completed: "Data breach check complete",
    cancelled: "Data breach check cancelled",
    failed: "Data breach check stopped"
  })[phase] || "Checking data breaches…";
}

/**
 * Returns `true` when a Lookout item finding matches the selected filter key (`"all"`,
 * `"expiring_or_expired"`, or a specific issue identifier).
 * @param {{issues: Array<string>}} item - Merged Lookout item finding row.
 * @param {string} filter - Active Lookout filter key.
 * @returns {boolean} Whether `item` belongs in the filtered Lookout view.
 */
export function lookoutItemMatchesFilter(item, filter) {
  if (filter === "all") return true;
  if (filter === "expiring_or_expired") {
    return ["expired", "expiring_soon"].some((issue) => item.issues.includes(issue));
  }
  return item.issues.includes(filter);
}
