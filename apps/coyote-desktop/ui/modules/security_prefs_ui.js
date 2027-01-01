// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Stateless Preferences, slots, Recovery Kit QR/camera, Distress PIN, Master Password cadence, Lookout & Harvest Monitor, SimpleLogin/HIBP integrations, browser pairing, and ssh-agent UI helpers for Coyote Desktop.
 *
 * Stateless ES module: never caches `window`, `document`, or DOM nodes at module
 * evaluation time so auxiliary-window boots (`?aux_mini_boot=1`) remain isolated.
 */

import { breachPhaseLabel, lookoutItemMatchesFilter } from "./lookout_ui.js";

/**
 * Stops breach-audit polling, discards cached Lookout and breach-audit reports, clears metric
 * cards and result rows, and resets the Lookout health score ring to its pre-scan state.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Resets Lookout state variables and clears `#lookout-metrics` / `#lookout-results`.
 */
export function scrubLookoutDom(ctx) {
  ctx.f.stopBreachAuditPolling();
  ctx.s.breachAuditStatus = null;
  ctx.s.pendingBreachCheckAfterLookout = false;
  ctx.s.lookoutReport = null;
  ctx.s.lookoutFilter = "all";
  ctx.s.lookoutRenderLimit = ctx.c.LOOKOUT_PAGE_SIZE;
  ctx.f.clearChildren(ctx.byId("lookout-metrics"));
  ctx.f.clearChildren(ctx.byId("lookout-results"));
  if (ctx.byId("breach-audit-pill")) ctx.byId("breach-audit-pill").hidden = true;
  ctx.byId("health-score").textContent = "—";
  ctx.byId("health-ring").style.borderColor = "#36506d";
  ctx.byId("health-caption").textContent = "Run an audit to see your security posture.";
  ctx.byId("lookout-count").hidden = true;
  ctx.byId("lookout-count").textContent = "0";
  if (ctx.byId("run-lookout-label")) ctx.byId("run-lookout-label").textContent = "Run Full Scan…";
}

/**
 * Clears the active Anti-Harvesting Velocity Guard incident ID and wipes all incident switcher
 * tabs, summaries, blocked-target callouts, and exposed-item rows from `#harvest-incident-modal`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Resets `#harvest-incident-modal` DOM nodes and `activeIncidentId`.
 */
export function scrubHarvestIncidentModal(ctx) {
  ctx.s.activeIncidentId = null;
  ctx.f.clearChildren(ctx.byId("harvest-incident-switcher"));
  ctx.byId("harvest-incident-switcher").hidden = true;
  ctx.byId("harvest-incident-summary").textContent = "";
  ctx.byId("harvest-incident-blocked").textContent = "";
  ctx.byId("harvest-incident-blocked").hidden = true;
  ctx.f.clearChildren(ctx.byId("harvest-incident-list"));
}

/**
 * Generates an accurate privacy and network-posture disclosure explaining what data (if any)
 * leaves the device for the selected password breach source (`raw_dump` vs online k-anonymity)
 * and site/account breach mode (`Disabled`, `PublicDefault`, or `Byok`).
 * @param {string} passwordSource - Selected password check source (`"raw_dump"` or `"online"`).
 * @param {string} accountMode - Selected site/account breach mode (`"Disabled"`, `"PublicDefault"`, or `"Byok"`).
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Human-readable privacy disclosure paragraph.
 */
export function breachPrivacyDisclosureText(ctx, passwordSource, accountMode) {
  if (passwordSource === "raw_dump") {
    if (accountMode === "Disabled") {
      return "Zero-network mode active: password hashes are searched strictly against your local HIBP dump on this device and zero site or email network requests are sent.";
    }
    if (accountMode === "Byok") {
      return "Passwords are searched strictly against your local HIBP dump (never sent over the network). BYOK account checks send full email addresses to HIBP with rate-limit spacing.";
    }
    return "Passwords are searched strictly against your local HIBP dump (zero password prefixes sent). Check Data Breaches fetches only the public HIBP site catalog; set Site & account breach checks to Off for zero network requests.";
  }
  if (accountMode === "Byok") {
    return "Passwords are never sent: Online k-Anonymity sends 5-hex SHA-1 prefixes (padded request count and timing are visible to HIBP), and BYOK account checks send full email addresses to HIBP.";
  }
  if (accountMode === "Disabled") {
    return "Passwords are never sent: Online k-Anonymity sends only 5-hex SHA-1 prefixes (padded request count and timing are visible to HIBP; site and email checks are disabled).";
  }
  return "Passwords are never sent: Online k-Anonymity sends only 5-hex SHA-1 prefixes (padded request count and timing are visible to HIBP; no email addresses are sent). Choose Offline Local Raw Dump + Off for zero network requests.";
}

/**
 * Refreshes `#lookout-breach-privacy-note` in `#lookout-view` to reflect the active local
 * Lookout zero-network guarantee alongside the configured data-breach integration posture.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#lookout-breach-privacy-note` text content.
 */
export function updateLookoutPrivacyDisclosure(ctx) {
  const note = ctx.byId("lookout-breach-privacy-note");
  if (!note) return;
  const passwordSource = ctx.s.integrationCapabilities?.local_raw_dump_configured ? "raw_dump" : "online";
  const accountMode = ctx.s.integrationCapabilities?.account_breach_mode || "PublicDefault";
  note.textContent = `Local Lookout scans make zero network requests. ${ctx.f.breachPrivacyDisclosureText(passwordSource, accountMode)}`;
}

/**
 * Commits a pending CYQ1 Recovery Kit rotation via `finalize_recovery_kit_rotation` once the user
 * finishes viewing/saving the newly rotated kit, cleaning up the superseded blind-sync folder.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after finalization and a follow-up `refreshStatus()` call.
 */
export async function finalizeRotatedRecoveryKitIfNeeded(ctx) {
  if (!ctx.s.pendingRotatedKitNeedsFinalize) return;
  ctx.s.pendingRotatedKitNeedsFinalize = false;
  try {
    await ctx.invoke("finalize_recovery_kit_rotation");
    await ctx.f.refreshStatus();
  } catch (_error) {
    await ctx.f.refreshStatus();
    ctx.f.notify("Your new CYQ1 Recovery Kit is active; cleanup of the superseded sync folder will retry automatically.");
  }
}

/**
 * Opens `#recovery-view-modal` in pending-rotation confirmation mode so the user can verify
 * their Master Password, inspect the newly rotated CYQ1 kit, and finalize sync-channel cleanup.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Configures `retrievingPendingRotatedKit` and opens `#recovery-view-modal`.
 */
export function openPendingRotatedRecoveryKitModal(ctx) {
  ctx.s.retrievingPendingRotatedKit = true;
  ctx.byId("recovery-view-title").textContent = "Confirm Rotated CYQ1 Recovery Kit";
  ctx.f.openModal("recovery-view-modal", "recovery-view-form");
}

/**
 * Enforces lock-aware visibility in `#security-view` (Preferences): hides `#preferences-tabs` and
 * all `[data-vault-only]` cards when locked so only app-level General preferences are exposed,
 * and filters preference cards by `activePreferencesTab` when unlocked.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates tab active states, locked/draft banners, and preference card visibility.
 */
export function syncPreferencesView(ctx) {
  const unlocked = ctx.s.sessionState === "unlocked";
  ctx.byId("preferences-locked-bar").hidden = unlocked;
  if (ctx.byId("preferences-draft-return-bar")) {
    ctx.byId("preferences-draft-return-bar").hidden = !(unlocked && ctx.s.pendingDraftReturnToVault);
  }
  ctx.byId("preferences-tabs").hidden = !unlocked;
  ctx.doc.querySelectorAll("[data-pref-tab]").forEach((button) => {
    const selected = button.dataset.prefTab === ctx.s.activePreferencesTab;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-selected", String(selected));
  });
  ctx.doc.querySelectorAll("#security-view [data-pref-section]").forEach((card) => {
    if (!unlocked) {
      card.hidden = card.hasAttribute("data-vault-only");
    } else {
      card.hidden = ctx.s.activePreferencesTab !== "all" && card.dataset.prefSection !== ctx.s.activePreferencesTab;
    }
  });
}

/**
 * Switches the active Preferences category filter tab (`all`, `general`, `security`, `sync`,
 * `integrations`, etc.) and re-evaluates card visibility.
 * @param {string} tab - Target `data-pref-tab` identifier (defaults to `"all"` if empty).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `activePreferencesTab` and calls `syncPreferencesView()`.
 */
export function selectPreferencesTab(ctx, tab) {
  ctx.s.activePreferencesTab = tab || "all";
  ctx.f.syncPreferencesView();
}

/**
 * Navigates to `#security-view` (Preferences), guarding any dirty `#item-form` draft unless
 * `preserveItemDraft` is set (used when jumping to Integrations from Alias Studio) and defaulting
 * to `"general"` while locked.
 * @param {string|null} [tab=null] - Optional initial Preferences tab to activate.
 * @param {boolean} [preserveItemDraft=false] - Whether to keep an open `#item-form` draft intact for quick return.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Transitions to `#security-view` and optionally triggers silent mailbox verification.
 */
export function openPreferences(ctx, tab = null, preserveItemDraft = false) {
  if (!ctx.byId("emergency-keyfile-modal").hidden || ctx.s.recoveryReturnEmergency) return;
  const proceed = () => {
    if (ctx.s.activeModal) ctx.f.closeModal();
    if (!preserveItemDraft) ctx.s.pendingDraftReturnToVault = false;
    if (tab) ctx.s.activePreferencesTab = tab;
    else if (ctx.s.sessionState !== "unlocked") ctx.s.activePreferencesTab = "general";
    ctx.f.showView("security", false, preserveItemDraft);
    ctx.f.syncPreferencesView();
    if (ctx.s.sessionState === "unlocked" && ctx.s.integrationCapabilities?.can_generate_aliases && ctx.s.verifiedSimpleLoginMailboxes.length === 0) {
      ctx.f.loadSimpleLoginMailboxes(true);
    }
  };
  if (!preserveItemDraft && ctx.s.currentView !== "security") {
    ctx.f.guardUnsavedItemDraft(proceed);
    return;
  }
  proceed();
}

/**
 * Formats an unlock slot's internal label (`primary` or `biometric:<device>`) into a consumer-facing
 * display title using the platform biometric name.
 * @param {Object} slot - Unlock slot summary returned by `list_slots`.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Human-readable unlock method title.
 */
export function slotDisplayName(ctx, slot) {
  if (slot.label === "primary" || slot.label === "Primary") return "Primary Master Password";
  if (slot.label.startsWith("biometric:")) return `${ctx.f.biometricName()} — ${slot.label.slice("biometric:".length)}`;
  return slot.label;
}

/**
 * Computes factor summary badge descriptors (`Current Session`, `Touch ID / Windows Hello + Device Key`,
 * or `Master Password + Keychain/Disk .key + YubiKey`) for an unlock slot card.
 * @param {Object} slot - Unlock slot summary returned by `list_slots`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Array<{text: string, current: boolean}>} Badge descriptors to render on the slot card.
 */
export function slotBadges(ctx, slot) {
  const badges = [];
  if (slot.active) badges.push({ text: "Current Session", current: true });
  if (slot.label.startsWith("biometric:")) {
    badges.push({ text: `${ctx.f.biometricName()} + ${slot.has_yubikey ? "YubiKey" : "Device Key"}`, current: false });
  } else {
    const factors = ["Master Password", slot.keychain_backed ? `${ctx.f.keychainName()} .key` : "Disk .key"];
    if (slot.has_yubikey) factors.push("YubiKey");
    badges.push({ text: factors.join(" + "), current: false });
  }
  return badges;
}

/**
 * Fetches enrolled unlock slots via `list_slots` guarded by `workspaceEpoch` and `slotsRefreshSeq`,
 * rendering `#slot-list` cards while disabling removal on the last human slot, active human slot,
 * or sole local keychain-backed human Device Key slot.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `currentSlots` and `#slot-list` are rendered.
 */
export async function refreshSlots(ctx) {
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.slotsRefreshSeq;
  const response = await ctx.invoke("list_slots");
  if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.slotsRefreshSeq || ctx.s.sessionState !== "unlocked") return;
  ctx.s.currentSlots = Array.isArray(response.slots) ? response.slots : [];
  const humanSlots = ctx.s.currentSlots.filter((slot) => !slot.label.startsWith("biometric:"));
  const list = ctx.byId("slot-list");
  ctx.f.clearChildren(list);
  for (const slot of ctx.s.currentSlots) {
    const card = ctx.doc.createElement("div");
    card.className = "card slot-card";
    const content = ctx.doc.createElement("div");
    const title = ctx.doc.createElement("strong");
    title.textContent = ctx.f.slotDisplayName(slot);
    const badges = ctx.doc.createElement("div");
    for (const badge of ctx.f.slotBadges(slot)) badges.append(ctx.f.makeBadge(badge.text, badge.current));
    const created = ctx.doc.createElement("p");
    created.textContent = `Added ${new Date(slot.created_at_unix * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })}`;
    content.append(title, badges, created);
    const keychainHumanSlots = humanSlots.filter((entry) => entry.keychain_backed);
    const isBiometric = slot.label.startsWith("biometric:");
    const isLastHuman = !isBiometric && humanSlots.length <= 1;
    const isActiveHuman = !isBiometric && slot.active;
    const isOnlyLocalKeychainHuman = !isBiometric && slot.keychain_backed && keychainHumanSlots.length <= 1;
    if (isLastHuman) badges.append(ctx.f.makeBadge("Protected"));
    const remove = ctx.f.makeButton("Remove", () => {
      ctx.s.removeTarget = slot;
      ctx.byId("remove-slot-label").textContent = `${ctx.f.slotDisplayName(slot)} will be removed from this vault.`;
      ctx.f.openModal("remove-slot-modal", "remove-slot-form");
    }, "danger");
    remove.disabled = ctx.s.currentSlots.length <= 1 || isLastHuman || isActiveHuman || isOnlyLocalKeychainHuman;
    remove.title = isLastHuman
      ? `Required — ${ctx.f.biometricName()} cannot replace your last Master Password + Device Key method`
      : isActiveHuman
        ? "Unlock with another Master Password method first before removing this active method"
        : isOnlyLocalKeychainHuman
          ? `This slot holds your ${ctx.f.keychainName()} 512-bit Device Key on this computer`
          : ctx.s.currentSlots.length <= 1 ? "You must keep at least one unlock method" : "";
    card.append(content, remove);
    list.append(card);
  }
}

/**
 * Configures and opens `#distress-pin-modal` for either post-onboarding optional setup or
 * Preferences configuration/update of the Emergency Distress PIN.
 * @param {boolean} [isOnboarding=false] - Whether to show onboarding skip controls and introductory copy.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Clears PIN inputs, sets platform credential-wipe warnings, and opens `#distress-pin-modal`.
 */
export function openDistressPinModal(ctx, isOnboarding = false) {
  ctx.byId("distress-pin-input").value = "";
  ctx.byId("distress-pin-confirm").value = "";
  ctx.byId("distress-pin-onboarding-eyebrow").hidden = !isOnboarding;
  ctx.byId("distress-pin-onboarding-lead").hidden = !isOnboarding;
  ctx.byId("skip-distress-pin-onboarding").hidden = !isOnboarding;
  ctx.byId("distress-pin-warning").textContent = `Entering this PIN irreversibly deletes ${ctx.f.keychainName()} device keys, biometric secrets, local .key files, relay tokens, and local SQLite cache unlock headers on this machine while leaving your Vault Data Folder untouched.`;
  ctx.byId("distress-pin-title").textContent = isOnboarding
    ? "Optional: Set an Emergency Distress PIN"
    : (ctx.s.currentStatus?.distress_pin_configured ? "Update Emergency Distress PIN" : "Set Emergency Distress PIN");
  ctx.f.openModal("distress-pin-modal", "distress-pin-form");
}

/**
 * Displays `#emergency-keyfile-modal` immediately after vault creation (`create_vault`),
 * presenting either OS credential store Device Key confirmation + CYQ1 Recovery Kit setup or
 * manual `.key` backup actions before entering the workspace.
 * @param {Object} created - Response payload from `create_vault` (`stored_in_keychain`, `keyfile_path`, `recovery_qr`).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates and reveals `#emergency-keyfile-modal` and stages Distress PIN onboarding.
 */
export function showEmergency(ctx, created) {
  ctx.f.clearNotices();
  const keychain = Boolean(created.stored_in_keychain);
  ctx.s.onboardingRecoveryQr = created.recovery_qr || null;
  ctx.s.promptDistressAfterOnboarding = true;
  ctx.f.setPathInput("emergency-keyfile-path", created.keyfile_path || "");
  ctx.byId("emergency-badge").textContent = keychain ? ctx.f.emergencyKeychainBadge() : "VAULT READY · 512-BIT .KEY FILE CREATED ON DISK";
  ctx.byId("emergency-title").textContent = "Save Your Immutable CYQ1 Recovery Kit";
  ctx.byId("emergency-callout-title").textContent = keychain ? `Your 512-bit device key is sealed in ${ctx.f.keychainName()}.` : "You permanently need BOTH your Master Password and this .key file.";
  ctx.byId("emergency-callout-copy").textContent = keychain
    ? `There is zero .key file on disk on ${ctx.f.defaultDeviceLabel().toLocaleLowerCase()}. If this computer is lost, wiped, or replaced, point Coyote at your Vault Data Folder with your CYQ1 Recovery Kit and current Master Password.`
    : "Keep this 0600 .key file outside your Vault Data Folder (for example on a separate local drive or USB key). You also have an immutable CYQ1 Recovery Kit for disaster recovery and pairing new devices.";
  ctx.byId("emergency-reveal").textContent = ctx.f.revealLabel();
  ctx.byId("emergency-keychain-recovery").hidden = !keychain;
  ctx.byId("emergency-manual-file").hidden = keychain;
  ctx.byId("emergency-ack").checked = false;
  ctx.byId("emergency-continue").disabled = true;
  ctx.byId("emergency-backup-status").hidden = true;
  ctx.byId("emergency-qr-complete").hidden = true;
  ctx.byId("emergency-keyfile-modal").hidden = false;
  ctx.byId(keychain ? "emergency-qr-open" : "emergency-backup").focus();
}

/**
 * Dismisses `#emergency-keyfile-modal` once `#emergency-ack` is checked, navigates into
 * `#vault-view`, and prompts optional Emergency Distress PIN enrollment if not yet configured.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Closes onboarding recovery modal and transitions to `#vault-view`.
 */
export function closeEmergency(ctx) {
  if (!ctx.byId("emergency-ack").checked) return;
  const shouldPromptDistress = ctx.s.promptDistressAfterOnboarding && !ctx.s.currentStatus?.distress_pin_configured;
  const shouldFinalizeRotated = ctx.s.pendingRotatedKitNeedsFinalize && ctx.s.sessionState === "unlocked";
  ctx.s.promptDistressAfterOnboarding = false;
  ctx.s.onboardingRecoveryQr = null;
  ctx.f.setPathInput("emergency-keyfile-path", "");
  ctx.byId("emergency-keyfile-modal").hidden = true;
  ctx.f.clearNotices();
  ctx.f.showView("vault");
  if (shouldFinalizeRotated) {
    ctx.f.finalizeRotatedRecoveryKitIfNeeded();
  }
  if (shouldPromptDistress) {
    ctx.f.openDistressPinModal(true);
  }
}

/**
 * Requests a 60-second Step-Up authorization lease for `itemId` using human Master Password
 * verification and runs `onAuthorized` once `coyoted` accepts.
 * @param {string} itemId - UUID of the Step-Up protected vault item.
 * @param {Function} onAuthorized - Callback invoked after `authorize_item_step_up` succeeds.
 * @param {object} ctx - Per-window controller context.
 * @returns {void}
 */
export function openItemStepUpPrompt(ctx, itemId, onAuthorized) {
  const epoch = ctx.s.workspaceEpoch;
  ctx.f.openSharedStepUpModal(
    "Step-Up Authentication Required",
    "This item requires Step-Up verification before accessing, copying, editing, deleting, or sharing it. Confirm your Master Password to authorize access for 60 seconds.",
    "Authorize (60s)",
    "Verifying…",
    async (authArgs) => {
      await ctx.invoke("authorize_item_step_up", { itemId, biometric: false, ...authArgs });
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      ctx.f.closeModal();
      if (typeof onAuthorized === "function") await onAuthorized();
    }
  );
}

/**
 * Cancels the CYQ1 live camera scan loop, stops all active `MediaStream` video tracks, and
 * detaches and hides `#recovery-camera-preview`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Releases camera hardware tracks and resets camera scanning state.
 */
export function stopRecoveryCamera(ctx) {
  if (ctx.s.recoveryScanTimer) clearTimeout(ctx.s.recoveryScanTimer);
  ctx.s.recoveryScanTimer = null;
  ctx.s.recoveryScanBusy = false;
  if (ctx.s.recoveryStream) ctx.s.recoveryStream.getTracks().forEach((track) => track.stop());
  ctx.s.recoveryStream = null;
  const video = ctx.byId("recovery-camera-preview");
  video.srcObject = null;
  video.hidden = true;
}

/**
 * Zeroes `currentRecoveryQr`, clears the 2D pixel buffer of `#recovery-qr-canvas`, and wipes the
 * grouped CYQ1 recovery code and metadata captions from `#recovery-qr-preview-modal`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs rendered CYQ1 recovery material from canvas and text DOM nodes.
 */
export function scrubRecoveryQr(ctx) {
  ctx.s.currentRecoveryQr = null;
  const canvas = ctx.byId("recovery-qr-canvas");
  const context = canvas.getContext("2d");
  if (context) context.clearRect(0, 0, canvas.width, canvas.height);
  ctx.byId("recovery-grouped-code").textContent = "";
  ctx.byId("recovery-vault-name").textContent = "";
  ctx.byId("recovery-created").textContent = "";
  ctx.byId("recovery-mode-badge").textContent = "";
}

/**
 * Renders an immutable 37-byte `CYQ1` Recovery Kit payload (`grouped_code` and `qr_modules`
 * matrix) onto `#recovery-qr-canvas` and populates `#recovery-qr-preview-modal` metadata labels.
 * @param {Object} qr - Generated CYQ1 QR payload (`grouped_code`, `qr_size`, `qr_modules`).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Draws the QR matrix onto `#recovery-qr-canvas` and stores `currentRecoveryQr`.
 */
export function renderRecoveryQr(ctx, qr) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.s.currentRecoveryQr = qr;
  ctx.byId("recovery-vault-name").textContent = ctx.f.activeProfileTitle();
  ctx.byId("recovery-created").textContent = `Viewed ${new Date().toLocaleDateString()}`;
  ctx.byId("recovery-mode-badge").textContent = "Immutable 37-Byte CYQ1 · Zero Password Material";
  ctx.byId("recovery-grouped-code").textContent = qr.grouped_code;
  const canvas = ctx.byId("recovery-qr-canvas");
  const context = canvas.getContext("2d");
  if (!context) throw new Error("Canvas rendering is unavailable.");
  context.fillStyle = "#ffffff";
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.fillStyle = "#000000";
  for (let row = 0; row < qr.qr_size; row += 1) {
    for (let column = 0; column < qr.qr_size; column += 1) {
      if (qr.qr_modules[row * qr.qr_size + column]) context.fillRect((column + 4) * 8, (row + 4) * 8, 8, 8);
    }
  }
}

/**
 * Opens the CYQ1 Recovery Kit flow: renders `onboardingRecoveryQr` directly in
 * `#recovery-qr-preview-modal` when launched from post-creation `#emergency-keyfile-modal`, or
 * opens the Step-Up `#recovery-qr-generate-modal` otherwise.
 * @param {boolean} fromEmergency - Whether launched from `#emergency-keyfile-modal` during onboarding.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Opens the appropriate CYQ1 preview or Step-Up generation modal.
 */
export function openRecoveryGenerator(ctx, fromEmergency) {
  ctx.s.recoveryReturnEmergency = fromEmergency;
  if (fromEmergency) {
    ctx.byId("emergency-keyfile-modal").hidden = true;
    if (ctx.s.onboardingRecoveryQr) {
      ctx.f.openModal("recovery-qr-preview-modal");
      ctx.f.renderRecoveryQr(ctx.s.onboardingRecoveryQr);
      return;
    }
  }
  ctx.byId("recovery-tradeoff-ack").checked = false;
  ctx.byId("recovery-generate-submit").disabled = true;
  ctx.f.openModal("recovery-qr-generate-modal", "recovery-qr-generate-form");
}

/**
 * Normalizes a user-typed or scanned CYQ1 recovery string by uppercasing, stripping an optional
 * leading `CYQ1` header on 64+-char inputs, and removing whitespace, hyphens, and colons.
 * @param {string} value - Raw CYQ1 recovery code text.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Compact uppercase alphanumeric payload string (60 chars when complete).
 */
export function normalizedRecoveryCode(ctx, value) {
  let upper = value.trim().toUpperCase();
  if (upper.length > 60 && upper.startsWith("CYQ1")) upper = upper.slice(4);
  return upper.replace(/[\s\-:]/g, "");
}

/**
 * Decodes a CYQ1 QR image `data:` URL in the WebView via `window.BarcodeDetector` when native
 * Rust QR decoding fails, preferring payloads that normalize to a 60-character CYQ1 code.
 * @param {string} dataUrl - Image `data:` URL loaded via `read_qr_image_data_url`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<string>} Resolves to the raw QR payload string detected in the image.
 */
export async function decodeWithBarcodeDetector(ctx, dataUrl) {
  if (!ctx.win.BarcodeDetector) throw new Error("BarcodeDetector is unavailable; enter the printed 12-group code instead.");
  const image = new Image();
  try {
    image.src = dataUrl;
    await image.decode();
    const detector = new ctx.win.BarcodeDetector({ formats: ["qr_code"] });
    const results = await detector.detect(image);
    const values = results.map((result) => result.rawValue).filter((value) => typeof value === "string");
    const value = values.find((entry) => ctx.f.normalizedRecoveryCode(entry).length === 60 || entry.toUpperCase().includes("CYQ1")) || values[0];
    if (!value) throw new Error("No QR code was found in this image.");
    return value;
  } finally {
    image.src = "";
  }
}

/**
 * Populates `#connect-recovery-key` with a scanned QR string, runs CRC-32 validation via
 * `validateConnectRecoveryKey()`, and stops the camera on valid CYQ1 detection or clears invalid input.
 * @param {string} code - Raw QR code string decoded from camera or image file.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<boolean>} Resolves to `true` when a valid CYQ1 code was accepted, or `false` otherwise.
 */
export async function acceptScannedConnectCode(ctx, code) {
  const epoch = ctx.s.workspaceEpoch;
  if (ctx.s.activeModal !== "connect-vault-modal") return false;
  ctx.byId("connect-recovery-key").value = code;
  const valid = await ctx.f.validateConnectRecoveryKey();
  if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "connect-vault-modal") {
    ctx.f.stopRecoveryCamera();
    return false;
  }
  if (valid) {
    ctx.f.stopRecoveryCamera();
    ctx.f.notify("CYQ1 Recovery QR scanned and CRC-verified.");
    return true;
  }
  ctx.byId("connect-recovery-key").value = "";
  ctx.f.notify("The image did not contain a valid CYQ1 Recovery Code.", true);
  return false;
}

/**
 * Captures and decodes video frames from `#recovery-camera-preview` every 400 ms (via WebView
 * `BarcodeDetector` or macOS canvas-to-`decode_qr_png_base64` fallback) until a valid CYQ1
 * Recovery QR is accepted or the camera stream stops.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves the current frame attempt and schedules the next scan tick if still active.
 */
export async function scanRecoveryFrame(ctx) {
  if (!ctx.s.recoveryStream || ctx.s.recoveryScanBusy) return;
  if (ctx.doc.hidden || ctx.s.activeModal !== "connect-vault-modal") {
    ctx.f.stopRecoveryCamera();
    return;
  }
  const epoch = ctx.s.workspaceEpoch;
  ctx.s.recoveryScanBusy = true;
  try {
    const video = ctx.byId("recovery-camera-preview");
    if (video.readyState >= 2) {
      let decoded = null;
      if (ctx.win.BarcodeDetector) {
        const detector = new ctx.win.BarcodeDetector({ formats: ["qr_code"] });
        const results = await detector.detect(video);
        decoded = results.find((result) => result.rawValue)?.rawValue || null;
      } else if (navigator.userAgent.includes("Macintosh") || navigator.platform?.startsWith("Mac")) {
        const canvas = ctx.doc.createElement("canvas");
        const scale = Math.min(1, 640 / video.videoWidth);
        canvas.width = Math.max(1, Math.round(video.videoWidth * scale));
        canvas.height = Math.max(1, Math.round(video.videoHeight * scale));
        const context = canvas.getContext("2d");
        let png = "";
        try {
          if (context) context.drawImage(video, 0, 0, canvas.width, canvas.height);
          png = canvas.toDataURL("image/png").split(",").pop() || "";
        } finally {
          context?.clearRect(0, 0, canvas.width, canvas.height);
          canvas.width = 1;
          canvas.height = 1;
        }
        decoded = await ctx.invoke("decode_qr_png_base64", { pngBase64: png });
      } else {
        ctx.f.stopRecoveryCamera();
        ctx.byId("recovery-camera-status").textContent = "Live camera QR decoding is unavailable in this WebView. Use Scan QR Image or type the printed code.";
        ctx.byId("recovery-camera-status").hidden = false;
        return;
      }
      if (!ctx.s.recoveryStream || epoch !== ctx.s.workspaceEpoch || ctx.doc.hidden || ctx.s.activeModal !== "connect-vault-modal") {
        ctx.f.stopRecoveryCamera();
        return;
      }
      if (decoded && (await ctx.f.acceptScannedConnectCode(decoded))) {
        return;
      }
    }
  } catch (_error) {
    if (epoch === ctx.s.workspaceEpoch && ctx.s.activeModal === "connect-vault-modal" && !ctx.doc.hidden) {
      ctx.byId("recovery-camera-status").textContent = "Camera scan is still looking. Scan QR Image or typed code also works.";
      ctx.byId("recovery-camera-status").hidden = false;
    }
  } finally {
    ctx.s.recoveryScanBusy = false;
  }
  if (ctx.s.recoveryStream && epoch === ctx.s.workspaceEpoch && ctx.s.activeModal === "connect-vault-modal" && !ctx.doc.hidden) {
    ctx.s.recoveryScanTimer = setTimeout(ctx.f.scanRecoveryFrame, 400);
  }
}

/**
 * Enables or disables `#pref-activity-chime` and `#preview-activity-chime` in Preferences based
 * on whether `#pref-sound-activity-cue` is checked.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `disabled` state on secret-access chime controls.
 */
export function syncActivityCueControls(ctx) {
  const soundToggle = ctx.byId("pref-sound-activity-cue");
  const chimeSelect = ctx.byId("pref-activity-chime");
  const previewBtn = ctx.byId("preview-activity-chime");
  const soundEnabled = soundToggle ? soundToggle.checked : ctx.s.desktopPreferences.secret_access_sound_cue !== false;
  if (chimeSelect) chimeSelect.disabled = !soundEnabled;
  if (previewBtn) previewBtn.disabled = !soundEnabled;
}

/**
 * Populates `#pref-activity-chime` with canonical host OS system chimes discovered at bootstrap
 * (defaulting to `system_beep`) and reconciles `desktopPreferences.secret_access_chime`.
 * @param {Array<{id: string, label: string}>} chimes - Trusted system sound descriptors from `desktop_bootstrap`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#pref-activity-chime` options and syncs chime control enablement.
 */
export function populateSystemChimeSelect(ctx, chimes) {
  const select = ctx.byId("pref-activity-chime");
  if (!select) return;
  const list = Array.isArray(chimes) && chimes.length > 0
    ? chimes.filter((entry) => entry && typeof entry.id === "string" && entry.id.length > 0)
    : [{ id: "system_beep", label: "System Beep" }];
  ctx.s.availableSystemChimes = list.length > 0 ? list : [{ id: "system_beep", label: "System Beep" }];
  ctx.f.clearChildren(select);
  for (const entry of ctx.s.availableSystemChimes) {
    const opt = ctx.doc.createElement("option");
    opt.value = entry.id;
    opt.textContent = entry.label || entry.id;
    select.append(opt);
  }
  const desired = ctx.s.desktopPreferences.secret_access_chime;
  if (desired && ctx.s.availableSystemChimes.some((entry) => entry.id === desired)) {
    select.value = desired;
  } else if (ctx.s.availableSystemChimes[0]) {
    select.value = ctx.s.availableSystemChimes[0].id;
    ctx.s.desktopPreferences.secret_access_chime = ctx.s.availableSystemChimes[0].id;
  }
  ctx.f.syncActivityCueControls();
}

/**
 * Resolves `"system"` theme mode against the OS `(prefers-color-scheme: light)` media query into
 * an effective `"light"` or `"dark"` palette name.
 * @param {string} mode - Configured theme preference (`"system"`, `"dark"`, or `"light"`).
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Effective `"light"` or `"dark"` theme identifier.
 */
export function resolvedTheme(ctx, mode) {
  if (mode === "light" || mode === "dark") return mode;
  return ctx.win.matchMedia?.("(prefers-color-scheme: light)")?.matches ? "light" : "dark";
}

/**
 * Applies `"system"`, `"dark"`, or `"light"` theme styling to `document.documentElement`
 * (`data-theme` and `data-theme-mode`) and synchronizes `#theme-switcher` buttons and `#pref-theme`.
 * @param {string} mode - Requested theme mode (`"system"`, `"dark"`, or `"light"`).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates root theme dataset attributes and theme selector controls.
 */
export function applyThemeMode(ctx, mode) {
  const normalized = ["system", "dark", "light"].includes(mode) ? mode : "system";
  const effective = ctx.f.resolvedTheme(normalized);
  if (ctx.doc.documentElement) {
    ctx.doc.documentElement.dataset.theme = effective;
    ctx.doc.documentElement.dataset.themeMode = normalized;
  }
  ctx.doc.querySelectorAll("#theme-switcher [data-theme-mode]").forEach((button) => {
    const selected = button.dataset.themeMode === normalized;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-pressed", String(selected));
  });
  if (ctx.byId("pref-theme")) ctx.byId("pref-theme").value = normalized;
}

/**
 * Merges `changes` into `desktopPreferences`, applies theme changes immediately, persists the
 * updated preferences via `save_desktop_preferences`, synchronizes all Preferences and workspace
 * controls, and rolls back on IPC failure.
 * @param {Object} changes - Partial `DesktopPreferences` fields to update.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once preferences are persisted and UI controls are updated.
 */
export async function savePreferences(ctx, changes) {
  const previous = ctx.s.desktopPreferences;
  const candidate = {
    last_profile_id: ctx.s.desktopPreferences.last_profile_id ?? null,
    clipboard_clear_seconds: ctx.s.desktopPreferences.clipboard_clear_seconds,
    sidebar_collapsed: ctx.s.desktopPreferences.sidebar_collapsed,
    sort_by: ctx.s.desktopPreferences.sort_by,
    lock_requires_password: ctx.s.desktopPreferences.lock_requires_password,
    theme_mode: ctx.s.desktopPreferences.theme_mode || "system",
    keep_in_background: ctx.s.desktopPreferences.keep_in_background !== false,
    auto_lock_seconds: ctx.s.desktopPreferences.auto_lock_seconds ?? 1200,
    fixed_lock_seconds: ctx.s.desktopPreferences.fixed_lock_seconds ?? 0,
    lock_on_window_close: Boolean(ctx.s.desktopPreferences.lock_on_window_close),
    lock_on_screen_lock: ctx.s.desktopPreferences.lock_on_screen_lock !== false,
    master_password_cadence_seconds: ctx.s.desktopPreferences.master_password_cadence_seconds || 2592000,
    secret_access_amber_cue: ctx.s.desktopPreferences.secret_access_amber_cue !== false,
    secret_access_sound_cue: ctx.s.desktopPreferences.secret_access_sound_cue !== false,
    secret_access_chime: ctx.s.desktopPreferences.secret_access_chime || ctx.s.availableSystemChimes[0]?.id || "system_beep",
    item_icon_seeds: ctx.s.desktopPreferences.item_icon_seeds || {},
    ...changes
  };
  ctx.s.desktopPreferences = candidate;
  ctx.f.applyThemeMode(ctx.s.desktopPreferences.theme_mode);
  try {
    ctx.s.desktopPreferences = await ctx.invoke("save_desktop_preferences", { preferences: candidate });
    ctx.f.applyThemeMode(ctx.s.desktopPreferences.theme_mode);
    ctx.byId("pref-clipboard").value = String(ctx.s.desktopPreferences.clipboard_clear_seconds);
    ctx.byId("pref-auto-lock").value = String(ctx.s.desktopPreferences.auto_lock_seconds ?? 1200);
    ctx.byId("pref-fixed-lock").value = String(ctx.s.desktopPreferences.fixed_lock_seconds ?? 0);
    if (ctx.byId("pref-lock-on-screen-lock")) ctx.byId("pref-lock-on-screen-lock").checked = ctx.s.desktopPreferences.lock_on_screen_lock !== false;
    if (ctx.byId("pref-master-password-cadence") && ctx.s.sessionState !== "unlocked") {
      ctx.byId("pref-master-password-cadence").value = String(ctx.s.desktopPreferences.master_password_cadence_seconds || 2592000);
    }
    ctx.byId("pref-lock-requires-password").checked = Boolean(ctx.s.desktopPreferences.lock_requires_password);
    ctx.byId("pref-keep-in-background").checked = ctx.s.desktopPreferences.keep_in_background !== false;
    ctx.byId("pref-lock-on-close").checked = Boolean(ctx.s.desktopPreferences.lock_on_window_close);
    if (ctx.byId("pref-amber-activity-cue")) ctx.byId("pref-amber-activity-cue").checked = ctx.s.desktopPreferences.secret_access_amber_cue !== false;
    if (ctx.byId("pref-sound-activity-cue")) ctx.byId("pref-sound-activity-cue").checked = ctx.s.desktopPreferences.secret_access_sound_cue !== false;
    if (ctx.byId("pref-activity-chime") && ctx.s.desktopPreferences.secret_access_chime) {
      if (ctx.s.availableSystemChimes.some((entry) => entry.id === ctx.s.desktopPreferences.secret_access_chime)) {
        ctx.byId("pref-activity-chime").value = ctx.s.desktopPreferences.secret_access_chime;
      }
    }
    ctx.f.syncActivityCueControls();
    ctx.byId("pref-sort").value = ctx.s.desktopPreferences.sort_by;
    ctx.byId("sort-items").value = ctx.s.desktopPreferences.sort_by;
    ctx.byId("app").classList.toggle("sidebar-collapsed", ctx.s.desktopPreferences.sidebar_collapsed);
    ctx.byId("collapse-sidebar").setAttribute("aria-label", ctx.s.desktopPreferences.sidebar_collapsed ? "Expand sidebar" : "Collapse sidebar");
    ctx.byId("collapse-sidebar").title = ctx.s.desktopPreferences.sidebar_collapsed ? "Expand sidebar" : "Collapse sidebar";
    ctx.f.renderSidebar();
  } catch (error) {
    ctx.s.desktopPreferences = previous;
    ctx.f.applyThemeMode(ctx.s.desktopPreferences.theme_mode);
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Formats the remaining time until `dueAtUnix` (periodic Master Password check deadline) as a
 * human-readable `"N days, M hours"` or `"N hours"` countdown string.
 * @param {number} dueAtUnix - Deadline UNIX timestamp in seconds.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Human-readable remaining duration string.
 */
export function formatMasterPasswordCountdown(ctx, dueAtUnix) {
  const remainingSecs = Math.max(0, Number(dueAtUnix) - Math.floor(Date.now() / 1000));
  const hoursTotal = Math.max(1, Math.ceil(remainingSecs / 3600));
  if (hoursTotal >= 24) {
    const days = Math.floor(hoursTotal / 24);
    const hours = hoursTotal % 24;
    return hours > 0
      ? `${days} day${days === 1 ? "" : "s"}, ${hours} hour${hours === 1 ? "" : "s"}`
      : `${days} day${days === 1 ? "" : "s"}`;
  }
  return `${hoursTotal} hour${hoursTotal === 1 ? "" : "s"}`;
}

/**
 * Opens `#reverify-password-modal` with `#current-auth-fields` mounted so the user can re-verify
 * their Master Password in place—either to reset an approaching periodic cadence deadline or to
 * authorize a `7`-day / `30`-day cadence schedule change.
 * @param {number|null} [pendingCadenceSecs=null] - New cadence in seconds (`604800` or `2592000`) awaiting Step-Up confirmation, or `null` for timer reset.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Sets `pendingCadenceAfterReverify` and opens `#reverify-password-modal`.
 */
export function openReverifyMasterPasswordModal(ctx, pendingCadenceSecs = null) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.s.pendingCadenceAfterReverify = pendingCadenceSecs;
  const copy = ctx.byId("reverify-password-copy");
  if (copy) {
    copy.textContent = pendingCadenceSecs
      ? `Confirm your Master Password to apply the ${pendingCadenceSecs === 604800 ? "7-day (weekly)" : "30-day (monthly)"} periodic security schedule.`
      : "Confirm your Master Password to reset your periodic security check timer without locking your workspace.";
  }
  ctx.f.openModal("reverify-password-modal", "reverify-password-form");
}

/**
 * Applies a `7`-day (`604800` s) or `30`-day (`2592000` s) periodic Master Password requirement
 * schedule: saves locally when locked, or invokes `set_master_password_cadence` when unlocked and
 * prompts `#reverify-password-modal` if `coyoted` requires Step-Up verification.
 * @param {number|string} cadenceSecs - Selected cadence interval in seconds.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the cadence change is applied or deferred to Step-Up modal.
 */
export async function applyMasterPasswordCadenceSelection(ctx, cadenceSecs) {
  const normalized = Number(cadenceSecs) === 604800 ? 604800 : 2592000;
  if (ctx.s.sessionState !== "unlocked") {
    await ctx.f.savePreferences({ master_password_cadence_seconds: normalized });
    return;
  }
  try {
    await ctx.invoke("set_master_password_cadence", {
      cadenceSecs: normalized,
      currentPassword: null,
      keyfilePaths: null,
      useYubikey: null,
      yubikeySerial: null,
      fido2Pin: null
    });
    await ctx.f.savePreferences({ master_password_cadence_seconds: normalized });
    await ctx.f.refreshStatus();
    ctx.f.notify(`Master Password requirement updated to every ${normalized === 604800 ? "week (7 days)" : "month (30 days)"}.`);
  } catch (error) {
    const msg = String(error);
    if (
      msg.includes("Confirm your Master Password") ||
      msg.includes("Step-Up") ||
      ctx.f.isStepUpRequiredError(error)
    ) {
      ctx.f.openReverifyMasterPasswordModal(normalized);
      return;
    }
    if (ctx.byId("pref-master-password-cadence") && ctx.s.currentStatus?.master_password_cadence_secs) {
      ctx.byId("pref-master-password-cadence").value = String(ctx.s.currentStatus.master_password_cadence_secs);
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Maps a Lookout or breach-audit issue code (`reused_password`, `weak_password`,
 * `missing_two_factor`, `expired`, `expiring_soon`, `compromised_password`, `site_breach`,
 * `account_breach`) to its display badge label.
 * @param {string} issue - Internal Lookout finding identifier.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Human-readable finding label.
 */
export function issueLabel(ctx, issue) {
  return ({
    reused_password: "Reused password",
    weak_password: "Weak password",
    missing_two_factor: "Missing 2FA",
    expired: "Expired",
    expiring_soon: "Expiring soon",
    compromised_password: "Compromised password",
    site_breach: "Site breach",
    account_breach: "Email breach"
  })[issue] || "Review";
}

/**
 * Tests whether a merged Lookout report entry matches the currently selected `lookoutFilter`
 * metric card (`"all"`, `"expiring_or_expired"`, or a specific issue key).
 * @param {{issues: Array<string>}} item - Merged Lookout item finding row.
 * @param {object} ctx - Per-window controller context.
 * @returns {boolean} `true` if `item` belongs in the active Lookout filter view.
 */
export function lookoutMatches(ctx, item) {
  return lookoutItemMatchesFilter(item, ctx.s.lookoutFilter);
}

/**
 * Updates `#breach-audit-pill` in `#lookout-view` with the active breach-check phase, step
 * progress (`Step X of Y · Trashed items excluded`), cancel button visibility, or terminal error.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes `#breach-audit-pill` DOM state with `breachAuditStatus`.
 */
export function renderBreachProgressPill(ctx) {
  const pill = ctx.byId("breach-audit-pill");
  if (!pill) return;
  if (!ctx.s.breachAuditStatus || (!ctx.s.breachAuditStatus.running && !ctx.s.breachAuditStatus.error_message)) {
    pill.hidden = true;
    return;
  }
  pill.hidden = false;
  ctx.byId("breach-audit-phase").textContent = breachPhaseLabel(ctx.s.breachAuditStatus.phase);
  if (ctx.s.breachAuditStatus.running) {
    const done = Number(ctx.s.breachAuditStatus.completed_steps || 0);
    const total = Math.max(Number(ctx.s.breachAuditStatus.total_steps || 1), 1);
    ctx.byId("breach-audit-detail").textContent = `Step ${Math.min(done + 1, total)} of ${total} · Trashed items excluded`;
    ctx.byId("cancel-breach-audit").hidden = false;
  } else {
    ctx.byId("breach-audit-detail").textContent = ctx.s.breachAuditStatus.error_message || "";
    ctx.byId("cancel-breach-audit").hidden = true;
  }
}

/**
 * Updates `#lookout-count` in the sidebar without rebuilding `#lookout-results` when another view
 * is active.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes `#lookout-count` visibility and text.
 */
export function syncLookoutSidebarCount(ctx) {
  const countEl = ctx.byId("lookout-count");
  if (!countEl) return;
  if (!ctx.s.lookoutReport) {
    const persistedIssues = Number(ctx.s.currentStatus?.last_lookout_issue_count || 0);
    countEl.hidden = !(persistedIssues > 0);
    countEl.textContent = persistedIssues > 0 ? String(persistedIssues) : "0";
    return;
  }
  const ids = new Set((ctx.s.lookoutReport.items || []).map((entry) => entry.item_id));
  for (const finding of (Array.isArray(ctx.s.breachAuditStatus?.findings) ? ctx.s.breachAuditStatus.findings : [])) {
    if (finding?.item_id) ids.add(finding.item_id);
  }
  countEl.hidden = ids.size === 0;
  countEl.textContent = String(ids.size);
}

/**
 * Renders `#lookout-view`: displays persisted last-scan health score and the Step-Up scan gate
 * card before an active session scan, or merges `lookoutReport` with `breachAuditStatus` findings
 * (paginated in `150`-item slices and hydrating missing summaries only for the visible slice in
 * `pagedVaultMode`) into interactive metric filter cards and reviewable item rows.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#lookout-metrics`, paginated `#lookout-results`, and health ring indicators.
 */
export function renderLookout(ctx) {
  ctx.f.renderBreachProgressPill();
  const cards = ctx.byId("lookout-metrics");
  const results = ctx.byId("lookout-results");
  if (ctx.byId("run-lookout-label")) {
    ctx.byId("run-lookout-label").textContent = ctx.s.lookoutReport ? "Run New Scan…" : "Run Full Scan…";
  }
  if (ctx.byId("check-data-breaches")) {
    ctx.byId("check-data-breaches").disabled = Boolean(ctx.s.breachAuditStatus?.running);
    ctx.byId("check-data-breaches").textContent = ctx.s.breachAuditStatus?.running ? "Checking Breaches…" : "Check Data Breaches";
  }
  if (!ctx.s.lookoutReport) {
    const persistedScore = ctx.s.currentStatus?.last_lookout_health_score;
    const persistedIssues = ctx.s.currentStatus?.last_lookout_issue_count;
    const lastScanUnix = ctx.s.currentStatus?.last_lookout_at_unix;
    ctx.byId("health-score").textContent = persistedScore != null ? String(persistedScore) : "—";
    ctx.byId("health-ring").style.borderColor = persistedScore == null ? "#36506d" : persistedScore >= 80 ? "#64d2ad" : persistedScore >= 50 ? "#e6b974" : "#f393a3";
    ctx.byId("lookout-count").hidden = !(persistedIssues > 0);
    ctx.byId("lookout-count").textContent = persistedIssues > 0 ? String(persistedIssues) : "0";
    ctx.byId("health-caption").textContent = lastScanUnix != null
      ? `Last full scan: ${new Date(lastScanUnix * 1000).toLocaleDateString()} · ${persistedIssues ?? 0} item(s) flagged. Confirm your identity to run a fresh scan.`
      : `Full-vault scans require quick ${ctx.s.inspection?.biometric_available ? `${ctx.f.biometricName()} or ` : ""}Master Password confirmation so background scripts can never sweep your vault unprompted.`;
    ctx.f.clearChildren(cards);
    ctx.f.clearChildren(results);
    const gate = ctx.doc.createElement("div");
    gate.className = "callout lookout-gate-card";
    const heading = ctx.doc.createElement("strong");
    heading.textContent = ctx.s.currentStatus?.lookout_scan_overdue ? "6-month checkup recommended" : "Ready when you are";
    const copy = ctx.doc.createElement("p");
    copy.textContent = "Run an on-demand zero-knowledge scan across all logins, API credentials, and cards on this device.";
    const action = ctx.f.makeButton("Run Full Scan…", () => ctx.f.openLookoutStepUpModal(), "primary");
    gate.append(heading, copy, action);
    results.append(gate);
    return;
  }
  const activeById = ctx.s.pagedVaultMode
    ? new Map(
        [...ctx.c.itemsById.values()]
          .filter((entry) => entry.trashed_at_unix == null)
          .map((entry) => [entry.id, entry])
      )
    : new Map(
        ctx.s.allItems
          .filter((entry) => entry.trashed_at_unix == null)
          .map((entry) => [entry.id, entry])
      );
  const isEligiblePagedItem = (id) => {
    if (!id || ctx.c.missingSummaryIds.has(id)) return false;
    const cached = ctx.c.itemsById.get(id);
    return !cached || cached.trashed_at_unix == null;
  };
  const findingsById = new Map(
    (Array.isArray(ctx.s.breachAuditStatus?.findings) ? ctx.s.breachAuditStatus.findings : [])
      .filter((finding) => ctx.s.pagedVaultMode ? isEligiblePagedItem(finding.item_id) : (ctx.s.allItems.length === 0 || activeById.has(finding.item_id)))
      .map((finding) => [finding.item_id, finding])
  );
  const mergedMap = new Map();
  const baseItems = ctx.s.pagedVaultMode
    ? ctx.s.lookoutReport.items.filter((item) => isEligiblePagedItem(item.item_id))
    : (ctx.s.allItems.length > 0
        ? ctx.s.lookoutReport.items.filter((item) => activeById.has(item.item_id))
        : ctx.s.lookoutReport.items);
  for (const item of baseItems) {
    const live = activeById.get(item.item_id);
    mergedMap.set(item.item_id, {
      item_id: item.item_id,
      title: live?.title || item.title,
      item_type: live?.item_type || item.item_type,
      issues: [...item.issues],
      breachDetail: []
    });
  }
  for (const [itemId, finding] of findingsById.entries()) {
    const live = activeById.get(itemId);
    if (!mergedMap.has(itemId)) {
      mergedMap.set(itemId, {
        item_id: itemId,
        title: live?.title || "Vault item",
        item_type: live?.item_type || "login",
        issues: [],
        breachDetail: []
      });
    }
    const row = mergedMap.get(itemId);
    if (finding.pwned_password_count > 0) {
      if (!row.issues.includes("compromised_password")) row.issues.push("compromised_password");
      row.breachDetail.push(`Password seen ${finding.pwned_password_count.toLocaleString()}× in breaches`);
    }
    if (Array.isArray(finding.site_breach_names) && finding.site_breach_names.length > 0) {
      if (!row.issues.includes("site_breach")) row.issues.push("site_breach");
      row.breachDetail.push(`Site breach: ${finding.site_breach_names.join(", ")}`);
    }
    if (Array.isArray(finding.account_breach_names) && finding.account_breach_names.length > 0) {
      if (!row.issues.includes("account_breach")) row.issues.push("account_breach");
      row.breachDetail.push(`Email breach: ${finding.account_breach_names.join(", ")}`);
    }
  }
  const visibleReportItems = [...mergedMap.values()];
  ctx.byId("health-score").textContent = String(ctx.s.lookoutReport.health_score);
  ctx.byId("health-caption").textContent = visibleReportItems.length ? "A few thoughtful changes can strengthen your vault." : "Excellent. No actionable issues were found in this audit.";
  ctx.byId("health-ring").style.borderColor = ctx.s.lookoutReport.health_score >= 80 ? "#64d2ad" : ctx.s.lookoutReport.health_score >= 50 ? "#e6b974" : "#f393a3";
  ctx.byId("lookout-count").hidden = visibleReportItems.length === 0;
  ctx.byId("lookout-count").textContent = String(visibleReportItems.length);
  const metrics = [
    ["reused_password", "Reused Passwords", ctx.s.lookoutReport.reused_passwords],
    ["weak_password", "Weak Passwords", ctx.s.lookoutReport.weak_passwords],
    ["missing_two_factor", "Missing 2FA", ctx.s.lookoutReport.missing_two_factor],
    ["expiring_or_expired", "Expiring / Expired", ctx.s.lookoutReport.expiring_or_expired]
  ];
  if (ctx.s.breachAuditStatus?.checked_at_unix != null || findingsById.size > 0) {
    metrics.push(["compromised_password", "Breached Passwords", Number(ctx.s.breachAuditStatus?.compromised_passwords || 0)]);
    metrics.push(["site_breach", "Site Breaches", Number(ctx.s.breachAuditStatus?.breached_sites || 0)]);
    if (Number(ctx.s.breachAuditStatus?.breached_accounts || 0) > 0 || ["Byok", "ManagedRelay"].includes(ctx.s.integrationCapabilities?.account_breach_mode)) {
      metrics.push(["account_breach", "Email Breaches", Number(ctx.s.breachAuditStatus?.breached_accounts || 0)]);
    }
  }
  ctx.f.clearChildren(cards);
  for (const [key, label, count] of metrics) {
    const card = ctx.f.makeButton("", () => {
      ctx.s.lookoutFilter = ctx.s.lookoutFilter === key ? "all" : key;
      ctx.s.lookoutRenderLimit = ctx.c.LOOKOUT_PAGE_SIZE;
      ctx.f.renderLookout();
    }, "lookout-metric");
    card.classList.toggle("active", ctx.s.lookoutFilter === key);
    const number = ctx.doc.createElement("strong");
    number.textContent = String(count);
    const title = ctx.doc.createElement("span");
    title.textContent = label;
    card.append(number, title);
    cards.append(card);
  }
  const matchedItems = visibleReportItems.filter(ctx.f.lookoutMatches);
  const visibleSlice = matchedItems.slice(0, ctx.s.lookoutRenderLimit);
  if (ctx.s.pagedVaultMode) {
    const neededIds = visibleSlice
      .map((entry) => entry.item_id)
      .filter((id) => id && !ctx.c.itemsById.has(id) && !ctx.c.missingSummaryIds.has(id));
    if (neededIds.length > 0) {
      const seq = ++ctx.s.pagedLookoutHydrateSeq;
      const epoch = ctx.s.workspaceEpoch;
      ctx.f.ensureSummariesCachedForIds(neededIds).then(() => {
        if (seq === ctx.s.pagedLookoutHydrateSeq && epoch === ctx.s.workspaceEpoch && ctx.s.sessionState === "unlocked" && ctx.s.currentView === "lookout") {
          ctx.f.renderLookout();
        }
      });
    }
  }
  ctx.f.clearChildren(results);
  for (const item of visibleSlice) {
    const liveItem = activeById.get(item.item_id) || null;
    const button = ctx.f.makeButton("", async () => {
      ctx.f.setActiveScope("all");
      await ctx.f.selectItem(item.item_id);
    }, "lookout-result");
    button.append(ctx.f.itemAvatar(item.item_type, false, liveItem));
    const text = ctx.doc.createElement("span");
    const title = ctx.doc.createElement("strong");
    title.textContent = item.title;
    const issue = ctx.doc.createElement("small");
    const localLabels = item.issues
      .filter((code) => !["compromised_password", "site_breach", "account_breach"].includes(code))
      .map(ctx.f.issueLabel);
    issue.textContent = [...localLabels, ...(item.breachDetail || [])].join(" · ");
    text.append(title, issue);
    button.append(text, ctx.f.makeBadge("Review →"));
    results.append(button);
  }
  if (matchedItems.length > visibleSlice.length) {
    const remaining = matchedItems.length - visibleSlice.length;
    const step = Math.min(ctx.c.LOOKOUT_PAGE_SIZE, remaining);
    results.append(
      ctx.f.makeButton(`Show ${step} more (${remaining} remaining)`, () => {
        ctx.s.lookoutRenderLimit += ctx.c.LOOKOUT_PAGE_SIZE;
        ctx.f.renderLookout();
      }, "ghost lookout-load-more")
    );
  } else if (matchedItems.length === 0) {
    const empty = ctx.doc.createElement("p");
    empty.className = "subtle-tip";
    empty.textContent = "No items in this category need attention.";
    results.append(empty);
  }
}

/**
 * Checks whether biometric Step-Up confirmation (`Touch ID` / `Windows Hello`) is both available
 * on the host hardware and enrolled on the active vault profile.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {boolean} `true` when cryptographic biometric Step-Up can be offered; otherwise `false`.
 */
export function canUseBiometricStepUp(ctx) {
  return Boolean(ctx.s.inspection?.biometric_available && ctx.s.inspection?.biometric_enrolled);
}

/**
 * Switches either the Lookout (`kind === "lookout"`) or Vault Export (`kind === "export"`)
 * Step-Up modal between `"biometric"` confirmation and human Master Password (`#current-auth-fields`)
 * entry, clearing unused secret inputs on toggle.
 * @param {string} kind - Step-Up workflow kind (`"lookout"` or `"export"`).
 * @param {string} mode - Requested authentication mode (`"biometric"` or `"password"`).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates Step-Up modal button/field visibility and `stepUpAuthMode`.
 */
export function setStepUpAuthMode(ctx, kind, mode) {
  const bioAvailable = ctx.f.canUseBiometricStepUp();
  const useBio = bioAvailable && mode === "biometric";
  ctx.s.stepUpAuthMode = useBio ? "biometric" : "password";
  const isLookout = kind === "lookout";
  const boxId = isLookout ? "lookout-biometric-box" : "export-biometric-box";
  const fidoRowId = isLookout ? "lookout-bio-fido-row" : "export-bio-fido-row";
  const fidoInputId = isLookout ? "lookout-bio-fido-pin" : "export-bio-fido-pin";
  const bioButtonId = isLookout ? "lookout-biometric-submit" : "export-biometric-submit";
  const useBioButtonId = isLookout ? "lookout-use-biometric" : "export-use-biometric";
  const submitId = isLookout ? "step-up-lookout-submit" : "export-vault-submit";
  const actionVerb = isLookout ? "Scan" : "Export";
  const bioName = ctx.f.biometricName();

  ctx.byId(boxId).hidden = !useBio;
  ctx.byId(fidoRowId).hidden = !(useBio && ctx.s.inspection?.biometric_requires_fido2);
  ctx.byId(bioButtonId).textContent = `Confirm with ${bioName} & ${actionVerb}`;
  ctx.byId(useBioButtonId).textContent = `Use ${bioName} instead`;
  ctx.byId(useBioButtonId).hidden = !bioAvailable || useBio;

  ctx.byId("current-auth-fields").hidden = useBio;
  ctx.byId("current-password").required = !useBio;
  ctx.byId(submitId).hidden = useBio;

  if (useBio) {
    ctx.byId("current-password").value = "";
    ctx.byId("current-fido-pin").value = "";
    ctx.f.setPasswordVisibility(ctx.byId("current-password"), false);
    ctx.f.setPasswordVisibility(ctx.byId("current-fido-pin"), false);
  } else {
    ctx.byId(fidoInputId).value = "";
    ctx.f.setPasswordVisibility(ctx.byId(fidoInputId), false);
    ctx.f.configureCurrentAuth();
  }
}

/**
 * Opens `#step-up-lookout-modal` when unlocked, defaulting to biometric Step-Up if enrolled or
 * Master Password + Device Key confirmation otherwise.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Opens and focuses `#step-up-lookout-modal`.
 */
export function openLookoutStepUpModal(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.f.openModal("step-up-lookout-modal", "step-up-lookout-form");
  ctx.f.setStepUpAuthMode("lookout", ctx.f.canUseBiometricStepUp() ? "biometric" : "password");
  ctx.f.focusFirstModalControl(ctx.byId("step-up-lookout-modal"));
}

/**
 * Coordinates a Step-Up gated Lookout scan or Vault Export (`operation`), guarding against
 * concurrent submissions (`stepUpInFlight`), falling back gracefully from cancelled/failed
 * biometric prompts to Master Password entry, and routing hard auth errors to `handleSecurityActionError`.
 * @param {string} kind - Step-Up modal workflow (`"lookout"` or `"export"`).
 * @param {boolean} useBiometric - Whether to execute `operation` via biometric split-secret re-derivation.
 * @param {string} busyLabel - Progress label shown on the active submit button.
 * @param {Function} operation - Async Step-Up callback to execute.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves when `operation` finishes or falls back to password entry.
 */
export async function runStepUpModalAction(ctx, kind, useBiometric, busyLabel, operation) {
  if (ctx.s.stepUpInFlight || ctx.s.sessionState !== "unlocked") return;
  ctx.s.stepUpInFlight = true;
  const isLookout = kind === "lookout";
  const bioBtn = ctx.byId(isLookout ? "lookout-biometric-submit" : "export-biometric-submit");
  const pwBtn = ctx.byId(isLookout ? "step-up-lookout-submit" : "export-vault-submit");
  const fidoInput = ctx.byId(isLookout ? "lookout-bio-fido-pin" : "export-bio-fido-pin");
  const prevBioText = bioBtn.textContent;
  const prevPwText = pwBtn.textContent;
  bioBtn.disabled = true;
  pwBtn.disabled = true;
  if (useBiometric) bioBtn.textContent = busyLabel;
  else pwBtn.textContent = busyLabel;
  try {
    await operation();
  } catch (error) {
    const raw = String(error);
    if (
      useBiometric &&
      ctx.s.sessionState === "unlocked" &&
      (raw.includes("authentication failed") || raw.includes("biometric") || raw.includes("cancelled") || raw.includes("canceled"))
    ) {
      fidoInput.value = "";
      ctx.f.setPasswordVisibility(fidoInput, false);
      ctx.f.setStepUpAuthMode(kind, "password");
      ctx.byId("current-password").focus();
      ctx.f.notify(`${ctx.f.biometricName()} confirmation was not completed. Confirm with your Master Password below, or try ${ctx.f.biometricName()} again.`, true);
      await ctx.f.refreshStatus();
    } else {
      await ctx.f.handleSecurityActionError(error);
    }
  } finally {
    ctx.f.resetAllPasswordVisibility();
    bioBtn.disabled = false;
    pwBtn.disabled = false;
    bioBtn.textContent = prevBioText;
    pwBtn.textContent = prevPwText;
    ctx.s.stepUpInFlight = false;
  }
}

/**
 * Invokes `audit_lookout` with either biometric or human Step-Up credentials, stores the returned
 * zero-knowledge `lookoutReport`, switches to `#lookout-view`, refreshes daemon status, and chains
 * `triggerLookoutBreachCheck()` if a breach check was waiting on Step-Up.
 * @param {boolean} useBiometric - Whether to authenticate the scan with enrolled biometrics.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `lookoutReport` is rendered and follow-up actions complete.
 */
export async function executeLookoutScan(ctx, useBiometric) {
  if (ctx.s.sessionState !== "unlocked") return;
  const authPayload = useBiometric
    ? {
        useBiometric: true,
        currentPassword: null,
        keyfilePaths: [],
        useYubikey: Boolean(ctx.s.inspection?.biometric_requires_yubikey),
        yubikeySerial: null,
        fido2Pin: ctx.byId("lookout-bio-fido-pin").value || null
      }
    : {
        useBiometric: false,
        ...ctx.f.currentAuthArgs()
      };
  const epoch = ctx.s.workspaceEpoch;
  const response = await ctx.invoke("audit_lookout", authPayload);
  if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
  ctx.s.lookoutReport = response.report;
  ctx.s.lookoutRenderLimit = ctx.c.LOOKOUT_PAGE_SIZE;
  ctx.f.closeModal();
  if (ctx.s.currentView !== "lookout") ctx.f.showView("lookout", true);
  ctx.f.renderLookout();
  await ctx.f.refreshStatus();
  if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
  if (ctx.s.pendingBreachCheckAfterLookout) {
    ctx.s.pendingBreachCheckAfterLookout = false;
    await ctx.f.triggerLookoutBreachCheck();
  } else {
    ctx.f.notify("Full Lookout security scan complete.");
  }
}

/**
 * Formats an Anti-Harvesting Velocity Guard `HarvestAccessKind` enum value into plain consumer
 * wording for incident review rows.
 * @param {string} kind - Daemon access kind code (`secret_copy`, `secret_field_reveal`, `totp_code`, etc.).
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Human-readable description of what was accessed.
 */
export function accessKindLabel(ctx, kind) {
  return ({
    item_reveal: "Full item secrets",
    secret_copy: "Copied secret",
    secret_field_reveal: "Revealed secret field",
    totp_code: "2FA code",
    password_history: "Password history",
    file_read: "Encrypted file",
    autofill_fill: "Browser or OS autofill",
    drop_share: "Coyote Drop share",
    metadata_scrape: "Item details (no password returned)"
  })[kind] || "Accessed";
}

/**
 * Reports whether a harvest-incident access kind returned secret material (as opposed to
 * `"metadata_scrape"`, where no password or secret was disclosed).
 * @param {string} kind - Daemon `HarvestAccessKind` identifier.
 * @param {object} ctx - Per-window controller context.
 * @returns {boolean} `true` if secret material was returned; `false` for metadata-only reads.
 */
export function isSecretExposureKind(ctx, kind) {
  return kind !== "metadata_scrape";
}

/**
 * Translates a Velocity Guard lock reason code (`secret_burst`, `secret_sustained`, or
 * `metadata_burst`) into plain language for home advisories and incident modals.
 * @param {string} reason - Daemon harvest trigger reason code.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Human-readable trigger summary phrase.
 */
export function harvestReasonLabel(ctx, reason) {
  return ({
    secret_burst: "unusual rapid secret access",
    secret_sustained: "sustained automated secret access",
    metadata_burst: "rapid automated item browsing"
  })[reason] || "unusual automated access";
}

/**
 * Renders priority security advisory banners inside `#home-advisories` when unlocked:
 * unacknowledged Velocity Guard security incidents, pending rotated CYQ1 Recovery Kit
 * confirmations, `< 2 days` Master Password cadence warnings, blind-pool format update notices,
 * and 6-month Lookout checkup nudges (with 30-day snooze).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#home-advisories` cards and toggles container visibility.
 */
export function renderHomeAdvisories(ctx) {
  const container = ctx.byId("home-advisories");
  if (!container) return;
  ctx.f.clearChildren(container);
  if (ctx.s.sessionState !== "unlocked" || !ctx.s.currentStatus) {
    container.hidden = true;
    return;
  }
  const incidents = Array.isArray(ctx.s.currentStatus.unacknowledged_harvest_incidents)
    ? ctx.s.currentStatus.unacknowledged_harvest_incidents
    : [];
  const cards = [];

  if (incidents.length > 0) {
    const latest = incidents[incidents.length - 1];
    const uniqueExposed = new Map();
    for (const incident of incidents) {
      for (const entry of incident.exposed_items || []) {
        const prev = uniqueExposed.get(entry.id);
        if (!prev) {
          uniqueExposed.set(entry.id, { ...entry });
        } else {
          prev.rotated_since_incident = Boolean(prev.rotated_since_incident && entry.rotated_since_incident);
          if (ctx.f.isSecretExposureKind(entry.access_kind)) prev.access_kind = entry.access_kind;
        }
      }
    }
    const exposedList = [...uniqueExposed.values()];
    const unrotatedSecrets = exposedList.filter(
      (entry) => ctx.f.isSecretExposureKind(entry.access_kind) && !entry.rotated_since_incident
    ).length;
    const metadataOnlyCount = exposedList.filter((entry) => !ctx.f.isSecretExposureKind(entry.access_kind)).length;
    const card = ctx.doc.createElement("article");
    card.className = "advisory-card advisory-critical";
    const copy = ctx.doc.createElement("div");
    const badge = ctx.doc.createElement("span");
    badge.className = "advisory-pill danger-pill";
    badge.textContent = incidents.length > 1 ? `SECURITY INCIDENTS (${incidents.length})` : "SECURITY INCIDENT";
    const heading = ctx.doc.createElement("strong");
    heading.textContent = incidents.length > 1
      ? `Coyote locked this vault after unusual access (${incidents.length} unreviewed events)`
      : "Coyote locked this vault after unusual access";
    const detail = ctx.doc.createElement("p");
    if (exposedList.length === 0) {
      detail.textContent = `Coyote stopped ${ctx.f.harvestReasonLabel(latest.reason)} before any prior items were returned.`;
    } else if (unrotatedSecrets === 0 && metadataOnlyCount === exposedList.length) {
      detail.textContent = `${exposedList.length} item summary record(s) were viewed before Coyote locked the vault (no passwords were returned).`;
    } else {
      detail.textContent = `${exposedList.length} item(s) were accessed before Coyote locked the vault (${unrotatedSecrets} still awaiting secret rotation).`;
    }
    copy.append(badge, heading, detail);
    const actions = ctx.doc.createElement("div");
    actions.className = "advisory-actions";
    const preferredIncident = [...incidents].reverse().find((entry) => (entry.exposed_items || []).length > 0) || latest;
    actions.append(
      ctx.f.makeButton("Review Affected Items…", () => ctx.f.openHarvestIncidentModal(preferredIncident), "danger")
    );
    card.append(copy, actions);
    cards.push(card);
  }

  if (ctx.s.currentStatus.pending_recovery_kit_rotation) {
    const card = ctx.doc.createElement("article");
    card.className = "advisory-card advisory-warning";
    const copy = ctx.doc.createElement("div");
    const badge = ctx.doc.createElement("span");
    badge.className = "advisory-pill warn-pill";
    badge.textContent = "RECOVERY KIT CONFIRMATION";
    const heading = ctx.doc.createElement("strong");
    heading.textContent = "Confirm and save your rotated CYQ1 Recovery Kit";
    const detail = ctx.doc.createElement("p");
    detail.textContent = "Your vault rotated to a new blind sync channel. View and confirm your new CYQ1 Recovery Kit before Coyote removes the superseded sync folder.";
    copy.append(badge, heading, detail);
    const actions = ctx.doc.createElement("div");
    actions.className = "advisory-actions";
    actions.append(
      ctx.f.makeButton("Verify & View New CYQ1 Kit…", () => ctx.f.openPendingRotatedRecoveryKitModal(), "primary")
    );
    card.append(copy, actions);
    cards.push(card);
  }

  if (ctx.s.currentStatus.master_password_warning_due && ctx.s.currentStatus.master_password_due_at_unix != null) {
    const remainingLabel = ctx.f.formatMasterPasswordCountdown(ctx.s.currentStatus.master_password_due_at_unix);
    const cadenceDays = ctx.s.currentStatus.master_password_cadence_secs === 604800 ? 7 : 30;
    const card = ctx.doc.createElement("article");
    card.className = "advisory-card advisory-warning";
    const copy = ctx.doc.createElement("div");
    const badge = ctx.doc.createElement("span");
    badge.className = "advisory-pill warn-pill";
    badge.textContent = "MASTER PASSWORD CHECK";
    const heading = ctx.doc.createElement("strong");
    heading.textContent = `Master Password required in ${remainingLabel}`;
    const detail = ctx.doc.createElement("p");
    detail.textContent = `Less than 2 days remain on your ${cadenceDays}-day Master Password security interval. Verify now to reset the timer without interrupting your session.`;
    copy.append(badge, heading, detail);
    const actions = ctx.doc.createElement("div");
    actions.className = "advisory-actions";
    actions.append(
      ctx.f.makeButton("Verify Master Password…", () => ctx.f.openReverifyMasterPasswordModal(null), "primary")
    );
    card.append(copy, actions);
    cards.push(card);
  }

  if (ctx.s.currentStatus.update_required_bytes) {
    const card = ctx.doc.createElement("article");
    card.className = "advisory-card advisory-warning";
    const copy = ctx.doc.createElement("div");
    const heading = ctx.doc.createElement("strong");
    heading.textContent = "Vault Data Folder format update available";
    const detail = ctx.doc.createElement("p");
    detail.textContent = "This vault folder uses a newer Coyote storage format. Update Coyote to continue syncing.";
    copy.append(heading, detail);
    card.append(copy);
    cards.push(card);
  } else if (ctx.s.currentStatus.lookout_scan_overdue) {
    const card = ctx.doc.createElement("article");
    card.className = "advisory-card advisory-nudge";
    const copy = ctx.doc.createElement("div");
    const badge = ctx.doc.createElement("span");
    badge.className = "advisory-pill";
    badge.textContent = "6-MONTH CHECKUP";
    const heading = ctx.doc.createElement("strong");
    heading.textContent = "Run a local Lookout password checkup";
    const detail = ctx.doc.createElement("p");
    detail.textContent = ctx.s.currentStatus.last_lookout_at_unix != null
      ? "It has been over 6 months since your last full Lookout scan. Check for reused or expiring credentials in a few seconds."
      : "You have not run a full Lookout scan in the past 6 months. Everything stays encrypted and runs locally on this device.";
    copy.append(badge, heading, detail);
    const actions = ctx.doc.createElement("div");
    actions.className = "advisory-actions";
    actions.append(
      ctx.f.makeButton("Run Full Scan…", () => ctx.f.openLookoutStepUpModal(), "primary"),
      ctx.f.makeButton("Remind me in 30 days", async () => {
        try {
          await ctx.invoke("snooze_lookout_nudge");
          await ctx.f.refreshStatus();
        } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
      }, "secondary")
    );
    card.append(copy, actions);
    cards.push(card);
  }

  if (cards.length === 0) {
    container.hidden = true;
    return;
  }
  for (const card of cards) container.append(card);
  container.hidden = false;
}

/**
 * Renders a specific Anti-Harvesting Velocity Guard incident inside `#harvest-incident-modal`,
 * including multi-incident switcher buttons, detection timestamp and blocked target summary,
 * secret rotation status badges (`Rotated ✓` vs `Rotate secret`), and direct `Open Item` /
 * `Open Files` navigation buttons.
 * @param {Object} incident - Unacknowledged harvest incident object from `currentStatus`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates `#harvest-incident-modal` detail DOM and sets `activeIncidentId`.
 */
export function renderHarvestIncidentDetail(ctx, incident) {
  if (!incident) return;
  ctx.s.activeIncidentId = incident.incident_id;
  const incidents = Array.isArray(ctx.s.currentStatus?.unacknowledged_harvest_incidents)
    ? ctx.s.currentStatus.unacknowledged_harvest_incidents
    : [incident];
  const switcher = ctx.byId("harvest-incident-switcher");
  ctx.f.clearChildren(switcher);
  if (incidents.length > 1) {
    switcher.hidden = false;
    incidents.forEach((entry, index) => {
      const btn = ctx.f.makeButton(
        `Event ${index + 1} of ${incidents.length} (${(entry.exposed_items || []).length})`,
        () => ctx.f.renderHarvestIncidentDetail(entry),
        entry.incident_id === incident.incident_id ? "active" : "secondary"
      );
      switcher.append(btn);
    });
  } else {
    switcher.hidden = true;
  }

  const when = new Date(incident.detected_at_unix * 1000).toLocaleString();
  ctx.byId("harvest-incident-summary").textContent = `Detected on ${when} (${ctx.f.harvestReasonLabel(incident.reason)} within ${incident.window_seconds}s). Coyote locked your vault immediately and required your Master Password.`;
  const blocked = ctx.byId("harvest-incident-blocked");
  if (incident.blocked_target_title) {
    blocked.hidden = false;
    blocked.textContent = `Blocked before returning data: "${incident.blocked_target_title}"`;
  } else {
    blocked.hidden = true;
    blocked.textContent = "";
  }
  const list = ctx.byId("harvest-incident-list");
  ctx.f.clearChildren(list);
  if (!incident.exposed_items.length) {
    const empty = ctx.doc.createElement("p");
    empty.className = "subtle-tip";
    empty.textContent = "No items were returned before Coyote locked the vault.";
    list.append(empty);
    return;
  }
  for (const item of incident.exposed_items) {
    const row = ctx.doc.createElement("div");
    row.className = "incident-row";
    const info = ctx.doc.createElement("div");
    const title = ctx.doc.createElement("strong");
    title.textContent = item.title;
    const meta = ctx.doc.createElement("small");
    meta.textContent = `${ctx.f.accessKindLabel(item.access_kind)} · ${new Date(item.accessed_at_unix * 1000).toLocaleTimeString()}`;
    info.append(title, meta);
    const right = ctx.doc.createElement("div");
    right.className = "incident-row-actions";
    const secretExposed = ctx.f.isSecretExposureKind(item.access_kind);

    if (item.is_file) {
      const fileEntry = ctx.s.allVaultFiles.find((entry) => entry.id === item.id);
      if (!fileEntry) {
        right.append(ctx.f.makeBadge("Deleted"));
      } else {
        const badge = ctx.f.makeBadge(item.rotated_since_incident ? "Replaced ✓" : "Replace file");
        badge.classList.toggle("ready-badge", Boolean(item.rotated_since_incident));
        badge.classList.toggle("warning-badge", !item.rotated_since_incident);
        right.append(badge);
        if (fileEntry.trashed_at_unix != null) right.append(ctx.f.makeBadge("In Trash"));
        const parentItem = fileEntry.parent_id
          ? (ctx.c.itemsById.get(fileEntry.parent_id) || ctx.s.allItems.find((entry) => entry.id === fileEntry.parent_id))
          : null;
        if (parentItem) {
          right.append(ctx.f.makeButton("Open Item", async () => {
            ctx.f.closeModal();
            ctx.f.setActiveScope(parentItem.trashed_at_unix != null ? "trash" : "all");
            await ctx.f.selectItem(parentItem.id);
          }, "secondary"));
        } else if (fileEntry.trashed_at_unix == null) {
          right.append(ctx.f.makeButton("Open Files", () => {
            ctx.f.closeModal();
            ctx.f.showView("files");
          }, "secondary"));
        }
      }
    } else {
      const vaultItem = ctx.c.itemsById.get(item.id) || ctx.s.allItems.find((entry) => entry.id === item.id);
      if (!vaultItem) {
        right.append(ctx.f.makeBadge("Deleted"));
      } else {
        const label = !secretExposed
          ? "Details viewed"
          : item.rotated_since_incident
            ? "Rotated ✓"
            : "Rotate secret";
        const badge = ctx.f.makeBadge(label);
        badge.classList.toggle("ready-badge", Boolean(item.rotated_since_incident));
        badge.classList.toggle("warning-badge", secretExposed && !item.rotated_since_incident);
        right.append(badge);
        if (vaultItem.trashed_at_unix != null) right.append(ctx.f.makeBadge("In Trash"));
        right.append(ctx.f.makeButton("Open Item", async () => {
          ctx.f.closeModal();
          ctx.f.setActiveScope(vaultItem.trashed_at_unix != null ? "trash" : "all");
          await ctx.f.selectItem(vaultItem.id);
        }, "secondary"));
      }
    }
    row.append(info, right);
    list.append(row);
  }
}

/**
 * Opens `#harvest-incident-modal` with human Master Password acknowledgment fields mounted and
 * renders `incident` (prefetching missing item summaries in `pagedVaultMode`).
 * @param {Object} incident - Harvest incident record to inspect and acknowledge.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Opens `#harvest-incident-modal` and hydrates exposed-item summaries.
 */
export function openHarvestIncidentModal(ctx, incident) {
  if (!incident) return;
  ctx.f.openModal("harvest-incident-modal", "harvest-incident-form");
  if (ctx.s.pagedVaultMode) {
    const ids = [];
    for (const entry of incident.exposed_items || []) {
      if (entry.is_file) {
        const f = ctx.s.allVaultFiles.find((candidate) => candidate.id === entry.id);
        if (f?.parent_id) ids.push(f.parent_id);
      } else {
        ids.push(entry.id);
      }
    }
    ctx.f.ensureSummariesCachedForIds(ids).then(() => {
      if (ctx.s.activeModal === "harvest-incident-modal" && ctx.s.activeIncidentId === incident.incident_id && ctx.s.sessionState === "unlocked") {
        ctx.f.renderHarvestIncidentDetail(incident);
      }
    });
  }
  ctx.f.renderHarvestIncidentDetail(incident);
}

/**
 * Maps an `EmailAliasMode` enum variant (`Disabled`, `Byok`, `ManagedRelay`) to its consumer
 * `<option>` label in Integrations Preferences.
 * @param {string} mode - Daemon email alias provider mode string.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Human-readable option label.
 */
export function aliasModeOptionLabel(ctx, mode) {
  return ({
    Disabled: "Off",
    Byok: "SimpleLogin API Key (BYOK)",
    ManagedRelay: "Coyote Managed Relay"
  })[mode] || mode;
}

/**
 * Maps an `AccountBreachMode` enum variant (`PublicDefault`, `Byok`, `ManagedRelay`, `Disabled`)
 * to its consumer `<option>` label in Integrations Preferences.
 * @param {string} mode - Daemon site/account breach mode string.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Human-readable option label.
 */
export function accountModeOptionLabel(ctx, mode) {
  return ({
    PublicDefault: "Public Site Breach Catalog (Free)",
    Byok: "Site Catalog + HIBP Email Breach Key (BYOK)",
    ManagedRelay: "Coyote Managed Relay",
    Disabled: "Off"
  })[mode] || mode;
}

/**
 * Updates `#pref-hibp-raw-dump-display` (`dataset.rawPath` and `~`-formatted display value) and
 * toggles `#clear-hibp-dump-path` for offline local HIBP password-dump searches.
 * @param {string|null|undefined} rawPath - Selected local HIBP dump file or split-range folder path.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates raw-dump path display and clear button visibility.
 */
export function setRawDumpSelection(ctx, rawPath) {
  const input = ctx.byId("pref-hibp-raw-dump-display");
  if (!input) return;
  const clean = rawPath ? String(rawPath) : "";
  input.dataset.rawPath = clean;
  input.value = clean ? ctx.f.formatFriendlyPath(clean) : "";
  if (ctx.byId("clear-hibp-dump-path")) ctx.byId("clear-hibp-dump-path").hidden = !clean;
}

/**
 * Synchronizes the SimpleLogin mailbox verification button (`#refresh-sl-mailboxes`) and default
 * mailbox selector (`#pref-sl-mailbox-row` / `#pref-sl-default-mailbox`) with `verifiedSimpleLoginMailboxes`
 * and saved integration capabilities.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates SimpleLogin mailbox `<select>` options and row visibility.
 */
export function syncSimpleLoginMailboxControls(ctx) {
  const slMode = ctx.byId("pref-sl-mode").value;
  const typedKey = ctx.byId("pref-sl-api-key").value.trim();
  const hasSavedKey = Boolean(ctx.s.integrationCapabilities?.has_simplelogin_key) && !ctx.s.pendingClearSimpleLoginKey;
  const canVerify = slMode === "Byok" && (Boolean(typedKey) || hasSavedKey);
  const refreshBtn = ctx.byId("refresh-sl-mailboxes");
  if (refreshBtn && !refreshBtn.classList.contains("is-spinning")) {
    refreshBtn.disabled = !canVerify;
  }

  const mailboxRow = ctx.byId("pref-sl-mailbox-row");
  const mbSelect = ctx.byId("pref-sl-default-mailbox");
  if (!mailboxRow || !mbSelect) return;

  if (slMode !== "Byok" || ctx.s.pendingClearSimpleLoginKey || ctx.s.verifiedSimpleLoginMailboxes.length === 0) {
    ctx.f.clearChildren(mbSelect);
    mailboxRow.hidden = true;
    return;
  }

  const previous = mbSelect.value;
  const savedMailboxId = Array.isArray(ctx.s.integrationCapabilities?.simplelogin_default_mailbox_ids)
    && ctx.s.integrationCapabilities.simplelogin_default_mailbox_ids.length > 0
    ? String(ctx.s.integrationCapabilities.simplelogin_default_mailbox_ids[0])
    : "";
  ctx.f.clearChildren(mbSelect);
  let defaultId = "";
  for (const mb of ctx.s.verifiedSimpleLoginMailboxes) {
    const opt = ctx.doc.createElement("option");
    const idStr = String(mb.id);
    opt.value = idStr;
    opt.textContent = mb.is_default ? `${mb.email} (Default)` : mb.email;
    if (mb.is_default && !defaultId) defaultId = idStr;
    mbSelect.append(opt);
  }
  const preferred = [previous, savedMailboxId, defaultId]
    .find((candidate) => candidate && [...mbSelect.options].some((o) => o.value === candidate));
  if (preferred) {
    mbSelect.value = preferred;
  } else if (mbSelect.options.length > 0) {
    mbSelect.selectedIndex = 0;
  }
  mailboxRow.hidden = false;
}

/**
 * Toggles BYOK API-key fieldsets and local raw-dump path rows in `#integrations-preferences-card`
 * according to the selected SimpleLogin and HIBP modes, and refreshes privacy disclosures.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes Integrations form conditional sections and privacy notes.
 */
export function syncIntegrationsFormVisibility(ctx) {
  const slMode = ctx.byId("pref-sl-mode").value;
  const supportedAlias = Array.isArray(ctx.s.integrationCapabilities?.supported_alias_modes)
    ? ctx.s.integrationCapabilities.supported_alias_modes
    : ["Disabled", "Byok"];
  ctx.byId("pref-sl-byok-fields").hidden = !(slMode === "Byok" && supportedAlias.includes("Byok"));
  ctx.f.syncSimpleLoginMailboxControls();

  const pwdSource = ctx.byId("pref-hibp-password-source").value;
  ctx.byId("pref-raw-dump-row").hidden = pwdSource !== "raw_dump";

  const accMode = ctx.byId("pref-hibp-account-mode").value;
  const supportedAccount = Array.isArray(ctx.s.integrationCapabilities?.supported_account_modes)
    ? ctx.s.integrationCapabilities.supported_account_modes
    : ["Disabled", "PublicDefault", "Byok"];
  ctx.byId("pref-hibp-byok-fields").hidden = !(accMode === "Byok" && supportedAccount.includes("Byok"));
  if (ctx.byId("pref-hibp-privacy-disclosure")) {
    ctx.byId("pref-hibp-privacy-disclosure").textContent = ctx.f.breachPrivacyDisclosureText(pwdSource, accMode);
  }
  ctx.f.updateLookoutPrivacyDisclosure();
}

/**
 * Hydrates `#integrations-preferences-card` controls, status badges, masked saved-key placeholders,
 * rate-limit inputs, and local raw-dump paths from `coyoted`'s `IntegrationCapabilities` snapshot.
 * @param {Object|null} caps - `IntegrationCapabilities` payload returned by the daemon.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `integrationCapabilities` and populates Integrations Preferences DOM.
 */
export function renderIntegrationCapabilities(ctx, caps) {
  ctx.s.integrationCapabilities = caps;
  if (!caps) return;
  ctx.s.pendingClearSimpleLoginKey = false;
  ctx.s.pendingClearHibpKey = false;
  ctx.s.pendingClearRawDumpPath = false;
  if (!caps.has_simplelogin_key || caps.email_alias_mode === "Disabled") {
    ctx.s.verifiedSimpleLoginMailboxes = [];
  }

  const slModeSelect = ctx.byId("pref-sl-mode");
  const supportedAlias = Array.isArray(caps.supported_alias_modes) ? caps.supported_alias_modes : ["Disabled", "Byok"];
  ctx.f.clearChildren(slModeSelect);
  for (const mode of supportedAlias) {
    const opt = ctx.doc.createElement("option");
    opt.value = mode;
    opt.textContent = ctx.f.aliasModeOptionLabel(mode);
    slModeSelect.append(opt);
  }
  const desiredSlMode = caps.email_alias_mode === "ManagedRelay"
    ? "ManagedRelay"
    : (caps.has_simplelogin_key || caps.email_alias_mode === "Byok")
      ? "Byok"
      : "Disabled";
  if ([...slModeSelect.options].some((o) => o.value === desiredSlMode)) {
    slModeSelect.value = desiredSlMode;
  }

  ctx.byId("pref-sl-status-badge").textContent = caps.email_alias_mode === "ManagedRelay"
    ? "Managed Relay Active"
    : caps.can_generate_aliases
      ? "SimpleLogin Active"
      : caps.has_simplelogin_key
        ? "Key Saved (Off)"
        : "Not configured";
  ctx.byId("pref-sl-api-key").value = "";
  ctx.byId("pref-sl-api-key").placeholder = caps.has_simplelogin_key
    ? "API key saved in encrypted vault (enter to replace)"
    : "Enter SimpleLogin API key";
  ctx.byId("clear-sl-api-key").hidden = !caps.has_simplelogin_key;
  ctx.byId("pref-sl-base-url").value = ctx.f.stripUrlSchemeForDisplay(caps.simplelogin_base_url || "");
  ctx.byId("pref-sl-share-hostname").checked = Boolean(caps.simplelogin_share_hostname);

  const accModeSelect = ctx.byId("pref-hibp-account-mode");
  const supportedAccount = Array.isArray(caps.supported_account_modes)
    ? caps.supported_account_modes
    : ["PublicDefault", "Byok", "Disabled"];
  ctx.f.clearChildren(accModeSelect);
  for (const mode of supportedAccount) {
    const opt = ctx.doc.createElement("option");
    opt.value = mode;
    opt.textContent = ctx.f.accountModeOptionLabel(mode);
    accModeSelect.append(opt);
  }
  const desiredAccMode = caps.account_breach_mode === "ManagedRelay"
    ? "ManagedRelay"
    : (caps.account_breach_mode === "Byok" || caps.has_hibp_key && caps.account_breach_mode !== "Disabled")
      ? "Byok"
      : caps.account_breach_mode || "PublicDefault";
  if ([...accModeSelect.options].some((o) => o.value === desiredAccMode)) {
    accModeSelect.value = desiredAccMode;
  }

  ctx.byId("pref-hibp-password-source").value = caps.local_raw_dump_configured ? "raw_dump" : "online";
  ctx.f.setRawDumpSelection(caps.hibp_raw_dump_path || "");
  ctx.byId("pref-hibp-api-key").value = "";
  ctx.byId("pref-hibp-api-key").placeholder = caps.has_hibp_key
    ? "API key saved in encrypted vault (enter to replace)"
    : "Enter HIBP API key";
  ctx.byId("clear-hibp-api-key").hidden = !caps.has_hibp_key;
  ctx.byId("pref-hibp-rpm").value = String(caps.hibp_rpm_limit || 10);
  ctx.byId("pref-hibp-status-badge").textContent = caps.local_raw_dump_configured
    ? "Offline Raw Dump Active"
    : caps.account_breach_mode === "Byok"
      ? "k-Anonymity + Email Breaches"
      : "k-Anonymity Active";

  ctx.f.syncIntegrationsFormVisibility();
  if (ctx.s.currentView === "security" && caps.can_generate_aliases && ctx.s.verifiedSimpleLoginMailboxes.length === 0) {
    ctx.f.loadSimpleLoginMailboxes(true);
  }
}

/**
 * Queries `get_integration_capabilities` from `coyoted` guarded by `workspaceEpoch` and
 * `integrationsRefreshSeq` and renders the returned capabilities into Preferences.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<Object|null>} Resolves to the updated `integrationCapabilities`, or `null` if locked/stale.
 */
export async function refreshIntegrationCapabilities(ctx) {
  if (ctx.s.sessionState !== "unlocked") return null;
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.integrationsRefreshSeq;
  try {
    const response = await ctx.invoke("get_integration_capabilities");
    if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.integrationsRefreshSeq || ctx.s.sessionState !== "unlocked") return null;
    if (response?.capabilities) ctx.f.renderIntegrationCapabilities(response.capabilities);
    return ctx.s.integrationCapabilities;
  } catch (_error) {
    return null;
  }
}

/**
 * Builds an `update_integration_settings` argument fragment that preserves the currently saved
 * HIBP breach-check settings unchanged while SimpleLogin fields auto-save on `blur` or `change`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Object} Preserved HIBP arguments for `update_integration_settings`.
 */
export function preservedHibpArgsForSimpleLoginAutoSave(ctx) {
  const preservedAccMode = ctx.s.integrationCapabilities?.account_breach_mode || "PublicDefault";
  const preservedRpm = Number(ctx.s.integrationCapabilities?.hibp_rpm_limit) || 10;
  const preservedRawDump = ctx.s.integrationCapabilities?.hibp_raw_dump_path || null;
  return {
    hibpAccountMode: preservedAccMode,
    hibpApiKey: null,
    clearHibpKey: false,
    hibpRpmLimit: preservedRpm,
    hibpRawDumpPath: preservedRawDump,
    clearHibpRawDumpPath: !preservedRawDump
  };
}

/**
 * Automatically persists and verifies SimpleLogin BYOK configuration changes on `blur`/`change`
 * (mode toggle, API key entry/removal, self-hosted base URL, default mailbox, or hostname sharing)
 * without requiring a separate manual form submit, deduplicating via `lastAutoSavedSimpleLoginSignature`.
 * @param {string} [trigger="blur"] - Event source identifier (`"blur"`, `"change"`, `"mode"`, `"base_url"`, `"mailbox"`, `"share"`, `"clear"`).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once SimpleLogin settings are saved and mailboxes verified if needed.
 */
export async function autoSaveSimpleLoginSettings(ctx, trigger = "blur") {
  if (ctx.s.sessionState !== "unlocked") return;
  const typedSlKey = ctx.byId("pref-sl-api-key").value.trim();
  if (typedSlKey && ctx.byId("pref-sl-mode").value === "Disabled") {
    ctx.byId("pref-sl-mode").value = "Byok";
    ctx.f.syncIntegrationsFormVisibility();
  }
  const slMode = ctx.byId("pref-sl-mode").value || "Disabled";
  const baseHostRaw = ctx.byId("pref-sl-base-url").value.trim();
  const shareHostname = ctx.byId("pref-sl-share-hostname").checked;
  const selectedMb = Number(ctx.byId("pref-sl-default-mailbox").value);
  const currentMailboxIds = Number.isInteger(selectedMb) && selectedMb > 0
    ? [selectedMb]
    : (Array.isArray(ctx.s.integrationCapabilities?.simplelogin_default_mailbox_ids)
        ? ctx.s.integrationCapabilities.simplelogin_default_mailbox_ids
        : []);

  const savedSlMode = ctx.s.integrationCapabilities?.email_alias_mode || "Disabled";
  const savedBaseHost = ctx.f.stripUrlSchemeForDisplay(ctx.s.integrationCapabilities?.simplelogin_base_url || "");
  const savedShareHost = Boolean(ctx.s.integrationCapabilities?.simplelogin_share_hostname);
  const savedMailboxIds = Array.isArray(ctx.s.integrationCapabilities?.simplelogin_default_mailbox_ids)
    ? ctx.s.integrationCapabilities.simplelogin_default_mailbox_ids
    : [];
  const hasSavedKey = Boolean(ctx.s.integrationCapabilities?.has_simplelogin_key) && !ctx.s.pendingClearSimpleLoginKey;

  if (slMode === "Byok" && !typedSlKey && !hasSavedKey) {
    return;
  }

  const mailboxChanged = JSON.stringify(currentMailboxIds) !== JSON.stringify(savedMailboxIds);
  const configChanged = Boolean(
    typedSlKey ||
    ctx.s.pendingClearSimpleLoginKey ||
    slMode !== savedSlMode ||
    baseHostRaw !== savedBaseHost ||
    shareHostname !== savedShareHost ||
    mailboxChanged
  );
  if (!configChanged) return;

  const signature = JSON.stringify({
    slMode,
    typedSlKey,
    clear: ctx.s.pendingClearSimpleLoginKey,
    baseHostRaw,
    shareHostname,
    currentMailboxIds
  });
  if (signature === ctx.s.lastAutoSavedSimpleLoginSignature && !typedSlKey) return;
  ctx.s.lastAutoSavedSimpleLoginSignature = signature;

  if (slMode === "Disabled" || (ctx.s.pendingClearSimpleLoginKey && !typedSlKey)) {
    const epoch = ctx.s.workspaceEpoch;
    try {
      const resp = await ctx.invoke("update_integration_settings", {
        simpleloginMode: slMode,
        simpleloginApiKey: null,
        clearSimpleloginKey: ctx.s.pendingClearSimpleLoginKey,
        simpleloginBaseUrl: baseHostRaw || null,
        simpleloginDefaultMailboxIds: currentMailboxIds,
        simpleloginShareHostname: shareHostname,
        ...ctx.f.preservedHibpArgsForSimpleLoginAutoSave()
      });
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      ctx.s.verifiedSimpleLoginMailboxes = [];
      if (resp?.capabilities) ctx.f.renderIntegrationCapabilities(resp.capabilities);
      ctx.f.notify(ctx.s.pendingClearSimpleLoginKey ? "SimpleLogin API key removed." : "SimpleLogin alias integration turned off.");
    } catch (error) {
      ctx.s.lastAutoSavedSimpleLoginSignature = "";
      ctx.f.notify(ctx.f.friendlyError(error), true);
    }
    return;
  }

  if (typedSlKey || baseHostRaw !== savedBaseHost || slMode !== savedSlMode || ctx.s.verifiedSimpleLoginMailboxes.length === 0) {
    await ctx.f.loadSimpleLoginMailboxes(false);
    return;
  }

  const epoch = ctx.s.workspaceEpoch;
  try {
    const resp = await ctx.invoke("update_integration_settings", {
      simpleloginMode: slMode,
      simpleloginApiKey: null,
      clearSimpleloginKey: false,
      simpleloginBaseUrl: baseHostRaw || null,
      simpleloginDefaultMailboxIds: currentMailboxIds,
      simpleloginShareHostname: shareHostname,
      ...ctx.f.preservedHibpArgsForSimpleLoginAutoSave()
    });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    if (resp?.capabilities) {
      ctx.s.integrationCapabilities = resp.capabilities;
      ctx.f.syncSimpleLoginMailboxControls();
    }
    if (trigger === "mailbox" || trigger === "share") {
      ctx.f.notify("SimpleLogin settings saved.");
    }
  } catch (error) {
    ctx.s.lastAutoSavedSimpleLoginSignature = "";
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Saves any pending SimpleLogin BYOK key/URL edits (when non-silent), verifies SimpleLogin API
 * connectivity via `fetch_alias_options`, populates `verifiedSimpleLoginMailboxes` and the default
 * mailbox selector, and persists an initial default mailbox ID when none was stored yet.
 * @param {boolean} [silent=false] - Whether to suppress spinner toasts and validation errors during background hydration.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once mailbox verification finishes and UI badges are updated.
 */
export async function loadSimpleLoginMailboxes(ctx, silent = false) {
  if (ctx.s.sessionState !== "unlocked") return;
  const verifySeq = ++ctx.s.simpleLoginVerifySeq;
  const epoch = ctx.s.workspaceEpoch;
  const loadBtn = ctx.byId("refresh-sl-mailboxes");
  if (loadBtn) {
    loadBtn.disabled = true;
    loadBtn.classList.add("is-spinning");
  }
  try {
    const typedSlKey = ctx.byId("pref-sl-api-key").value.trim();
    if (typedSlKey && ctx.byId("pref-sl-mode").value === "Disabled") {
      ctx.byId("pref-sl-mode").value = "Byok";
      ctx.f.syncIntegrationsFormVisibility();
    }
    const slMode = ctx.byId("pref-sl-mode").value || "Disabled";
    const baseHostRaw = ctx.byId("pref-sl-base-url").value.trim();
    const savedBaseHost = ctx.f.stripUrlSchemeForDisplay(ctx.s.integrationCapabilities?.simplelogin_base_url || "");
    const savedSlMode = ctx.s.integrationCapabilities?.email_alias_mode || "Disabled";
    const savedShareHost = Boolean(ctx.s.integrationCapabilities?.simplelogin_share_hostname);
    const shareHostname = ctx.byId("pref-sl-share-hostname").checked;

    if (slMode === "Disabled") {
      if (!silent) {
        throw new Error("Select SimpleLogin API Key (BYOK) and enter your API key first.");
      }
      return;
    }
    if (slMode === "Byok" && !typedSlKey && (!ctx.s.integrationCapabilities?.has_simplelogin_key || ctx.s.pendingClearSimpleLoginKey)) {
      if (!silent) {
        throw new Error("Enter your SimpleLogin API key before verifying mailboxes.");
      }
      return;
    }

    if (!silent) {
      ctx.byId("pref-sl-status-badge").textContent = "Verifying…";
    }

    const needsAutoSave = !silent && Boolean(
      typedSlKey ||
      ctx.s.pendingClearSimpleLoginKey ||
      slMode !== savedSlMode ||
      baseHostRaw !== savedBaseHost ||
      shareHostname !== savedShareHost
    );
    if (needsAutoSave) {
      const defaultMbVal = Number(ctx.byId("pref-sl-default-mailbox").value);
      const mailboxIds = Number.isInteger(defaultMbVal) && defaultMbVal > 0
        ? [defaultMbVal]
        : (Array.isArray(ctx.s.integrationCapabilities?.simplelogin_default_mailbox_ids)
            ? ctx.s.integrationCapabilities.simplelogin_default_mailbox_ids
            : []);
      const saveResp = await ctx.invoke("update_integration_settings", {
        simpleloginMode: slMode,
        simpleloginApiKey: typedSlKey || null,
        clearSimpleloginKey: ctx.s.pendingClearSimpleLoginKey && !typedSlKey,
        simpleloginBaseUrl: baseHostRaw || null,
        simpleloginDefaultMailboxIds: mailboxIds,
        simpleloginShareHostname: shareHostname,
        ...ctx.f.preservedHibpArgsForSimpleLoginAutoSave()
      });
      if (epoch !== ctx.s.workspaceEpoch || verifySeq !== ctx.s.simpleLoginVerifySeq || ctx.s.sessionState !== "unlocked") return;
      if (saveResp?.capabilities) {
        ctx.s.integrationCapabilities = saveResp.capabilities;
        ctx.s.pendingClearSimpleLoginKey = false;
        ctx.f.resetAllPasswordVisibility();
        ctx.byId("pref-sl-api-key").value = "";
        ctx.byId("pref-sl-api-key").placeholder = saveResp.capabilities.has_simplelogin_key
          ? "API key saved in encrypted vault (enter to replace)"
          : "Enter SimpleLogin API key";
        ctx.byId("clear-sl-api-key").hidden = !saveResp.capabilities.has_simplelogin_key;
      }
    }

    const response = await ctx.invoke("fetch_alias_options", { urlOrHost: null, title: null });
    if (epoch !== ctx.s.workspaceEpoch || verifySeq !== ctx.s.simpleLoginVerifySeq || ctx.s.sessionState !== "unlocked") return;
    const mailboxes = Array.isArray(response?.options?.mailboxes) ? response.options.mailboxes : [];
    ctx.s.verifiedSimpleLoginMailboxes = mailboxes;
    ctx.f.syncSimpleLoginMailboxControls();

    const savedDefaultIds = Array.isArray(ctx.s.integrationCapabilities?.simplelogin_default_mailbox_ids)
      ? ctx.s.integrationCapabilities.simplelogin_default_mailbox_ids
      : [];
    const chosenDefaultMb = Number(ctx.byId("pref-sl-default-mailbox")?.value);
    if (mailboxes.length > 0 && savedDefaultIds.length === 0 && Number.isInteger(chosenDefaultMb) && chosenDefaultMb > 0) {
      const persistMbResp = await ctx.invoke("update_integration_settings", {
        simpleloginMode: slMode,
        simpleloginApiKey: null,
        clearSimpleloginKey: false,
        simpleloginBaseUrl: baseHostRaw || null,
        simpleloginDefaultMailboxIds: [chosenDefaultMb],
        simpleloginShareHostname: shareHostname,
        ...ctx.f.preservedHibpArgsForSimpleLoginAutoSave()
      });
      if (epoch !== ctx.s.workspaceEpoch || verifySeq !== ctx.s.simpleLoginVerifySeq || ctx.s.sessionState !== "unlocked") return;
      if (persistMbResp?.capabilities) {
        ctx.s.integrationCapabilities = persistMbResp.capabilities;
      }
    }

    if (mailboxes.length > 0) {
      ctx.byId("pref-sl-status-badge").textContent = "SimpleLogin Verified";
    } else if (ctx.s.integrationCapabilities?.can_generate_aliases) {
      ctx.byId("pref-sl-status-badge").textContent = "SimpleLogin Active";
    }
    if (!silent) {
      ctx.f.notify(mailboxes.length > 0
        ? `SimpleLogin API key saved & verified (${mailboxes.length} mailbox${mailboxes.length === 1 ? "" : "es"} ready).`
        : "SimpleLogin API key saved & verified.");
    }
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || verifySeq !== ctx.s.simpleLoginVerifySeq) return;
    ctx.s.lastAutoSavedSimpleLoginSignature = "";
    ctx.s.verifiedSimpleLoginMailboxes = [];
    ctx.f.syncSimpleLoginMailboxControls();
    if (!silent) {
      ctx.byId("pref-sl-status-badge").textContent = "Verification failed";
      ctx.f.notify(ctx.f.friendlyError(error), true);
    }
  } finally {
    if (loadBtn) {
      loadBtn.classList.remove("is-spinning");
      ctx.f.syncSimpleLoginMailboxControls();
    }
  }
}

/**
 * Validates and submits the full `#integrations-settings-form` (SimpleLogin alias mode/key/URL/mailbox
 * and HIBP password source/raw-dump path/account mode/BYOK key/RPM limit) via
 * `update_integration_settings`, returning to any preserved login draft afterward.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once encrypted integration settings are saved in the vault.
 */
export async function saveIntegrationSettingsForm(ctx) {
  const slMode = ctx.byId("pref-sl-mode").value || "Disabled";
  const slKeyRaw = ctx.byId("pref-sl-api-key").value.trim();
  const baseHostRaw = ctx.byId("pref-sl-base-url").value.trim();
  const defaultMbVal = Number(ctx.byId("pref-sl-default-mailbox").value);
  const mailboxIds = Number.isInteger(defaultMbVal) && defaultMbVal > 0 ? [defaultMbVal] : [];
  const shareHostname = ctx.byId("pref-sl-share-hostname").checked;

  const pwdSource = ctx.byId("pref-hibp-password-source").value;
  const rawDumpPath = pwdSource === "raw_dump" ? (ctx.byId("pref-hibp-raw-dump-display").dataset.rawPath || "") : "";
  const clearRawDump = pwdSource !== "raw_dump" || ctx.s.pendingClearRawDumpPath || !rawDumpPath;
  if (pwdSource === "raw_dump" && !rawDumpPath) {
    throw new Error("Choose a local HIBP raw dump file or split range folder, or switch to Online k-Anonymity.");
  }

  const hibpMode = ctx.byId("pref-hibp-account-mode").value || "PublicDefault";
  const hibpKeyRaw = ctx.byId("pref-hibp-api-key").value.trim();
  const rpmParsed = Number(ctx.byId("pref-hibp-rpm").value);
  const hibpRpm = Number.isFinite(rpmParsed) ? Math.min(6000, Math.max(1, Math.round(rpmParsed))) : 10;

  if (slMode === "Byok" && !slKeyRaw && (!ctx.s.integrationCapabilities?.has_simplelogin_key || ctx.s.pendingClearSimpleLoginKey)) {
    throw new Error("Enter your SimpleLogin API key, or set Alias provider mode to Off.");
  }
  if (hibpMode === "Byok" && !hibpKeyRaw && (!ctx.s.integrationCapabilities?.has_hibp_key || ctx.s.pendingClearHibpKey)) {
    throw new Error("Enter your HIBP API key, or switch to Public Site Breach Catalog.");
  }

  const response = await ctx.invoke("update_integration_settings", {
    simpleloginMode: slMode,
    simpleloginApiKey: slKeyRaw || null,
    clearSimpleloginKey: ctx.s.pendingClearSimpleLoginKey && !slKeyRaw,
    simpleloginBaseUrl: baseHostRaw || null,
    simpleloginDefaultMailboxIds: mailboxIds,
    simpleloginShareHostname: shareHostname,
    hibpAccountMode: hibpMode,
    hibpApiKey: hibpKeyRaw || null,
    clearHibpKey: ctx.s.pendingClearHibpKey && !hibpKeyRaw,
    hibpRpmLimit: hibpRpm,
    hibpRawDumpPath: rawDumpPath || null,
    clearHibpRawDumpPath: clearRawDump
  });
  ctx.f.resetAllPasswordVisibility();
  if (slKeyRaw || ctx.s.pendingClearSimpleLoginKey || slMode === "Disabled") {
    ctx.s.verifiedSimpleLoginMailboxes = [];
  }
  if (response?.capabilities) ctx.f.renderIntegrationCapabilities(response.capabilities);
  if (ctx.s.pendingDraftReturnToVault) {
    ctx.f.returnToPreservedDraft();
    ctx.f.notify("Integration settings saved. Returned to your unsaved login draft.");
  } else {
    ctx.f.notify("Integration settings encrypted and saved.");
  }
}

/**
 * Cancels any pending 400 ms `breachPollTimer` timeout polling background data-breach audit progress.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Clears `breachPollTimer`.
 */
export function stopBreachAuditPolling(ctx) {
  if (ctx.s.breachPollTimer) {
    clearTimeout(ctx.s.breachPollTimer);
    ctx.s.breachPollTimer = null;
  }
}

/**
 * Polls `get_breach_audit_status` guarded by `workspaceEpoch`, updates `breachAuditStatus`,
 * re-renders `#lookout-view` when active, and either schedules the next 400 ms poll while running
 * or announces completion once finished.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<Object|null>} Resolves to the latest `breachAuditStatus`, or `null` when locked/stale.
 */
export async function pollBreachAuditOnce(ctx) {
  if (ctx.s.sessionState !== "unlocked") {
    ctx.f.stopBreachAuditPolling();
    return null;
  }
  const epoch = ctx.s.workspaceEpoch;
  try {
    const response = await ctx.invoke("get_breach_audit_status");
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return null;
    if (response?.status) {
      const prev = ctx.s.breachAuditStatus;
      const wasRunning = Boolean(prev?.running);
      const next = response.status;
      const findingsChanged =
        !prev ||
        Boolean(prev.running) !== Boolean(next.running) ||
        prev.checked_at_unix !== next.checked_at_unix ||
        prev.compromised_passwords !== next.compromised_passwords ||
        prev.breached_sites !== next.breached_sites ||
        prev.breached_accounts !== next.breached_accounts ||
        (Array.isArray(prev.findings) ? prev.findings.length : 0) !==
          (Array.isArray(next.findings) ? next.findings.length : 0);
      ctx.s.breachAuditStatus = next;
      if (ctx.s.currentView === "lookout") {
        if (findingsChanged) {
          ctx.f.renderLookout();
        } else {
          ctx.f.renderBreachProgressPill();
          if (ctx.byId("check-data-breaches")) {
            ctx.byId("check-data-breaches").disabled = Boolean(ctx.s.breachAuditStatus?.running);
            ctx.byId("check-data-breaches").textContent = ctx.s.breachAuditStatus?.running ? "Checking Breaches…" : "Check Data Breaches";
          }
        }
      }
      if (ctx.s.breachAuditStatus.running) {
        ctx.f.startBreachAuditPolling();
      } else {
        ctx.f.stopBreachAuditPolling();
        if (wasRunning && ctx.s.breachAuditStatus.phase === "completed") {
          ctx.f.notify(`Data breach check complete (${ctx.s.breachAuditStatus.compromised_passwords} breached password(s), ${ctx.s.breachAuditStatus.breached_sites} site breach(es)).`);
        }
      }
    }
    return ctx.s.breachAuditStatus;
  } catch (_error) {
    ctx.f.stopBreachAuditPolling();
    return null;
  }
}

/**
 * Schedules a 400 ms timer tick to invoke `pollBreachAuditOnce()` while a background data-breach
 * check is running in `coyoted`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Arms `breachPollTimer`.
 */
export function startBreachAuditPolling(ctx) {
  ctx.f.stopBreachAuditPolling();
  ctx.s.breachPollTimer = setTimeout(() => {
    ctx.f.pollBreachAuditOnce();
  }, 400);
}

/**
 * Starts an on-demand data-breach check (`start_breach_audit` with `forceRefresh: true`),
 * automatically chaining through `#step-up-lookout-modal` (`pendingBreachCheckAfterLookout = true`)
 * if `coyoted` requires fresh Step-Up authentication first.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once breach auditing starts (and begins polling) or opens Step-Up.
 */
export async function triggerLookoutBreachCheck(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  try {
    const response = await ctx.invoke("start_breach_audit", {
      requireStepUp: false,
      useBiometric: false,
      currentPassword: null,
      keyfilePaths: [],
      useYubikey: false,
      yubikeySerial: null,
      fido2Pin: null,
      forceRefresh: true
    });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    if (response?.status) {
      ctx.s.breachAuditStatus = response.status;
      ctx.f.renderLookout();
      if (ctx.s.breachAuditStatus.running) {
        ctx.f.startBreachAuditPolling();
      } else if (ctx.s.breachAuditStatus.phase === "completed") {
        ctx.f.notify(`Data breach check complete (${ctx.s.breachAuditStatus.compromised_passwords} breached password(s), ${ctx.s.breachAuditStatus.breached_sites} site breach(es)).`);
      }
    }
  } catch (error) {
    const text = String(error);
    if (text.includes("Step-Up authentication is required")) {
      ctx.s.pendingBreachCheckAfterLookout = true;
      ctx.f.openLookoutStepUpModal();
      return;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Stops local breach-audit polling and requests cancellation of an in-flight background breach
 * audit in `coyoted` via `cancel_breach_audit`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once cancellation status is reflected in `#lookout-view`.
 */
export async function cancelLookoutBreachCheck(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.f.stopBreachAuditPolling();
  try {
    const response = await ctx.invoke("cancel_breach_audit");
    if (response?.status) {
      ctx.s.breachAuditStatus = response.status;
      ctx.f.renderLookout();
    }
    ctx.f.notify("Data breach check cancelled.");
  } catch (error) {
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Handles `Escape` in strict layered priority: closes open dropdowns/context menus/Alias Studio
 * first, backs out of Quick Access detail or dismisses modals/auxiliary windows, closes onboarding
 * emergency dialogs, returns from draft-preserved or locked Preferences, guards closing `#item-form`,
 * and finally resets active vault search/filters.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Dismisses the topmost transient UI layer.
 */
export function handleEscape(ctx) {
  if (!ctx.byId("vault-switcher-menu").hidden) { ctx.f.closeVaultSwitcherMenu(); return; }
  if (ctx.byId("folder-context-menu") && !ctx.byId("folder-context-menu").hidden) {
    const trigger = ctx.s.activeFolderMenuTrigger;
    ctx.f.closeFolderContextMenu();
    trigger?.focus();
    return;
  }
  if (ctx.byId("new-item-menu") && !ctx.byId("new-item-menu").hidden) { ctx.f.closeNewItemMenu(); ctx.byId("new-item-menu-toggle")?.focus(); return; }
  if (!ctx.byId("inspector-more-menu").hidden) { ctx.f.closeInspectorMenu(); return; }
  if (ctx.byId("alias-popover") && !ctx.byId("alias-popover").hidden) { ctx.f.closeAliasPopover(true); return; }
  if (ctx.s.activeModal === "quick-access-modal") {
    if (!ctx.byId("quick-access-detail").hidden && ctx.c.windowRole !== "mini-item") {
      ctx.f.returnToQuickAccessSearch();
      return;
    }
    ctx.f.dismissQuickAccessSurface();
    return;
  }
  if (ctx.s.activeModal) { ctx.f.closeModal(); return; }
  if (ctx.c.windowRole !== "main") { ctx.f.dismissQuickAccessSurface(); return; }
  if (!ctx.byId("emergency-keyfile-modal").hidden) { ctx.f.closeEmergency(); return; }
  if (ctx.s.currentView === "security" && ctx.s.pendingDraftReturnToVault && ctx.s.sessionState === "unlocked") { ctx.f.returnToPreservedDraft(); return; }
  if (ctx.s.currentView === "security" && ctx.s.sessionState !== "unlocked") { ctx.f.showView("auth"); return; }
  if (!ctx.byId("item-form").hidden) {
    ctx.f.guardUnsavedItemDraft(() => {
      ctx.f.scrubDetail();
      ctx.f.renderItems();
    });
    return;
  }
  if (ctx.s.currentView === "vault" && (ctx.byId("item-search").value || ctx.c.quickFilters.size || ctx.s.activeScope.kind !== "all")) ctx.f.resetSearchAndFilters();
}

/**
 * Resets and opens `#connect-vault-modal` for connecting an existing Vault Data Folder on a new or
 * recovered device using an immutable 37-byte `CYQ1` Recovery Kit + current Master Password,
 * configuring OS credential store sealing vs manual `.key` file output and optional biometrics.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Initializes `#connect-vault-modal` controls and opens the dialog.
 */
export function openConnectVault(ctx) {
  ctx.f.clearNotices();
  ctx.f.stopRecoveryCamera();
  const profile = ctx.f.findProfile(ctx.f.selectedProfileId());
  ctx.f.setPathInput("connect-data-dir", profile?.data_dir || ctx.s.inspection?.data_dir || "");
  ctx.byId("connect-display-name").value = profile?.display_name || "";
  ctx.byId("connect-recovery-key").value = "";
  ctx.byId("connect-master-password").value = "";
  ctx.byId("connect-key-validity").textContent = "Enter, load, or scan your 12-group CYQ1 Recovery Kit.";
  delete ctx.byId("connect-key-validity").dataset.valid;
  const useKeychain = ctx.s.bootstrap.keychain_available !== false;
  ctx.byId("connect-use-keychain").checked = useKeychain;
  ctx.byId("connect-use-keychain").disabled = ctx.s.bootstrap.keychain_available === false;
  ctx.byId("connect-use-keychain-label").textContent = `Seal new 512-bit Device Key in ${ctx.f.keychainName()}`;
  ctx.byId("connect-keyfile-row").hidden = useKeychain;
  ctx.f.setPathInput("connect-keyfile", "");
  ctx.byId("connect-biometric-row").hidden = !ctx.s.inspection?.biometric_available;
  ctx.byId("connect-biometric-label").textContent = `Enable ${ctx.f.biometricName()} on this device`;
  ctx.byId("connect-enable-biometric").checked = false;
  ctx.byId("connect-error").hidden = true;
  ctx.f.openModal("connect-vault-modal");
}

/**
 * Normalizes `#connect-recovery-key` input to uppercase, verifies 60-character compact CYQ1 length,
 * validates the embedded CRC-32 checksum via `inspect_recovery_qr` guarded by
 * `recoveryValidationGeneration`, and formats valid codes into `CYQ1-XXXXX-...` groups.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<boolean>} Resolves to `true` when the CYQ1 code passes format and CRC-32 verification; otherwise `false`.
 */
export async function validateConnectRecoveryKey(ctx) {
  const input = ctx.byId("connect-recovery-key");
  const cleaned = input.value.toUpperCase().replace(/[\t\r\n ]/g, "");
  if (cleaned !== input.value) input.value = cleaned;
  const generation = ++ctx.s.recoveryValidationGeneration;
  const compact = ctx.f.normalizedRecoveryCode(cleaned);
  const badge = ctx.byId("connect-key-validity");
  if (compact.length !== 60) {
    badge.textContent = compact.length ? "CYQ1 Recovery Kit code is incomplete." : "Enter, load, or scan your 12-group CYQ1 Recovery Kit.";
    badge.dataset.valid = "false";
    return false;
  }
  badge.textContent = "Checking CYQ1 CRC-32 checksum…";
  badge.dataset.valid = "false";
  try {
    const response = await ctx.invoke("inspect_recovery_qr", { qrCode: cleaned });
    const valid = Boolean(response?.inspection?.version === 1 || response === true);
    if (generation !== ctx.s.recoveryValidationGeneration || input.value !== cleaned) return false;
    if (valid) {
      const grouped = `CYQ1-${compact.match(/.{1,5}/g).join("-")}`;
      input.value = grouped;
    }
    badge.textContent = valid ? "CYQ1 Recovery Kit checksum verified." : "CYQ1 Recovery Kit checksum does not match.";
    badge.dataset.valid = String(valid);
    return valid;
  } catch (error) {
    if (generation === ctx.s.recoveryValidationGeneration) {
      badge.textContent = ctx.f.friendlyError(error);
      badge.dataset.valid = "false";
    }
    return false;
  }
}

/**
 * Draws `qr` onto `#recovery-qr-canvas` via `renderRecoveryQr` and opens `#recovery-qr-preview-modal`
 * for printing, PNG export, or concealed recovery-code copy.
 * @param {Object} qr - CYQ1 QR payload (`grouped_code`, `qr_size`, `qr_modules`).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Renders `qr` and opens `#recovery-qr-preview-modal`.
 */
export function showRecoveryKit(ctx, qr) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.f.renderRecoveryQr(qr);
  ctx.f.openModal("recovery-qr-preview-modal");
}

/**
 * Triggers an immediate bidirectional blind-pool sync of the active Vault Data Folder via
 * `sync_data_directory`, refreshes all workspace views and daemon status, and reports inserted and
 * merged item counts.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once Vault Data Folder sync and UI refresh complete.
 */
export async function syncNowDataFolder(ctx) {
  const epoch = ctx.s.workspaceEpoch;
  try {
    const response = await ctx.invoke("sync_data_directory", { folderId: null, sharedDir: null });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    await ctx.f.syncGenerationAfterLocalMutation();
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    await ctx.f.refreshAll();
    ctx.f.notify(`Vault Data Folder synced: ${response.report.inserted} new, ${response.report.merged} updated item(s).`);
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
}

/**
 * Invokes `compact_data_directory` to merge delta shards and reclaim unreferenced CAS blobs in the
 * Vault Data Folder blind pool while maintaining the uniform 512 KiB quantum-of-8 invariant.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after compaction finishes and `refreshStatus()` updates sync metrics.
 */
export async function compactNowDataFolder(ctx) {
  const button = ctx.byId("compact-data-folder");
  button.disabled = true;
  try {
    const response = await ctx.invoke("compact_data_directory");
    await ctx.f.refreshStatus();
    ctx.f.notify(`Compacted ${response.compacted_groups} delta group(s); reclaimed ${response.reclaimed_blobs} unreferenced CAS blob(s).`);
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
  finally { button.disabled = false; }
}

/**
 * Renders the paired Chrome and Firefox extensions roster inside Preferences (`#browser-extensions-card`).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates badge count, ticket display, and per-browser revoke buttons.
 */
export function renderBrowserPairingsCard(ctx) {
  const badge = ctx.byId("browser-pairings-badge");
  const list = ctx.byId("browser-pairings-list");
  if (!badge || !list) return;
  ctx.f.clearChildren(list);
  const count = ctx.s.browserPairingsState.length;
  badge.textContent = `${count} paired`;
  badge.classList.toggle("ready-badge", count > 0);
  if (count === 0) {
    list.hidden = true;
    return;
  }
  for (const item of ctx.s.browserPairingsState) {
    const row = ctx.doc.createElement("div");
    row.className = "card slot-card";
    const info = ctx.doc.createElement("div");
    const title = ctx.doc.createElement("strong");
    const familyLabel = item.browser_family === "firefox" ? "Firefox" : "Chromium";
    title.textContent = `${item.label} · ${familyLabel}`;
    const originText = ctx.doc.createElement("p");
    originText.className = "fingerprint";
    originText.textContent = item.extension_origin;
    info.append(title, originText);
    const revokeBtn = ctx.doc.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = "danger-subtle";
    revokeBtn.textContent = "Revoke";
    revokeBtn.addEventListener("click", () => {
      ctx.f.revokeBrowserPairingById(item.pairing_id);
    });
    row.append(info, revokeBtn);
    list.append(row);
  }
  list.hidden = false;
}

/**
 * Refreshes the paired browser extensions list from `coyoted` while unlocked.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `browserPairingsState` and `#browser-pairings-list` update.
 */
export async function refreshBrowserPairings(ctx) {
  void ctx.f.refreshSshAgentStatus();
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.browserPairingsRefreshSeq;
  try {
    const resp = await ctx.invoke("list_browser_pairings");
    if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.browserPairingsRefreshSeq || ctx.s.sessionState !== "unlocked") return;
    ctx.s.browserPairingsState = Array.isArray(resp?.pairings) ? resp.pairings : [];
    ctx.f.renderBrowserPairingsCard();
  } catch (_error) {
    // Non-blocking background refresh.
  }
}

/**
 * Requests a 120-second 4-word EFF browser extension pairing code from `coyoted`.
 * @param {SubmitEvent} event - Submit event from `#browser-pairing-form`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Displays the issued pairing code inside `#browser-pairing-ticket-box`.
 */
export async function handleBeginBrowserPairingSubmit(ctx, event) {
  event.preventDefault();
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const label = (ctx.byId("browser-pairing-label")?.value || "").trim() || "Browser Extension";
  try {
    const resp = await ctx.invoke("begin_browser_pairing", { label });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.s.activeBrowserPairingTicket = resp?.pairing_code || "";
    ctx.byId("browser-pairing-code-value").textContent = ctx.s.activeBrowserPairingTicket;
    ctx.byId("browser-pairing-ticket-meta").textContent = `Active for "${resp?.label || label}" · expires in 2 minutes (5-attempt limit).`;
    ctx.byId("browser-pairing-ticket-box").hidden = false;
    ctx.f.notify("4-word browser pairing code generated. Enter it in the Coyote browser extension.");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Scrubs any active 4-word browser extension pairing ticket from JS memory and hides
 * `#browser-pairing-ticket-box`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Zeroes `activeBrowserPairingTicket` and clears `#browser-pairing-code-value` and `#browser-pairing-ticket-meta`.
 */
export function scrubBrowserPairingTicketDom(ctx) {
  ctx.s.activeBrowserPairingTicket = null;
  if (ctx.byId("browser-pairing-ticket-box")) ctx.byId("browser-pairing-ticket-box").hidden = true;
  if (ctx.byId("browser-pairing-code-value")) ctx.byId("browser-pairing-code-value").textContent = "";
  if (ctx.byId("browser-pairing-ticket-meta")) ctx.byId("browser-pairing-ticket-meta").textContent = "";
}

/**
 * Copies the active 4-word browser pairing code to the concealed OS clipboard via `copy_secret`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after copying the pairing ticket and starting the auto-clear countdown.
 */
export async function copyActiveBrowserPairingCode(ctx) {
  if (!ctx.s.activeBrowserPairingTicket || ctx.s.sessionState !== "unlocked") return;
  await ctx.f.copy_secret(
    ctx.s.activeBrowserPairingTicket,
    `Pairing code copied; clipboard clears in ${ctx.s.desktopPreferences.clipboard_clear_seconds} seconds.`
  );
}

/**
 * Revokes an enrolled browser extension pairing by UUID and refreshes the pairings card.
 * @param {string} pairingId - Paired browser UUID to revoke.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once revoked.
 */
export async function revokeBrowserPairingById(ctx, pairingId) {
  if (!pairingId || ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  try {
    await ctx.invoke("revoke_browser_pairing", { pairingId });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.scrubBrowserPairingTicketDom();
    await ctx.f.refreshBrowserPairings();
    ctx.f.notify("Browser extension pairing revoked.");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Registers Chrome/Chromium/Brave/Edge and Firefox Native Messaging host JSON manifests on this OS account.
 * @param {SubmitEvent} event - Submit event from `#browser-native-host-form`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after `install_browser_native_host` completes.
 */
export async function handleInstallBrowserNativeHostSubmit(ctx, event) {
  event.preventDefault();
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const chromeExtensionId = (ctx.byId("browser-chrome-ext-id")?.value || "").trim() || null;
  const firefoxExtensionId = (ctx.byId("browser-firefox-ext-id")?.value || "").trim() || null;
  try {
    const resp = await ctx.invoke("install_browser_native_host", {
      chromeExtensionId,
      firefoxExtensionId
    });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    const count = Array.isArray(resp?.written_manifests) ? resp.written_manifests.length : 0;
    if (chromeExtensionId) {
      ctx.f.notify(`Registered ${count} Chrome/Chromium and Firefox Native Messaging host manifest${count === 1 ? "" : "s"} for Coyote Browser Bridge.`);
    } else {
      ctx.f.notify(`Registered ${count} Firefox Native Messaging host manifest${count === 1 ? "" : "s"}. Paste your 32-character Chrome Extension ID above to also register Chrome, Brave, or Edge.`);
    }
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Loads the built-in zero-knowledge `ssh-agent` status into `#ssh-agent-card`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Updates `#ssh-agent-enabled-toggle`, `#ssh-agent-confirm-toggle`, `#ssh-agent-socket-path`, and `#ssh-agent-status-badge`.
 */
export async function refreshSshAgentStatus(ctx) {
  if (!ctx.byId("ssh-agent-card") || ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.sshAgentStatusReqSeq;
  try {
    const st = await ctx.invoke("get_ssh_agent_status");
    if (!st || epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.sshAgentStatusReqSeq || ctx.s.sessionState !== "unlocked") return;
    if (ctx.byId("ssh-agent-enabled-toggle")) ctx.byId("ssh-agent-enabled-toggle").checked = Boolean(st.enabled);
    if (ctx.byId("ssh-agent-confirm-toggle")) ctx.byId("ssh-agent-confirm-toggle").checked = Boolean(st.confirm_every_sign);
    if (ctx.byId("ssh-agent-socket-path")) ctx.byId("ssh-agent-socket-path").value = st.socket_path || "";
    if (ctx.byId("ssh-agent-status-badge")) ctx.byId("ssh-agent-status-badge").textContent = st.listening ? "Listening" : st.enabled ? "Enabled" : "Disabled";
  } catch {
    // Non-blocking background refresh.
  }
}

/**
 * Persists `ssh-agent` enable and per-sign confirmation settings via `set_ssh_agent_config`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Updates the Preferences card status badge and socket endpoint.
 */
export async function handleUpdateSshAgentConfig(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.sshAgentStatusReqSeq;
  const enabled = Boolean(ctx.byId("ssh-agent-enabled-toggle")?.checked);
  const confirmEverySign = Boolean(ctx.byId("ssh-agent-confirm-toggle")?.checked);
  try {
    const st = await ctx.invoke("set_ssh_agent_config", { enabled, confirmEverySign });
    if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.sshAgentStatusReqSeq || ctx.s.sessionState !== "unlocked") return;
    if (ctx.byId("ssh-agent-socket-path")) ctx.byId("ssh-agent-socket-path").value = st?.socket_path || "";
    if (ctx.byId("ssh-agent-status-badge")) ctx.byId("ssh-agent-status-badge").textContent = st?.listening ? "Listening" : st?.enabled ? "Enabled" : "Disabled";
    ctx.f.notify(enabled ? (confirmEverySign ? "Built-in ssh-agent enabled (confirm every sign)." : "Built-in ssh-agent enabled.") : "Built-in ssh-agent settings saved (disabled).");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.sshAgentStatusReqSeq || ctx.s.sessionState !== "unlocked") return;
    ctx.f.notify(ctx.f.friendlyError(error), true);
    await ctx.f.refreshSshAgentStatus();
  }
}

/**
 * Copies the daemon `SSH_AUTH_SOCK` endpoint path from `#ssh-agent-socket-path`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Copies the socket path to the clipboard via `copy_public_text`.
 */
export async function copySshAgentSocket(ctx) {
  const path = ctx.byId("ssh-agent-socket-path")?.value || "";
  if (!path) return;
  try {
    await ctx.invoke("copy_public_text", { text: path });
    ctx.f.notify("Copied SSH_AUTH_SOCK path.");
  } catch (error) {
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Opens the shared Step-Up confirmation modal to authorize the selected opted-in SSH key for
 * `60s` on the built-in zero-knowledge `ssh-agent` (`authorize_ssh_agent_key`).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void}
 */
export function openAuthorizeSshAgentPrompt(ctx) {
  if (!ctx.s.currentItem || ctx.s.currentItem.item_type !== "ssh_key" || !ctx.s.currentItem.details?.ssh_agent_enabled || ctx.s.sessionState !== "unlocked") return;
  const itemId = ctx.s.currentItem.id;
  const epoch = ctx.s.workspaceEpoch;
  ctx.f.openSharedStepUpModal(
    "Authorize SSH Agent (60s)",
    "Confirm your Master Password (and Device Key / YubiKey if enabled) to authorize this SSH key for signing requests over the built-in ssh-agent for 60 seconds.",
    "Authorize (60s)",
    "Authorizing…",
    async (authArgs) => {
      await ctx.invoke("authorize_ssh_agent_key", { itemId, useBiometric: false, ...authArgs });
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      ctx.f.closeModal();
      ctx.f.notify("SSH key authorized for ssh-agent signing for 60 seconds.");
    }
  );
}
