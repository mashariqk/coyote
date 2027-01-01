// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Stateless Trusted Contact Emergency Recovery owner setup, guardian pass management, guardian approval wizard, and locked recovery ceremony helpers for Coyote Desktop.
 *
 * Stateless ES module: never caches `window`, `document`, or DOM nodes at module
 * evaluation time so auxiliary-window boots (`?aux_mini_boot=1`) remain isolated.
 */

import {
  createBlankEmergencySlots,
  formatGroupedFingerprint,
  formatWaitingCountdown
} from "./emergency_ui.js";

/**
 * Stops any active 1-second guardian waiting-timer interval in `#guardian-approval-modal`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Clears `guardianCountdownTimer`.
 */
export function stopGuardianCountdownTimer(ctx) {
  if (ctx.s.guardianCountdownTimer) {
    clearInterval(ctx.s.guardianCountdownTimer);
    ctx.s.guardianCountdownTimer = null;
  }
}

/**
 * Resolves `(threshold, total)` for the active `#emergency-setup-modal` mode (`2of3`, `1of1`, `3of5`, or `custom`).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {{threshold: number, total: number}} Active quorum parameters (`1 <= threshold <= total <= 8`).
 */
export function resolveEmergencySetupQuorum(ctx) {
  if (ctx.s.emergencySetupMode === "1of1") return { threshold: 1, total: 1 };
  if (ctx.s.emergencySetupMode === "3of5") return { threshold: 3, total: 5 };
  if (ctx.s.emergencySetupMode === "custom") {
    const total = Math.max(1, Math.min(8, Number(ctx.s.emergencyCustomTotal) || 3));
    const threshold = Math.max(1, Math.min(total, Number(ctx.s.emergencyCustomThreshold) || 1));
    return { threshold, total };
  }
  return { threshold: 2, total: 3 };
}

/**
 * Rebuilds the `#emergency-custom-threshold` `<select>` options (`1..=emergencyCustomTotal`) while
 * clamping `emergencyCustomThreshold <= emergencyCustomTotal`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes `#emergency-custom-total` and `#emergency-custom-threshold`.
 */
export function syncEmergencyCustomQuorumControls(ctx) {
  const totalSel = ctx.byId("emergency-custom-total");
  const threshSel = ctx.byId("emergency-custom-threshold");
  if (!totalSel || !threshSel) return;
  ctx.s.emergencyCustomTotal = Math.max(1, Math.min(8, Number(ctx.s.emergencyCustomTotal) || 3));
  ctx.s.emergencyCustomThreshold = Math.max(1, Math.min(ctx.s.emergencyCustomTotal, Number(ctx.s.emergencyCustomThreshold) || 1));
  totalSel.value = String(ctx.s.emergencyCustomTotal);
  ctx.f.clearChildren(threshSel);
  for (let m = 1; m <= ctx.s.emergencyCustomTotal; m += 1) {
    const opt = ctx.doc.createElement("option");
    opt.value = String(m);
    opt.textContent = `${m} contact${m === 1 ? "" : "s"}`;
    threshSel.append(opt);
  }
  threshSel.value = String(ctx.s.emergencyCustomThreshold);
}

/**
 * Checks whether an unexpired `<state_dir>/emergency-recovery/active.bin` ceremony exists while
 * locked on the main window and toggles `#emergency-resume-banner` accordingly.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `#emergency-resume-banner` reflects saved ceremony status.
 */
export async function refreshLockedCeremonyResumeBanner(ctx) {
  const banner = ctx.byId("emergency-resume-banner");
  if (!banner || ctx.c.windowRole !== "main" || ctx.s.sessionState === "unlocked") {
    if (banner) banner.hidden = true;
    return;
  }
  const epoch = ctx.s.workspaceEpoch;
  try {
    const resumed = await ctx.invoke("resume_emergency_recovery_ceremony");
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState === "unlocked") return;
    const ceremony = resumed?.ceremony;
    if (!ceremony?.active) {
      banner.hidden = true;
      return;
    }
    const copy = ctx.byId("emergency-resume-copy");
    if (copy) {
      if (ceremony.ready_to_complete) {
        copy.textContent = "All required trusted contact recovery codes are verified! Resume now to set your new Master Password.";
      } else if (ceremony.locator_applied) {
        const have = (ceremony.collected_guardian_indices || []).length;
        const need = Number(ceremony.threshold || 1);
        copy.textContent = `Capsule located (${have} of ${need} contact recovery code(s) collected). Resume to copy contact tickets or enter CYRS1 codes.`;
      } else {
        copy.textContent = "Saved recovery ceremony active on this computer. Resume to view your 4-Word Safety Phrase or enter your contact's CYEL1 Locator Token.";
      }
    }
    banner.hidden = false;
  } catch (_error) {
    banner.hidden = true;
  }
}

/**
 * Scrubs transient controls inside a closing Trusted Contact Emergency Recovery modal without
 * wiping persistent unlocked Preferences cards.
 * @param {string} modalId - DOM ID of the closing emergency modal.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Clears token textareas, countdown intervals, and transient modal state.
 */
export function scrubEmergencyModalControls(ctx, modalId) {
  if (modalId === "emergency-setup-modal") {
    ctx.s.emergencySetupSlots = createBlankEmergencySlots();
    ctx.f.clearChildren(ctx.byId("emergency-contact-slots"));
    ctx.byId("emergency-owner-label").value = "";
    ctx.byId("emergency-verification-question").value = "";
    ctx.byId("emergency-setup-error").hidden = true;
    ctx.byId("emergency-setup-error").textContent = "";
  }
  if (modalId === "emergency-invites-modal") {
    for (const inv of ctx.s.issuedGuardianInvites) {
      if (inv && typeof inv === "object") inv.invite_token = "";
    }
    ctx.s.issuedGuardianInvites = [];
    ctx.f.clearChildren(ctx.byId("emergency-issued-invites-list"));
  }
  if (modalId === "accept-guardian-pass-modal") {
    ctx.byId("accept-guardian-token-input").value = "";
    ctx.byId("accept-guardian-error").hidden = true;
    ctx.byId("accept-guardian-error").textContent = "";
  }
  if (modalId === "guardian-approval-modal") {
    ctx.f.stopGuardianCountdownTimer();
    ctx.s.guardianInspectSeq += 1;
    ctx.s.guardianInspectedToken = "";
    ctx.s.activeGuardianPassId = null;
    ctx.s.guardianInspectionState = null;
    ctx.s.guardianReleaseStep = "locator";
    ctx.byId("guardian-approval-owner").textContent = "";
    ctx.byId("guardian-approval-threshold-badge").textContent = "";
    ctx.byId("guardian-timer-headline").textContent = "";
    ctx.byId("guardian-timer-detail").textContent = "";
    ctx.byId("guardian-requester-note").textContent = "";
    ctx.byId("guardian-requester-note").hidden = true;
    ctx.byId("guardian-verification-question-text").textContent = "";
    ctx.byId("guardian-verification-question-box").hidden = true;
    ctx.byId("guardian-request-token").value = "";
    ctx.byId("guardian-challenge-token").value = "";
    ctx.byId("guardian-issued-token").value = "";
    ctx.byId("guardian-issued-token-box").hidden = true;
    ctx.byId("guardian-sas-phrase").textContent = "";
    if (ctx.byId("guardian-sas-card")) ctx.byId("guardian-sas-card").hidden = false;
    ctx.byId("guardian-sas-confirmed").checked = false;
    ctx.byId("guardian-sas-confirmed").disabled = false;
    ctx.byId("guardian-inspection-panel").hidden = true;
    ctx.byId("guardian-approval-error").hidden = true;
    ctx.byId("guardian-approval-error").textContent = "";
  }
  if (modalId === "emergency-recover-modal") {
    ctx.s.emergencyCeremonyState = null;
    ctx.f.setPathInput("emergency-recover-data-dir", "");
    ctx.f.setPathInput("emergency-new-keyfile", "");
    ctx.byId("emergency-recover-note").value = "";
    ctx.byId("emergency-recover-display-name").value = "";
    ctx.byId("emergency-locator-input").value = "";
    ctx.byId("emergency-share-reply-input").value = "";
    ctx.byId("emergency-new-password").value = "";
    ctx.byId("emergency-confirm-password").value = "";
    ctx.byId("recover-sas-phrase").textContent = "";
    ctx.f.clearChildren(ctx.byId("emergency-challenge-cards"));
    ctx.byId("emergency-recover-error").hidden = true;
    ctx.byId("emergency-recover-error").textContent = "";
  }
}

/**
 * Scrubs all Trusted Contact Emergency Recovery tokens, timers, rosters, and wizard DOM nodes
 * during vault lock, profile switch, or background window concealment.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Resets all emergency recovery memory state and DOM elements.
 */
export function scrubEmergencyRecoveryDomAndState(ctx) {
  ctx.s.emergencyRefreshSeq += 1;
  ctx.s.guardianInspectSeq += 1;
  ctx.s.guardianInspectedToken = "";
  ctx.f.stopGuardianCountdownTimer();
  ctx.s.emergencyStatusState = null;
  ctx.s.guardianPassesState = [];
  ctx.s.emergencySetupMode = "2of3";
  ctx.s.emergencyCustomTotal = 3;
  ctx.s.emergencyCustomThreshold = 2;
  ctx.s.emergencySetupSlots = createBlankEmergencySlots();
  for (const inv of ctx.s.issuedGuardianInvites) {
    if (inv && typeof inv === "object") inv.invite_token = "";
  }
  ctx.s.issuedGuardianInvites = [];
  ctx.s.activeGuardianPassId = null;
  ctx.s.guardianInspectionState = null;
  ctx.s.guardianReleaseStep = "locator";
  ctx.s.emergencyCeremonyState = null;
  ctx.f.setPathInput("emergency-recover-data-dir", "");
  ctx.f.setPathInput("emergency-new-keyfile", "");
  if (ctx.byId("emergency-cooldown-hours")) ctx.byId("emergency-cooldown-hours").value = "48";
  if (ctx.byId("emergency-custom-quorum-row")) ctx.byId("emergency-custom-quorum-row").hidden = true;
  for (const id of [
    "emergency-owner-label",
    "emergency-verification-question",
    "accept-guardian-token-input",
    "guardian-request-token",
    "guardian-challenge-token",
    "guardian-issued-token",
    "emergency-recover-note",
    "emergency-recover-display-name",
    "emergency-locator-input",
    "emergency-share-reply-input",
    "emergency-new-password",
    "emergency-confirm-password"
  ]) {
    if (ctx.byId(id)) ctx.byId(id).value = "";
  }
  for (const id of [
    "guardian-approval-owner",
    "guardian-approval-threshold-badge",
    "guardian-timer-headline",
    "guardian-timer-detail",
    "guardian-requester-note",
    "guardian-verification-question-text",
    "guardian-sas-phrase",
    "recover-sas-phrase",
    "emergency-setup-error",
    "accept-guardian-error",
    "guardian-approval-error",
    "emergency-recover-error"
  ]) {
    if (ctx.byId(id)) ctx.byId(id).textContent = "";
  }
  for (const errId of [
    "emergency-setup-error",
    "accept-guardian-error",
    "guardian-approval-error",
    "emergency-recover-error"
  ]) {
    if (ctx.byId(errId)) ctx.byId(errId).hidden = true;
  }
  for (const id of [
    "emergency-guardian-roster",
    "emergency-contact-slots",
    "emergency-issued-invites-list",
    "guardian-pass-list",
    "emergency-challenge-cards"
  ]) {
    if (ctx.byId(id)) ctx.f.clearChildren(ctx.byId(id));
  }
  if (ctx.byId("emergency-resume-banner")) ctx.byId("emergency-resume-banner").hidden = true;
  ctx.f.renderEmergencyOwnerCard();
  ctx.f.renderGuardianPassesCard();
  if (ctx.byId("guardian-requester-note")) ctx.byId("guardian-requester-note").hidden = true;
  if (ctx.byId("guardian-verification-question-box")) ctx.byId("guardian-verification-question-box").hidden = true;
  if (ctx.byId("guardian-sas-card")) ctx.byId("guardian-sas-card").hidden = false;
  if (ctx.byId("guardian-sas-confirmed")) {
    ctx.byId("guardian-sas-confirmed").checked = false;
    ctx.byId("guardian-sas-confirmed").disabled = false;
  }
  if (ctx.byId("guardian-issued-token-box")) ctx.byId("guardian-issued-token-box").hidden = true;
  if (ctx.byId("guardian-inspection-panel")) ctx.byId("guardian-inspection-panel").hidden = true;
}

/**
 * Renders the owner's `Trusted Contact Emergency Recovery` card in Preferences (`#emergency-owner-card`).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates badge, policy summary, enrolled contact roster, and button labels.
 */
export function renderEmergencyOwnerCard(ctx) {
  const status = ctx.s.emergencyStatusState;
  const badge = ctx.byId("emergency-status-badge");
  const summary = ctx.byId("emergency-status-summary");
  const roster = ctx.byId("emergency-guardian-roster");
  const setupBtn = ctx.byId("open-emergency-setup");
  const disableBtn = ctx.byId("open-emergency-disable");
  if (!badge || !summary || !roster || !setupBtn || !disableBtn) return;
  ctx.f.clearChildren(roster);
  if (!status?.active) {
    badge.textContent = "Not configured";
    badge.classList.remove("ready-badge");
    summary.textContent = "Split an encrypted recovery capsule across trusted contacts inside your synced Vault Data Folder—protected by a 4-Word Safety Phrase live-call check, mandatory waiting timer, and automatic post-recovery channel rotation.";
    roster.hidden = true;
    setupBtn.textContent = "Configure Trusted Contacts…";
    disableBtn.hidden = true;
    return;
  }
  const modeLabel = `${status.threshold} of ${status.total_guardians} Contact${status.total_guardians === 1 ? "" : "s"}`;
  const waitLabel = status.cooldown_hours > 0 ? `${status.cooldown_hours}h waiting timer` : "Immediate after live call";
  badge.textContent = `Active · ${modeLabel}`;
  badge.classList.add("ready-badge");
  summary.textContent = `Policy epoch #${status.policy_epoch} · ${modeLabel} required · ${waitLabel}.${status.verification_question ? ` Live-call question: "${status.verification_question}"` : ""}`;
  setupBtn.textContent = "Configure / Update Trusted Contacts…";
  disableBtn.hidden = false;
  for (const guardian of status.guardians || []) {
    const row = ctx.doc.createElement("div");
    row.className = "card slot-card";
    const info = ctx.doc.createElement("div");
    const title = ctx.doc.createElement("strong");
    title.textContent = `Contact #${guardian.guardian_index} · ${guardian.label}`;
    const fp = ctx.doc.createElement("p");
    fp.className = "fingerprint";
    fp.textContent = formatGroupedFingerprint(guardian.fingerprint);
    info.append(title, fp);
    row.append(info, ctx.f.makeBadge("Enrolled", true));
    roster.append(row);
  }
  roster.hidden = roster.children.length === 0;
}

/**
 * Renders the contact's `Trusted Contact Passes You Hold` card in Preferences (`#guardian-pass-list`).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds pass cards with waiting-timer badges and review/remove actions.
 */
export function renderGuardianPassesCard(ctx) {
  const countBadge = ctx.byId("guardian-passes-count-badge");
  const list = ctx.byId("guardian-pass-list");
  if (!countBadge || !list) return;
  ctx.f.clearChildren(list);
  const count = ctx.s.guardianPassesState.length;
  countBadge.textContent = `${count} pass${count === 1 ? "" : "es"}`;
  if (count === 0) return;
  for (const pass of ctx.s.guardianPassesState) {
    const card = ctx.doc.createElement("div");
    card.className = "card slot-card";
    const content = ctx.doc.createElement("div");
    const title = ctx.doc.createElement("strong");
    title.textContent = `${pass.owner_display_name} · Contact #${pass.guardian_index}`;
    const badges = ctx.doc.createElement("div");
    badges.append(
      ctx.f.makeBadge(`${pass.threshold} of ${pass.total_guardians} Trusted Contact${pass.total_guardians === 1 ? "" : "s"}`),
      ctx.f.makeBadge(pass.cooldown_hours > 0 ? `${pass.cooldown_hours}h waiting timer` : "Immediate after call")
    );
    if (pass.active_claim) {
      const claimBadge = ctx.f.makeBadge(
        pass.active_claim.ready
          ? "Timer complete · Ready to approve"
          : `Waiting · Ready in ${formatWaitingCountdown(pass.active_claim.remaining_seconds)}`,
        pass.active_claim.ready
      );
      if (!pass.active_claim.ready) claimBadge.classList.add("warning-badge");
      badges.append(claimBadge);
    }
    const fp = ctx.doc.createElement("p");
    fp.textContent = `Accepted ${new Date(pass.accepted_at_unix * 1000).toLocaleDateString()}`;
    content.append(title, badges, fp);
    const actions = ctx.doc.createElement("div");
    actions.className = "security-actions";
    const reviewBtn = ctx.f.makeButton("Review Recovery Request…", () => ctx.f.openGuardianApprovalModal(pass.pass_id), "primary");
    const removeBtn = ctx.f.makeButton("Remove Pass", () => ctx.f.deleteGuardianPassById(pass.pass_id), "danger-subtle");
    actions.append(reviewBtn, removeBtn);
    card.append(content, actions);
    list.append(card);
  }
}

/**
 * Fetches both `get_emergency_recovery_status` and `list_guardian_passes` in parallel (`O(1)` /
 * `O(|passes| <= 64)` point-key lookups) guarded by `workspaceEpoch` and `emergencyRefreshSeq`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once both Preferences cards are synchronized.
 */
export async function refreshEmergencyRecovery(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.emergencyRefreshSeq;
  const browserSeq = ++ctx.s.browserPairingsRefreshSeq;
  try {
    const [statusResp, passesResp, browserResp] = await Promise.all([
      ctx.invoke("get_emergency_recovery_status"),
      ctx.invoke("list_guardian_passes"),
      ctx.invoke("list_browser_pairings").catch(() => ({ pairings: [] }))
    ]);
    if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.emergencyRefreshSeq || ctx.s.sessionState !== "unlocked") return;
    ctx.s.emergencyStatusState = statusResp?.status || null;
    ctx.s.guardianPassesState = Array.isArray(passesResp?.passes)
      ? passesResp.passes.map((pass) => ctx.f.stampGuardianPassFetchedAt(pass))
      : [];
    ctx.f.renderEmergencyOwnerCard();
    ctx.f.renderGuardianPassesCard();
    if (browserSeq === ctx.s.browserPairingsRefreshSeq) {
      ctx.s.browserPairingsState = Array.isArray(browserResp?.pairings) ? browserResp.pairings : [];
      ctx.f.renderBrowserPairingsCard();
    }
  } catch (_error) {
    // Silent during transient refresh; foreground actions surface explicit errors.
  }
}

/**
 * Exports the active vault's `.coyote-contact` public-key card via native save dialog.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after writing `.coyote-contact` outside `data_dir`.
 */
export async function exportMyContactCard(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const slug = ctx.f.activeProfileTitle().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "coyote";
  const outPath = await ctx.invoke("choose_save_file", {
    defaultName: `${slug}.coyote-contact`,
    prompt: "Save your Coyote Contact Card (.coyote-contact) to share with a trusted contact",
    enforceDefaultExtension: true
  });
  if (!outPath || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
  try {
    await ctx.invoke("export_contact_card", { outPath });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.notify("Contact Card (.coyote-contact) saved. Send it to your vault owner and confirm your 32-character fingerprint.");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Loads a `.coyote-contact` file into slot `slotIndex` of `#emergency-setup-modal` via native file
 * dialog and `load_contact_card`, resetting that slot's fingerprint confirmation checkbox.
 * @param {number} slotIndex - 0-based contact slot index (`0..2`).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after validating the contact card and re-rendering slots.
 */
export async function chooseContactCardForSlot(ctx, slotIndex) {
  const epoch = ctx.s.workspaceEpoch;
  const inputPath = await ctx.invoke("choose_file", {
    prompt: `Choose Contact #${slotIndex + 1}'s Coyote Contact Card (.coyote-contact)`
  });
  if (!inputPath || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "emergency-setup-modal") return;
  try {
    const loaded = await ctx.invoke("load_contact_card", { inputPath });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "emergency-setup-modal") return;
    if (ctx.s.currentStatus?.public_key_fingerprint && loaded.fingerprint === ctx.s.currentStatus.public_key_fingerprint) {
      ctx.f.formError("emergency-setup-error", "You cannot enroll your own vault as its own trusted contact.");
      return;
    }
    const slot = ctx.s.emergencySetupSlots[slotIndex];
    if (!slot) return;
    if (!slot.label.trim() && loaded.label_hint) {
      slot.label = loaded.label_hint;
    }
    slot.fingerprint = loaded.fingerprint;
    slot.publicKey = loaded.public_key;
    slot.verified = false;
    ctx.byId("emergency-setup-error").hidden = true;
    ctx.f.renderEmergencyContactSlots();
  } catch (error) {
    ctx.f.formError("emergency-setup-error", ctx.f.friendlyError(error));
  }
}

/**
 * Renders the 3 (`2of3` mode) or 1 (`1of1` mode) contact enrollment cards inside
 * `#emergency-contact-slots` using `document.createElement` and `textContent`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#emergency-contact-slots` DOM controls.
 */
export function renderEmergencyContactSlots(ctx) {
  const container = ctx.byId("emergency-contact-slots");
  if (!container) return;
  ctx.f.clearChildren(container);
  const { total } = ctx.f.resolveEmergencySetupQuorum();
  const sampleNames = ["Alex", "Jordan", "Sam", "Taylor", "Morgan", "Casey", "Riley", "Avery"];
  for (let idx = 0; idx < total; idx += 1) {
    const slot = ctx.s.emergencySetupSlots[idx];
    const card = ctx.doc.createElement("div");
    card.className = "emergency-contact-slot";
    card.dataset.slotIndex = String(idx);

    const header = ctx.doc.createElement("div");
    header.className = "emergency-slot-header";
    const heading = ctx.doc.createElement("strong");
    heading.textContent = total === 1 ? "Trusted Contact (1 of 1)" : `Trusted Contact #${idx + 1}`;
    const loadBtn = ctx.f.makeButton("Load Contact Card (.coyote-contact)…", () => ctx.f.chooseContactCardForSlot(idx), "secondary");
    loadBtn.id = `emergency-load-contact-${idx}`;
    header.append(heading, loadBtn);

    const nameLabel = ctx.doc.createElement("label");
    nameLabel.textContent = "Contact name";
    const nameInput = ctx.doc.createElement("input");
    nameInput.id = `emergency-contact-name-${idx}`;
    nameInput.maxLength = 64;
    nameInput.autocomplete = "off";
    nameInput.placeholder = sampleNames[idx] || `Contact ${idx + 1}`;
    nameInput.value = slot.label;
    nameInput.addEventListener("input", () => {
      slot.label = nameInput.value;
    });
    nameLabel.append(nameInput);

    const fpBox = ctx.doc.createElement("div");
    fpBox.id = `emergency-contact-fp-${idx}`;
    fpBox.className = `emergency-fingerprint-pill${slot.fingerprint ? " loaded" : ""}`;
    fpBox.textContent = slot.fingerprint
      ? `Fingerprint: ${formatGroupedFingerprint(slot.fingerprint)}`
      : "Load this contact's .coyote-contact card to display their 32-character post-quantum key fingerprint.";

    const verifyLabel = ctx.doc.createElement("label");
    verifyLabel.className = "check";
    const verifyCheck = ctx.doc.createElement("input");
    verifyCheck.id = `emergency-contact-verified-${idx}`;
    verifyCheck.type = "checkbox";
    verifyCheck.checked = Boolean(slot.fingerprint && slot.verified);
    verifyCheck.disabled = !slot.fingerprint;
    verifyCheck.addEventListener("change", () => {
      slot.verified = verifyCheck.checked;
    });
    const verifyText = ctx.doc.createElement("span");
    verifyText.textContent = " Verified fingerprint with contact";
    verifyLabel.append(verifyCheck, verifyText);

    card.append(header, nameLabel, fpBox, verifyLabel);
    container.append(card);
  }
}

/**
 * Switches `#emergency-setup-modal` among `"2of3"`, `"1of1"`, `"3of5"`, and `"custom"` (`M of N`
 * up to `8` contacts), updating tab `aria-selected` states and re-rendering contact slots.
 * @param {string} mode - `"2of3"`, `"1of1"`, `"3of5"`, or `"custom"`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `emergencySetupMode` and calls `renderEmergencyContactSlots()`.
 */
export function setEmergencySetupMode(ctx, mode) {
  ctx.s.emergencySetupMode = ["1of1", "3of5", "custom"].includes(mode) ? mode : "2of3";
  for (const [id, tabMode] of [
    ["emergency-mode-2of3", "2of3"],
    ["emergency-mode-1of1", "1of1"],
    ["emergency-mode-3of5", "3of5"],
    ["emergency-mode-custom", "custom"]
  ]) {
    const btn = ctx.byId(id);
    if (btn) {
      const selected = ctx.s.emergencySetupMode === tabMode;
      btn.classList.toggle("active", selected);
      btn.setAttribute("aria-selected", String(selected));
    }
  }
  const customRow = ctx.byId("emergency-custom-quorum-row");
  if (customRow) {
    customRow.hidden = ctx.s.emergencySetupMode !== "custom";
  }
  if (ctx.s.emergencySetupMode === "custom") {
    ctx.f.syncEmergencyCustomQuorumControls();
  }
  ctx.f.renderEmergencyContactSlots();
}

/**
 * Initializes `#emergency-setup-modal` from `emergencyStatusState` (preserving arbitrary `1..=8`
 * contact rosters and `M of N` thresholds without truncation, or defaulting to `2-of-3` + `48h`)
 * and mounts `#current-auth-fields` into `#emergency-setup-form`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Opens `#emergency-setup-modal`.
 */
export function openEmergencySetupModal(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.s.emergencySetupSlots = createBlankEmergencySlots();
  const active = ctx.s.emergencyStatusState?.active ? ctx.s.emergencyStatusState : null;
  if (active && Array.isArray(active.guardians)) {
    for (let idx = 0; idx < Math.min(8, active.guardians.length); idx += 1) {
      const g = active.guardians[idx];
      ctx.s.emergencySetupSlots[idx] = {
        label: g.label || "",
        fingerprint: g.fingerprint || "",
        publicKey: g.public_key || null,
        verified: true
      };
    }
  }
  let initialMode = "2of3";
  if (active) {
    if (active.total_guardians === 1 && active.threshold === 1) {
      initialMode = "1of1";
    } else if (active.total_guardians === 3 && active.threshold === 2) {
      initialMode = "2of3";
    } else if (active.total_guardians === 5 && active.threshold === 3) {
      initialMode = "3of5";
    } else {
      initialMode = "custom";
      ctx.s.emergencyCustomTotal = active.total_guardians;
      ctx.s.emergencyCustomThreshold = active.threshold;
    }
  } else {
    ctx.s.emergencyCustomTotal = 3;
    ctx.s.emergencyCustomThreshold = 2;
  }
  ctx.byId("emergency-cooldown-hours").value = String(active ? active.cooldown_hours : 48);
  ctx.byId("emergency-owner-label").value = active?.owner_display_name || ctx.f.activeProfileTitle();
  ctx.byId("emergency-verification-question").value = active?.verification_question || "";
  ctx.byId("emergency-setup-error").hidden = true;
  ctx.byId("emergency-setup-error").textContent = "";
  ctx.f.setEmergencySetupMode(initialMode);
  ctx.f.openModal("emergency-setup-modal", "emergency-setup-form");
}

/**
 * Renders the newly minted `CYGI1-...` Guardian Passes inside `#emergency-invites-modal` with
 * per-contact `.coyote-guardian` save and concealed clipboard copy actions.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates `#emergency-issued-invites-list`.
 */
export function renderIssuedGuardianInvitesModal(ctx) {
  const list = ctx.byId("emergency-issued-invites-list");
  if (!list) return;
  ctx.f.clearChildren(list);
  for (const invite of ctx.s.issuedGuardianInvites) {
    const card = ctx.doc.createElement("div");
    card.className = "card slot-card";
    const info = ctx.doc.createElement("div");
    const title = ctx.doc.createElement("strong");
    title.textContent = `Contact #${invite.guardian_index} · ${invite.label}`;
    const fp = ctx.doc.createElement("p");
    fp.className = "fingerprint";
    fp.textContent = formatGroupedFingerprint(invite.fingerprint);
    const statusPill = ctx.f.makeBadge("Not yet exported");
    info.append(title, fp, statusPill);

    const actions = ctx.doc.createElement("div");
    actions.className = "security-actions";
    const slug = String(invite.label || `contact-${invite.guardian_index}`)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "") || `contact-${invite.guardian_index}`;
    const saveBtn = ctx.f.makeButton("Save Guardian Pass (.coyote-guardian)…", async () => {
      const tokenToSave = invite.invite_token;
      if (!tokenToSave) return;
      const epoch = ctx.s.workspaceEpoch;
      const outPath = await ctx.invoke("choose_save_file", {
        defaultName: `${slug}.coyote-guardian`,
        prompt: `Save sealed Guardian Pass for ${invite.label} — outside your Vault Data Folder`,
        enforceDefaultExtension: true
      });
      if (!outPath || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "emergency-invites-modal") return;
      try {
        await ctx.invoke("save_guardian_invite", {
          inviteToken: tokenToSave,
          outPath
        });
        if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "emergency-invites-modal") return;
        saveBtn.textContent = "Saved (.coyote-guardian)";
        statusPill.textContent = "Saved to file";
        statusPill.classList.add("ready-badge");
        ctx.f.notify(`Guardian Pass saved for ${invite.label}.`);
      } catch (error) {
        if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
        ctx.f.notify(ctx.f.friendlyError(error), true);
      }
    }, "primary");
    const copyBtn = ctx.f.makeButton("Copy Invite Code", async () => {
      if (!invite.invite_token || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "emergency-invites-modal") return;
      await ctx.f.copy_secret(
        invite.invite_token,
        `Guardian Pass invite code for ${invite.label} copied; clipboard clears in ${ctx.s.desktopPreferences.clipboard_clear_seconds} seconds.`
      );
      statusPill.textContent = "Copied to clipboard";
      statusPill.classList.add("ready-badge");
    }, "secondary");
    actions.append(saveBtn, copyBtn);
    card.append(info, actions);
    list.append(card);
  }
}

/**
 * Validates all visible contact slots in `#emergency-setup-form`, submits
 * `configure_emergency_recovery` with non-biometric human Step-Up credentials, updates the owner
 * card, and opens `#emergency-invites-modal` to export per-contact `.coyote-guardian` passes.
 * @param {Event} event - Form submit event.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once configuration succeeds or displays an inline error.
 */
export async function handleEmergencySetupSubmit(ctx, event) {
  event.preventDefault();
  const { threshold, total } = ctx.f.resolveEmergencySetupQuorum();
  const seenFingerprints = new Set();
  const guardians = [];
  for (let idx = 0; idx < total; idx += 1) {
    const slot = ctx.s.emergencySetupSlots[idx];
    const label = String(slot?.label || "").trim();
    if (!label) {
      ctx.f.formError("emergency-setup-error", `Enter a name for Trusted Contact #${idx + 1}.`);
      return;
    }
    if (!slot?.publicKey || !slot?.fingerprint) {
      ctx.f.formError("emergency-setup-error", `Load a .coyote-contact card for ${label}.`);
      return;
    }
    if (ctx.s.currentStatus?.public_key_fingerprint && slot.fingerprint === ctx.s.currentStatus.public_key_fingerprint) {
      ctx.f.formError("emergency-setup-error", "You cannot enroll your own vault as its own trusted contact.");
      return;
    }
    if (seenFingerprints.has(slot.fingerprint)) {
      ctx.f.formError("emergency-setup-error", "Each trusted contact must have a distinct Coyote public key.");
      return;
    }
    if (!slot.verified) {
      ctx.f.formError("emergency-setup-error", `Confirm that you verified ${label}'s 32-character fingerprint.`);
      return;
    }
    seenFingerprints.add(slot.fingerprint);
    guardians.push({
      label,
      public_key: slot.publicKey
    });
  }
  const cooldownHours = Number(ctx.byId("emergency-cooldown-hours").value);
  const ownerDisplayName = ctx.f.optional(ctx.byId("emergency-owner-label").value);
  const verificationQuestion = ctx.f.optional(ctx.byId("emergency-verification-question").value);
  await ctx.f.runForm(event.target, "Sealing 512 KiB Emergency Capsule…", async () => {
    const epoch = ctx.s.workspaceEpoch;
    const response = await ctx.invoke("configure_emergency_recovery", {
      ownerDisplayName,
      threshold,
      cooldownHours,
      verificationQuestion,
      guardians,
      ...ctx.f.currentAuthArgs()
    });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.s.emergencyStatusState = response.status;
    ctx.s.issuedGuardianInvites = Array.isArray(response.invites) ? response.invites : [];
    ctx.f.renderEmergencyOwnerCard();
    await ctx.f.syncGenerationAfterLocalMutation();
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.closeModal(true);
    ctx.f.renderIssuedGuardianInvitesModal();
    ctx.f.openModal("emergency-invites-modal");
    ctx.f.notify("Emergency Capsule published to your Vault Data Folder. Export each contact's sealed Guardian Pass.");
  });
}

/**
 * Opens `#emergency-disable-modal` with `#current-auth-fields` mounted for human Step-Up.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Opens `#emergency-disable-modal`.
 */
export function openEmergencyDisableModal(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.f.openModal("emergency-disable-modal", "emergency-disable-form");
}

/**
 * Submits `disable_emergency_recovery` with non-biometric human Step-Up credentials and refreshes
 * the owner card.
 * @param {Event} event - Form submit event.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after disabling Emergency Recovery.
 */
export async function handleEmergencyDisableSubmit(ctx, event) {
  event.preventDefault();
  await ctx.f.runForm(event.target, "Retiring Emergency Capsule…", async () => {
    const epoch = ctx.s.workspaceEpoch;
    const response = await ctx.invoke("disable_emergency_recovery", { ...ctx.f.currentAuthArgs() });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.s.emergencyStatusState = response.status;
    ctx.f.closeModal();
    ctx.f.renderEmergencyOwnerCard();
    await ctx.f.syncGenerationAfterLocalMutation();
    ctx.f.notify("Trusted Contact Emergency Recovery disabled.");
  });
}

/**
 * Imports a `.coyote-guardian` file via native file picker and `accept_guardian_invite_from_path`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after storing the `GuardianPass` and refreshing the list.
 */
export async function acceptGuardianPassFromFile(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const inputPath = await ctx.invoke("choose_file", {
    prompt: "Choose a Coyote Guardian Pass (.coyote-guardian)"
  });
  if (!inputPath || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
  try {
    const response = await ctx.invoke("accept_guardian_invite_from_path", { inputPath });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    await Promise.all([ctx.f.refreshEmergencyRecovery(), ctx.f.syncGenerationAfterLocalMutation()]);
    ctx.f.notify(`Guardian Pass accepted for ${response.pass.owner_display_name} (Contact #${response.pass.guardian_index}).`);
  } catch (error) {
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Opens `#accept-guardian-pass-modal` for pasting an armored `CYGI1-...` Guardian Invite code.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Clears input/errors and opens `#accept-guardian-pass-modal`.
 */
export function openPasteGuardianPassModal(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.byId("accept-guardian-token-input").value = "";
  ctx.byId("accept-guardian-error").hidden = true;
  ctx.byId("accept-guardian-error").textContent = "";
  ctx.f.openModal("accept-guardian-pass-modal");
}

/**
 * Submits `accept_guardian_invite` from `#accept-guardian-pass-form` and refreshes held passes.
 * @param {Event} event - Form submit event.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the pasted Guardian Pass is accepted.
 */
export async function handleAcceptGuardianPassSubmit(ctx, event) {
  event.preventDefault();
  const inviteToken = ctx.byId("accept-guardian-token-input").value.trim();
  if (!inviteToken) {
    ctx.f.formError("accept-guardian-error", "Paste a CYGI1 Guardian Pass invite code.");
    return;
  }
  await ctx.f.runForm(event.target, "Decrypting Guardian Pass…", async () => {
    const epoch = ctx.s.workspaceEpoch;
    const response = await ctx.invoke("accept_guardian_invite", { inviteToken });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.closeModal();
    await Promise.all([ctx.f.refreshEmergencyRecovery(), ctx.f.syncGenerationAfterLocalMutation()]);
    ctx.f.notify(`Guardian Pass accepted for ${response.pass.owner_display_name} (Contact #${response.pass.guardian_index}).`);
  });
}

/**
 * Deletes a stored Guardian Pass (`passId`) from the active vault and refreshes `#guardian-pass-list`.
 * @param {string} passId - Target `GuardianPass` UUID.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the pass is deleted.
 */
export async function deleteGuardianPassById(ctx, passId) {
  if (ctx.s.sessionState !== "unlocked" || !passId) return;
  const epoch = ctx.s.workspaceEpoch;
  try {
    await ctx.invoke("delete_guardian_pass", { passId });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    await Promise.all([ctx.f.refreshEmergencyRecovery(), ctx.f.syncGenerationAfterLocalMutation()]);
    ctx.f.notify("Guardian Pass removed from your vault.");
  } catch (error) {
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Looks up the currently selected `GuardianPassView` for `activeGuardianPassId`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Object|null} Active `GuardianPassView` or `null`.
 */
export function findActiveGuardianPass(ctx) {
  if (!ctx.s.activeGuardianPassId) return null;
  return ctx.s.guardianPassesState.find((entry) => entry.pass_id === ctx.s.activeGuardianPassId) || null;
}

/**
 * Annotates a daemon `PendingGuardianClaimView` with a local receipt timestamp so live countdowns
 * enforce both `remaining_seconds` (daemon monotonic timer) and `unlocks_at_unix`.
 * @param {Object|null|undefined} claim - `PendingGuardianClaimView` returned by `coyoted`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Object|null} Annotated claim view or `null`.
 */
export function stampGuardianClaimFetchedAt(ctx, claim) {
  if (!claim || typeof claim !== "object") return null;
  claim._fetchedAtMs = Date.now();
  return claim;
}

/**
 * Stamps `_fetchedAtMs` onto `pass.active_claim` when hydrating `GuardianPassView` records.
 * @param {Object|null|undefined} pass - `GuardianPassView` returned by `coyoted`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Object|null} Annotated `GuardianPassView` or `null`.
 */
export function stampGuardianPassFetchedAt(ctx, pass) {
  if (pass?.active_claim) ctx.f.stampGuardianClaimFetchedAt(pass.active_claim);
  return pass || null;
}

/**
 * Computes the live remaining waiting-timer seconds for an active guardian claim, taking the
 * maximum of `coyoted`'s monotonic `remaining_seconds` countdown and client `unlocks_at_unix`.
 * @param {Object|null} claim - `PendingGuardianClaimView` from pass or inspection state.
 * @param {object} ctx - Per-window controller context.
 * @returns {number} Remaining seconds (`0` when ready or absent).
 */
export function claimRemainingSeconds(ctx, claim) {
  if (!claim) return 0;
  if (claim.ready && Number(claim.remaining_seconds || 0) === 0) {
    return 0;
  }
  const fetchedAtMs = Number(claim._fetchedAtMs || 0);
  const elapsedSecs = fetchedAtMs > 0 ? Math.max(0, Math.floor((Date.now() - fetchedAtMs) / 1000)) : 0;
  const byDaemon = Math.max(0, Number(claim.remaining_seconds || 0) - elapsedSecs);
  const byClock = Math.max(0, Number(claim.unlocks_at_unix || 0) - Math.floor(Date.now() / 1000));
  return Math.max(byDaemon, byClock);
}

/**
 * Switches the post-timer release tab inside `#guardian-approval-modal` between `"locator"`
 * (`Step A · Copy Locator Token (CYEL1)`) and `"share"` (`Step B · Copy Recovery Code (CYRS1)`).
 * @param {string} step - `"locator"` or `"share"`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates tab classes, Step B ticket input visibility, and primary action button state.
 */
export function setGuardianReleaseStep(ctx, step) {
  ctx.s.guardianReleaseStep = step === "share" ? "share" : "locator";
  const locTab = ctx.byId("guardian-step-locator-tab");
  const shareTab = ctx.byId("guardian-step-share-tab");
  const isLocator = ctx.s.guardianReleaseStep === "locator";
  if (locTab && shareTab) {
    locTab.classList.toggle("active", isLocator);
    locTab.setAttribute("aria-selected", String(isLocator));
    shareTab.classList.toggle("active", !isLocator);
    shareTab.setAttribute("aria-selected", String(!isLocator));
  }
  ctx.byId("guardian-step-locator-desc").hidden = ctx.byId("guardian-release-tabs").hidden || !isLocator;
  ctx.byId("guardian-step-share-fields").hidden = ctx.byId("guardian-release-tabs").hidden || isLocator;
  ctx.f.syncGuardianApprovalActionState();
}

/**
 * Updates the waiting-timer countdown banner, release tabs, 1-click cancel button, and primary
 * Step-Up submit button inside `#guardian-approval-modal`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes `#guardian-approval-modal` timer and submit button state.
 */
export function syncGuardianApprovalActionState(ctx) {
  const pass = ctx.f.findActiveGuardianPass();
  if (!pass) return;
  const inspection = ctx.s.guardianInspectionState;
  const rawRequestToken = ctx.byId("guardian-request-token").value.trim();
  const hasUnverifiedRequestInput = Boolean(rawRequestToken) && (!inspection || ctx.s.guardianInspectedToken !== rawRequestToken);
  const claim = (inspection && inspection.matches_active_claim ? inspection.active_claim : null) || pass.active_claim || null;
  const hasInspectedRequest = Boolean(inspection) && !hasUnverifiedRequestInput;
  const matchesClaim = Boolean(claim && !hasUnverifiedRequestInput && (!hasInspectedRequest || inspection.matches_active_claim));
  const cooldownHours = Number(pass.cooldown_hours || 0);
  const remaining = matchesClaim ? ctx.f.claimRemainingSeconds(claim) : 0;
  const timerReady = matchesClaim && remaining === 0;
  const immediateMode = cooldownHours === 0 && !hasUnverifiedRequestInput && (hasInspectedRequest || Boolean(claim));

  const banner = ctx.byId("guardian-timer-banner");
  const headline = ctx.byId("guardian-timer-headline");
  const detail = ctx.byId("guardian-timer-detail");
  const cancelBtn = ctx.byId("cancel-guardian-claim-btn");
  const releaseTabs = ctx.byId("guardian-release-tabs");
  const submitBtn = ctx.byId("guardian-action-submit");
  const sasConfirmed = ctx.byId("guardian-sas-confirmed").checked;

  banner.classList.remove("counting", "ready");
  cancelBtn.hidden = !pass.active_claim;

  if (matchesClaim && remaining > 0) {
    banner.classList.add("counting");
    headline.textContent = `Ready in ${formatWaitingCountdown(remaining)}`;
    detail.textContent = `Mandatory ${cooldownHours}-hour waiting period unlocks ${new Date(claim.unlocks_at_unix * 1000).toLocaleString()}.`;
    releaseTabs.hidden = true;
    ctx.byId("guardian-step-locator-desc").hidden = true;
    ctx.byId("guardian-step-share-fields").hidden = true;
    submitBtn.textContent = `Waiting Timer Active · Ready in ${formatWaitingCountdown(remaining)}`;
    submitBtn.disabled = true;
    return;
  }

  if (timerReady || immediateMode) {
    banner.classList.add("ready");
    headline.textContent = cooldownHours > 0
      ? `${cooldownHours}-hour waiting period complete`
      : "Immediate approval enabled after live-call check";
    detail.textContent = "Step A provides the Locator Token (needed from any 1 contact). Step B unwraps your recovery share once your contact sends their CYEC1 ticket (zero second wait).";
    releaseTabs.hidden = false;
    const isLocator = ctx.s.guardianReleaseStep === "locator";
    ctx.byId("guardian-step-locator-desc").hidden = !isLocator;
    ctx.byId("guardian-step-share-fields").hidden = isLocator;
    if (isLocator) {
      const hasReqToken = Boolean(ctx.byId("guardian-request-token").value.trim());
      submitBtn.textContent = hasReqToken
        ? "Verify Master Password & Copy Locator Token (CYEL1)"
        : "Paste CYER1 Request Code Above for Step A (or Select Step B)";
      submitBtn.disabled = !sasConfirmed || !hasReqToken;
    } else {
      const hasChallenge = Boolean(ctx.byId("guardian-challenge-token").value.trim());
      const hasVerifiedReq = Boolean(ctx.byId("guardian-request-token").value.trim()) && hasInspectedRequest;
      const canStartAndApprove = matchesClaim || (cooldownHours === 0 && hasVerifiedReq);
      submitBtn.textContent = "Verify Master Password & Copy Recovery Code (CYRS1)";
      submitBtn.disabled = !sasConfirmed || !hasChallenge || !canStartAndApprove;
    }
    return;
  }

  releaseTabs.hidden = true;
  ctx.byId("guardian-step-locator-desc").hidden = true;
  ctx.byId("guardian-step-share-fields").hidden = true;
  headline.textContent = `${cooldownHours}-hour mandatory waiting period required`;
  detail.textContent = pass.active_claim && hasInspectedRequest && !inspection.matches_active_claim
    ? "This request carries a different recovery key; starting its timer will replace the previous pending claim."
    : `Confirm all 4 Safety Phrase words on a live call before starting the ${cooldownHours}-hour waiting timer.`;
  submitBtn.textContent = `Verify Master Password & Start ${cooldownHours}-Hour Waiting Timer`;
  submitBtn.disabled = !sasConfirmed || !hasInspectedRequest;
}

/**
 * Renders the 4-Word Safety Phrase, requester note, optional owner verification question, and
 * countdown controls inside `#guardian-approval-modal` from `guardianInspectionState` or an
 * existing `pass.active_claim`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#guardian-inspection-panel` visibility and contents.
 */
export function renderGuardianInspectionPanel(ctx) {
  const pass = ctx.f.findActiveGuardianPass();
  if (!pass) return;
  const inspection = ctx.s.guardianInspectionState;
  const claim = pass.active_claim;
  const rawRequestToken = ctx.byId("guardian-request-token").value.trim();
  const hasUnverifiedRequestInput = Boolean(rawRequestToken) && (!inspection || ctx.s.guardianInspectedToken !== rawRequestToken);
  const panel = ctx.byId("guardian-inspection-panel");
  const sasCard = ctx.byId("guardian-sas-card");
  const sasConfirm = ctx.byId("guardian-sas-confirmed");
  if ((!inspection && !claim) || (hasUnverifiedRequestInput && !claim)) {
    ctx.byId("guardian-sas-phrase").textContent = "";
    ctx.byId("guardian-requester-note").textContent = "";
    ctx.byId("guardian-requester-note").hidden = true;
    ctx.byId("guardian-verification-question-text").textContent = "";
    ctx.byId("guardian-verification-question-box").hidden = true;
    if (sasCard) sasCard.hidden = false;
    sasConfirm.checked = false;
    sasConfirm.disabled = false;
    panel.hidden = true;
    ctx.byId("guardian-action-submit").disabled = true;
    return;
  }
  panel.hidden = false;
  if (hasUnverifiedRequestInput && claim) {
    ctx.byId("guardian-sas-phrase").textContent = "";
    if (sasCard) sasCard.hidden = true;
    ctx.byId("guardian-requester-note").textContent = "";
    ctx.byId("guardian-requester-note").hidden = true;
    sasConfirm.checked = false;
    sasConfirm.disabled = true;
  } else {
    if (sasCard) sasCard.hidden = false;
    sasConfirm.disabled = false;
    const sasWords = inspection?.sas_words || claim?.sas_words || [];
    ctx.byId("guardian-sas-phrase").textContent = sasWords.join(" · ");
    const noteText = inspection?.requester_note || claim?.requester_note || "";
    const noteEl = ctx.byId("guardian-requester-note");
    noteEl.hidden = !noteText;
    noteEl.textContent = noteText ? `Note from requester: "${noteText}"` : "";
  }

  const question = (!hasUnverifiedRequestInput && inspection?.verification_question) || pass.verification_question || "";
  const qBox = ctx.byId("guardian-verification-question-box");
  qBox.hidden = !question;
  ctx.byId("guardian-verification-question-text").textContent = question;
  ctx.f.syncGuardianApprovalActionState();
}

/**
 * Opens `#guardian-approval-modal` for Guardian Pass `passId`, starting a foreground 1-second
 * countdown ticker while the modal is open and mounting `#current-auth-fields` into
 * `#guardian-action-form`.
 * @param {string} passId - Target `GuardianPass` UUID.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Configures and opens `#guardian-approval-modal`.
 */
export function openGuardianApprovalModal(ctx, passId) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.s.activeGuardianPassId = passId;
  const pass = ctx.f.findActiveGuardianPass();
  if (!pass) return;
  ctx.s.guardianInspectSeq += 1;
  ctx.s.guardianInspectedToken = "";
  ctx.s.guardianInspectionState = null;
  ctx.s.guardianReleaseStep = "locator";
  ctx.byId("guardian-request-token").value = "";
  ctx.byId("guardian-challenge-token").value = "";
  ctx.byId("guardian-issued-token").value = "";
  ctx.byId("guardian-issued-token-box").hidden = true;
  ctx.byId("guardian-sas-confirmed").checked = false;
  ctx.byId("guardian-approval-error").hidden = true;
  ctx.byId("guardian-approval-error").textContent = "";
  ctx.byId("guardian-approval-threshold-badge").textContent = `${pass.threshold} of ${pass.total_guardians} Trusted Contact${pass.total_guardians === 1 ? "" : "s"}`;
  ctx.byId("guardian-approval-owner").textContent = `Helping recover: ${pass.owner_display_name} (Pass #${pass.guardian_index})`;
  ctx.f.renderGuardianInspectionPanel();
  ctx.f.setGuardianReleaseStep("locator");
  ctx.f.stopGuardianCountdownTimer();
  ctx.s.guardianCountdownTimer = setInterval(() => {
    if (ctx.s.activeModal !== "guardian-approval-modal" || ctx.s.sessionState !== "unlocked") {
      ctx.f.stopGuardianCountdownTimer();
      return;
    }
    ctx.f.syncGuardianApprovalActionState();
  }, 1000);
  ctx.f.openModal("guardian-approval-modal", "guardian-action-form");
}

/**
 * Inspects the pasted `CYER1-...` recovery request in `#guardian-request-token` via
 * `inspect_emergency_recovery_request` and displays the 4-Word Safety Phrase.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once inspection state is rendered.
 */
export async function inspectCurrentGuardianRequest(ctx) {
  if (ctx.s.sessionState !== "unlocked" || !ctx.s.activeGuardianPassId) return;
  const requestToken = ctx.byId("guardian-request-token").value.trim();
  if (!requestToken) {
    ctx.f.formError("guardian-approval-error", "Paste or load a CYER1 recovery request code first.");
    return;
  }
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.guardianInspectSeq;
  const targetPassId = ctx.s.activeGuardianPassId;
  ctx.s.guardianInspectedToken = "";
  ctx.s.guardianInspectionState = null;
  ctx.byId("guardian-sas-confirmed").checked = false;
  ctx.byId("guardian-issued-token").value = "";
  ctx.byId("guardian-issued-token-box").hidden = true;
  ctx.f.renderGuardianInspectionPanel();
  try {
    const response = await ctx.invoke("inspect_emergency_recovery_request", {
      passId: targetPassId,
      requestToken
    });
    if (
      epoch !== ctx.s.workspaceEpoch
      || seq !== ctx.s.guardianInspectSeq
      || ctx.s.sessionState !== "unlocked"
      || ctx.s.activeGuardianPassId !== targetPassId
      || ctx.s.activeModal !== "guardian-approval-modal"
      || ctx.byId("guardian-request-token").value.trim() !== requestToken
    ) {
      return;
    }
    if (response?.inspection?.active_claim) {
      ctx.f.stampGuardianClaimFetchedAt(response.inspection.active_claim);
    }
    ctx.s.guardianInspectionState = response.inspection;
    ctx.s.guardianInspectedToken = requestToken;
    ctx.byId("guardian-sas-confirmed").checked = false;
    ctx.byId("guardian-issued-token").value = "";
    ctx.byId("guardian-issued-token-box").hidden = true;
    ctx.byId("guardian-approval-error").hidden = true;
    ctx.f.renderGuardianInspectionPanel();
  } catch (error) {
    if (seq !== ctx.s.guardianInspectSeq || ctx.s.activeModal !== "guardian-approval-modal") return;
    ctx.f.formError("guardian-approval-error", ctx.f.friendlyError(error));
  }
}

/**
 * Loads a `CYER1-...` recovery request file into `#guardian-request-token` via native picker and
 * immediately runs `inspectCurrentGuardianRequest()`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after loading and inspecting the request file.
 */
export async function loadGuardianRequestFile(ctx) {
  if (ctx.s.sessionState !== "unlocked" || !ctx.s.activeGuardianPassId) return;
  const epoch = ctx.s.workspaceEpoch;
  const selected = await ctx.invoke("choose_file", { prompt: "Choose a Coyote Recovery Request file (CYER1)" });
  if (!selected || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "guardian-approval-modal") return;
  try {
    const token = await ctx.invoke("read_emergency_token_file", { path: selected });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "guardian-approval-modal") return;
    ctx.byId("guardian-request-token").value = token;
    await ctx.f.inspectCurrentGuardianRequest();
  } catch (error) {
    ctx.f.formError("guardian-approval-error", ctx.f.friendlyError(error));
  }
}

/**
 * Loads a Step-2 `CYEC1-...` per-contact challenge ticket file into `#guardian-challenge-token`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after reading the challenge ticket file.
 */
export async function loadGuardianChallengeFile(ctx) {
  if (ctx.s.sessionState !== "unlocked" || !ctx.s.activeGuardianPassId) return;
  const epoch = ctx.s.workspaceEpoch;
  const selected = await ctx.invoke("choose_file", { prompt: "Choose your Coyote Contact Ticket file (CYEC1)" });
  if (!selected || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "guardian-approval-modal") return;
  try {
    const token = await ctx.invoke("read_emergency_token_file", { path: selected });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "guardian-approval-modal") return;
    ctx.byId("guardian-challenge-token").value = token;
    ctx.byId("guardian-approval-error").hidden = true;
    ctx.f.syncGuardianApprovalActionState();
  } catch (error) {
    ctx.f.formError("guardian-approval-error", ctx.f.friendlyError(error));
  }
}

/**
 * Cancels the active waiting-timer recovery claim on `activeGuardianPassId` in 1 click without
 * requiring Step-Up authentication.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after cancelling the claim and refreshing pass state.
 */
export async function cancelCurrentGuardianClaim(ctx) {
  if (ctx.s.sessionState !== "unlocked" || !ctx.s.activeGuardianPassId) return;
  const epoch = ctx.s.workspaceEpoch;
  const passId = ctx.s.activeGuardianPassId;
  try {
    const response = await ctx.invoke("cancel_guardian_recovery_claim", { passId });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    const idx = ctx.s.guardianPassesState.findIndex((entry) => entry.pass_id === passId);
    if (idx >= 0 && response?.pass) ctx.s.guardianPassesState[idx] = response.pass;
    if (ctx.s.guardianInspectionState) {
      ctx.s.guardianInspectionState.active_claim = null;
      ctx.s.guardianInspectionState.matches_active_claim = false;
    }
    ctx.byId("guardian-issued-token").value = "";
    ctx.byId("guardian-issued-token-box").hidden = true;
    ctx.f.renderGuardianPassesCard();
    ctx.f.renderGuardianInspectionPanel();
    await ctx.f.syncGenerationAfterLocalMutation();
    ctx.f.notify("Recovery request cancelled. Zero tokens or shares were released.");
  } catch (error) {
    ctx.f.formError("guardian-approval-error", ctx.f.friendlyError(error));
  }
}

/**
 * Handles `#guardian-action-form` submission across all three guardian approval modes (starting
 * the waiting timer, exporting Step-A `CYEL1` Locator Token, or approving Step-B `CYRS1` Recovery
 * Code) using human Step-Up credentials.
 * @param {Event} event - Form submit event.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the daemon operation completes and updates the modal.
 */
export async function handleGuardianActionSubmit(ctx, event) {
  event.preventDefault();
  const pass = ctx.f.findActiveGuardianPass();
  if (!pass || ctx.s.sessionState !== "unlocked") return;
  if (!ctx.byId("guardian-sas-confirmed").checked) {
    ctx.f.formError("guardian-approval-error", "Confirm the 4-Word Safety Phrase on a live call before proceeding.");
    return;
  }
  const passId = pass.pass_id;
  const inspection = ctx.s.guardianInspectionState;
  const requestToken = ctx.byId("guardian-request-token").value.trim();
  const hasUnverifiedRequestInput = Boolean(requestToken) && (!inspection || ctx.s.guardianInspectedToken !== requestToken);
  if (hasUnverifiedRequestInput) {
    ctx.f.formError("guardian-approval-error", "Verify the pasted CYER1 recovery request code and confirm its 4-Word Safety Phrase first.");
    return;
  }
  const claim = (inspection && inspection.matches_active_claim ? inspection.active_claim : null) || pass.active_claim || null;
  const matchesClaim = Boolean(claim && (!inspection || inspection.matches_active_claim));
  const cooldownHours = Number(pass.cooldown_hours || 0);
  const remaining = matchesClaim ? ctx.f.claimRemainingSeconds(claim) : 0;
  const timerReady = matchesClaim && remaining === 0;
  const immediateMode = cooldownHours === 0 && (Boolean(inspection) || Boolean(claim));

  if (!timerReady && !immediateMode) {
    if (!requestToken || !inspection || ctx.s.guardianInspectedToken !== requestToken) {
      ctx.f.formError("guardian-approval-error", "Verify the pasted CYER1 recovery request code and confirm its 4-Word Safety Phrase first.");
      return;
    }
    await ctx.f.runForm(event.target, "Starting waiting timer…", async () => {
      const epoch = ctx.s.workspaceEpoch;
      const response = await ctx.invoke("start_guardian_recovery_claim", {
        passId,
        requestToken,
        ...ctx.f.currentAuthArgs()
      });
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      const idx = ctx.s.guardianPassesState.findIndex((entry) => entry.pass_id === passId);
      if (idx >= 0 && response?.pass) ctx.s.guardianPassesState[idx] = ctx.f.stampGuardianPassFetchedAt(response.pass);
      if (ctx.s.guardianInspectionState && response?.pass?.active_claim) {
        ctx.s.guardianInspectionState.active_claim = response.pass.active_claim;
        ctx.s.guardianInspectionState.matches_active_claim = true;
      }
      ctx.byId("current-password").value = "";
      ctx.f.renderGuardianPassesCard();
      await ctx.f.syncGenerationAfterLocalMutation();
      ctx.f.notify(`${cooldownHours}-hour waiting timer started.`);
    });
    if (ctx.s.activeModal === "guardian-approval-modal" && ctx.s.sessionState === "unlocked") {
      ctx.f.renderGuardianInspectionPanel();
    }
    return;
  }

  if (ctx.s.guardianReleaseStep === "locator") {
    if (!requestToken || (Boolean(inspection) && ctx.s.guardianInspectedToken !== requestToken)) {
      ctx.f.formError("guardian-approval-error", "Paste and verify the CYER1 recovery request code to seal the Locator Token.");
      return;
    }
    await ctx.f.runForm(event.target, "Sealing Locator Token…", async () => {
      const epoch = ctx.s.workspaceEpoch;
      const auth = ctx.f.currentAuthArgs();
      if (!matchesClaim && cooldownHours === 0) {
        if (!inspection || ctx.s.guardianInspectedToken !== requestToken) {
          throw new Error("Verify the CYER1 recovery request code and confirm its 4-Word Safety Phrase first.");
        }
        const started = await ctx.invoke("start_guardian_recovery_claim", {
          passId,
          requestToken,
          ...auth
        });
        if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
        const idx = ctx.s.guardianPassesState.findIndex((entry) => entry.pass_id === passId);
        if (idx >= 0 && started?.pass) ctx.s.guardianPassesState[idx] = ctx.f.stampGuardianPassFetchedAt(started.pass);
        if (ctx.s.guardianInspectionState && started?.pass?.active_claim) {
          ctx.s.guardianInspectionState.active_claim = started.pass.active_claim;
          ctx.s.guardianInspectionState.matches_active_claim = true;
        }
      }
      const issued = await ctx.invoke("export_guardian_locator_token", {
        passId,
        requestToken,
        ...auth
      });
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      ctx.byId("current-password").value = "";
      ctx.byId("guardian-issued-token-label").textContent = "STEP A · LOCATOR TOKEN (CYEL1) READY";
      ctx.byId("guardian-issued-token").value = issued.token;
      ctx.byId("guardian-issued-token-box").hidden = false;
      ctx.f.renderGuardianPassesCard();
      await ctx.f.syncGenerationAfterLocalMutation();
      await ctx.f.copy_secret(
        issued.token,
        `Locator Token (CYEL1) copied; clipboard clears in ${ctx.s.desktopPreferences.clipboard_clear_seconds} seconds.`
      );
    });
    if (ctx.s.activeModal === "guardian-approval-modal" && ctx.s.sessionState === "unlocked") {
      ctx.f.renderGuardianInspectionPanel();
    }
    return;
  }

  const challengeToken = ctx.byId("guardian-challenge-token").value.trim();
  if (!challengeToken) {
    ctx.f.formError("guardian-approval-error", "Paste your contact's Step-2 CYEC1 ticket first.");
    return;
  }
  if (!matchesClaim && !(cooldownHours === 0 && requestToken && inspection && ctx.s.guardianInspectedToken === requestToken)) {
    ctx.f.formError("guardian-approval-error", "Paste and verify the CYER1 recovery request code (and confirm the 4-Word Safety Phrase) before approving a recovery share.");
    return;
  }
  await ctx.f.runForm(event.target, "Sealing Recovery Code…", async () => {
    const epoch = ctx.s.workspaceEpoch;
    const auth = ctx.f.currentAuthArgs();
    if (!matchesClaim && cooldownHours === 0 && requestToken) {
      if (!inspection || ctx.s.guardianInspectedToken !== requestToken) {
        throw new Error("Verify the CYER1 recovery request code and confirm its 4-Word Safety Phrase first.");
      }
      const started = await ctx.invoke("start_guardian_recovery_claim", {
        passId,
        requestToken,
        ...auth
      });
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      const idx = ctx.s.guardianPassesState.findIndex((entry) => entry.pass_id === passId);
      if (idx >= 0 && started?.pass) ctx.s.guardianPassesState[idx] = ctx.f.stampGuardianPassFetchedAt(started.pass);
      if (ctx.s.guardianInspectionState && started?.pass?.active_claim) {
        ctx.s.guardianInspectionState.active_claim = started.pass.active_claim;
        ctx.s.guardianInspectionState.matches_active_claim = true;
      }
    }
    const issued = await ctx.invoke("approve_guardian_recovery_share", {
      passId,
      challengeToken,
      ...auth
    });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.byId("current-password").value = "";
    ctx.byId("guardian-issued-token-label").textContent = "STEP B · RECOVERY CODE (CYRS1) READY";
    ctx.byId("guardian-issued-token").value = issued.token;
    ctx.byId("guardian-issued-token-box").hidden = false;
    await ctx.f.syncGenerationAfterLocalMutation();
    await ctx.f.copy_secret(
      issued.token,
      `Recovery Code (CYRS1) copied; clipboard clears in ${ctx.s.desktopPreferences.clipboard_clear_seconds} seconds.`
    );
  });
  if (ctx.s.activeModal === "guardian-approval-modal" && ctx.s.sessionState === "unlocked") {
    ctx.f.renderGuardianInspectionPanel();
  }
}

/**
 * Copies the issued `CYEL1-...` or `CYRS1-...` token from `#guardian-issued-token` into the
 * concealed OS clipboard.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the token is copied.
 */
export async function copyGuardianIssuedToken(ctx) {
  const token = ctx.byId("guardian-issued-token").value.trim();
  if (!token) return;
  await ctx.f.copy_secret(
    token,
    `Token copied; clipboard clears in ${ctx.s.desktopPreferences.clipboard_clear_seconds} seconds.`
  );
}

/**
 * Saves the issued `CYEL1-...` or `CYRS1-...` token from `#guardian-issued-token` to an external
 * file via `save_emergency_token_file`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after writing the token file.
 */
export async function saveGuardianIssuedToken(ctx) {
  if (ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "guardian-approval-modal") return;
  const token = ctx.byId("guardian-issued-token").value.trim();
  if (!token) return;
  const epoch = ctx.s.workspaceEpoch;
  const defaultName = token.startsWith("CYEL1-") ? "coyote-locator-reply.txt" : "coyote-recovery-share.txt";
  const outPath = await ctx.invoke("choose_save_file", {
    defaultName,
    prompt: "Save emergency recovery token file — outside your Vault Data Folder",
    enforceDefaultExtension: true
  });
  if (!outPath || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "guardian-approval-modal") return;
  if (ctx.byId("guardian-issued-token").value.trim() !== token) return;
  try {
    await ctx.invoke("save_emergency_token_file", { token, outPath });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.notify("Emergency token file saved.");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Synchronizes the disabled state of `#complete-emergency-recovery-submit` based on threshold
 * share readiness (`emergencyCeremonyState?.ready_to_complete`) and new Master Password presence.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#complete-emergency-recovery-submit.disabled`.
 */
export function syncEmergencyCompleteSubmitState(ctx) {
  const ready = Boolean(ctx.s.emergencyCeremonyState?.active && ctx.s.emergencyCeremonyState?.ready_to_complete);
  const pw = ctx.byId("emergency-new-password").value;
  const confirmPw = ctx.byId("emergency-confirm-password").value;
  ctx.byId("complete-emergency-recovery-submit").disabled = !ready || !pw || pw !== confirmPw;
}

/**
 * Renders the 3-step clean-device recovery wizard (`#emergency-recover-modal`) from
 * `emergencyCeremonyState`, restoring any saved `data_dir`, 4-Word Safety Phrase, `CYEC1` contact
 * ticket cards, and `k of t` share collection counters across restarts.
 * @param {Object|null} ceremony - `EmergencyCeremonyView` returned by `coyoted`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes all wizard step panels and challenge cards.
 */
export function renderEmergencyCeremonyState(ctx, ceremony) {
  ctx.s.emergencyCeremonyState = ceremony && ceremony.active ? ceremony : null;
  const active = Boolean(ctx.s.emergencyCeremonyState);
  ctx.byId("cancel-emergency-ceremony-btn").hidden = !active;
  ctx.byId("emergency-ceremony-active-panel").hidden = !active;
  ctx.byId("emergency-recover-step2-form").hidden = !active;
  ctx.byId("begin-emergency-ceremony-submit").textContent = active
    ? "Start Over With Selected Folder"
    : "Generate Request Code & Safety Phrase";

  if (!active) {
    ctx.byId("recover-sas-phrase").textContent = "";
    ctx.f.clearChildren(ctx.byId("emergency-challenge-cards"));
    ctx.byId("emergency-recover-step3-panel").hidden = true;
    ctx.f.syncEmergencyCompleteSubmitState();
    return;
  }

  if (ctx.s.emergencyCeremonyState.data_dir) {
    ctx.f.setPathInput("emergency-recover-data-dir", ctx.s.emergencyCeremonyState.data_dir);
  }
  if (ctx.s.emergencyCeremonyState.requester_note != null) {
    ctx.byId("emergency-recover-note").value = ctx.s.emergencyCeremonyState.requester_note;
  }
  ctx.byId("recover-sas-phrase").textContent = (ctx.s.emergencyCeremonyState.sas_words || []).join(" · ");

  const cards = ctx.byId("emergency-challenge-cards");
  ctx.f.clearChildren(cards);
  for (const ch of ctx.s.emergencyCeremonyState.challenges || []) {
    const card = ctx.doc.createElement("div");
    card.className = "card slot-card";
    const info = ctx.doc.createElement("div");
    const title = ctx.doc.createElement("strong");
    title.textContent = `Ticket for Contact #${ch.guardian_index}`;
    const fp = ctx.doc.createElement("p");
    fp.className = "fingerprint";
    fp.textContent = `Contact key: ${formatGroupedFingerprint(ch.recipient_fingerprint)}`;
    info.append(title, fp);
    if (ch.reply_received) {
      info.append(ctx.f.makeBadge("Recovery code received", true));
    }
    const actions = ctx.doc.createElement("div");
    actions.className = "security-actions";
    const copyBtn = ctx.f.makeButton(`Copy Ticket for Contact #${ch.guardian_index} (CYEC1)`, async () => {
      await ctx.f.copyPublicText(
        ch.challenge_token,
        `Ticket for Contact #${ch.guardian_index} (CYEC1) copied. Send it to Contact #${ch.guardian_index}.`
      );
    }, "primary");
    const saveBtn = ctx.f.makeButton("Save Ticket…", async () => {
      const epoch = ctx.s.workspaceEpoch;
      const outPath = await ctx.invoke("choose_save_file", {
        defaultName: `coyote-contact-${ch.guardian_index}-ticket.txt`,
        prompt: `Save Contact #${ch.guardian_index} Ticket (CYEC1) — outside your Vault Data Folder`,
        enforceDefaultExtension: true
      });
      if (!outPath || epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
      try {
        await ctx.invoke("save_emergency_token_file", { token: ch.challenge_token, outPath });
        if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
        ctx.f.notify(`Ticket saved for Contact #${ch.guardian_index}.`);
      } catch (error) {
        if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
        ctx.f.notify(ctx.f.friendlyError(error), true);
      }
    }, "secondary");
    actions.append(copyBtn, saveBtn);
    card.append(info, actions);
    cards.append(card);
  }

  const locatorApplied = Boolean(ctx.s.emergencyCeremonyState.locator_applied);
  ctx.byId("emergency-recover-step3-panel").hidden = !locatorApplied;
  if (locatorApplied) {
    const collected = (ctx.s.emergencyCeremonyState.collected_guardian_indices || []).length;
    const required = Number(ctx.s.emergencyCeremonyState.threshold || 1);
    const ready = Boolean(ctx.s.emergencyCeremonyState.ready_to_complete);
    const progress = ctx.byId("emergency-share-progress");
    progress.textContent = ready ? `${collected} of ${required} ready` : `${collected} of ${required} collected`;
    progress.classList.toggle("ready-badge", ready);
  }
  ctx.f.syncEmergencyCompleteSubmitState();
}

/**
 * Opens `#emergency-recover-modal` from `#connect-vault-modal`, configuring platform credential
 * store / biometric controls and resuming any saved `<state_dir>/emergency-recovery/active.bin`
 * ceremony automatically.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `#emergency-recover-modal` is opened and hydrated.
 */
export async function openEmergencyRecoverWizard(ctx) {
  const inheritedDir = ctx.f.pathValue("connect-data-dir") || ctx.f.findProfile(ctx.f.selectedProfileId())?.data_dir || ctx.s.inspection?.data_dir || "";
  const inheritedName = ctx.byId("connect-display-name").value || ctx.f.findProfile(ctx.f.selectedProfileId())?.display_name || "";
  ctx.f.closeModal(true);
  ctx.f.setPathInput("emergency-recover-data-dir", inheritedDir);
  ctx.byId("emergency-recover-note").value = "";
  ctx.byId("emergency-locator-input").value = "";
  ctx.byId("emergency-share-reply-input").value = "";
  ctx.byId("emergency-recover-display-name").value = inheritedName;
  ctx.byId("emergency-new-password").value = "";
  ctx.byId("emergency-confirm-password").value = "";
  const useKeychain = ctx.s.bootstrap.keychain_available !== false;
  ctx.byId("emergency-use-keychain").checked = useKeychain;
  ctx.byId("emergency-use-keychain").disabled = ctx.s.bootstrap.keychain_available === false;
  ctx.byId("emergency-use-keychain-label").textContent = `Seal new 512-bit Device Key in ${ctx.f.keychainName()}`;
  ctx.byId("emergency-manual-keyfile-row").hidden = useKeychain;
  ctx.f.setPathInput("emergency-new-keyfile", "");
  ctx.byId("emergency-biometric-row").hidden = !ctx.s.inspection?.biometric_available;
  ctx.byId("emergency-biometric-label").textContent = `Enable ${ctx.f.biometricName()} on this device`;
  ctx.byId("emergency-enable-biometric").checked = false;
  ctx.byId("emergency-recover-error").hidden = true;
  ctx.byId("emergency-recover-error").textContent = "";
  ctx.f.renderEmergencyCeremonyState(null);
  ctx.f.openModal("emergency-recover-modal");
  const epoch = ctx.s.workspaceEpoch;
  try {
    const resumed = await ctx.invoke("resume_emergency_recovery_ceremony");
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.f.renderEmergencyCeremonyState(resumed?.ceremony || null);
  } catch (_error) {
    // Keep Step 1 ready when no prior ceremony is saved.
  }
}

/**
 * Chooses the Vault Data Folder for `#emergency-recover-modal` Step 1 via native folder dialog.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after updating `#emergency-recover-data-dir`.
 */
export async function chooseEmergencyRecoverFolder(ctx) {
  const epoch = ctx.s.workspaceEpoch;
  const selected = await ctx.invoke("choose_folder", { prompt: "Choose your Coyote Vault Data Folder" });
  if (selected && epoch === ctx.s.workspaceEpoch && ctx.s.activeModal === "emergency-recover-modal") {
    ctx.f.setPathInput("emergency-recover-data-dir", selected);
    ctx.byId("emergency-recover-error").hidden = true;
  }
}

/**
 * Starts a new clean-device recovery ceremony via `begin_emergency_recovery_ceremony` and renders
 * the 4-Word Safety Phrase and `CYER1` Request Code controls.
 * @param {Event} event - Form submit event.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once Step 1 ceremony state is persisted and rendered.
 */
export async function handleBeginEmergencyCeremonySubmit(ctx, event) {
  event.preventDefault();
  const dataDir = ctx.f.pathValue("emergency-recover-data-dir");
  if (!dataDir) {
    ctx.f.formError("emergency-recover-error", "Choose your Coyote Vault Data Folder first.");
    return;
  }
  const epoch = ctx.s.workspaceEpoch;
  const submit = ctx.byId("begin-emergency-ceremony-submit");
  submit.disabled = true;
  try {
    const response = await ctx.invoke("begin_emergency_recovery_ceremony", {
      dataDir,
      requesterNote: ctx.f.optional(ctx.byId("emergency-recover-note").value)
    });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.byId("emergency-recover-error").hidden = true;
    ctx.f.renderEmergencyCeremonyState(response.ceremony);
    ctx.f.refreshLockedCeremonyResumeBanner();
    ctx.f.notify("Recovery ceremony started. Send the CYER1 Request Code to your trusted contacts and read your 4-Word Safety Phrase on a live call.");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.f.formError("emergency-recover-error", ctx.f.friendlyError(error));
  } finally {
    submit.disabled = false;
  }
}

/**
 * Copies the active ceremony's `CYER1-...` Request Code to the clipboard.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `CYER1` is copied.
 */
export async function copyEmergencyRequestCode(ctx) {
  const token = ctx.s.emergencyCeremonyState?.request_token;
  if (!token) return;
  await ctx.f.copyPublicText(token, "Request Code (CYER1) copied. Send it to your trusted contacts.");
}

/**
 * Saves the active ceremony's `CYER1-...` Request Code to an external text file.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the request file is written.
 */
export async function saveEmergencyRequestFile(ctx) {
  const token = ctx.s.emergencyCeremonyState?.request_token;
  if (!token || ctx.s.activeModal !== "emergency-recover-modal") return;
  const epoch = ctx.s.workspaceEpoch;
  const outPath = await ctx.invoke("choose_save_file", {
    defaultName: "coyote-recovery-request.txt",
    prompt: "Save Recovery Request Code (CYER1) — outside your Vault Data Folder",
    enforceDefaultExtension: true
  });
  if (!outPath || epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
  try {
    await ctx.invoke("save_emergency_token_file", { token, outPath });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.f.notify("Recovery Request file saved.");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.f.formError("emergency-recover-error", ctx.f.friendlyError(error));
  }
}

/**
 * Loads a `CYEL1-...` Locator Token file into `#emergency-locator-input`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after reading the Locator Token file.
 */
export async function loadEmergencyLocatorFile(ctx) {
  const epoch = ctx.s.workspaceEpoch;
  const selected = await ctx.invoke("choose_file", { prompt: "Choose a Locator Token file (CYEL1)" });
  if (!selected || epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
  try {
    const token = await ctx.invoke("read_emergency_token_file", { path: selected });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.byId("emergency-locator-input").value = token;
    ctx.byId("emergency-recover-error").hidden = true;
  } catch (error) {
    ctx.f.formError("emergency-recover-error", ctx.f.friendlyError(error));
  }
}

/**
 * Applies a Step-2 `CYEL1-...` Locator Token via `apply_emergency_locator_token`, scanning
 * `data_dir` locally for `<0x07>.bin` and rendering per-contact `CYEC1` challenge cards.
 * @param {Event} event - Form submit event.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once challenge cards are extracted and displayed.
 */
export async function handleApplyEmergencyLocatorSubmit(ctx, event) {
  event.preventDefault();
  const locatorToken = ctx.byId("emergency-locator-input").value.trim();
  if (!locatorToken) {
    ctx.f.formError("emergency-recover-error", "Paste or load a CYEL1 Locator Token from any 1 trusted contact.");
    return;
  }
  const epoch = ctx.s.workspaceEpoch;
  const submit = ctx.byId("apply-emergency-locator-submit");
  submit.disabled = true;
  try {
    const response = await ctx.invoke("apply_emergency_locator_token", { locatorToken });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.byId("emergency-locator-input").value = "";
    ctx.byId("emergency-recover-error").hidden = true;
    ctx.f.renderEmergencyCeremonyState(response.ceremony);
    ctx.f.refreshLockedCeremonyResumeBanner();
    ctx.f.notify("Emergency Capsule located locally. Copy each contact's CYEC1 ticket for Step 3.");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.f.formError("emergency-recover-error", ctx.f.friendlyError(error));
  } finally {
    submit.disabled = false;
  }
}

/**
 * Loads a Step-3 `CYRS1-...` Share Reply file into `#emergency-share-reply-input`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after reading the Share Reply file.
 */
export async function loadEmergencyShareFile(ctx) {
  const epoch = ctx.s.workspaceEpoch;
  const selected = await ctx.invoke("choose_file", { prompt: "Choose a Contact Recovery Code file (CYRS1)" });
  if (!selected || epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
  try {
    const token = await ctx.invoke("read_emergency_token_file", { path: selected });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.byId("emergency-share-reply-input").value = token;
    ctx.byId("emergency-recover-error").hidden = true;
  } catch (error) {
    ctx.f.formError("emergency-recover-error", ctx.f.friendlyError(error));
  }
}

/**
 * Submits a Step-3 `CYRS1-...` Share Reply token via `submit_emergency_share_reply` and updates
 * `k of t` progress.
 * @param {Event} event - Form submit event.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the share reply is validated and recorded.
 */
export async function handleSubmitEmergencyShareSubmit(ctx, event) {
  event.preventDefault();
  const replyToken = ctx.byId("emergency-share-reply-input").value.trim();
  if (!replyToken) {
    ctx.f.formError("emergency-recover-error", "Paste or load a CYRS1 recovery code from a trusted contact.");
    return;
  }
  const epoch = ctx.s.workspaceEpoch;
  const submit = ctx.byId("submit-emergency-share-btn");
  submit.disabled = true;
  try {
    const response = await ctx.invoke("submit_emergency_share_reply", { replyToken });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.byId("emergency-share-reply-input").value = "";
    ctx.byId("emergency-recover-error").hidden = true;
    ctx.f.renderEmergencyCeremonyState(response.ceremony);
    ctx.f.refreshLockedCeremonyResumeBanner();
    const collected = (response.ceremony?.collected_guardian_indices || []).length;
    const required = Number(response.ceremony?.threshold || 1);
    ctx.f.notify(response.ceremony?.ready_to_complete
      ? `All ${required} required recovery codes verified! Choose a new Master Password below.`
      : `Recovery code verified (${collected} of ${required} collected).`);
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.f.formError("emergency-recover-error", ctx.f.friendlyError(error));
  } finally {
    submit.disabled = false;
  }
}

/**
 * Completes clean-device recovery via `complete_emergency_recovery`, cuts over to a fresh blind
 * sync channel + refreshed `0x07` capsule under the new Master Password, unlocks the recovered
 * workspace, and opens `#recovery-qr-preview-modal` in rotation-finalization mode so saving/closing
 * purges the old channel (`finalize_recovery_kit_rotation`).
 * @param {Event} event - Form submit event.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once recovery cutover completes and the new CYQ1 sheet opens.
 */
export async function handleCompleteEmergencyRecoverySubmit(ctx, event) {
  event.preventDefault();
  if (!ctx.s.emergencyCeremonyState?.ready_to_complete) {
    ctx.f.formError("emergency-recover-error", "Collect all required CYRS1 recovery codes before completing recovery.");
    return;
  }
  const newPassword = ctx.byId("emergency-new-password").value;
  if (!newPassword || newPassword !== ctx.byId("emergency-confirm-password").value) {
    ctx.f.formError("emergency-recover-error", "New Master Password entries must match.");
    return;
  }
  const rememberInKeychain = ctx.byId("emergency-use-keychain").checked;
  const keyfilePath = rememberInKeychain ? null : (ctx.f.pathValue("emergency-new-keyfile") || null);
  const biometricRequested = Boolean(ctx.byId("emergency-enable-biometric").checked);
  const submit = ctx.byId("complete-emergency-recovery-submit");
  submit.disabled = true;
  submit.textContent = "Reconstructing vault & rotating blind sync channel…";
  try {
    const response = await ctx.invoke("complete_emergency_recovery", {
      displayName: ctx.f.optional(ctx.byId("emergency-recover-display-name").value),
      newMasterPassword: newPassword,
      rememberInKeychain,
      keyfilePath,
      enrollBiometric: biometricRequested
    });
    if (response.used_keychain) {
      ctx.f.setPathInput("unlock-keyfile", "");
      ctx.f.setPathInput("current-keyfile", "");
    } else if (response.keyfile_path) {
      ctx.f.rememberKeyfile(response.keyfile_path);
    }
    ctx.f.closeModal();
    ctx.s.userSwitchedVault = false;
    ctx.byId("unlock-profile-id").value = response.profile.profile_id;
    const postEpoch = ctx.s.workspaceEpoch;
    await Promise.all([ctx.f.refreshProfiles(), ctx.f.refreshStatus(), ctx.f.inspectSelectedProfile()]);
    if (postEpoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.s.pendingRotatedKitNeedsFinalize = true;
    if (!response.used_keychain && response.keyfile_path) {
      ctx.f.showEmergency({
        stored_in_keychain: false,
        keyfile_path: response.keyfile_path,
        recovery_qr: response.recovery_qr
      });
    } else {
      ctx.f.showRecoveryKit(response.recovery_qr);
    }
    ctx.f.notify(`Vault recovered (${response.imported_items} item(s), ${response.imported_files} encrypted file(s)). Save your new CYQ1 Recovery Kit to retire the old sync channel.`);
  } catch (error) {
    ctx.f.formError("emergency-recover-error", ctx.f.friendlyError(error));
  } finally {
    ctx.byId("emergency-new-password").value = "";
    ctx.byId("emergency-confirm-password").value = "";
    submit.textContent = "Recover Vault & Mint New CYQ1 Kit";
    ctx.f.syncEmergencyCompleteSubmitState();
  }
}

/**
 * Cancels the active clean-device recovery ceremony (`cancel_emergency_recovery_ceremony`),
 * zero-wiping `<state_dir>/emergency-recovery/active.bin` and resetting the wizard to Step 1.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `active.bin` is cleared.
 */
export async function cancelActiveEmergencyCeremony(ctx) {
  const epoch = ctx.s.workspaceEpoch;
  try {
    await ctx.invoke("cancel_emergency_recovery_ceremony");
    if (epoch !== ctx.s.workspaceEpoch) return;
    if (ctx.byId("emergency-resume-banner")) ctx.byId("emergency-resume-banner").hidden = true;
    if (ctx.s.activeModal === "emergency-recover-modal") {
      ctx.byId("emergency-locator-input").value = "";
      ctx.byId("emergency-share-reply-input").value = "";
      ctx.f.renderEmergencyCeremonyState(null);
    }
    ctx.f.notify("Saved recovery ceremony cleared from this device.");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.activeModal !== "emergency-recover-modal") return;
    ctx.f.formError("emergency-recover-error", ctx.f.friendlyError(error));
  }
}
