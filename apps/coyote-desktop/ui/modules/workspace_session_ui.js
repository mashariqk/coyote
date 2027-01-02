// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Stateless authentication view rendering, modal lifecycle, secret scrubbing, degraded-daemon outage protection, clipboard/secret copy helpers, and shared UI primitives for Coyote Desktop.
 *
 * Stateless ES module: never caches `window`, `document`, or DOM nodes at module
 * evaluation time so auxiliary-window boots (`?aux_mini_boot=1`) remain isolated.
 */

/**
 * Creates a `<td>` table cell populated exclusively via `textContent`.
 * @param {string} text - Plaintext cell content.
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLTableCellElement} Newly constructed `<td>` element.
 */
export function makeCell(ctx, text) {
  const cell = ctx.doc.createElement("td");
  cell.textContent = text;
  return cell;
}

/**
 * Constructs a `<button type="button">` element with safe `textContent` labeling and attaches a
 * click event listener.
 * @param {string} label - Button caption assigned via `textContent`.
 * @param {Function} handler - Click event callback attached to the button.
 * @param {string} [className="secondary"] - CSS class string applied to the button.
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLButtonElement} Configured button element.
 */
export function makeButton(ctx, label, handler, className = "secondary") {
  const button = ctx.doc.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = label;
  button.addEventListener("click", handler);
  return button;
}

/**
 * Cancels any pending two-step delete confirmation timeout on `button` and restores its original
 * label and non-confirming visual state.
 * @param {HTMLButtonElement|null} button - Destructive action button to reset.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Clears `deleteTimers` state and `dataset.deleteConfirming` on `button`.
 */
export function resetDeleteButton(ctx, button) {
  if (!button) return;
  const timer = ctx.c.deleteTimers.get(button);
  if (timer) clearTimeout(timer);
  ctx.c.deleteTimers.delete(button);
  if (button.dataset.deleteLabel) button.textContent = button.dataset.deleteLabel;
  delete button.dataset.deleteConfirming;
  button.classList.remove("delete-confirm");
}

/**
 * Implements a two-click inline destructive confirmation pattern (replacing native browser
 * confirmation dialogs): arms `"Confirm delete"` for 4 seconds on first click and runs `action`
 * on the second click.
 * @param {HTMLButtonElement} button - Delete button tracking confirmation state.
 * @param {Function} action - Destructive callback executed once the second click confirms.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Either arms confirmation state or resets the button and invokes `action()`.
 */
export function requestDelete(ctx, button, action) {
  if (button.dataset.deleteConfirming !== "true") {
    button.dataset.deleteLabel = button.textContent;
    button.dataset.deleteConfirming = "true";
    button.textContent = "Confirm delete";
    button.classList.add("delete-confirm");
    ctx.c.deleteTimers.set(button, setTimeout(() => ctx.f.resetDeleteButton(button), 4000));
    return;
  }
  ctx.f.resetDeleteButton(button);
  action();
}

/**
 * Creates a `<span>` pill badge element with optional `"current"` highlight styling.
 * @param {string} text - Badge caption assigned via `textContent`.
 * @param {boolean} [current=false] - Whether to include the `"current"` modifier class.
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLSpanElement} Newly created `.badge` span element.
 */
export function makeBadge(ctx, text, current = false) {
  const badge = ctx.doc.createElement("span");
  badge.className = current ? "badge current" : "badge";
  badge.textContent = text;
  return badge;
}

/**
 * Clones `#eye-toggle-template`, assigns a unique ID to `input` if needed, wires the toggle's
 * `data-toggle-password` target, and binds secret reveal/hide behavior via `bindEyeToggle`.
 * @param {HTMLInputElement|HTMLTextAreaElement} input - Secret form control to pair with an eye toggle.
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLButtonElement} Configured `.eye-toggle` button element.
 */
export function makeEyeToggle(ctx, input) {
  if (!input.id) {
    ctx.s.secretInputSequence += 1;
    input.id = `dynamic-secret-${ctx.s.secretInputSequence}`;
  }
  const button = ctx.byId("eye-toggle-template").content.firstElementChild.cloneNode(true);
  button.dataset.togglePassword = input.id;
  ctx.f.bindEyeToggle(button);
  return button;
}

/**
 * Initializes a secret `<input>` or `<textarea>` in `#item-form`, recording whether an encrypted
 * value is already stored (`dataset.present`), clearing `dataset.dirty`, and setting a masked
 * placeholder when unrevealed secret data exists on the item.
 * @param {string} id - DOM ID of the secret form control.
 * @param {string|null|undefined} value - Plaintext secret value if loaded/new, or empty/null when unrevealed.
 * @param {boolean} present - Whether an encrypted secret value currently exists in the vault item.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Mutates the target input's value, `dataset.present`, `dataset.dirty`, and placeholder.
 */
export function setSecretField(ctx, id, value, present) {
  const input = ctx.byId(id);
  input.value = value || "";
  input.dataset.present = String(Boolean(present));
  delete input.dataset.dirty;
  input.placeholder = present ? "•••••••••••• (stored — use the eye icon or type to replace)" : "";
}

/**
 * Invalidates active clipboard countdown generations, invokes `clear_clipboard` on the Tauri
 * bridge to scrub any copied secret from the OS clipboard, and hides `#clipboard-timer-pill`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Triggers native clipboard clear and resets countdown UI state.
 */
export function scrubActiveClipboardState(ctx) {
  ctx.s.copyGeneration += 1;
  ctx.invoke("clear_clipboard").catch(() => {});
  ctx.f.hideClipboardCountdown();
}

/**
 * Exits compact mini-launcher mode on the main window if active, removing `.compact-quick-access`
 * styling and restoring standard window dimensions via `set_quick_access_window`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Resets `compactWindow` and notifies the Tauri window controller.
 */
export function exitCompactWindowIfNeeded(ctx) {
  if (!ctx.s.compactWindow) return;
  ctx.s.compactWindow = false;
  ctx.doc.body.classList.remove("compact-quick-access");
  ctx.invoke("set_quick_access_window", { compact: false, alwaysOnTop: false }).catch(() => {});
}

/**
 * Cancels any scheduled exponential-backoff `daemon_status` reconnection timer during transient
 * daemon unavailability.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Clears `degradedRetryTimer` if active.
 */
export function clearDegradedRetryTimer(ctx) {
  if (ctx.s.degradedRetryTimer) {
    clearTimeout(ctx.s.degradedRetryTimer);
    ctx.s.degradedRetryTimer = null;
  }
}

/**
 * Clears transient daemon-outage retry timers, resets `consecutiveStatusFailures` and
 * `daemonDegraded`, and hides `#workspace-degraded-banner`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Restores normal connected workspace banner state.
 */
export function resetDegradedWorkspaceState(ctx) {
  ctx.f.clearDegradedRetryTimer();
  ctx.s.consecutiveStatusFailures = 0;
  ctx.s.daemonDegraded = false;
  if (ctx.byId("workspace-degraded-banner")) ctx.byId("workspace-degraded-banner").hidden = true;
  if (ctx.byId("degraded-discard-draft")) ctx.byId("degraded-discard-draft").hidden = true;
}

/**
 * Conceals revealed read-only secrets (live TOTP, clipboard timer pill, Large Type modal,
 * Coyote Drop modals, and revealed Inspector secret rows) after repeated daemon status failures
 * while leaving any open `#item-form` draft intact.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Hides transient read-only secrets and re-renders a masked Inspector if open.
 */
export function hideRevealedReadOnlySecretsForOutage(ctx) {
  ctx.f.stopTotp();
  ctx.f.hideClipboardCountdown();
  if (ctx.s.activeModal === "large-type-modal") {
    ctx.f.closeModal();
  } else {
    ctx.f.clearLargeType();
  }
  if (ctx.s.activeModal === "coyote-drop-create-modal" || ctx.s.activeModal === "coyote-drop-open-modal") {
    ctx.f.closeModal();
  } else {
    ctx.f.scrubCoyoteDropModals();
  }
  if (ctx.c.revealedInspectorFields.size > 0) {
    ctx.c.revealedInspectorFields.clear();
    if (ctx.f.hasOpenItemDraft() || !ctx.s.currentItem || ctx.byId("inspector-content").hidden) return;
    ctx.f.renderInspector();
  }
}

/**
 * Schedules an exponential-backoff `refreshStatus()` retry (1 s up to 8 s) guarded by
 * `workspaceEpoch` and `lockTransitionEpoch` while the unlocked workspace awaits daemon recovery.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Arms `degradedRetryTimer` when `sessionState === "unlocked"`.
 */
export function scheduleDegradedStatusRetry(ctx) {
  ctx.f.clearDegradedRetryTimer();
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const lockEpoch = ctx.s.lockTransitionEpoch;
  const delayMs = Math.min(8000, 1000 * (2 ** Math.max(0, Math.min(3, ctx.s.consecutiveStatusFailures - 1))));
  ctx.s.degradedRetryTimer = setTimeout(() => {
    ctx.s.degradedRetryTimer = null;
    if (epoch !== ctx.s.workspaceEpoch || lockEpoch !== ctx.s.lockTransitionEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.refreshStatus();
  }, delayMs);
}

/**
 * Handles an IPC failure while unlocked: immediately transitions to the Velocity Guard lock
 * screen if rapid bulk secret access was detected, or enters degraded reconnection mode that
 * preserves any open `#item-form` draft while hiding revealed read-only secrets after 3 failures.
 * @param {*} error - Error object or message rejected by a Tauri IPC command.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#workspace-degraded-banner` and schedules status retry or harvest-locks.
 */
export function handleTransientWorkspaceFailure(ctx, error) {
  const text = String(error || "");
  if (
    text.includes("rapid bulk secret access") ||
    text.includes("unusual rapid access") ||
    text.includes("Rapid automated secret access was blocked") ||
    text.includes("rapid automated secret access blocked")
  ) {
    ctx.f.handleHarvestLockTransition();
    return;
  }
  ctx.s.consecutiveStatusFailures += 1;
  ctx.s.daemonDegraded = true;
  ctx.byId("state-label").textContent = "Reconnecting…";
  ctx.byId("state-dot").style.background = "#edb163";
  const banner = ctx.byId("workspace-degraded-banner");
  const title = ctx.byId("workspace-degraded-title");
  const detail = ctx.byId("workspace-degraded-detail");
  const discardBtn = ctx.byId("degraded-discard-draft");
  if (ctx.s.consecutiveStatusFailures >= 3) {
    ctx.f.hideRevealedReadOnlySecretsForOutage();
    if (title) title.textContent = "Background service connection is still unavailable.";
    if (detail) {
      detail.textContent = ctx.f.hasOpenItemDraft()
        ? `Revealed secrets were hidden for safety. Your ${ctx.s.itemFormDirty ? "unsaved draft" : "open editor"} stays preserved until reconnection or explicit discard.`
        : "Revealed secrets were hidden for safety while Coyote keeps retrying automatically.";
    }
    if (discardBtn) {
      discardBtn.textContent = ctx.f.hasOpenItemDraft() ? "Discard Unsaved Draft & Reset" : "Reset Workspace View";
      discardBtn.hidden = false;
    }
  } else {
    if (title) title.textContent = "Reconnecting to Coyote background service…";
    if (detail) detail.textContent = "Your open view and unsaved changes are preserved while Coyote reconnects.";
    if (discardBtn) discardBtn.hidden = true;
  }
  if (banner) banner.hidden = false;
  ctx.f.scheduleDegradedStatusRetry();
}

/**
 * Explicitly discards any preserved `#item-form` draft during a prolonged daemon outage, scrubs
 * all in-memory and DOM secrets, closes modals, and switches to `#auth-view` with `#daemon-error`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs workspace state and displays the service-unavailable screen.
 */
export function discardDraftAndExitDegradedWorkspace(ctx) {
  ctx.f.resetDegradedWorkspaceState();
  ctx.f.exitCompactWindowIfNeeded();
  ctx.f.scrubAllSecrets();
  ctx.f.closeAllModals(true);
  ctx.s.sessionState = null;
  ctx.s.currentStatus = null;
  ctx.byId("vault-switcher").hidden = true;
  ctx.f.closeVaultSwitcherMenu();
  ctx.byId("state-label").textContent = "Service unavailable";
  ctx.byId("state-dot").style.background = "#f0879b";
  ctx.byId("navigation").hidden = true;
  ctx.byId("lock-button").hidden = true;
  if (ctx.byId("header-workspace-tools")) ctx.byId("header-workspace-tools").hidden = true;
  if (ctx.byId("header-lock-group")) ctx.byId("header-lock-group").hidden = true;
  if (ctx.byId("require-password-lock-button")) ctx.byId("require-password-lock-button").hidden = true;
  ctx.f.showView("auth");
  ctx.byId("auth-tabs").hidden = true;
  ctx.byId("unlock-panel").hidden = true;
  ctx.byId("init-panel").hidden = true;
  ctx.byId("daemon-error").hidden = false;
  ctx.byId("daemon-error-detail").textContent = "Make sure Coyote can start its local background service, then try again.";
}

/**
 * Updates `#velocity-warning-banner` when `recent_secret_targets_in_window` reaches 7..9 distinct
 * secret targets within 10 seconds, warning the user to pause before target #10 triggers an
 * automatic Anti-Harvesting Velocity Guard lock.
 * @param {Object|null} status - Latest daemon status snapshot containing velocity window counts.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Toggles `#velocity-warning-banner` and emits a toast when the count climbs.
 */
export function updateVelocitySlowdownBanner(ctx, status) {
  const banner = ctx.byId("velocity-warning-banner");
  const textEl = ctx.byId("velocity-warning-text");
  const count = ctx.s.sessionState === "unlocked" ? Number(status?.recent_secret_targets_in_window || 0) : 0;
  if (count >= 7 && count < 10) {
    const message = `Rapid secret access (${count} of 10 in 10s) — pause briefly to avoid automatic security lock.`;
    if (textEl) textEl.textContent = message;
    if (banner) banner.hidden = false;
    if (count > ctx.s.lastVelocityWarningCount) {
      ctx.f.notify(message);
    }
    ctx.s.lastVelocityWarningCount = count;
  } else {
    ctx.s.lastVelocityWarningCount = 0;
    if (banner) banner.hidden = true;
  }
}

/**
 * Triggers an immediate `refreshStatus()` poll after a secret reveal, copy, TOTP fetch, or
 * password-history read so velocity warnings and Velocity Guard lock transitions surface promptly.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Initiates an asynchronous daemon status refresh when unlocked.
 */
export function checkVelocityAfterSecretAccess(ctx) {
  if (ctx.s.sessionState === "unlocked") {
    ctx.f.refreshStatus();
  }
}

/**
 * Performs a comprehensive workspace security scrub on lock, profile switch, or fatal daemon
 * disconnect: increments `lockTransitionEpoch` and `workspaceEpoch`, clears all `[data-secret]`
 * inputs, QR canvases, cameras, clipboards, generators, Large Type tiles, Lookout reports,
 * harvest modals, paged/indexed item caches, and rendered lists.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Zeroes all sensitive DOM controls, timers, and in-memory item collections.
 */
export function scrubAllSecrets(ctx) {
  ctx.s.lockTransitionEpoch += 1;
  ctx.s.workspaceEpoch += 1;
  ctx.f.resetDegradedWorkspaceState();
  ctx.s.lastVelocityWarningCount = 0;
  if (ctx.byId("velocity-warning-banner")) ctx.byId("velocity-warning-banner").hidden = true;
  ctx.s.onboardingRecoveryQr = null;
  ctx.s.pendingRotatedKitNeedsFinalize = false;
  ctx.s.retrievingPendingRotatedKit = false;
  ctx.s.pendingDraftReturnToVault = false;
  ctx.s.integrationCapabilities = null;
  ctx.s.verifiedSimpleLoginMailboxes = [];
  ctx.s.simpleLoginVerifySeq += 1;
  ctx.s.pendingClearSimpleLoginKey = false;
  ctx.s.pendingClearHibpKey = false;
  ctx.s.pendingClearRawDumpPath = false;
  ctx.s.lastAutoSavedSimpleLoginSignature = "";
  ctx.s.browserPairingsRefreshSeq += 1;
  ctx.s.browserPairingsState = [];
  ctx.f.scrubBrowserPairingTicketDom();
  if (ctx.byId("browser-pairings-badge")) {
    ctx.byId("browser-pairings-badge").textContent = "0 paired";
    ctx.byId("browser-pairings-badge").classList.remove("ready-badge");
  }
  if (ctx.byId("browser-pairings-list")) {
    ctx.f.clearChildren(ctx.byId("browser-pairings-list"));
    ctx.byId("browser-pairings-list").hidden = true;
  }
  ctx.s.pendingUnsavedDiscardAction = null;
  ctx.f.clearPendingLinkFilterTimers();
  if (ctx.byId("preferences-draft-return-bar")) ctx.byId("preferences-draft-return-bar").hidden = true;
  ctx.f.closeFolderContextMenu();
  ctx.f.closeAliasPopover(false);
  ctx.doc.querySelectorAll("[data-secret]").forEach((element) => { element.value = ""; });
  ctx.byId("current-yubikey-serial").value = "";
  ctx.f.setPathInput("current-keyfile", "");
  ctx.f.setPathInput("emergency-keyfile-path", "");
  ctx.f.resetAllPasswordVisibility();
  ctx.f.stopRecoveryCamera();
  ctx.f.scrubRecoveryQr();
  ctx.byId("connect-recovery-key").value = "";
  ctx.byId("connect-master-password").value = "";
  ctx.s.itemFormHydrated = true;
  ctx.f.scrubQuickAccessDetail();
  ctx.f.scrubDetail();
  ctx.f.scrubActiveClipboardState();
  ctx.f.clearGenerator();
  ctx.f.clearLargeType();
  ctx.f.scrubLookoutDom();
  ctx.f.scrubHarvestIncidentModal();
  ctx.f.scrubCoyoteDropModals();
  ctx.c.revealedInspectorFields.clear();
  ctx.s.allItems = [];
  ctx.s.allFiles = [];
  ctx.s.allVaultFiles = [];
  ctx.s.filesRenderLimit = ctx.c.FILES_PAGE_SIZE;
  ctx.s.filesTableDirty = false;
  ctx.f.clearChildren(ctx.byId("file-list"));
  ctx.s.allFolders = [];
  ctx.s.allPersonalFolders = [];
  ctx.s.filteredItems = [];
  ctx.s.currentTags = [];
  ctx.s.quickAccessResults = [];
  ctx.c.itemsById.clear();
  ctx.c.itemArrayIndexById.clear();
  ctx.c.incomingLinksById.clear();
  ctx.s.pagedVaultMode = false;
  ctx.s.pagedTotalMatched = 0;
  ctx.s.pagedScopeTotal = 0;
  ctx.s.pagedTotalItems = 0;
  ctx.s.pagedSelectedIndex = null;
  ctx.s.pagedPrevItemId = null;
  ctx.s.pagedNextItemId = null;
  ctx.s.pagedFirstActiveItemId = null;
  ctx.s.pagedQuerySeq += 1;
  ctx.s.pagedScrollInFlightCount = 0;
  ctx.s.pagedScrollPendingCheck = false;
  ctx.s.pagedFileParentSeq += 1;
  ctx.s.pagedItemLinkSeq += 1;
  ctx.s.pagedQuickAccessSeq += 1;
  ctx.s.pagedLookoutHydrateSeq += 1;
  ctx.c.pagedWindowItems.clear();
  ctx.c.missingSummaryIds.clear();
  ctx.s.indexedEntries = [];
  ctx.s.cachedSortOrder = { sortBy: "", indices: [] };
  ctx.s.sidebarMetrics = {
    activeCount: 0,
    favoriteCount: 0,
    trashCount: 0,
    byCategory: new Map(),
    byPersonalFolder: new Map(),
    tagCounts: new Map(),
    sortedTags: []
  };
  ctx.byId("item-search").value = "";
  ctx.byId("clear-search").hidden = true;
  ctx.f.clearChildren(ctx.byId("item-list"));
  ctx.f.clearChildren(ctx.byId("file-list"));
  ctx.f.clearChildren(ctx.byId("folder-list"));
  ctx.f.clearChildren(ctx.byId("slot-list"));
  ctx.f.clearChildren(ctx.byId("import-preview"));
  ctx.byId("import-preview").hidden = true;
  if (ctx.byId("import-kdbx-preview")) {
    ctx.f.clearChildren(ctx.byId("import-kdbx-preview"));
    ctx.byId("import-kdbx-preview").hidden = true;
  }
  ctx.f.setPathInput("import-kdbx-path", "");
  ctx.f.setPathInput("import-kdbx-keyfile", "");
  ctx.s.cxfPreviewGeneration += 1;
  ctx.s.cxfPreviewHasImportable = false;
  ctx.s.cxfPreviewInFlight = false;
  ctx.s.cxfCommitGeneration += 1;
  ctx.s.cxfCommitInFlight = false;
  if (ctx.byId("import-cxf-preview")) {
    ctx.f.clearChildren(ctx.byId("import-cxf-preview"));
    ctx.byId("import-cxf-preview").hidden = true;
  }
  ctx.f.setPathInput("import-cxf-path", "");
  if (ctx.byId("choose-cxf-file")) ctx.byId("choose-cxf-file").disabled = false;
  if (ctx.byId("import-cxf-passphrase")) {
    ctx.byId("import-cxf-passphrase").value = "";
    ctx.byId("import-cxf-passphrase").disabled = false;
  }
  ctx.f.clearChildren(ctx.byId("home-advisories"));
  ctx.byId("home-advisories").hidden = true;
  ctx.f.scrubEmergencyRecoveryDomAndState();
}

/**
 * Toggles `#auth-view` between `"unlock"` (`#unlock-panel`) and `"init"` (`#init-panel`), forcing
 * `"init"` mode automatically when no registered vault profiles or inspectable vault exist yet.
 * @param {string} mode - Requested authentication tab (`"unlock"` or `"init"`).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates auth panel visibility, tab `aria-selected` states, and `#view-title`.
 */
export function selectAuthMode(ctx, mode) {
  ctx.f.clearNotices();
  ctx.s.authMode = mode;
  const canUnlock = ctx.s.registeredProfiles.length > 0 || Boolean(ctx.s.inspection?.vault_exists);
  const unlock = mode === "unlock" && canUnlock;
  if (mode === "unlock" && !canUnlock) ctx.s.authMode = "init";
  ctx.byId("unlock-panel").hidden = !unlock;
  ctx.byId("init-panel").hidden = unlock;
  ctx.byId("show-unlock").disabled = !canUnlock;
  ctx.byId("show-unlock").classList.toggle("active", unlock);
  ctx.byId("show-init").classList.toggle("active", !unlock);
  ctx.byId("show-unlock").setAttribute("aria-selected", String(unlock));
  ctx.byId("show-init").setAttribute("aria-selected", String(!unlock));
  ctx.byId("view-title").textContent = unlock ? "Unlock your vault" : "Create your vault";
}

/**
 * Fetches the multi-vault profile registry via `list_profiles`, initializes `#unlock-profile-id`
 * if unset, and refreshes the lock-screen quick-switch pills.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<Array<Object>>} Resolves to the updated `registeredProfiles` array.
 */
export async function refreshProfiles(ctx) {
  const response = await ctx.invoke("list_profiles");
  ctx.s.registeredProfiles = Array.isArray(response?.profiles) ? response.profiles : [];
  if (!ctx.byId("unlock-profile-id").value && ctx.s.registeredProfiles.length > 0) {
    const active = ctx.s.registeredProfiles.find((entry) => entry.active) || ctx.s.registeredProfiles[0];
    ctx.byId("unlock-profile-id").value = active.profile_id;
  }
  ctx.f.renderVaultQuickSwitch();
  return ctx.s.registeredProfiles;
}

/**
 * Inspects the currently selected vault profile via `inspect_profile` to discover OS keychain
 * Device Key enrollment, detected `.key` paths, YubiKey requirements, and biometric availability,
 * then updates `#auth-view` via `renderAuth()`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<Object>} Resolves to the latest profile `inspection` metadata object.
 */
export async function inspectSelectedProfile(ctx) {
  const response = await ctx.invoke("inspect_profile", { profileId: ctx.f.selectedProfileId() });
  ctx.s.inspection = response.inspection;
  if (ctx.s.inspection.profile_id) {
    ctx.byId("unlock-profile-id").value = ctx.s.inspection.profile_id;
  }
  if (ctx.f.pathValue("unlock-keyfile") && (ctx.s.inspection.keychain_key_enrolled || !(await ctx.invoke("path_is_regular_file", { targetPath: ctx.f.pathValue("unlock-keyfile") })))) {
    ctx.f.setPathInput("unlock-keyfile", "");
    ctx.f.setPathInput("current-keyfile", "");
  }
  if (ctx.s.inspection.detected_keyfile_path && !ctx.s.inspection.keychain_key_enrolled && !ctx.f.pathValue("unlock-keyfile")) {
    ctx.f.setPathInput("unlock-keyfile", ctx.s.inspection.detected_keyfile_path);
  }
  ctx.byId("unlock-yubikey").checked = Boolean(ctx.s.inspection.password_only_yubikey);
  ctx.f.renderAuth();
  return ctx.s.inspection;
}

/**
 * Updates `title` and `aria-label` tooltips on Quick Lock (`#lock-button`) and Deep Lock
 * (`#require-password-lock-button`) with platform shortcuts and biometric availability context.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Mutates lock button accessibility labels and tooltips.
 */
export function syncLockControlTooltips(ctx) {
  const lockBtn = ctx.byId("lock-button");
  const deepBtn = ctx.byId("require-password-lock-button");
  const quickShortcut = ctx.s.bootstrap.platform === "macos" ? "⌘L" : "Ctrl+L";
  const deepShortcut = ctx.s.bootstrap.platform === "macos" ? "⌥⌘L" : "Alt+Ctrl+L";
  const canQuickResume = Boolean(
    ctx.s.inspection?.biometric_available &&
    ctx.s.inspection?.biometric_enrolled &&
    !ctx.s.desktopPreferences.lock_requires_password
  );
  if (lockBtn) {
    const label = canQuickResume
      ? `Quick Lock — Unlock with ${ctx.f.biometricName()} (${quickShortcut})`
      : `Lock Vault (${quickShortcut})`;
    lockBtn.title = label;
    lockBtn.setAttribute("aria-label", label);
  }
  if (deepBtn) {
    const deepLabel = `Deep Lock — Require Master Password (${deepShortcut})`;
    deepBtn.title = deepLabel;
    deepBtn.setAttribute("aria-label", "Deep Lock and require Master Password");
  }
}

/**
 * Renders `#auth-view` from `inspection`, `currentStatus`, and `bootstrap`, controlling Velocity
 * Guard and periodic Master Password banners, biometric hero vs Master Password form visibility,
 * OS credential store vs `.key` file readiness pills, and two-factor vault creation copy.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes all lock-screen and vault-initialization DOM controls.
 */
export function renderAuth(ctx) {
  if (!ctx.s.inspection) return;
  const activeProfileId = ctx.s.inspection.profile_id || ctx.f.selectedProfileId();
  const harvestLocked = ctx.s.currentStatus?.last_lock_reason?.kind === "harvest_guard" && (!ctx.s.harvestLockedProfileId || activeProfileId === ctx.s.harvestLockedProfileId);
  ctx.byId("unlock-harvest-banner").hidden = !harvestLocked;
  const passwordRequired = !harvestLocked && (
    Boolean(ctx.s.inspection.master_password_required) ||
    ["master_password_required", "master_password_periodic"].includes(ctx.s.currentStatus?.last_lock_reason?.kind)
  );
  if (ctx.byId("unlock-password-required-banner")) {
    ctx.byId("unlock-password-required-banner").hidden = !passwordRequired;
    const periodic = ctx.s.currentStatus?.last_lock_reason?.kind === "master_password_periodic";
    ctx.byId("unlock-password-required-title").textContent = periodic
      ? "Periodic Master Password check"
      : "Master Password required";
    ctx.byId("unlock-password-required-copy").textContent = periodic
      ? "Your periodic Master Password check interval was reached. Unlock with your Master Password to reset the timer and re-enable biometric quick unlock."
      : "Enter your Master Password for this unlock. Biometric quick unlock resumes afterward.";
  }
  const profile = ctx.f.findProfile(activeProfileId);
  ctx.byId("unlock-vault-name").textContent = profile?.display_name || ctx.s.inspection.display_name || "Personal Vault";
  const dataDir = profile?.data_dir || ctx.s.inspection.data_dir || "";
  ctx.byId("unlock-data-dir").textContent = dataDir ? ctx.f.formatFriendlyPath(dataDir) : "";
  const bioName = ctx.f.biometricName();
  const hero = !harvestLocked && !passwordRequired && ctx.s.inspection.biometric_available && ctx.s.inspection.biometric_enrolled && !ctx.s.desktopPreferences.lock_requires_password;
  ctx.byId("biometric-hero").hidden = !hero;
  ctx.byId("unlock-form").hidden = hero && !ctx.s.showMasterPassword;
  ctx.byId("biometric-title").textContent = `Unlock with ${bioName}`;
  ctx.byId("biometric-unlock").textContent = `Unlock with ${bioName}`;
  ctx.byId("biometric-subtitle").textContent = ctx.s.inspection.biometric_requires_yubikey ? `Plug in your YubiKey, then use ${bioName}` : "A quick, secure way back into your vault.";
  ctx.byId("biometric-fido-row").hidden = !ctx.s.inspection.biometric_requires_fido2;
  ctx.byId("biometric-tip").textContent = `${bioName} is available — unlock once with your Master Password to enable it in Preferences.`;
  ctx.byId("biometric-tip").hidden = !(ctx.s.inspection.biometric_available && !ctx.s.inspection.biometric_enrolled && ctx.s.sessionState === "cold_locked");
  const selected = ctx.f.pathValue("unlock-keyfile");
  const keychainReady = Boolean(ctx.s.inspection.keychain_key_enrolled && !selected);
  ctx.byId("keychain-ready").hidden = !keychainReady;
  ctx.byId("keychain-ready-name").textContent = `Device Key ready in ${ctx.f.keychainName()}`;
  ctx.byId("keyfile-ready").hidden = !selected;
  ctx.byId("clear-unlock-keyfile").textContent = ctx.s.inspection.keychain_key_enrolled ? `Use ${ctx.f.keychainName()}` : "Clear";
  ctx.byId("keyfile-required").hidden = !ctx.s.inspection.password_requires_keyfile || Boolean(selected) || keychainReady;
  if (selected) {
    ctx.byId("keyfile-ready-name").textContent = `Keyfile ready: ${ctx.f.filename(selected)}`;
    ctx.byId("keyfile-ready-path").textContent = ctx.f.formatFriendlyPath(selected);
  }
  ctx.byId("unlock-yubikey-options").hidden = !ctx.byId("unlock-yubikey").checked;
  ctx.byId("init-biometric-row").hidden = !ctx.s.inspection.biometric_available;
  ctx.byId("init-biometric-label").textContent = `Also enable ${bioName} on ${ctx.f.defaultDeviceLabel()}`;
  ctx.byId("enable-biometric-open").textContent = `Enable ${bioName}`;
  ctx.byId("enable-biometric-open").disabled = !ctx.s.inspection.biometric_available;
  ctx.byId("enable-biometric-open").title = ctx.s.inspection.biometric_available ? "" : `${bioName} is not available on this device.`;
  ctx.byId("emergency-reveal").textContent = ctx.f.revealLabel();
  const prefShortcut = ctx.f.preferencesShortcutLabel();
  ctx.byId("prefs-shortcut-hint").textContent = prefShortcut;
  if (ctx.byId("new-item-shortcut")) ctx.byId("new-item-shortcut").textContent = ctx.f.newItemShortcutLabel();
  ctx.f.updateNewItemSplitButton();
  ctx.byId("sidebar-preferences").title = `Preferences (${prefShortcut})`;
  ctx.byId("header-preferences").title = `Preferences (${prefShortcut})`;
  ctx.byId("init-protection-title").textContent = "Protected by Two Keys: Master Password + 512-Bit Device Key";
  ctx.byId("init-protection-copy").textContent = ctx.s.bootstrap.keychain_available !== false
    ? "Coyote generates a random 512-bit device key and seals it directly inside your system credential store—never inside your synced Vault Data Folder."
    : "No active system credential store was detected. Coyote will create a separate 0600 512-bit .key file; store it outside your Vault Data Folder.";
  ctx.byId("init-advanced").open = !ctx.s.bootstrap.keychain_available || ctx.byId("init-advanced").open;
  if (!ctx.s.bootstrap.keychain_available) {
    ctx.byId("init-manual-keyfile").checked = true;
    ctx.byId("init-manual-keyfile").disabled = true;
  } else {
    ctx.byId("init-manual-keyfile").disabled = false;
  }
  ctx.byId("init-keyfile-row").hidden = !ctx.byId("init-manual-keyfile").checked;
  ctx.byId("init-no-keychain").hidden = Boolean(ctx.s.bootstrap.keychain_available);
  ctx.f.syncLockControlTooltips();
  ctx.f.renderVaultQuickSwitch();
  if (ctx.c.windowRole === "main" && ctx.s.sessionState !== "unlocked") {
    ctx.f.refreshLockedCeremonyResumeBanner();
  }
}

/**
 * Updates the Vault Data Folder sync posture card (`#data-folder-path`, `#data-folder-status-pill`,
 * `#data-folder-sync-status`, and `#sync-update-required`) from `currentStatus`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Renders blind-pool watcher status, last sync timestamp, and format-upgrade warnings.
 */
export function renderDataFolderStatus(ctx) {
  const updateRequired = Boolean(ctx.s.currentStatus?.update_required_bytes);
  ctx.byId("sync-update-required").hidden = !updateRequired;
  const dataDir = ctx.s.currentStatus?.data_dir || ctx.f.findProfile(ctx.f.selectedProfileId())?.data_dir || "";
  ctx.byId("data-folder-path").textContent = dataDir ? ctx.f.formatFriendlyPath(dataDir) : "Vault Data Folder ready when unlocked.";
  ctx.byId("data-folder-status-pill").textContent = updateRequired
    ? "Outbound Sync Paused · Newer Format Detected"
    : "Watching Vault Data Folder · Uniform 512 KiB Blind Pool (Quantum: 8)";
  const lastSynced = ctx.s.currentStatus?.last_synced_unix;
  let summary = updateRequired
    ? "This vault folder uses a newer Coyote storage format. Update Coyote to continue syncing."
    : lastSynced
      ? `Automatic background watcher active · Last synced ${new Date(lastSynced * 1000).toLocaleString()}`
      : "Automatic background watcher active whenever unlocked.";
  if (!updateRequired && ctx.s.currentStatus?.last_sync_error) summary += ` · ${ctx.s.currentStatus.last_sync_error}`;
  if (ctx.s.currentStatus?.sync_capsule_rekey_pending) summary += " · Setup capsule rotation is queued while the folder is offline";
  ctx.byId("data-folder-sync-status").textContent = summary;
}

/**
 * Polls `daemon_status` after a local item, file, folder, or import mutation to advance
 * `lastVaultGeneration` in lockstep so the next periodic poll does not trigger a redundant
 * `refreshWorkspaceFromBackground()` pass.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after updating `currentStatus`, velocity banners, and advisories.
 */
export async function syncGenerationAfterLocalMutation(ctx) {
  const epoch = ctx.s.workspaceEpoch;
  try {
    const resp = await ctx.invoke("daemon_status");
    if (epoch !== ctx.s.workspaceEpoch || !resp?.status) return;
    ctx.s.currentStatus = resp.status;
    if (typeof ctx.s.currentStatus.vault_generation === "number") {
      ctx.s.lastVaultGeneration = ctx.s.currentStatus.vault_generation;
    }
    ctx.f.updateVelocitySlowdownBanner(ctx.s.currentStatus);
    ctx.f.renderDataFolderStatus();
    ctx.f.renderHomeAdvisories();
  } catch (_error) {
    // Next foreground status poll reconciles on transient error.
  }
}

/**
 * Runs a parallel workspace hydration (`refreshProfiles`, `refreshItems`, `refreshFiles`,
 * `refreshFolders`, `refreshPersonalFolders`, `refreshSlots`, `refreshIntegrationCapabilities`,
 * and `pollBreachAuditOnce`) and coalesces index, sidebar, item-list, advisory, and Lookout
 * rendering into a single pass guarded by `workspaceEpoch`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once all unlocked workspace views and caches are synchronized.
 */
export async function refreshAll(ctx) {
  const epoch = ctx.s.workspaceEpoch;
  ctx.c.missingSummaryIds.clear();
  await Promise.all([
    ctx.f.refreshProfiles(),
    ctx.f.refreshItems({ deferRender: true }),
    ctx.f.refreshFiles(),
    ctx.f.refreshFolders({ deferRender: true }),
    ctx.f.refreshPersonalFolders({ deferRender: true }),
    ctx.f.refreshSlots(),
    ctx.f.refreshIntegrationCapabilities(),
    ctx.f.pollBreachAuditOnce(),
    ctx.s.currentView === "security" ? ctx.f.refreshEmergencyRecovery() : Promise.resolve()
  ]);
  if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
  const querySeqAtItemsEnd = ctx.s.pagedQuerySeq;
  ctx.f.syncFolderNameCaches();
  if (!ctx.s.pagedVaultMode) {
    ctx.f.rebuildSearchIndex();
  }
  ctx.f.populateLocationSelects();
  ctx.f.renderSidebar();
  if (ctx.s.pagedVaultMode) {
    if (ctx.s.pagedQuerySeq === querySeqAtItemsEnd) {
      ctx.f.renderPagedVaultDom(true);
    }
  } else {
    ctx.f.renderItems();
  }
  ctx.byId("active-vault-name").textContent = ctx.f.activeProfileTitle();
  ctx.f.renderDataFolderStatus();
  ctx.f.renderHomeAdvisories();
  if (ctx.s.currentView === "lookout") ctx.f.renderLookout();
  else ctx.f.syncLookoutSidebarCount();
}

/**
 * Immediately transitions the UI into a `cold_locked` Velocity Guard state upon rapid bulk secret
 * access detection: records `harvestLockedProfileId`, scrubs all secrets and clipboards, closes
 * modals, reveals `#unlock-harvest-banner`, forces Master Password entry, and polls `refreshStatus()`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs the workspace and focuses `#unlock-password` on `#auth-view`.
 */
export function handleHarvestLockTransition(ctx) {
  ctx.s.harvestLockedProfileId = ctx.s.currentStatus?.active_profile_id || ctx.f.selectedProfileId();
  ctx.f.exitCompactWindowIfNeeded();
  ctx.f.scrubAllSecrets();
  ctx.f.closeAllModals(true);
  ctx.s.sessionState = "cold_locked";
  ctx.s.showMasterPassword = true;
  if (ctx.s.currentStatus) ctx.s.currentStatus.last_lock_reason = { kind: "harvest_guard", detected_at_unix: Math.floor(Date.now() / 1000) };
  ctx.byId("vault-switcher").hidden = true;
  ctx.f.closeVaultSwitcherMenu();
  ctx.byId("navigation").hidden = true;
  ctx.byId("lock-button").hidden = true;
  if (ctx.byId("header-workspace-tools")) ctx.byId("header-workspace-tools").hidden = true;
  if (ctx.byId("header-lock-group")) ctx.byId("header-lock-group").hidden = true;
  if (ctx.byId("require-password-lock-button")) ctx.byId("require-password-lock-button").hidden = true;
  ctx.byId("sidebar-lock").hidden = true;
  ctx.byId("state-label").textContent = "Locked";
  ctx.byId("state-dot").style.background = "#edb163";
  ctx.byId("unlock-harvest-banner").hidden = false;
  ctx.f.selectAuthMode("unlock");
  ctx.f.showView("auth", true);
  ctx.byId("auth-tabs").hidden = ctx.c.windowRole !== "main";
  ctx.f.renderAuth();
  ctx.byId("unlock-password").focus();
  ctx.f.refreshStatus();
}

/**
 * Translates raw Tauri/daemon error strings into clear user-facing guidance, intercepting
 * Anti-Harvesting Velocity Guard lock errors (`handleHarvestLockTransition`) and suppressing
 * lock-screen re-inspection on unexpected auth-failure locks.
 * @param {*} error - Caught IPC or validation error value.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Sanitized, actionable error message string.
 */
export function friendlyError(ctx, error) {
  const text = String(error);
  if (
    text.includes("rapid bulk secret access") ||
    text.includes("unusual rapid access") ||
    text.includes("Rapid automated secret access was blocked") ||
    text.includes("rapid automated secret access blocked")
  ) {
    ctx.f.handleHarvestLockTransition();
    return "Locked automatically due to rapid bulk secret access. Unlock with your Master Password to review what was accessed.";
  }
  if (text.includes("newer Coyote storage format")) return "This vault folder uses a newer Coyote storage format. Update Coyote to continue syncing.";
  if (text.includes("refusing to overwrite an existing")) {
    return "A file already exists at that save location. Choose a new file name so Coyote never overwrites existing files.";
  }
  if (text.includes("authentication failed") || text.includes("vault data tampered")) {
    if (ctx.s.sessionState === "unlocked") {
      ctx.s.suppressAuthInspectOnUnexpectedLock = true;
      ctx.f.refreshStatus();
      return "Verification did not match. Double-check your Master Password and required unlock factors.";
    }
    return "Couldn't unlock this vault. Double-check your Master Password and make sure the selected Keyfile matches this vault.";
  }
  return text;
}

/**
 * Records a verified disk `.key` Device Key path in both `#unlock-keyfile` and `#current-keyfile`
 * so subsequent in-session Step-Up prompts can reuse the selected path automatically.
 * @param {string|null|undefined} path - Filesystem path to the `.key` file.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#unlock-keyfile` and `#current-keyfile` path inputs when non-empty.
 */
export function rememberKeyfile(ctx, path) {
  if (path) {
    ctx.f.setPathInput("unlock-keyfile", path);
    ctx.f.setPathInput("current-keyfile", path);
  }
}

/**
 * Selects the best non-biometric human unlock slot from `currentSlots` to guide Step-Up
 * authentication prompts, prioritizing the active human slot and keychain-backed slots without
 * hardware YubiKey requirements.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Object|null} Preferred human slot summary, or `null` if none are loaded.
 */
export function preferredHumanSlot(ctx) {
  const humanSlots = ctx.s.currentSlots.filter((slot) => !slot.label.startsWith("biometric:"));
  return (
    humanSlots.find((slot) => slot.active) ||
    humanSlots.find((slot) => slot.keychain_backed && !slot.has_yubikey) ||
    humanSlots.find((slot) => slot.keychain_backed) ||
    humanSlots.find((slot) => !slot.has_yubikey) ||
    humanSlots[0] ||
    null
  );
}

/**
 * Configures the shared `#current-auth-fields` Step-Up form fragment based on
 * `preferredHumanSlot()`, toggling OS credential store Device Key notes, manual `.key` file
 * picker prompts, and YubiKey serial/FIDO2 PIN fields.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#current-auth-fields` visibility and helper text.
 */
export function configureCurrentAuth(ctx) {
  const slot = ctx.f.preferredHumanSlot();
  const keychainBacked = Boolean(slot?.keychain_backed && !ctx.s.manualCurrentKeyfileOverride);
  const known = ctx.s.manualCurrentKeyfileOverride ? ctx.f.pathValue("current-keyfile") : (ctx.f.pathValue("current-keyfile") || ctx.f.pathValue("unlock-keyfile"));
  const needsKeyfile = Boolean(slot?.requires_keyfile ?? true);
  const needsPicker = Boolean(needsKeyfile && !keychainBacked && !known);
  ctx.byId("current-keyfield-required").hidden = !needsPicker;
  ctx.byId("current-keyfile-note").hidden = !needsKeyfile || needsPicker;
  ctx.byId("current-keyfile-note-text").textContent = keychainBacked ? `Using 512-bit Device Key from ${ctx.f.keychainName()}.` : `Using keyfile: ${ctx.f.filename(known)}.`;
  ctx.byId("change-current-keyfile").hidden = !needsKeyfile;
  ctx.byId("current-yubikey-fields").hidden = !slot?.has_yubikey;
}

/**
 * Detaches `#current-auth-fields` from a closing modal form back into `#auth-fields-parking`,
 * wiping entered Master Password, FIDO2 PIN, YubiKey serial, and manual `.key` override state.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs and parks `#current-auth-fields` in hidden storage.
 */
export function parkCurrentAuthFields(ctx) {
  const fields = ctx.byId("current-auth-fields");
  fields.hidden = true;
  ctx.byId("auth-fields-parking").append(fields);
  ctx.byId("current-password").required = true;
  ctx.byId("current-password").value = "";
  ctx.byId("current-fido-pin").value = "";
  ctx.byId("current-yubikey-serial").value = "";
  ctx.s.manualCurrentKeyfileOverride = false;
}

/**
 * Moves the shared `#current-auth-fields` Step-Up credential block into the target modal form
 * (at `[data-auth-mount-first]` or immediately before its submit button) and runs
 * `configureCurrentAuth()`.
 * @param {string} formId - DOM ID of the `<form>` requiring human Step-Up authentication.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Mounts and configures `#current-auth-fields` inside `formId`.
 */
export function mountCurrentAuthFields(ctx, formId) {
  const form = ctx.byId(formId);
  const firstMount = form.querySelector("[data-auth-mount-first]");
  const submit = form.querySelector("button[type=submit]");
  if (firstMount) firstMount.append(ctx.byId("current-auth-fields"));
  else if (submit) submit.before(ctx.byId("current-auth-fields"));
  else form.append(ctx.byId("current-auth-fields"));
  ctx.byId("current-auth-fields").hidden = false;
  ctx.byId("current-password").required = true;
  ctx.f.configureCurrentAuth();
}

/**
 * Moves keyboard focus to the first enabled, visible interactive control (`input`, `select`, or
 * primary action `button`) inside an opened modal dialog.
 * @param {Element} modal - Modal container element to search for a focusable control.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Focuses the first eligible descendant control if found.
 */
export function focusFirstModalControl(ctx, modal) {
  const candidates = modal.querySelectorAll("input:not([readonly]):not([type=checkbox]):not([type=radio]):not([type=hidden]), select, button.primary, button:not(.modal-close)");
  for (const el of candidates) {
    if (!el.disabled && !el.closest("[hidden]")) {
      el.focus();
      return;
    }
  }
}

/**
 * Opens modal dialog `id` inside `#modal-backdrop` (closing any previously active modal and
 * transient menus), optionally mounts `#current-auth-fields` into `formId`, and focuses the
 * modal's primary control.
 * @param {string} id - DOM ID of the `.modal` element to display.
 * @param {string} [formId] - Optional `<form>` ID inside the modal that needs `#current-auth-fields`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `activeModal`, reveals `#modal-backdrop`, and manages Step-Up field mounting.
 */
export function openModal(ctx, id, formId) {
  ctx.f.closeNewItemMenu();
  ctx.f.closeFolderContextMenu();
  if (ctx.s.activeModal && ctx.s.activeModal !== id) {
    ctx.f.closeModal(true);
  }
  ctx.f.clearNotices();
  if (id.startsWith("recovery-qr-") && ctx.s.recoveryReturnEmergency) ctx.byId("emergency-keyfile-modal").hidden = true;
  ctx.s.activeModal = id;
  ctx.byId("modal-backdrop").hidden = false;
  ctx.doc.querySelectorAll("#modal-backdrop > .modal").forEach((modal) => { modal.hidden = modal.id !== id; });
  if (formId) ctx.f.mountCurrentAuthFields(formId);
  ctx.f.focusFirstModalControl(ctx.byId(id));
}

/**
 * Closes `activeModal`, scrubbing modal-specific secrets (generator preview, Quick Access detail,
 * Large Type tiles, harvest incident state, recovery camera/QR canvas, and `[data-secret]` inputs),
 * parking `#current-auth-fields`, finalizing pending rotated CYQ1 kits, and returning to
 * `#emergency-keyfile-modal` during onboarding when applicable.
 * @param {boolean} [transitioningToAnotherModal=false] - Whether `#modal-backdrop` should stay visible for an immediate replacement modal.
 * @param {boolean} [preserveNotices=false] - Whether to leave active `#notice` banners visible.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs and hides the active modal and resets modal-scoped state flags.
 */
export function closeModal(ctx, transitioningToAnotherModal = false, preserveNotices = false) {
  if (ctx.s.activeModal === "generator-modal") ctx.f.clearGenerator();
  if (ctx.s.activeModal === "quick-access-modal") {
    ctx.f.scrubQuickAccessDetail();
    ctx.byId("quick-access-search").value = "";
    ctx.f.clearChildren(ctx.byId("quick-access-results"));
    ctx.s.quickAccessResults = [];
  }
  if (ctx.s.activeModal === "large-type-modal") ctx.f.clearLargeType();
  if (ctx.s.activeModal === "import-1pux-modal") ctx.s.importPreviewGeneration += 1;
  if (ctx.s.activeModal === "import-kdbx-modal") ctx.s.kdbxPreviewGeneration += 1;
  if (ctx.s.activeModal === "import-cxf-modal") {
    ctx.s.cxfPreviewGeneration += 1;
    ctx.s.cxfPreviewHasImportable = false;
    ctx.s.cxfPreviewInFlight = false;
  }
  if (ctx.s.activeModal === "harvest-incident-modal") ctx.f.scrubHarvestIncidentModal();
  if (ctx.s.activeModal === "coyote-drop-create-modal" || ctx.s.activeModal === "coyote-drop-open-modal") ctx.f.scrubCoyoteDropModals();
  if (!preserveNotices) ctx.f.clearNotices();
  ctx.f.stopRecoveryCamera();
  if (!ctx.s.activeModal) return;
  const closing = ctx.s.activeModal;
  const modal = ctx.byId(closing);
  modal.querySelectorAll("[data-secret]").forEach((input) => { input.value = ""; });
  ctx.f.parkCurrentAuthFields();
  ctx.f.resetAllPasswordVisibility();
  modal.hidden = true;
  if (!transitioningToAnotherModal) ctx.byId("modal-backdrop").hidden = true;
  ctx.s.activeModal = null;
  if (closing === "recovery-qr-preview-modal") {
    ctx.f.scrubRecoveryQr();
    if (ctx.s.pendingRotatedKitNeedsFinalize && ctx.s.sessionState === "unlocked") {
      ctx.f.finalizeRotatedRecoveryKitIfNeeded();
    }
  }
  if (closing === "recovery-view-modal") {
    ctx.s.retrievingPendingRotatedKit = false;
    ctx.byId("recovery-view-title").textContent = "View / Print CYQ1 Recovery Kit";
  }
  if (closing === "shared-step-up-modal") ctx.s.pendingSharedStepUp = null;
  if (closing === "unsaved-changes-modal") {
    ctx.s.pendingUnsavedDiscardAction = null;
    if (!ctx.byId("item-form").hidden) {
      ctx.byId("item-title")?.focus();
    }
  }
  if (closing === "reverify-password-modal") {
    if (ctx.s.pendingCadenceAfterReverify !== null && ctx.byId("pref-master-password-cadence")) {
      const activeCadence = ctx.s.currentStatus?.master_password_cadence_secs || ctx.s.desktopPreferences.master_password_cadence_seconds || 2592000;
      ctx.byId("pref-master-password-cadence").value = String(activeCadence);
    }
    ctx.s.pendingCadenceAfterReverify = null;
  }
  if (closing === "verify-distress-pin-modal") {
    ctx.byId("verify-distress-pin-result").hidden = true;
    ctx.byId("verify-distress-pin-result").textContent = "";
    ctx.byId("verify-distress-pin-result").classList.remove("warning-callout");
  }
  if (closing === "connect-vault-modal") {
    ctx.byId("connect-recovery-key").value = "";
    ctx.byId("connect-master-password").value = "";
  }
  if (
    closing === "emergency-setup-modal" ||
    closing === "emergency-invites-modal" ||
    closing === "accept-guardian-pass-modal" ||
    closing === "guardian-approval-modal" ||
    closing === "emergency-recover-modal"
  ) {
    ctx.f.scrubEmergencyModalControls(closing);
  }
  if (ctx.s.recoveryReturnEmergency && !transitioningToAnotherModal) {
    if (closing === "recovery-qr-preview-modal") {
      ctx.byId("emergency-ack").checked = true;
      ctx.byId("emergency-continue").disabled = false;
      ctx.byId("emergency-qr-complete").hidden = false;
      ctx.byId("emergency-keyfile-modal").hidden = false;
      ctx.byId("emergency-continue").focus();
    } else if (closing === "recovery-qr-generate-modal") {
      ctx.byId("emergency-keyfile-modal").hidden = false;
      ctx.byId("emergency-qr-open").focus();
    }
    ctx.s.recoveryReturnEmergency = false;
  }
}

/**
 * Force-closes any active modal as well as `#emergency-keyfile-modal` and `#modal-backdrop`,
 * clearing onboarding CYQ1 and Distress PIN follow-up flags during lock or fatal error transitions.
 * @param {boolean} [preserveNotices=false] - Whether to retain any visible `#notice` toast.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Hides all modal surfaces and resets onboarding modal state.
 */
export function closeAllModals(ctx, preserveNotices = false) {
  ctx.s.recoveryReturnEmergency = false;
  ctx.s.onboardingRecoveryQr = null;
  ctx.s.promptDistressAfterOnboarding = false;
  ctx.f.setPathInput("emergency-keyfile-path", "");
  if (ctx.s.activeModal) ctx.f.closeModal(false, preserveNotices);
  ctx.byId("emergency-keyfile-modal").hidden = true;
  ctx.byId("modal-backdrop").hidden = true;
}

/**
 * Processes errors thrown by authenticated security forms: formats the message via `friendlyError`,
 * refreshes daemon status if the vault was unlocked, scrubs the UI back to `#auth-view` if the
 * daemon locked the session (e.g. Velocity Guard or Distress/tamper lock), and shows an error toast.
 * @param {*} error - Error thrown by an authenticated Tauri IPC invocation.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after status reconciliation and user notification.
 */
export async function handleSecurityActionError(ctx, error) {
  const wasUnlocked = ctx.s.sessionState === "unlocked";
  const message = ctx.f.friendlyError(error);
  if (wasUnlocked) {
    await ctx.f.refreshStatus();
    if (ctx.s.sessionState !== "unlocked") {
      ctx.f.parkCurrentAuthFields();
      ctx.f.closeAllModals(true);
      ctx.f.scrubAllSecrets();
      ctx.f.scrubDetail();
      ctx.doc.querySelectorAll('input[type="password"], [data-secret]').forEach((input) => {
        input.value = "";
      });
      ctx.f.selectAuthMode("unlock");
      ctx.f.showView("auth", true);
      ctx.f.renderAuth();
    }
  }
  ctx.f.notify(message, true);
}

/**
 * Executes an async `<form>` submission handler while disabling the submit button, showing
 * `busyLabel`, routing errors through `handleSecurityActionError`, and resetting password field
 * visibility and button state on completion.
 * @param {HTMLFormElement} form - Submitted `<form>` element.
 * @param {string} busyLabel - Temporary progress caption applied to the submit control.
 * @param {Function} action - Async callback performing the form's IPC mutation.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves when `action` completes or its error is handled.
 */
export async function runForm(ctx, form, busyLabel, action) {
  const submit = form.querySelector("button[type=submit]");
  const labelNode = (submit?.id === "save-item-submit" && ctx.byId("save-item-label"))
    ? ctx.byId("save-item-label")
    : submit;
  const previous = labelNode?.textContent;
  if (submit) {
    submit.disabled = true;
  }
  if (labelNode) {
    labelNode.textContent = busyLabel;
  }
  try { await action(); } catch (error) { await ctx.f.handleSecurityActionError(error); }
  finally {
    ctx.f.resetAllPasswordVisibility();
    if (submit) {
      submit.disabled = false;
    }
    if (labelNode && labelNode.textContent === busyLabel) {
      labelNode.textContent = previous;
    }
  }
}

/**
 * Updates `#password-match-hint` on `#init-form` in real time as the user types into
 * `#init-password` and `#init-confirm`, indicating match status and length guidance.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Sets `#password-match-hint` text content.
 */
export function updatePasswordHint(ctx) {
  const first = ctx.byId("init-password").value;
  const second = ctx.byId("init-confirm").value;
  if (!first && !second) ctx.byId("password-match-hint").textContent = "Use a long, memorable password. Both entries must match.";
  else if (first !== second) ctx.byId("password-match-hint").textContent = "Passwords do not match yet.";
  else if (first.length < 12) ctx.byId("password-match-hint").textContent = "Passwords match. A longer password is easier to remember and harder to guess.";
  else ctx.byId("password-match-hint").textContent = "Passwords match.";
}

/**
 * Locks the vault via `lock_vault` in either Quick Lock mode (`soft_locked` when biometric quick
 * unlock is enrolled and permitted) or Deep Lock mode (`requireMasterPassword = true` /
 * `cold_locked`), immediately scrubbing all DOM secrets, clipboards, and modals before showing `#auth-view`.
 * @param {boolean} [requireMasterPassword=false] - Whether to force Master Password entry on the next unlock (Deep Lock).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the daemon is locked and `#auth-view` is re-rendered.
 */
export async function lockWorkspace(ctx, requireMasterPassword = false) {
  ctx.f.closeVaultSwitcherMenu();
  ctx.f.exitCompactWindowIfNeeded();
  try {
    const hard = requireMasterPassword || !ctx.s.inspection?.biometric_enrolled || Boolean(ctx.s.desktopPreferences.lock_requires_password);
    await ctx.invoke("lock_vault", {
      hard,
      requireMasterPassword
    });
    ctx.s.sessionState = hard ? "cold_locked" : "soft_locked";
    ctx.f.scrubAllSecrets();
    ctx.f.closeAllModals(true);
    ctx.byId("vault-switcher").hidden = true;
    ctx.byId("sidebar-preferences").hidden = true;
    ctx.byId("navigation").hidden = true;
    ctx.byId("state-label").textContent = "Locked";
    ctx.byId("state-dot").style.background = "#edb163";
    ctx.byId("lock-button").hidden = true;
    if (ctx.byId("header-workspace-tools")) ctx.byId("header-workspace-tools").hidden = true;
    if (ctx.byId("header-lock-group")) ctx.byId("header-lock-group").hidden = true;
    if (ctx.byId("require-password-lock-button")) ctx.byId("require-password-lock-button").hidden = true;
    ctx.byId("sidebar-lock").hidden = true;
    ctx.s.showMasterPassword = requireMasterPassword;
    ctx.f.selectAuthMode("unlock");
    ctx.f.showView("auth", true);
    ctx.byId("auth-tabs").hidden = ctx.c.windowRole !== "main";
    await ctx.f.inspectSelectedProfile();
    ctx.f.renderAuth();
    ctx.f.refreshStatus();
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
}

/**
 * Toggles a secret `<input>` (`type="text"` vs `"password"`) or Secure Note `<textarea>`
 * (`.concealed` class) and synchronizes its paired `[data-toggle-password]` eye button icon and
 * ARIA state.
 * @param {HTMLInputElement|HTMLTextAreaElement} input - Target secret control.
 * @param {boolean} visible - `true` to reveal plaintext; `false` to mask it.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Mutates `input` masking state and its associated eye-toggle button.
 */
export function setPasswordVisibility(ctx, input, visible) {
  if (input instanceof HTMLTextAreaElement) input.classList.toggle("concealed", !visible);
  else input.type = visible ? "text" : "password";
  const button = input.parentElement?.querySelector(`[data-toggle-password="${input.id}"]`)
    || ctx.doc.querySelector(`[data-toggle-password="${input.id}"]`);
  if (!button) return;
  button.setAttribute("aria-pressed", String(visible));
  button.setAttribute("aria-label", visible ? "Hide password" : "Show password");
  button.title = visible ? "Hide password" : "Show password";
  const open = button.querySelector(".eye-open");
  const off = button.querySelector(".eye-off");
  if (open) open.hidden = visible;
  if (off) off.hidden = !visible;
}

/**
 * Re-masks every `[data-secret]` control in the document (keeping `#item-notes` unmasked only
 * when `#item-type` is not `"secure_note"`).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Calls `setPasswordVisibility` across all `[data-secret]` elements.
 */
export function resetAllPasswordVisibility(ctx) {
  ctx.doc.querySelectorAll("[data-secret]").forEach((input) => {
    if (input.id === "item-notes" && ctx.byId("item-type").value !== "secure_note") {
      ctx.f.setPasswordVisibility(input, true);
    } else {
      ctx.f.setPasswordVisibility(input, false);
    }
  });
}

/**
 * Attaches focus-preserving `mousedown` and secret reveal/hide `click` handlers to an
 * `.eye-toggle` button, lazily calling `revealSelected()` for unrevealed clean `#item-form`
 * fields and re-clearing clean fetched values on hide.
 * @param {HTMLButtonElement} button - `.eye-toggle` button with `data-toggle-password` set.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Registers `mousedown` and `click` listeners on `button`.
 */
export function bindEyeToggle(ctx, button) {
  button.addEventListener("mousedown", (event) => event.preventDefault());
  button.addEventListener("click", async () => {
    const generation = ctx.s.detailGeneration;
    const input = ctx.byId(button.dataset.togglePassword);
    const visible = input instanceof HTMLTextAreaElement ? input.classList.contains("concealed") : input.type === "password";
    if (visible && ctx.s.currentItem && input.dataset.present === "true" && input.dataset.dirty !== "true" && !input.value) {
      const ok = await ctx.f.revealSelected(input.id);
      if (!ok || generation !== ctx.s.detailGeneration || ctx.s.sessionState !== "unlocked" || ctx.s.currentView !== "vault") return;
    }
    if (!visible && ctx.s.currentItem && input.dataset.dirty !== "true") input.value = "";
    ctx.f.setPasswordVisibility(input, visible);
  });
}

/**
 * Copies an already-loaded secret string (such as a revealed field, generated secret, TOTP code,
 * or CYQ1 recovery code) into the concealed native OS clipboard via `copy_secret` and starts the
 * auto-clear countdown pill.
 * @param {string} value - Secret string to place on the native concealed clipboard.
 * @param {string} label - Toast confirmation message to display on success.
 * @param {{allowWhileLockedDrop?: boolean}} [options] - Optional copy flags; only `#coyote-drop-open-modal` passes `allowWhileLockedDrop: true`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<boolean>} Resolves to `true` when copied, or `false` if empty or rejected.
 */
export async function copy_secret(ctx, value, label, options = {}) {
  const wasUnlocked = ctx.s.sessionState === "unlocked";
  const allowLockedDrop = Boolean(
    !wasUnlocked &&
    options?.allowWhileLockedDrop &&
    ctx.s.activeModal === "coyote-drop-open-modal"
  );
  if (!wasUnlocked && !allowLockedDrop) return false;
  if (!value) { ctx.f.notify("There is no secret to copy."); return false; }
  const epoch = ctx.s.workspaceEpoch;
  try {
    const args = allowLockedDrop ? { secret: value, allowLockedDrop: true } : { secret: value };
    const countdown = await ctx.invoke("copy_secret", args);
    if (epoch !== ctx.s.workspaceEpoch || (wasUnlocked && ctx.s.sessionState !== "unlocked")) return false;
    ctx.f.startClipboardCountdown(countdown);
    ctx.f.notify(label);
    return true;
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); return false; }
}

/**
 * Copies a secret field from `#item-form`, routing unrevealed unmodified item fields directly
 * from `coyoted` to the OS clipboard via `copyItemSecret` (`copy_item_secret`) so plaintext never
 * enters JS memory, or falling back to `copy_secret` for unsaved user-typed edits.
 * @param {string} inputId - DOM ID of the secret form control to copy.
 * @param {string} label - Confirmation toast message.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the clipboard operation and toast notification complete.
 */
export async function copyFieldSecret(ctx, inputId, label) {
  try {
    const input = ctx.byId(inputId);
    const field = ctx.f.copyFieldNameForInput(input);
    if (ctx.s.currentItem && field && input.dataset.dirty !== "true" && input.dataset.present === "true") {
      await ctx.f.copyItemSecret(ctx.s.currentItem.id, field, label.replace(/; clipboard clears in \d+ seconds\./, ""));
      return;
    }
    await ctx.f.copy_secret(input.value, label);
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
}

/**
 * Copies non-secret public text (usernames, URLs, public SSH keys, UUIDs, fingerprints) to the
 * clipboard via `copy_public_text` (with `navigator.clipboard.writeText` fallback + Rust timer
 * disarm), hiding any prior secret-clear countdown pill.
 * @param {string} value - Non-secret plaintext string to copy.
 * @param {string} label - Toast confirmation message shown on copy.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<boolean>} Resolves to `true` when copied, or `false` if empty or failed.
 */
export async function copyPublicText(ctx, value, label) {
  if (!value) {
    ctx.f.notify("Nothing to copy.");
    return false;
  }
  try {
    const preCopyRustGeneration = ctx.s.activeRustClipboardGeneration;
    let usedNativePublicCopy = false;
    try {
      await ctx.invoke("copy_public_text", { text: value });
      usedNativePublicCopy = true;
    } catch (_nativeError) {
      if (!navigator.clipboard?.writeText) throw _nativeError;
      await navigator.clipboard.writeText(value);
    }
    if (!usedNativePublicCopy) {
      await ctx.invoke("disarm_clipboard_timer", { expectedGeneration: preCopyRustGeneration }).catch(() => {});
    }
    ctx.s.copyGeneration += 1;
    ctx.f.hideClipboardCountdown();
    ctx.f.notify(label);
    return true;
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); return false; }
}

/**
 * Silently reconciles items, files, folders, personal folders, and integration capabilities when
 * `daemon_status` detects an external `vault_generation` bump (e.g. background Vault Data Folder
 * watcher sync or CLI mutation): never touches an open `#item-form` editor, scrubs the read-only
 * Inspector if the selected item vanished or crossed the active/Trash boundary, and preserves any
 * user-revealed live TOTP display across the refresh.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once background vault changes are merged into the active UI.
 */
export async function refreshWorkspaceFromBackground(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const editing = !ctx.byId("item-form").hidden;
  const selectedId = ctx.s.currentItem?.id;
  ctx.c.missingSummaryIds.clear();
  try {
    await Promise.all([
      ctx.f.refreshItems({ deferRender: true }),
      ctx.f.refreshFiles(),
      ctx.f.refreshFolders({ deferRender: true }),
      ctx.f.refreshPersonalFolders({ deferRender: true }),
      ctx.f.refreshIntegrationCapabilities(),
      ctx.s.currentView === "security" ? ctx.f.refreshEmergencyRecovery() : Promise.resolve()
    ]);
  } catch (error) {
    if (epoch === ctx.s.workspaceEpoch && ctx.s.sessionState === "unlocked") {
      ctx.f.handleTransientWorkspaceFailure(error);
    }
    return;
  }
  if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
  const querySeqAtItemsEnd = ctx.s.pagedQuerySeq;
  ctx.f.syncFolderNameCaches();
  if (!ctx.s.pagedVaultMode) {
    ctx.f.rebuildSearchIndex();
  }
  ctx.f.populateLocationSelects();
  if (!editing && selectedId && !ctx.byId("inspector-content").hidden) {
    let summary = ctx.c.itemsById.get(selectedId) || ctx.s.allItems.find((entry) => entry.id === selectedId) || null;
    if (!summary && ctx.s.pagedVaultMode) {
      const sumResp = await ctx.invoke("get_item_summary", { id: selectedId }).catch(() => null);
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      summary = sumResp?.item || null;
      if (summary) ctx.c.itemsById.set(summary.id, summary);
    }
    const inMatchingScope = summary && ((ctx.s.activeScope.kind === "trash") === (summary.trashed_at_unix != null));
    if (!inMatchingScope) {
      ctx.f.scrubDetail();
    } else {
      const generation = ctx.s.detailGeneration;
      const prevRevision = ctx.s.currentItem?.revision;
      try {
        const response = await ctx.invoke("get_item", { id: selectedId, reveal: false });
        if (generation !== ctx.s.detailGeneration || ctx.s.sessionState !== "unlocked" || ctx.s.currentItem?.id !== selectedId) return;
        if (response.item?.revision !== prevRevision) {
          ctx.c.revealedInspectorFields.clear();
        }
        ctx.s.currentItem = response.item;
        if (ctx.s.totpRevealed && ctx.s.currentItem.has_totp && ctx.s.sessionState === "unlocked") {
          ctx.byId("live-totp").hidden = false;
          ctx.f.syncTotpEyeIcon(true);
          if (ctx.s.totpSnapshot) ctx.f.renderTotpSnapshot();
        } else {
          ctx.f.startTotp();
        }
        ctx.f.renderInspector();
      } catch (_error) {
        if (generation === ctx.s.detailGeneration) ctx.f.scrubDetail();
      }
    }
  }
  ctx.f.renderSidebar();
  if (ctx.s.pagedVaultMode) {
    if (ctx.s.pagedQuerySeq === querySeqAtItemsEnd) {
      ctx.f.renderPagedVaultDom(true);
    }
  } else {
    ctx.f.renderItems();
  }
  if (ctx.s.currentView === "lookout") ctx.f.renderLookout();
}

/**
 * Marks the window foregrounded (`windowBackgrounded = false`) on window `focus` or visible
 * `visibilitychange`, immediately polling `refreshStatus()` and refreshing any expired revealed
 * TOTP code.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Resumes foreground status synchronization after startup.
 */
export function syncForegroundState(ctx) {
  const wasBackgrounded = ctx.s.windowBackgrounded;
  ctx.s.windowBackgrounded = false;
  if (!ctx.s.startupComplete) return;
  ctx.f.refreshStatus().then(() => {
    if (!wasBackgrounded) return;
    if (ctx.s.sessionState === "unlocked" && ctx.s.currentView === "security") {
      ctx.f.refreshEmergencyRecovery();
    } else if (ctx.c.windowRole === "main" && ctx.s.sessionState !== "unlocked") {
      ctx.f.refreshLockedCeremonyResumeBanner();
    }
  });
  if (ctx.s.sessionState === "unlocked" && ctx.s.totpRevealed && ctx.s.currentItem?.has_totp && Date.now() >= ctx.s.totpExpiresAtMs - 1000) ctx.f.refreshTotpCode();
}

/**
 * Handles `coyote-window-backgrounded` when hiding into the Menu Bar / System Tray with
 * `keep_in_background` enabled (without locking `coyoted`): scrubs revealed Inspector fields, live
 * TOTP digits, Quick Access details, modals, recovery cameras/QR canvases, generators, and Large
 * Type tiles while preserving any open `#item-form` draft.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs transient revealed DOM secrets while keeping the background session intact.
 */
export function scrubTransientSecretsForBackground(ctx) {
  ctx.s.windowBackgrounded = true;
  if (ctx.c.windowRole !== "main" && ctx.doc.documentElement) {
    ctx.doc.documentElement.dataset.auxReady = "false";
  }
  ctx.f.exitCompactWindowIfNeeded();
  ctx.f.scrubQuickAccessDetail();
  if (ctx.s.activeModal && ctx.c.windowRole === "main") ctx.f.closeModal();
  ctx.doc.querySelectorAll("[data-secret]").forEach((element) => {
    if (!element.closest("#item-form") || ctx.byId("item-form").hidden) element.value = "";
  });
  ctx.f.resetAllPasswordVisibility();
  if (ctx.s.historyLoaded || ctx.byId("password-history-panel").open) {
    ctx.f.scrubDynamicFieldInputs(ctx.byId("password-history-list"));
    ctx.f.clearChildren(ctx.byId("password-history-list"));
    ctx.byId("password-history-panel").open = false;
    ctx.s.historyLoaded = false;
  }
  ctx.f.stopRecoveryCamera();
  ctx.f.scrubRecoveryQr();
  ctx.f.clearGenerator();
  ctx.f.clearLargeType();
  ctx.f.scrubCoyoteDropModals();
  ctx.f.scrubBrowserPairingTicketDom();
  ctx.f.scrubEmergencyRecoveryDomAndState();
  if (ctx.byId("item-form").hidden && ctx.s.currentItem && ctx.s.sessionState === "unlocked") {
    ctx.c.revealedInspectorFields.clear();
    ctx.f.startTotp();
    ctx.f.renderInspector();
  }
}

/**
 * Transitions the WebView immediately to `cold_locked` `#auth-view` upon receiving
 * `coyote-window-hidden` or `coyote-tray-locked` events from the Tauri bridge, scrubbing all
 * secrets, clipboards, and modals, hiding `#vault-switcher` and `#navigation`, and polling
 * `refreshStatus()`.
 * @param {boolean} [markBackgrounded=false] - Whether to mark `windowBackgrounded = true` to pause 5-second polling while hidden.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs the workspace and switches the UI to the locked authentication screen.
 */
export function transitionUiToLocked(ctx, markBackgrounded = false) {
  ctx.s.windowBackgrounded = Boolean(markBackgrounded || ctx.doc.hidden);
  if (ctx.c.windowRole !== "main" && ctx.doc.documentElement) {
    ctx.doc.documentElement.dataset.auxReady = "false";
  }
  ctx.f.exitCompactWindowIfNeeded();
  ctx.f.scrubQuickAccessDetail();
  ctx.f.scrubAllSecrets();
  ctx.f.closeAllModals(true);
  ctx.s.sessionState = "cold_locked";
  ctx.byId("vault-switcher").hidden = true;
  ctx.byId("sidebar-preferences").hidden = true;
  ctx.f.closeVaultSwitcherMenu();
  ctx.s.showMasterPassword = false;
  ctx.byId("navigation").hidden = true;
  ctx.byId("state-label").textContent = "Locked";
  ctx.byId("state-dot").style.background = "#edb163";
  ctx.byId("lock-button").hidden = true;
  if (ctx.byId("header-workspace-tools")) ctx.byId("header-workspace-tools").hidden = true;
  if (ctx.byId("header-lock-group")) ctx.byId("header-lock-group").hidden = true;
  if (ctx.byId("require-password-lock-button")) ctx.byId("require-password-lock-button").hidden = true;
  ctx.byId("sidebar-lock").hidden = true;
  ctx.f.selectAuthMode("unlock");
  ctx.f.showView("auth");
  ctx.byId("auth-tabs").hidden = ctx.c.windowRole !== "main";
  ctx.f.renderAuth();
  ctx.f.refreshStatus();
}
