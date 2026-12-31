// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Coyote Vault Toolbar Popup UI Controller (Chrome & Firefox Manifest V3).
 *
 * Built exclusively with `document.createElement` and `textContent` (`connect-src 'self'`),
 * routing password/2FA copies through `coyoted`'s 30-second auto-clearing concealed OS clipboard
 * and scrubbing transient generated values, aliases, form fields, and candidate lists on lock/close.
 */

const api = globalThis.browser || globalThis.chrome;
let generatorMode = "password";
let currentGeneratedValue = "";
let activeBridgeState = null;
let activeTabId = null;
let activeTabTitle = "";
let lockedGeneratorOpen = false;
let candidateQuerySeq = 0;
let searchDebounceTimer = null;
let clipboardClearTimer = null;
let noticeTimer = null;

/**
 * Looks up an element by DOM ID.
 * @param {string} id - Element ID.
 * @returns {HTMLElement} Matched DOM element.
 */
function byId(id) {
  return document.getElementById(id);
}

/**
 * Removes all child nodes from `container`.
 * @param {HTMLElement} container - Parent element.
 * @returns {void}
 */
function clearChildren(container) {
  while (container.firstChild) {
    container.removeChild(container.firstChild);
  }
}

/**
 * Queries the active tab inside the popup's own browser window (`currentWindow: true`) so
 * multi-window setups never accidentally target a background window.
 * @returns {Promise<{ tabId: number | null, title: string }>} Active tab ID and title.
 */
async function resolvePopupWindowActiveTab() {
  if (globalThis.browser?.tabs?.query) {
    try {
      const tabs = await globalThis.browser.tabs.query({ active: true, currentWindow: true });
      const first = Array.isArray(tabs) ? tabs[0] : null;
      return {
        tabId: typeof first?.id === "number" ? first.id : null,
        title: first?.title || "",
      };
    } catch (_err) {
      return { tabId: null, title: "" };
    }
  }
  if (!api?.tabs?.query) {
    return { tabId: null, title: "" };
  }
  return new Promise((resolve) => {
    try {
      const finish = (tabs) => {
        void globalThis.chrome?.runtime?.lastError;
        const first = Array.isArray(tabs) ? tabs[0] : null;
        resolve({
          tabId: typeof first?.id === "number" ? first.id : null,
          title: first?.title || "",
        });
      };
      const maybe = api.tabs.query({ active: true, currentWindow: true }, finish);
      if (maybe && typeof maybe.then === "function") {
        maybe.then(finish).catch(() => resolve({ tabId: null, title: "" }));
      }
    } catch (_err) {
      resolve({ tabId: null, title: "" });
    }
  });
}

/**
 * Sends a typed request to `background.js`.
 * @param {object} payload - Message payload.
 * @returns {Promise<object>} Background response.
 */
function sendMessage(payload) {
  if (globalThis.browser?.runtime?.sendMessage) {
    try {
      return Promise.resolve(globalThis.browser.runtime.sendMessage(payload))
        .then((resp) => resp || {})
        .catch(() => ({}));
    } catch (_err) {
      return Promise.resolve({});
    }
  }
  return new Promise((resolve) => {
    try {
      const maybe = api.runtime.sendMessage(payload, (resp) => {
        void globalThis.chrome?.runtime?.lastError;
        resolve(resp || {});
      });
      if (maybe && typeof maybe.then === "function") {
        maybe.then((resp) => resolve(resp || {})).catch(() => resolve({}));
      }
    } catch (_err) {
      resolve({});
    }
  });
}

/**
 * Displays or hides `#error-banner`.
 * @param {string} message - Error text (empty string hides the banner).
 * @returns {void}
 */
function showError(message) {
  const banner = byId("error-banner");
  if (!message) {
    banner.hidden = true;
    banner.textContent = "";
    return;
  }
  showNotice("");
  banner.textContent = message;
  banner.hidden = false;
}

/**
 * Displays a transient non-error status banner (`#notice-banner`).
 * @param {string} message - Status text (empty string hides the banner).
 * @returns {void}
 */
function showNotice(message) {
  const banner = byId("notice-banner");
  clearTimeout(noticeTimer);
  if (!message) {
    banner.hidden = true;
    banner.textContent = "";
    return;
  }
  banner.textContent = message;
  banner.hidden = false;
  noticeTimer = setTimeout(() => {
    banner.hidden = true;
    banner.textContent = "";
  }, 4000);
}

/**
 * Resets and hides the manual `"+ Save Login"` drawer form.
 * @returns {void}
 */
function closeSaveLoginDrawer() {
  byId("save-login-title").value = "";
  byId("save-login-username").value = "";
  byId("save-login-password").value = "";
  byId("manual-save-login-form").hidden = true;
}

/**
 * Scrubs all transient secret previews, profile titles, aliases, pairing inputs, save-login
 * fields, and candidate cards from popup memory and DOM.
 * @returns {void}
 */
function scrubPopupSecrets() {
  candidateQuerySeq += 1;
  clearTimeout(searchDebounceTimer);
  currentGeneratedValue = "";
  byId("status-subtitle").textContent = "Zero-Knowledge Bridge";
  byId("generated-output").textContent = "Click Generate to sample from Rust CSPRNG";
  byId("copy-generated-btn").disabled = true;
  byId("copy-generated-btn").textContent = "Copy";
  const aliasBox = byId("created-alias-box");
  aliasBox.textContent = "";
  aliasBox.hidden = true;
  byId("pairing-code-input").value = "";
  closeSaveLoginDrawer();
  clearChildren(byId("candidate-list"));
}

/**
 * Copies non-vault UI text (usernames, generated passwords, aliases, or Extension ID) to the
 * browser clipboard with a best-effort 30s clear timer when `autoClear` is enabled.
 * @param {string} value - Text to copy.
 * @param {boolean} [autoClear] - Whether to schedule a 30s clear while popup stays open.
 * @returns {Promise<boolean>} `true` if copied; `false` if blocked.
 */
async function copyTextToBrowserClipboard(value, autoClear = true) {
  try {
    await navigator.clipboard.writeText(value);
    if (autoClear) {
      clearTimeout(clipboardClearTimer);
      clipboardClearTimer = setTimeout(() => {
        try {
          const maybe = navigator.clipboard.writeText("");
          if (maybe && typeof maybe.catch === "function") {
            maybe.catch(() => {});
          }
        } catch (_err) {
          // Popup may have closed before timer fired.
        }
      }, 30000);
    }
    return true;
  } catch (_err) {
    showError("Clipboard write was blocked by the browser.");
    return false;
  }
}

/**
 * Switches the active unlocked tab (`autofill`, `generator`, or `alias`).
 * @param {string} tabName - Target tab key.
 * @returns {void}
 */
function selectTab(tabName) {
  for (const key of ["autofill", "generator", "alias"]) {
    const tabBtn = byId(`tab-${key}`);
    const panel = byId(`panel-${key}`);
    const active = key === tabName;
    tabBtn.classList.toggle("active", active);
    tabBtn.setAttribute("aria-selected", active ? "true" : "false");
    panel.hidden = !active;
  }
}

/**
 * Populates the Extension ID labels in `#offline-view` and `#pairing-view`.
 * @returns {void}
 */
function hydrateExtensionIdDisplays() {
  const runtimeId = String(api?.runtime?.id || "").trim();
  const displayId = runtimeId || "Unavailable";
  byId("offline-ext-id-value").textContent = displayId;
  byId("pairing-ext-id-value").textContent = displayId;
  byId("copy-offline-ext-id-btn").disabled = !runtimeId;
  byId("copy-pairing-ext-id-btn").disabled = !runtimeId;
}

/**
 * Renders the origin-matched login candidate cards inside `#candidate-list`.
 * @param {Array<object>} candidates - Non-secret `BrowserAutofillCandidateView` list.
 * @param {string | null} ineligibleReason - Optional notice when the active tab is not TLS/loopback.
 * @returns {void}
 */
function renderCandidates(candidates, ineligibleReason = null) {
  const container = byId("candidate-list");
  clearChildren(container);
  if (ineligibleReason) {
    const note = document.createElement("p");
    note.className = "muted";
    note.textContent = ineligibleReason;
    container.appendChild(note);
    return;
  }
  if (!Array.isArray(candidates) || candidates.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No saved logins match this site.";
    container.appendChild(empty);
    return;
  }

  for (const item of candidates) {
    const card = document.createElement("div");
    card.className = "candidate-card";

    const top = document.createElement("div");
    top.className = "candidate-top";
    const title = document.createElement("span");
    title.className = "candidate-title";
    title.textContent = item.title || "Untitled Login";
    top.appendChild(title);

    const user = document.createElement("span");
    user.className = "candidate-user";
    user.textContent = item.username || item.subtitle || "Saved login";

    const actions = document.createElement("div");
    actions.className = "candidate-actions";

    const fillBtn = document.createElement("button");
    fillBtn.type = "button";
    fillBtn.className = "mini-btn fill";
    fillBtn.textContent = "Fill in Tab";
    fillBtn.addEventListener("click", async () => {
      showError("");
      fillBtn.disabled = true;
      const resp = await sendMessage({
        type: "fill_credential",
        itemId: item.item_id,
        tabId: activeTabId,
      });
      fillBtn.disabled = false;
      if (resp?.status === "filled") {
        window.close();
      } else if (resp?.status === "no_fields") {
        showError(resp.message);
      } else if (resp?.message) {
        showError(resp.message);
        await refreshBridgeState();
      }
    });
    actions.appendChild(fillBtn);

    if (item.username) {
      const userBtn = document.createElement("button");
      userBtn.type = "button";
      userBtn.className = "mini-btn";
      userBtn.textContent = "Copy User";
      userBtn.addEventListener("click", async () => {
        if (await copyTextToBrowserClipboard(item.username, true)) {
          userBtn.textContent = "Copied";
        }
      });
      actions.appendChild(userBtn);
    }

    if (item.has_password) {
      const pwBtn = document.createElement("button");
      pwBtn.type = "button";
      pwBtn.className = "mini-btn";
      pwBtn.textContent = "Copy Pass";
      pwBtn.addEventListener("click", async () => {
        showError("");
        pwBtn.disabled = true;
        const resp = await sendMessage({
          type: "copy_secret",
          itemId: item.item_id,
          copyField: "password",
          tabId: activeTabId,
        });
        pwBtn.disabled = false;
        if (resp?.status === "secret_copied") {
          pwBtn.textContent = "Copied (30s)";
          showNotice("Password copied to concealed OS clipboard (auto-clears in 30s).");
        } else if (resp?.message) {
          showError(resp.message);
          await refreshBridgeState();
        }
      });
      actions.appendChild(pwBtn);
    }

    if (item.has_totp) {
      const totpBtn = document.createElement("button");
      totpBtn.type = "button";
      totpBtn.className = "mini-btn";
      totpBtn.textContent = "Copy 2FA";
      totpBtn.addEventListener("click", async () => {
        showError("");
        totpBtn.disabled = true;
        const resp = await sendMessage({
          type: "copy_secret",
          itemId: item.item_id,
          copyField: "totp",
          tabId: activeTabId,
        });
        totpBtn.disabled = false;
        if (resp?.status === "secret_copied") {
          totpBtn.textContent = "Copied (30s)";
          showNotice("2FA code copied to concealed OS clipboard (auto-clears in 30s).");
        } else if (resp?.message) {
          showError(resp.message);
          await refreshBridgeState();
        }
      });
      actions.appendChild(totpBtn);
    }

    card.append(top, user, actions);
    container.appendChild(card);
  }
}

/**
 * Fetches origin-matched candidates for the popup's active tab, discarding stale out-of-order
 * replies via `candidateQuerySeq`.
 * @returns {Promise<void>}
 */
async function loadCandidatesForActiveTab() {
  const seq = ++candidateQuerySeq;
  const searchQuery = byId("candidate-search").value.trim();
  const resp = await sendMessage({
    type: "list_candidates",
    searchQuery,
    tabId: activeTabId,
  });
  if (seq !== candidateQuerySeq || activeBridgeState?.state !== "unlocked") {
    return;
  }
  if (resp?.status === "candidates") {
    renderCandidates(resp.candidates || [], resp.ineligible_reason || null);
  } else if (resp?.message) {
    showError(resp.message);
  }
}

/**
 * Renders the standalone Generator view while the vault remains locked.
 * @returns {void}
 */
function enterLockedGeneratorView() {
  lockedGeneratorOpen = true;
  byId("locked-view").hidden = true;
  byId("unlocked-view").hidden = false;
  byId("back-to-locked-btn").hidden = false;
  byId("unlocked-tabs").hidden = true;
  byId("panel-autofill").hidden = true;
  byId("panel-alias").hidden = true;
  byId("panel-generator").hidden = false;
  byId("lock-vault-btn").hidden = true;
  byId("footer-lock-btn").hidden = true;
}

/**
 * Queries `coyote-nm-host` bridge posture and switches between Offline, Pairing, Locked, and Unlocked views.
 * @returns {Promise<void>}
 */
async function refreshBridgeState() {
  const winTab = await resolvePopupWindowActiveTab();
  activeTabId = winTab.tabId;
  activeTabTitle = winTab.title;

  const state = await sendMessage({ type: "bridge_status", tabId: activeTabId });
  activeBridgeState = state;
  if (typeof state?.active_tab_id === "number") {
    activeTabId = state.active_tab_id;
  }
  if (typeof state?.active_tab_title === "string" && state.active_tab_title) {
    activeTabTitle = state.active_tab_title;
  }

  byId("offline-view").hidden = true;
  byId("pairing-view").hidden = true;
  byId("locked-view").hidden = true;
  byId("unlocked-view").hidden = true;
  byId("lock-vault-btn").hidden = true;
  byId("footer-lock-btn").hidden = true;
  byId("back-to-locked-btn").hidden = true;
  byId("unlocked-tabs").hidden = false;

  const pill = byId("status-pill");
  pill.classList.remove("unlocked");

  if (state?.status === "error" || !state?.daemon_running) {
    lockedGeneratorOpen = false;
    scrubPopupSecrets();
    pill.textContent = "Offline";
    byId("offline-view").hidden = false;
    if (state?.message && state?.code === "native_host_missing") {
      showError(state.message);
    }
    return;
  }

  if (!state.paired) {
    lockedGeneratorOpen = false;
    scrubPopupSecrets();
    pill.textContent = "Unpaired";
    byId("pairing-view").hidden = false;
    return;
  }

  byId("paired-label-footer").textContent = state.pairing_label
    ? `Paired as ${state.pairing_label}`
    : "Paired";

  if (state.state !== "unlocked") {
    pill.textContent = "Locked";
    byId("biometric-unlock-btn").hidden = !state.biometric_unlock_available;
    if (lockedGeneratorOpen) {
      enterLockedGeneratorView();
    } else {
      scrubPopupSecrets();
      byId("locked-view").hidden = false;
    }
    return;
  }

  if (lockedGeneratorOpen) {
    lockedGeneratorOpen = false;
    selectTab("autofill");
  }

  pill.textContent = "Unlocked";
  pill.classList.add("unlocked");
  byId("lock-vault-btn").hidden = false;
  byId("footer-lock-btn").hidden = false;
  byId("status-subtitle").textContent = state.active_profile_name || "Zero-Knowledge Bridge";
  byId("active-origin-host").textContent = state.active_tab_origin || "Non-TLS / Browser Tab";
  byId("toggle-save-login-btn").disabled = !state.active_tab_origin;
  if (!state.active_tab_origin) {
    closeSaveLoginDrawer();
  }
  byId("create-word-alias-btn").disabled = !state.simplelogin_configured || !state.active_tab_origin;
  byId("create-uuid-alias-btn").disabled = !state.simplelogin_configured || !state.active_tab_origin;
  byId("alias-status-note").textContent = state.simplelogin_configured
    ? "Mint a private SimpleLogin forwarding alias scoped to the active website."
    : "Enable SimpleLogin API Key (BYOK) in Coyote Desktop Preferences → Integrations to create aliases.";

  byId("unlocked-view").hidden = false;
  await loadCandidatesForActiveTab();
}

/**
 * Locks the vault immediately via `coyoted` and scrubs transient popup secrets.
 * @returns {Promise<void>}
 */
async function handleLockVaultClick() {
  showError("");
  lockedGeneratorOpen = false;
  const resp = await sendMessage({ type: "lock_vault" });
  scrubPopupSecrets();
  if (resp?.status === "error" && resp.message) {
    showError(resp.message);
  }
  await refreshBridgeState();
}

hydrateExtensionIdDisplays();

byId("copy-offline-ext-id-btn").addEventListener("click", async () => {
  const id = String(api?.runtime?.id || "").trim();
  if (!id) return;
  if (await copyTextToBrowserClipboard(id, false)) {
    byId("copy-offline-ext-id-btn").textContent = "Copied!";
  }
});

byId("copy-pairing-ext-id-btn").addEventListener("click", async () => {
  const id = String(api?.runtime?.id || "").trim();
  if (!id) return;
  if (await copyTextToBrowserClipboard(id, false)) {
    byId("copy-pairing-ext-id-btn").textContent = "Copied!";
  }
});

byId("retry-connection-btn").addEventListener("click", () => {
  showError("");
  refreshBridgeState();
});

byId("pairing-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  showError("");
  const pairingCode = byId("pairing-code-input").value.trim();
  const browserLabel = byId("pairing-label-input").value.trim();
  const resp = await sendMessage({
    type: "complete_pairing",
    pairingCode,
    browserLabel,
  });
  byId("pairing-code-input").value = "";
  if (resp?.status === "paired") {
    await refreshBridgeState();
  } else {
    showError(resp?.message || "Pairing code was rejected or expired.");
  }
});

byId("biometric-unlock-btn").addEventListener("click", async () => {
  showError("");
  byId("biometric-unlock-btn").disabled = true;
  const resp = await sendMessage({ type: "unlock_biometric" });
  byId("biometric-unlock-btn").disabled = false;
  if (resp?.status === "error") {
    showError(resp.message || "Biometric unlock failed.");
  }
  await refreshBridgeState();
});

byId("open-locked-generator-btn").addEventListener("click", () => {
  showError("");
  enterLockedGeneratorView();
});

byId("back-to-locked-btn").addEventListener("click", () => {
  showError("");
  lockedGeneratorOpen = false;
  scrubPopupSecrets();
  byId("unlocked-view").hidden = true;
  byId("back-to-locked-btn").hidden = true;
  byId("unlocked-tabs").hidden = false;
  selectTab("autofill");
  byId("locked-view").hidden = false;
});

byId("refresh-locked-btn").addEventListener("click", () => {
  showError("");
  refreshBridgeState();
});

byId("lock-vault-btn").addEventListener("click", handleLockVaultClick);
byId("footer-lock-btn").addEventListener("click", handleLockVaultClick);

byId("tab-autofill").addEventListener("click", () => selectTab("autofill"));
byId("tab-generator").addEventListener("click", () => selectTab("generator"));
byId("tab-alias").addEventListener("click", () => selectTab("alias"));

byId("toggle-save-login-btn").addEventListener("click", () => {
  const form = byId("manual-save-login-form");
  if (!form.hidden) {
    closeSaveLoginDrawer();
    return;
  }
  let defaultTitle = activeTabTitle || "";
  if (!defaultTitle && activeBridgeState?.active_tab_origin) {
    try {
      defaultTitle = new URL(activeBridgeState.active_tab_origin).hostname;
    } catch (_err) {
      defaultTitle = activeBridgeState.active_tab_origin;
    }
  }
  byId("save-login-title").value = defaultTitle.slice(0, 256);
  form.hidden = false;
  byId("save-login-username").focus();
});

byId("cancel-save-login-btn").addEventListener("click", () => {
  closeSaveLoginDrawer();
});

byId("manual-save-login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  showError("");
  const title = byId("save-login-title").value.trim();
  const username = byId("save-login-username").value.trim();
  const password = byId("save-login-password").value;
  if (!password) {
    showError("Enter a password to save this login.");
    return;
  }
  const submitBtn = byId("submit-save-login-btn");
  submitBtn.disabled = true;
  const resp = await sendMessage({
    type: "save_login",
    tabId: activeTabId,
    title: title || activeBridgeState?.active_tab_origin || "Saved Login",
    username,
    password,
  });
  submitBtn.disabled = false;
  byId("save-login-password").value = "";
  if (resp?.status === "login_saved") {
    closeSaveLoginDrawer();
    showNotice("Login saved to Coyote Vault.");
    await loadCandidatesForActiveTab();
  } else {
    showError(resp?.message || "Unable to save login.");
    await refreshBridgeState();
  }
});

byId("candidate-search").addEventListener("input", () => {
  clearTimeout(searchDebounceTimer);
  searchDebounceTimer = setTimeout(() => {
    loadCandidatesForActiveTab();
  }, 100);
});

byId("gen-mode-password").addEventListener("click", () => {
  generatorMode = "password";
  byId("gen-mode-password").classList.add("active");
  byId("gen-mode-passphrase").classList.remove("active");
  byId("gen-password-controls").hidden = false;
  byId("gen-passphrase-controls").hidden = true;
});

byId("gen-mode-passphrase").addEventListener("click", () => {
  generatorMode = "passphrase";
  byId("gen-mode-passphrase").classList.add("active");
  byId("gen-mode-password").classList.remove("active");
  byId("gen-password-controls").hidden = true;
  byId("gen-passphrase-controls").hidden = false;
});

byId("gen-length").addEventListener("input", () => {
  byId("gen-length-val").textContent = byId("gen-length").value;
});

byId("gen-words").addEventListener("input", () => {
  byId("gen-words-val").textContent = byId("gen-words").value;
});

byId("generate-secret-btn").addEventListener("click", async () => {
  showError("");
  let kind;
  if (generatorMode === "password") {
    const lowercase = byId("gen-lower").checked;
    const uppercase = byId("gen-upper").checked;
    const digits = byId("gen-digits").checked;
    const symbols = byId("gen-symbols").checked;
    if (!lowercase && !uppercase && !digits && !symbols) {
      showError("Enable at least one character class (a–z, A–Z, 0–9, or Symbols).");
      return;
    }
    kind = {
      mode: "password",
      length: Number(byId("gen-length").value) || 24,
      uppercase,
      lowercase,
      digits,
      symbols,
    };
  } else {
    kind = {
      mode: "passphrase",
      word_count: Number(byId("gen-words").value) || 5,
      capitalize: byId("gen-capitalize").checked,
      include_digit: byId("gen-number").checked,
    };
  }
  const genBtn = byId("generate-secret-btn");
  genBtn.disabled = true;
  const resp = await sendMessage({ type: "generate_secret", kind });
  genBtn.disabled = false;
  if (resp?.status === "generated_secret" && resp.value) {
    currentGeneratedValue = resp.value;
    byId("generated-output").textContent = currentGeneratedValue;
    byId("copy-generated-btn").disabled = false;
    byId("copy-generated-btn").textContent = "Copy";
  } else {
    showError(resp?.message || "Unable to generate secret.");
  }
});

byId("copy-generated-btn").addEventListener("click", async () => {
  if (!currentGeneratedValue) return;
  if (await copyTextToBrowserClipboard(currentGeneratedValue, true)) {
    byId("copy-generated-btn").textContent = "Copied";
  }
});

/**
 * Mints a domain-scoped SimpleLogin forwarding alias (`word` or `uuid`), disabling both alias
 * buttons while the network request is in flight in `coyoted`.
 * @param {"word" | "uuid"} aliasKind - Requested SimpleLogin alias format.
 * @returns {Promise<void>}
 */
async function handleCreateAliasClick(aliasKind) {
  showError("");
  if (!activeBridgeState?.simplelogin_configured) return;
  const wordBtn = byId("create-word-alias-btn");
  const uuidBtn = byId("create-uuid-alias-btn");
  wordBtn.disabled = true;
  uuidBtn.disabled = true;
  const resp = await sendMessage({
    type: "create_alias",
    aliasKind,
    tabId: activeTabId,
  });
  const canCreate = Boolean(
    activeBridgeState?.simplelogin_configured && activeBridgeState?.active_tab_origin
  );
  wordBtn.disabled = !canCreate;
  uuidBtn.disabled = !canCreate;

  if (resp?.status === "alias_created" && resp.alias) {
    const box = byId("created-alias-box");
    box.textContent = resp.alias;
    box.hidden = false;
    if (await copyTextToBrowserClipboard(resp.alias, false)) {
      showNotice("SimpleLogin alias minted and copied to clipboard.");
    }
  } else {
    showError(resp?.message || "Unable to create email alias.");
  }
}

byId("create-word-alias-btn").addEventListener("click", () => handleCreateAliasClick("word"));
byId("create-uuid-alias-btn").addEventListener("click", () => handleCreateAliasClick("uuid"));

byId("disconnect-pairing-btn").addEventListener("click", async () => {
  lockedGeneratorOpen = false;
  await sendMessage({ type: "disconnect_pairing" });
  scrubPopupSecrets();
  await refreshBridgeState();
});

window.addEventListener("pagehide", () => {
  clearTimeout(clipboardClearTimer);
  clearTimeout(searchDebounceTimer);
  clearTimeout(noticeTimer);
  scrubPopupSecrets();
});

refreshBridgeState();
