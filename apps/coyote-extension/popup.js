// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Coyote Vault Toolbar Popup UI Controller (Chrome & Firefox Manifest V3).
 *
 * Built exclusively with `document.createElement` and `textContent` (`connect-src 'self'`),
 * scrubbing transient generated secrets, aliases, candidate lists, and copied values whenever
 * locked, unpaired, offline, or closed.
 */

const api = globalThis.browser || globalThis.chrome;
let generatorMode = "password";
let currentGeneratedValue = "";
let activeBridgeState = null;
let candidateQuerySeq = 0;
let clipboardClearTimer = null;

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
  banner.textContent = message;
  banner.hidden = false;
}

/**
 * Scrubs all transient secret previews, profile titles, aliases, pairing inputs, and candidate
 * cards from popup memory and DOM.
 * @returns {void}
 */
function scrubPopupSecrets() {
  candidateQuerySeq += 1;
  currentGeneratedValue = "";
  byId("status-subtitle").textContent = "Zero-Knowledge Bridge";
  byId("generated-output").textContent = "Click Generate to sample from Rust CSPRNG";
  byId("copy-generated-btn").disabled = true;
  byId("copy-generated-btn").textContent = "Copy";
  const aliasBox = byId("created-alias-box");
  aliasBox.textContent = "";
  aliasBox.hidden = true;
  byId("pairing-code-input").value = "";
  clearChildren(byId("candidate-list"));
}

/**
 * Copies `value` into the clipboard with `try/catch` error handling and arms a 30-second
 * best-effort clear timer while the popup remains open.
 * @param {string} value - Text to copy.
 * @returns {Promise<boolean>} `true` if copied; `false` if blocked.
 */
async function copyToClipboard(value) {
  try {
    await navigator.clipboard.writeText(value);
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = setTimeout(() => {
      try {
        const maybe = navigator.clipboard.writeText("");
        if (maybe && typeof maybe.catch === "function") {
          maybe.catch(() => {});
        }
      } catch (_err) {
        // Popup may have lost document focus before the timer fired.
      }
    }, 30000);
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
      const resp = await sendMessage({ type: "fill_credential", itemId: item.item_id });
      if (resp?.status === "filled") {
        window.close();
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
        if (await copyToClipboard(item.username)) {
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
        const resp = await sendMessage({
          type: "fill_credential",
          itemId: item.item_id,
          copyField: "password",
        });
        if (resp?.status === "copied_value" && resp.value) {
          const copied = await copyToClipboard(resp.value);
          resp.value = "";
          if (copied) {
            pwBtn.textContent = "Copied";
          }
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
        const resp = await sendMessage({
          type: "fill_credential",
          itemId: item.item_id,
          copyField: "totp",
        });
        if (resp?.status === "copied_value" && resp.value) {
          const copied = await copyToClipboard(resp.value);
          resp.value = "";
          if (copied) {
            totpBtn.textContent = "Copied";
          }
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
 * Fetches origin-matched candidates for the active browser tab, discarding stale out-of-order replies
 * via `candidateQuerySeq`.
 * @returns {Promise<void>}
 */
async function loadCandidatesForActiveTab() {
  const seq = ++candidateQuerySeq;
  const searchQuery = byId("candidate-search").value.trim();
  const resp = await sendMessage({ type: "list_candidates", searchQuery });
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
 * Queries `coyote-nm-host` bridge posture and switches between Offline, Pairing, Locked, and Unlocked views.
 * @returns {Promise<void>}
 */
async function refreshBridgeState() {
  const state = await sendMessage({ type: "bridge_status" });
  activeBridgeState = state;

  byId("offline-view").hidden = true;
  byId("pairing-view").hidden = true;
  byId("locked-view").hidden = true;
  byId("unlocked-view").hidden = true;

  const pill = byId("status-pill");
  pill.classList.remove("unlocked");

  if (state?.status === "error" || !state?.daemon_running) {
    scrubPopupSecrets();
    pill.textContent = "Offline";
    byId("offline-view").hidden = false;
    if (state?.message && state?.code === "native_host_missing") {
      showError(state.message);
    }
    return;
  }

  if (!state.paired) {
    scrubPopupSecrets();
    pill.textContent = "Unpaired";
    byId("pairing-view").hidden = false;
    return;
  }

  if (state.state !== "unlocked") {
    scrubPopupSecrets();
    pill.textContent = "Locked";
    byId("locked-view").hidden = false;
    byId("biometric-unlock-btn").hidden = !state.biometric_unlock_available;
    return;
  }

  pill.textContent = "Unlocked";
  pill.classList.add("unlocked");
  byId("status-subtitle").textContent = state.active_profile_name || "Zero-Knowledge Bridge";
  byId("paired-label-footer").textContent = state.pairing_label
    ? `Paired as ${state.pairing_label}`
    : "Paired";
  byId("active-origin-host").textContent = state.active_tab_origin || "Non-TLS / Browser Tab";
  byId("create-word-alias-btn").disabled = !state.simplelogin_configured || !state.active_tab_origin;
  byId("create-uuid-alias-btn").disabled = !state.simplelogin_configured || !state.active_tab_origin;
  byId("alias-status-note").textContent = state.simplelogin_configured
    ? "Mint a private SimpleLogin forwarding alias scoped to the active website."
    : "Enable SimpleLogin API Key (BYOK) in Coyote Desktop Preferences → Integrations to create aliases.";

  byId("unlocked-view").hidden = false;
  await loadCandidatesForActiveTab();
}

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
  const resp = await sendMessage({ type: "unlock_biometric" });
  if (resp?.status === "error") {
    showError(resp.message || "Biometric unlock failed.");
  }
  await refreshBridgeState();
});

byId("refresh-locked-btn").addEventListener("click", () => {
  showError("");
  refreshBridgeState();
});

byId("tab-autofill").addEventListener("click", () => selectTab("autofill"));
byId("tab-generator").addEventListener("click", () => selectTab("generator"));
byId("tab-alias").addEventListener("click", () => selectTab("alias"));

byId("candidate-search").addEventListener("input", () => {
  loadCandidatesForActiveTab();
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
  const kind =
    generatorMode === "password"
      ? {
          mode: "password",
          length: Number(byId("gen-length").value) || 24,
          uppercase: byId("gen-upper").checked,
          lowercase: true,
          digits: byId("gen-digits").checked,
          symbols: byId("gen-symbols").checked,
        }
      : {
          mode: "passphrase",
          word_count: Number(byId("gen-words").value) || 5,
          capitalize: byId("gen-capitalize").checked,
          include_digit: byId("gen-number").checked,
        };
  const resp = await sendMessage({ type: "generate_secret", kind });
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
  if (await copyToClipboard(currentGeneratedValue)) {
    byId("copy-generated-btn").textContent = "Copied";
  }
});

async function handleCreateAliasClick(aliasKind) {
  showError("");
  if (!activeBridgeState?.simplelogin_configured) return;
  const resp = await sendMessage({ type: "create_alias", aliasKind });
  if (resp?.status === "alias_created" && resp.alias) {
    const box = byId("created-alias-box");
    box.textContent = resp.alias;
    box.hidden = false;
    await copyToClipboard(resp.alias);
  } else {
    showError(resp?.message || "Unable to create email alias.");
  }
}

byId("create-word-alias-btn").addEventListener("click", () => handleCreateAliasClick("word"));
byId("create-uuid-alias-btn").addEventListener("click", () => handleCreateAliasClick("uuid"));

byId("disconnect-pairing-btn").addEventListener("click", async () => {
  await sendMessage({ type: "unpair_local" });
  scrubPopupSecrets();
  await refreshBridgeState();
});

window.addEventListener("pagehide", () => {
  clearTimeout(clipboardClearTimer);
  scrubPopupSecrets();
});

refreshBridgeState();
