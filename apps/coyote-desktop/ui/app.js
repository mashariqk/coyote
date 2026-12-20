// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

const invoke = window.__TAURI__.core.invoke;
const byId = (id) => document.getElementById(id);
const views = ["auth", "vault", "files", "folders", "security"];
const titles = { auth: "Welcome to Coyote", vault: "Your vault", files: "Encrypted files", folders: "Shared folders", security: "Security & sync" };
let bootstrap = { platform: "other" };
let inspection = null;
let sessionState = null;
let currentStatus = null;
let currentView = "auth";
let currentItem = null;
let currentSlots = [];
let allItems = [];
let allFolders = [];
let allFiles = [];
let activeRefresh = null;
let refreshQueued = false;
let noticeTimer = null;
let activeModal = null;
let removeTarget = null;
let showMasterPassword = false;
let copyTimer = null;
let copyGeneration = 0;
let authMode = "unlock";
let userSwitchedVault = false;
let customInitVaultPath = false;
let manualCurrentKeyfileOverride = false;
let activeItemFilter = "all";
let totpTimer = null;
let totpSnapshot = null;
let totpExpiresAtMs = 0;
let totpRefreshing = false;
let historyLoaded = false;
let detailGeneration = 0;
let startupComplete = false;

function clearNotices() {
  if (noticeTimer) clearTimeout(noticeTimer);
  noticeTimer = null;
  byId("notice").classList.remove("visible", "error");
  byId("notice-text").textContent = "";
  document.querySelectorAll(".inline-error").forEach((element) => {
    element.hidden = true;
    element.textContent = "";
  });
}

function notify(message, isError = false) {
  clearNotices();
  byId("notice-text").textContent = message;
  byId("notice").classList.toggle("error", isError);
  byId("notice").classList.add("visible");
  noticeTimer = setTimeout(clearNotices, 6000);
}

function formError(id, message) {
  const element = byId(id);
  element.textContent = message;
  element.hidden = false;
}

function optional(value) {
  const trimmed = value.trim();
  return trimmed.length ? trimmed : null;
}

function parseSerial(value) {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!/^[0-9]+$/.test(trimmed)) throw new Error("YubiKey serial must be a whole number from 1 to 4294967295.");
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 4294967295) throw new Error("YubiKey serial is out of range.");
  return parsed;
}

function serialArgument(id) {
  return parseSerial(byId(id).value);
}

function parseOptionalInt(id, label, min, max) {
  const raw = byId(id).value.trim();
  if (!raw) return null;
  if (!/^[0-9]+$/.test(raw)) throw new Error(`${label} must be a whole number.`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) throw new Error(`${label} is out of range.`);
  return value;
}

function formatFriendlyPath(value) {
  if (!value) return "";
  const home = bootstrap.home_dir || "";
  if (home && (value === home || value.startsWith(`${home}/`) || value.startsWith(`${home}\\`))) return `~${value.slice(home.length)}`;
  return value;
}

function setPathInput(id, value) {
  const input = byId(id);
  input.dataset.path = value || "";
  input.value = value ? formatFriendlyPath(value) : "";
  input.title = value || "";
}

function pathValue(id) {
  return byId(id).dataset.path || byId(id).value;
}

function filename(value) {
  return value.split(/[\\/]/).pop() || value;
}

function keychainName() {
  if (bootstrap.platform === "macos") return "macOS Keychain";
  if (bootstrap.platform === "windows") return "Windows Credential Store (DPAPI)";
  return "Linux Secret Service";
}

function biometricName() {
  if (bootstrap.platform === "macos") return "Touch ID";
  if (bootstrap.platform === "windows") return "Windows Hello";
  return "Biometrics";
}

function defaultDeviceLabel() {
  if (bootstrap.platform === "macos") return "This Mac";
  if (bootstrap.platform === "windows") return "This PC";
  return "This Computer";
}

function revealLabel() {
  if (bootstrap.platform === "macos") return "Show in Finder";
  if (bootstrap.platform === "windows") return "Show in Explorer";
  return "Show in Folder";
}

function stateName(status) { return status.state; }

function clearChildren(element) {
  element.replaceChildren();
}

function makeCell(text) {
  const cell = document.createElement("td");
  cell.textContent = text;
  return cell;
}

function makeButton(label, handler, className = "secondary") {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = label;
  button.addEventListener("click", handler);
  return button;
}

const deleteTimers = new WeakMap();

function resetDeleteButton(button) {
  if (!button) return;
  const timer = deleteTimers.get(button);
  if (timer) clearTimeout(timer);
  deleteTimers.delete(button);
  if (button.dataset.deleteLabel) button.textContent = button.dataset.deleteLabel;
  delete button.dataset.deleteConfirming;
  button.classList.remove("delete-confirm");
}

function requestDelete(button, action) {
  if (button.dataset.deleteConfirming !== "true") {
    button.dataset.deleteLabel = button.textContent;
    button.dataset.deleteConfirming = "true";
    button.textContent = "Confirm delete";
    button.classList.add("delete-confirm");
    deleteTimers.set(button, setTimeout(() => resetDeleteButton(button), 4000));
    return;
  }
  resetDeleteButton(button);
  action();
}

function makeBadge(text, current = false) {
  const badge = document.createElement("span");
  badge.className = current ? "badge current" : "badge";
  badge.textContent = text;
  return badge;
}

let secretInputSequence = 0;

function itemTypeLabel(itemType) {
  return ({ login: "Login", secure_note: "Note", payment_card: "Card", identity: "Identity", ssh_key: "SSH", api_credential: "API" })[itemType] || "Item";
}

function makeEyeToggle(input) {
  if (!input.id) {
    secretInputSequence += 1;
    input.id = `dynamic-secret-${secretInputSequence}`;
  }
  const button = byId("eye-toggle-template").content.firstElementChild.cloneNode(true);
  button.dataset.togglePassword = input.id;
  bindEyeToggle(button);
  return button;
}

function setSecretField(id, value, present) {
  const input = byId(id);
  input.value = value || "";
  input.dataset.present = String(Boolean(present));
  delete input.dataset.dirty;
  input.placeholder = present ? "•••••••••••• (stored — use the eye icon or type to replace)" : "";
}

function renderTypeFields() {
  const type = byId("item-type").value;
  document.querySelectorAll("[data-item-group]").forEach((group) => {
    group.hidden = group.dataset.itemGroup !== type;
    group.querySelectorAll("input, select, textarea").forEach((control) => { control.disabled = group.hidden; });
  });
  byId("item-password-row").hidden = !["login", "ssh_key", "api_credential"].includes(type);
  byId("generate-password").hidden = type === "ssh_key";
  byId("totp-setup").hidden = !(["login", "api_credential"].includes(type) || currentItem?.has_totp || Boolean(byId("item-totp").value));
  byId("item-url-row").hidden = !["login", "api_credential"].includes(type);
  byId("item-url-label").textContent = type === "api_credential" ? "Endpoint / Host" : "Website or URL";
  byId("item-url").placeholder = type === "api_credential" ? "api.example.com" : "example.com";
  byId("item-notes").rows = type === "secure_note" ? 10 : 5;
  byId("copy-note").hidden = type !== "secure_note";
}

function secretArgument(id) {
  const input = byId(id);
  if (currentItem && input.dataset.dirty !== "true" && input.value.length === 0) return null;
  return input.value;
}

function customFieldsInput() {
  return Array.from(byId("custom-field-list").children).map((row) => {
    const value = row.querySelector("[data-custom-value]");
    return {
      label: row.querySelector("[data-custom-label]").value,
      kind: row.querySelector("[data-custom-kind]").value,
      value: value.dataset.dirty !== "true" && value.dataset.present === "true" && !value.value ? null : value.value,
      existing_index: row.dataset.existingIndex === undefined ? null : Number(row.dataset.existingIndex)
    };
  });
}

function addCustomField(field = null, existingIndex = null) {
  const list = byId("custom-field-list");
  if (list.children.length >= 32) {
    notify("A maximum of 32 custom fields is supported.", true);
    return;
  }
  const row = document.createElement("div");
  row.className = "custom-field-row";
  if (existingIndex !== null) row.dataset.existingIndex = String(existingIndex);
  const label = document.createElement("input");
  label.dataset.customLabel = "true";
  label.setAttribute("aria-label", "Custom field label");
  label.placeholder = "Label";
  label.maxLength = 128;
  label.value = field?.label || "";
  const kind = document.createElement("select");
  kind.dataset.customKind = "true";
  kind.setAttribute("aria-label", "Custom field type");
  for (const [value, text] of [["text", "Text"], ["hidden", "Hidden Password"], ["url", "Website"]]) {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = text;
    kind.append(option);
  }
  kind.value = field?.kind || "text";
  const valueWrap = document.createElement("div");
  valueWrap.className = "password-field";
  const value = document.createElement("input");
  value.dataset.customValue = "true";
  value.setAttribute("aria-label", "Custom field value");
  const hidden = kind.value === "hidden";
  value.type = hidden ? "password" : "text";
  value.value = field?.value || "";
  value.dataset.present = String(Boolean(field?.has_secret));
  if (field?.has_secret && !field?.value) value.placeholder = "••••••••••••";
  if (hidden) {
    value.dataset.secret = "true";
    value.dataset.itemSecret = "true";
    valueWrap.append(value, makeEyeToggle(value));
  } else {
    valueWrap.append(value);
  }
  const copy = makeButton("Copy", async () => {
    if (kind.value === "hidden") await copyFieldSecret(value.id, async () => {
      if (existingIndex === null || !currentItem) return value.value;
      const response = await invoke("get_item", { id: currentItem.id, reveal: true });
      return response.item.custom_fields?.[existingIndex]?.value || "";
    }, "Hidden field copied; clipboard clears in 20 seconds.");
    else await copyPublicText(value.value, "Custom field copied.");
  }, "icon");
  copy.tabIndex = -1;
  const remove = makeButton("Remove", () => row.remove(), "danger");
  kind.addEventListener("change", () => {
    const hidden = kind.value === "hidden";
    const wasHidden = value.dataset.itemSecret === "true";
    if (!hidden && value.dataset.itemSecret === "true" && value.dataset.present === "true" && !value.value) {
      kind.value = "hidden";
      notify("Click the eye icon to reveal a hidden field before changing its type, or click Remove.", true);
      return;
    }
    value.dataset.dirty = "true";
    if (wasHidden && !hidden) value.dataset.present = "false";
    value.type = hidden ? "password" : "text";
    if (hidden) {
      value.dataset.secret = "true";
      value.dataset.itemSecret = "true";
      if (!valueWrap.querySelector(".eye-toggle")) valueWrap.append(makeEyeToggle(value));
    } else {
      delete value.dataset.secret;
      delete value.dataset.itemSecret;
      value.placeholder = "";
      valueWrap.querySelector(".eye-toggle")?.remove();
    }
  });
  row.append(label, kind, valueWrap, copy, remove);
  list.append(row);
}

function detailsInput() {
  switch (byId("item-type").value) {
    case "payment_card": return { kind: "payment_card", cardholder_name: byId("card-holder").value, brand: optional(byId("card-brand").value), card_number: secretArgument("card-number"), expiry_month: parseOptionalInt("card-exp-month", "Expiry month", 1, 12), expiry_year: parseOptionalInt("card-exp-year", "Expiry year", 2000, 2200), cvv: secretArgument("card-cvv"), pin: secretArgument("card-pin"), billing_zip: optional(byId("card-billing-zip").value) };
    case "identity": return { kind: "identity", full_name: byId("identity-full-name").value, email: optional(byId("identity-email").value), phone: optional(byId("identity-phone").value), company: optional(byId("identity-company").value), address_line1: optional(byId("identity-address1").value), address_line2: optional(byId("identity-address2").value), city: optional(byId("identity-city").value), state_or_region: optional(byId("identity-region").value), postal_code: optional(byId("identity-postal").value), country: optional(byId("identity-country").value), id_number: secretArgument("identity-id") };
    case "ssh_key": return { kind: "ssh_key", public_key: byId("ssh-public-key").value, private_key: secretArgument("ssh-private-key"), fingerprint: optional(byId("ssh-fingerprint").value), key_type: optional(byId("ssh-key-type").value) };
    case "api_credential": return { kind: "api_credential", access_key_id: byId("api-access-key-id").value, scope: optional(byId("api-scope").value), expires_at_unix: parseOptionalInt("api-expires", "Expiry timestamp", 0, 253402300799) };
    default: return null;
  }
}

function scrubDynamicFieldInputs(container) {
  if (!container) return;
  container.querySelectorAll("input, textarea").forEach((element) => {
    element.value = "";
  });
}

function scrubDetail() {
  detailGeneration += 1;
  stopTotp();
  resetDeleteButton(byId("delete-item"));
  resetDeleteButton(byId("clear-password-history"));
  currentItem = null;
  byId("item-folder").disabled = false;
  byId("item-folder").title = "";
  for (const id of ["item-id", "item-title", "item-username", "item-password", "item-totp", "item-url", "item-notes", "card-holder", "card-brand", "card-exp-month", "card-exp-year", "card-number", "card-cvv", "card-pin", "card-billing-zip", "identity-full-name", "identity-email", "identity-phone", "identity-company", "identity-address1", "identity-address2", "identity-city", "identity-region", "identity-postal", "identity-country", "identity-id", "ssh-public-key", "ssh-private-key", "ssh-fingerprint", "ssh-key-type", "api-access-key-id", "api-scope", "api-expires"]) {
    byId(id).value = "";
    byId(id).dataset.present = "false";
    byId(id).placeholder = "";
    delete byId(id).dataset.dirty;
  }
  document.querySelectorAll("[data-custom-brand]").forEach((select) => {
    select.querySelectorAll("[data-custom-option]").forEach((option) => option.remove());
  });
  byId("item-folder").value = "";
  byId("item-type").value = "login";
  scrubDynamicFieldInputs(byId("custom-field-list"));
  clearChildren(byId("custom-field-list"));
  scrubDynamicFieldInputs(byId("password-history-list"));
  clearChildren(byId("password-history-list"));
  byId("password-history-panel").open = false;
  byId("password-history-panel").hidden = true;
  historyLoaded = false;
  renderTypeFields();
  resetAllPasswordVisibility();
  byId("item-form").hidden = true;
  byId("empty-detail").hidden = false;
}

function scrubAllSecrets() {
  byId("recovery-code-input").value = "";
  recoveryInspection = null;
  document.querySelectorAll("[data-secret]").forEach((element) => { element.value = ""; });
  resetAllPasswordVisibility();
  stopRecoveryCamera();
  scrubRecoveryQr();
  scrubDetail();
  const hadFallbackTimer = Boolean(copyTimer);
  copyGeneration += 1;
  if (copyTimer) {
    clearTimeout(copyTimer);
    copyTimer = null;
  }
  if (hadFallbackTimer && navigator.clipboard?.writeText) {
    navigator.clipboard.writeText("").catch(() => {});
  }
  invoke("clear_clipboard").catch(() => {});
}

function showView(name, preserveNotices = false) {
  if (!views.includes(name)) return;
  const changed = name !== currentView;
  if (changed && !preserveNotices) clearNotices();
  if (changed) scrubDetail();
  currentView = name;
  for (const view of views) byId(`${view}-view`).hidden = view !== name;
  document.querySelectorAll("[data-view]").forEach((button) => button.classList.toggle("active", button.dataset.view === name));
  if (changed) byId("view-title").textContent = name === "auth" ? (authMode === "unlock" ? "Unlock your vault" : "Create your vault") : titles[name];
}

function selectAuthMode(mode) {
  clearNotices();
  authMode = mode;
  if (mode === "init" && !customInitVaultPath) {
    setPathInput("init-vault-path", bootstrap.suggested_init_vault_path || bootstrap.default_vault_path);
    byId("init-vault-friendly").textContent = formatFriendlyPath(pathValue("init-vault-path"));
  }
  const unlock = mode === "unlock";
  byId("unlock-panel").hidden = !unlock;
  byId("init-panel").hidden = unlock;
  byId("show-unlock").classList.toggle("active", unlock);
  byId("show-init").classList.toggle("active", !unlock);
  byId("show-unlock").setAttribute("aria-selected", String(unlock));
  byId("show-init").setAttribute("aria-selected", String(!unlock));
  byId("view-title").textContent = unlock ? "Unlock your vault" : "Create your vault";
}

async function inspectSelectedVault() {
  const response = await invoke("inspect_vault", { vaultPath: pathValue("unlock-vault-path") });
  inspection = response.inspection;
  if (pathValue("unlock-keyfile") && (inspection.keychain_key_enrolled || !(await invoke("path_is_regular_file", { targetPath: pathValue("unlock-keyfile") })))) {
    setPathInput("unlock-keyfile", "");
    setPathInput("current-keyfile", "");
  }
  if (inspection.detected_keyfile_path && !inspection.keychain_key_enrolled && !pathValue("unlock-keyfile")) setPathInput("unlock-keyfile", inspection.detected_keyfile_path);
  byId("unlock-yubikey").checked = Boolean(inspection.password_only_yubikey);
  renderAuth();
  return inspection;
}

function renderAuth() {
  if (!inspection) return;
  const vaultPath = inspection.vault_path || pathValue("unlock-vault-path");
  byId("unlock-vault-name").textContent = filename(vaultPath);
  byId("unlock-vault-friendly").textContent = formatFriendlyPath(vaultPath);
  byId("init-vault-friendly").textContent = formatFriendlyPath(pathValue("init-vault-path"));
  const bioName = biometricName();
  const soft = sessionState === "soft_locked";
  const hero = soft || (inspection.biometric_available && inspection.biometric_enrolled);
  byId("biometric-hero").hidden = !hero;
  byId("unlock-form").hidden = hero && !showMasterPassword;
  byId("biometric-title").textContent = soft ? `Resume with ${bioName}` : `Unlock with ${bioName}`;
  byId("biometric-unlock").textContent = soft ? `Resume with ${bioName}` : `Unlock with ${bioName}`;
  byId("biometric-subtitle").textContent = inspection.biometric_requires_yubikey ? `Plug in your YubiKey, then use ${bioName}` : "A quick, secure way back into your vault.";
  byId("biometric-fido-row").hidden = !inspection.biometric_requires_fido2;
  byId("biometric-tip").textContent = `${bioName} is available — unlock once with your Master Password to enable it in Security.`;
  byId("biometric-tip").hidden = !(inspection.biometric_available && !inspection.biometric_enrolled && sessionState === "cold_locked");
  const selected = pathValue("unlock-keyfile");
  const keychainReady = Boolean(inspection.keychain_key_enrolled && !selected);
  byId("keychain-ready").hidden = !keychainReady;
  byId("keychain-ready-name").textContent = `Device Key ready in ${keychainName()}`;
  byId("keyfile-ready").hidden = !selected;
  byId("clear-unlock-keyfile").textContent = inspection.keychain_key_enrolled ? "Use OS Keychain" : "Clear";
  byId("keyfile-required").hidden = !inspection.password_requires_keyfile || Boolean(selected) || keychainReady;
  if (selected) {
    byId("keyfile-ready-name").textContent = `Keyfile ready: ${filename(selected)}`;
    byId("keyfile-ready-path").textContent = formatFriendlyPath(selected);
  }
  byId("unlock-yubikey-options").hidden = !byId("unlock-yubikey").checked;
  byId("init-biometric-row").hidden = !inspection.biometric_available;
  byId("init-biometric-label").textContent = `Also enable ${bioName} on ${defaultDeviceLabel()}`;
  byId("enable-biometric-open").textContent = `Enable ${bioName}`;
  byId("enable-biometric-open").disabled = !inspection.biometric_available;
  byId("enable-biometric-open").title = inspection.biometric_available ? "" : `${bioName} is not available on this device.`;
  byId("emergency-reveal").textContent = revealLabel();
  byId("init-protection-title").textContent = `Protected by Two Keys: Master Password + ${bootstrap.keychain_available ? keychainName() : "Emergency Keyfile"}`;
  byId("init-protection-copy").textContent = bootstrap.keychain_available
    ? `Coyote generates a random 512-bit device key and seals it directly inside ${keychainName()}—no loose .key file sitting on disk to get swept into cloud folders or file scrapers.`
    : "No active system keyring was detected. Coyote will create a separate Emergency Keyfile; store it away from your vault.";
  byId("init-advanced").open = !bootstrap.keychain_available || byId("init-advanced").open;
  if (!bootstrap.keychain_available) {
    byId("init-manual-keyfile").checked = true;
    byId("init-manual-keyfile").disabled = true;
  } else {
    byId("init-manual-keyfile").disabled = false;
  }
  byId("init-keyfile-row").hidden = !byId("init-manual-keyfile").checked;
  byId("init-no-keychain").hidden = Boolean(bootstrap.keychain_available);
}

async function refreshStatusOnce() {
  try {
    const prevState = sessionState;
    const response = await invoke("daemon_status");
    currentStatus = response.status;
    byId("daemon-error").hidden = true;
    const nextState = stateName(currentStatus);
    const stateChanged = prevState !== nextState;
    sessionState = nextState;
    if (currentStatus.vault_path && (nextState === "unlocked" || (!userSwitchedVault && stateChanged))) {
      setPathInput("unlock-vault-path", currentStatus.vault_path);
    }
    byId("state-label").textContent = nextState === "unlocked" ? "Unlocked" : nextState === "soft_locked" ? "Locked · quick resume" : "Locked";
    byId("state-dot").style.background = nextState === "unlocked" ? "#63d6ad" : "#edb163";
    byId("lock-button").hidden = nextState === "cold_locked";
    byId("lock-button").textContent = nextState === "soft_locked" ? "Cold lock" : "Lock now";
    if (nextState !== "unlocked") {
      if (prevState === "unlocked") {
        scrubAllSecrets();
        showMasterPassword = false;
        closeAllModals();
      }
      byId("navigation").hidden = true;
      const enteringAuth = currentView !== "auth";
      showView("auth");
      byId("auth-tabs").hidden = false;
      if (stateChanged || enteringAuth) renderAuth();
    } else {
      byId("navigation").hidden = false;
      if (prevState !== "unlocked") {
        for (const id of ["unlock-password", "unlock-fido-pin", "unlock-bio-fido-pin"]) byId(id).value = "";
        selectAuthMode("unlock");
        showView("vault");
        await refreshAll();
      }
    }
    byId("public-fingerprint").textContent = currentStatus.public_key_fingerprint || "Unlock to view your fingerprint.";
  } catch (error) {
    if (sessionState === "unlocked" || currentItem) scrubAllSecrets();
    sessionState = null;
    currentStatus = null;
    byId("state-label").textContent = "Service unavailable";
    byId("state-dot").style.background = "#f0879b";
    byId("navigation").hidden = true;
    byId("lock-button").hidden = true;
    showView("auth");
    byId("auth-tabs").hidden = true;
    byId("unlock-panel").hidden = true;
    byId("init-panel").hidden = true;
    byId("daemon-error").hidden = false;
    byId("daemon-error-detail").textContent = "Make sure Coyote can start its local background service, then try again.";
  }
}

function refreshStatus() {
  if (activeRefresh) {
    refreshQueued = true;
    return activeRefresh;
  }
  activeRefresh = (async () => {
    do {
      refreshQueued = false;
      await refreshStatusOnce();
    } while (refreshQueued);
  })().finally(() => { activeRefresh = null; });
  return activeRefresh;
}

function folderName(id) {
  return allFolders.find((folder) => folder.folder_id === id)?.name || "Personal";
}

function fillSelect(id, entries, selected = null) {
  const select = byId(id);
  const previous = selected ?? select.value;
  clearChildren(select);
  for (const entry of entries) {
    const option = document.createElement("option");
    option.value = entry.value;
    option.textContent = entry.label;
    select.append(option);
  }
  if (entries.some((entry) => entry.value === previous)) select.value = previous;
}

function syncFileFolderLock() {
  const parentId = byId("file-parent").value;
  const parent = allItems.find((item) => item.id === parentId);
  if (parent) byId("file-folder").value = parent.folder_id || "";
  byId("file-folder").disabled = parentId !== "";
}

function populateLocationSelects() {
  const folders = allFolders.map((folder) => ({ value: folder.folder_id, label: folder.name }));
  for (const id of ["item-folder", "file-folder"]) fillSelect(id, [{ value: "", label: "Personal (Not shared)" }, ...folders]);
  for (const id of ["invite-folder", "folder-sync-id"]) fillSelect(id, folders);
  fillSelect("file-parent", [{ value: "", label: "Standalone file (not attached)" }, ...allItems.map((item) => ({ value: item.id, label: `${item.title}${item.subtitle ? ` (${item.subtitle})` : ""}` }))]);
  syncFileFolderLock();
}

async function refreshItems() {
  const response = await invoke("list_items", { folderId: null });
  allItems = response.items;
  populateLocationSelects();
  renderItems();
}

function renderItems() {
  const query = byId("item-search").value.toLocaleLowerCase();
  const list = byId("item-list");
  clearChildren(list);
  const filtered = allItems.filter((entry) => {
    const categoryMatch = activeItemFilter === "all" || entry.item_type === activeItemFilter || (activeItemFilter === "ssh_api" && ["ssh_key", "api_credential"].includes(entry.item_type));
    return categoryMatch && `${entry.title} ${entry.subtitle} ${entry.username} ${itemTypeLabel(entry.item_type)}`.toLocaleLowerCase().includes(query);
  });
  for (const item of filtered) {
    const row = document.createElement("tr");
    const itemCell = makeCell(item.title);
    if (item.item_type !== "login") itemCell.append(makeBadge(itemTypeLabel(item.item_type)));
    if (item.has_totp) itemCell.append(makeBadge("2FA"));
    const location = document.createElement("span");
    location.textContent = item.folder_id ? folderName(item.folder_id) : "Personal";
    const locationCell = document.createElement("td");
    locationCell.append(location);
    if (item.attachment_count > 0) locationCell.append(makeBadge(`${item.attachment_count} file${item.attachment_count === 1 ? "" : "s"}`));
    row.append(itemCell, makeCell(item.subtitle), locationCell);
    if (currentItem && currentItem.id === item.id) row.classList.add("selected");
    row.addEventListener("click", () => selectItem(item.id));
    list.append(row);
  }
  const showEmpty = allItems.length === 0 && byId("item-form").hidden;
  byId("vault-empty").hidden = !showEmpty;
  byId("vault-content").hidden = showEmpty;
}

function fillCurrentItemForm() {
  if (!currentItem) return;
  byId("item-id").value = currentItem.id;
  byId("item-title").value = currentItem.title;
  byId("item-type").value = currentItem.item_type;
  byId("item-username").value = currentItem.username;
  byId("item-url").value = currentItem.url || "";
  byId("item-notes").value = currentItem.notes || "";
  byId("item-folder").value = currentItem.folder_id || "";
  const lockedToSharedFolder = Boolean(currentItem.folder_id);
  byId("item-folder").disabled = lockedToSharedFolder;
  byId("item-folder").title = lockedToSharedFolder
    ? "Shared-folder items stay in their folder; delete and re-add to move out."
    : "";
  setSecretField("item-password", currentItem.password, currentItem.has_password);
  if (currentItem.password === null) byId("item-password").placeholder = "•••••••••••• (stored — click the eye icon or type to replace)";
  setSecretField("item-totp", currentItem.totp, currentItem.has_totp);
  scrubDynamicFieldInputs(byId("custom-field-list"));
  clearChildren(byId("custom-field-list"));
  for (const [index, field] of (currentItem.custom_fields || []).entries()) addCustomField(field, index);
  const details = currentItem.details;
  byId("card-holder").value = details?.cardholder_name || "";
  const customBrand = details?.brand || "";
  if (customBrand && !Array.from(byId("card-brand").options).some((option) => option.value === customBrand)) {
    const option = document.createElement("option");
    option.value = customBrand;
    option.textContent = customBrand;
    option.dataset.customOption = "true";
    byId("card-brand").append(option);
  }
  byId("card-brand").value = customBrand;
  byId("card-exp-month").value = details?.expiry_month || "";
  byId("card-exp-year").value = details?.expiry_year || "";
  byId("card-billing-zip").value = details?.billing_zip || "";
  setSecretField("card-number", details?.card_number, details?.has_card_number);
  if (!details?.card_number && details?.card_last4) byId("card-number").placeholder = `•••••••••••• (stored, ending ${details.card_last4})`;
  setSecretField("card-cvv", details?.cvv, details?.has_cvv);
  setSecretField("card-pin", details?.pin, details?.has_pin);
  for (const [id, value] of [["identity-full-name", details?.full_name], ["identity-email", details?.email], ["identity-phone", details?.phone], ["identity-company", details?.company], ["identity-address1", details?.address_line1], ["identity-address2", details?.address_line2], ["identity-city", details?.city], ["identity-region", details?.state_or_region], ["identity-postal", details?.postal_code], ["identity-country", details?.country]]) byId(id).value = value || "";
  setSecretField("identity-id", details?.id_number, details?.has_id_number);
  byId("ssh-public-key").value = details?.public_key || "";
  byId("ssh-fingerprint").value = details?.fingerprint || "";
  byId("ssh-key-type").value = details?.key_type || "";
  setSecretField("ssh-private-key", details?.private_key, details?.has_private_key);
  byId("api-access-key-id").value = details?.access_key_id || "";
  byId("api-scope").value = details?.scope || "";
  byId("api-expires").value = details?.expires_at_unix || "";
  byId("password-history-panel").hidden = !(currentItem.id && currentItem.password_history_count > 0);
  byId("password-history-panel").querySelector("summary").textContent = `Password history (${currentItem.password_history_count || 0})`;
  scrubDynamicFieldInputs(byId("password-history-list"));
  clearChildren(byId("password-history-list"));
  byId("password-history-panel").open = false;
  historyLoaded = false;
  renderTypeFields();
  resetAllPasswordVisibility();
  startTotp();
}

async function selectItem(id) {
  scrubDetail();
  const generation = detailGeneration;
  clearNotices();
  try {
    const response = await invoke("get_item", { id, reveal: false });
    if (generation !== detailGeneration || sessionState !== "unlocked" || currentView !== "vault") return;
    currentItem = response.item;
    fillCurrentItemForm();
    byId("delete-item").hidden = false;
    byId("item-tech-details").hidden = false;
    byId("item-form").hidden = false;
    byId("empty-detail").hidden = true;
    renderItems();
  } catch (error) { notify(friendlyError(error), true); }
}

function revealCleanInput(id, value) {
  const input = byId(id);
  if (input.dataset.dirty !== "true" && input.value === "" && value !== null && value !== undefined) {
    input.value = value;
    input.dataset.present = "true";
  }
}

async function revealSelected() {
  if (!currentItem) return;
  const targetId = currentItem.id;
  const generation = detailGeneration;
  const response = await invoke("get_item", { id: targetId, reveal: true });
  if (generation !== detailGeneration || sessionState !== "unlocked" || currentView !== "vault" || currentItem?.id !== targetId) return;
  currentItem = response.item;
  revealCleanInput("item-password", currentItem.password);
  revealCleanInput("item-totp", currentItem.totp);
  const details = currentItem.details;
  revealCleanInput("card-number", details?.card_number);
  revealCleanInput("card-cvv", details?.cvv);
  revealCleanInput("card-pin", details?.pin);
  revealCleanInput("identity-id", details?.id_number);
  revealCleanInput("ssh-private-key", details?.private_key);
  for (const row of byId("custom-field-list").children) {
    if (row.dataset.existingIndex === undefined) continue;
    const input = row.querySelector("[data-custom-value]");
    const value = currentItem.custom_fields?.[Number(row.dataset.existingIndex)]?.value;
    if (input.dataset.dirty !== "true" && input.value === "" && value !== null && value !== undefined) {
      input.value = value;
      input.dataset.present = "true";
    }
  }
  renderTypeFields();
  startTotp();
}

function stopTotp() {
  if (totpTimer) clearInterval(totpTimer);
  totpTimer = null;
  totpSnapshot = null;
  totpExpiresAtMs = 0;
  totpRefreshing = false;
  if (byId("live-totp")) byId("live-totp").hidden = true;
  if (byId("totp-code")) byId("totp-code").textContent = "••• •••";
  if (byId("totp-issuer")) byId("totp-issuer").textContent = "Authenticator";
  if (byId("totp-countdown")) byId("totp-countdown").textContent = "30s";
}

function renderTotpSnapshot() {
  if (!totpSnapshot) return;
  const code = totpSnapshot.code || "";
  byId("totp-code").textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;
  byId("totp-issuer").textContent = totpSnapshot.issuer || currentItem?.title || "Authenticator";
  byId("totp-countdown").textContent = `${totpSnapshot.seconds_remaining}s`;
  byId("totp-progress-bar").style.width = `${Math.max(0, Math.min(100, totpSnapshot.seconds_remaining / totpSnapshot.period * 100))}%`;
}

async function refreshTotpCode() {
  if (!currentItem?.has_totp || sessionState !== "unlocked" || totpRefreshing) return;
  totpRefreshing = true;
  const id = currentItem.id;
  try {
    const snapshot = await invoke("generate_totp", { id });
    if (!currentItem || currentItem.id !== id || sessionState !== "unlocked") return;
    totpSnapshot = snapshot;
    totpExpiresAtMs = Date.now() + snapshot.seconds_remaining * 1000;
    renderTotpSnapshot();
  } catch (error) {
    notify(friendlyError(error), true);
    stopTotp();
  } finally {
    totpRefreshing = false;
  }
}

function startTotp() {
  stopTotp();
  if (!currentItem?.has_totp || sessionState !== "unlocked") return;
  byId("live-totp").hidden = false;
  refreshTotpCode();
  totpTimer = setInterval(() => {
    if (!totpSnapshot || !currentItem?.has_totp || sessionState !== "unlocked") return;
    const remaining = Math.ceil((totpExpiresAtMs - Date.now()) / 1000);
    if (remaining <= 0) refreshTotpCode();
    else {
      totpSnapshot.seconds_remaining = remaining;
      renderTotpSnapshot();
    }
  }, 1000);
}

byId("copy-totp").addEventListener("click", async () => {
  if (!totpSnapshot) await refreshTotpCode();
  if (totpSnapshot?.code) await copy_secret(totpSnapshot.code, "2FA code copied; clipboard clears in 20 seconds.");
  else notify("No 2FA code is available.", true);
});

async function loadPasswordHistory() {
  if (!currentItem || historyLoaded || !byId("password-history-panel").open) return;
  const targetId = currentItem.id;
  const generation = detailGeneration;
  try {
    const response = await invoke("get_password_history", { id: targetId });
    if (generation !== detailGeneration || sessionState !== "unlocked" || currentView !== "vault" || currentItem?.id !== targetId || !byId("password-history-panel").open) return;
    const list = byId("password-history-list");
    scrubDynamicFieldInputs(list);
    clearChildren(list);
    for (const entry of response.entries) {
      const container = document.createElement("div");
      container.className = "history-entry";
      const timestamp = document.createElement("time");
      timestamp.textContent = new Date(entry.replaced_at_unix * 1000).toLocaleString();
      const field = document.createElement("div");
      field.className = "password-field";
      const input = document.createElement("input");
      input.type = "password";
      input.readOnly = true;
      input.value = entry.password;
      input.dataset.secret = "true";
      input.setAttribute("aria-label", "Previous password");
      field.append(input, makeEyeToggle(input));
      const actions = document.createElement("div");
      actions.className = "row";
      actions.append(
        makeButton("Copy", () => copy_secret(entry.password, "Previous password copied; clipboard clears in 20 seconds."), "icon")
      );
      if (["login", "ssh_key", "api_credential"].includes(byId("item-type").value)) actions.append(
        makeButton("Restore", () => {
          const password = byId("item-password");
          password.value = entry.password;
          password.dataset.dirty = "true";
          setPasswordVisibility(password, true);
          notify("Restored previous password into form — click Save to apply.");
        }, "secondary")
      );
      container.append(timestamp, field, actions);
      list.append(container);
    }
    historyLoaded = true;
  } catch (error) { notify(friendlyError(error), true); }
}

byId("password-history-panel").addEventListener("toggle", () => {
  if (byId("password-history-panel").open) loadPasswordHistory();
  else {
    scrubDynamicFieldInputs(byId("password-history-list"));
    clearChildren(byId("password-history-list"));
    historyLoaded = false;
  }
});
byId("clear-password-history").addEventListener("click", () => {
  requestDelete(byId("clear-password-history"), async () => {
    if (!currentItem) return;
    try {
      await invoke("clear_password_history", { id: currentItem.id });
      currentItem.password_history_count = 0;
      scrubDynamicFieldInputs(byId("password-history-list"));
      clearChildren(byId("password-history-list"));
      byId("password-history-panel").open = false;
      byId("password-history-panel").hidden = true;
      historyLoaded = false;
      notify("Password history cleared and securely scrubbed.");
    } catch (error) { notify(friendlyError(error), true); }
  });
});

function formatBytes(value) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(value < 10240 ? 1 : 0)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

async function refreshFiles() {
  document.querySelectorAll("[data-delete-confirming]").forEach(resetDeleteButton);
  const response = await invoke("list_files", { folderId: null, attachedTo: null });
  allFiles = response.files;
  const list = byId("file-list");
  clearChildren(list);
  for (const file of allFiles) {
    const row = document.createElement("tr");
    const actions = document.createElement("td");
    const buttons = document.createElement("div");
    buttons.className = "row";
    buttons.append(
      makeButton("Save", async () => {
        const destPath = await invoke("choose_save_file", { defaultName: file.filename, prompt: "Save a verified copy", enforceDefaultExtension: false });
        if (!destPath) return;
        try { await invoke("save_file", { fileId: file.id, destPath }); notify("Verified file saved."); } catch (error) { notify(friendlyError(error), true); }
      }),
      makeButton("Rename", () => {
        clearChildren(buttons);
        const input = document.createElement("input");
        input.value = file.filename;
        input.maxLength = 255;
        input.setAttribute("aria-label", "New filename");
        const save = async () => {
          try {
            await invoke("update_file", { fileId: file.id, filename: input.value, mimeType: file.mime_type, notes: file.notes, folderId: file.folder_id, parentId: file.parent_id });
            await refreshFiles();
          } catch (error) { notify(friendlyError(error), true); }
        };
        input.addEventListener("keydown", (event) => {
          if (event.key === "Enter") {
            event.preventDefault();
            save();
          } else if (event.key === "Escape") {
            event.preventDefault();
            refreshFiles();
          }
        });
        buttons.append(input, makeButton("Save name", save, "primary"), makeButton("Cancel", refreshFiles));
        input.focus();
        input.select();
      }),
      makeButton("Delete", (event) => {
        requestDelete(event.currentTarget, async () => {
          try { await invoke("delete_file", { fileId: file.id }); await refreshFiles(); } catch (error) { notify(friendlyError(error), true); }
        });
      }, "danger")
    );
    actions.append(buttons);
    row.append(makeCell(file.filename), makeCell(file.folder_id ? folderName(file.folder_id) : "Personal"), makeCell(formatBytes(file.byte_len)), actions);
    list.append(row);
  }
}

async function refreshFolders() {
  const response = await invoke("list_folders");
  allFolders = response.folders;
  const list = byId("folder-list");
  clearChildren(list);
  for (const folder of allFolders) {
    const card = document.createElement("div");
    card.className = "card folder-card";
    const text = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = folder.name;
    const detail = document.createElement("small");
    detail.textContent = `Epoch ${folder.key_epoch} · ${folder.member_count} member${folder.member_count === 1 ? "" : "s"}${folder.is_owner ? " · Owner" : ""}`;
    text.append(title, detail);
    card.append(text, makeButton("Invite", () => {
      byId("invite-folder").value = folder.folder_id;
      byId("folder-sync-id").value = folder.folder_id;
      byId("invite-label").focus();
    }));
    list.append(card);
  }
  populateLocationSelects();
}

function slotDisplayName(slot) {
  if (slot.label === "primary" || slot.label === "Primary") return "Primary Master Password";
  if (slot.label.startsWith("biometric:")) return `${biometricName()} — ${slot.label.slice("biometric:".length)}`;
  return slot.label;
}

function slotBadges(slot) {
  const badges = [];
  if (slot.active) badges.push({ text: "Current Session", current: true });
  if (slot.label.startsWith("biometric:")) badges.push({ text: `${biometricName()} + ${slot.has_yubikey ? "YubiKey" : "Device Key"}`, current: false });
  else {
    const factors = ["Master Password"];
    if (slot.requires_keyfile) factors.push(slot.keychain_backed ? "OS Keychain" : "Disk Keyfile");
    if (slot.has_yubikey) factors.push("YubiKey");
    badges.push({ text: factors.join(" + "), current: false });
  }
  return badges;
}

async function refreshSlots() {
  const response = await invoke("list_slots");
  currentSlots = response.slots;
  const humanSlots = currentSlots.filter((slot) => !slot.label.startsWith("biometric:"));
  const needsKeychainUpgrade = bootstrap.keychain_available && humanSlots.length > 0 && !humanSlots.some((slot) => slot.keychain_backed) && humanSlots.some((slot) => slot.requires_keyfile);
  byId("keychain-migration-banner").hidden = !needsKeychainUpgrade;
  byId("keychain-migration-copy").textContent = `Move your device key into ${keychainName()} and securely zero-wipe the raw .key file from disk.`;
  const list = byId("slot-list");
  clearChildren(list);
  for (const slot of currentSlots) {
    const card = document.createElement("div");
    card.className = "card slot-card";
    const content = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = slotDisplayName(slot);
    const badges = document.createElement("div");
    for (const badge of slotBadges(slot)) badges.append(makeBadge(badge.text, badge.current));
    const created = document.createElement("p");
    created.textContent = `Added ${new Date(slot.created_at_unix * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })}`;
    content.append(title, badges, created);
    const keychainHumanSlots = humanSlots.filter((entry) => entry.keychain_backed);
    const isBiometric = slot.label.startsWith("biometric:");
    const isLastHuman = !isBiometric && humanSlots.length <= 1;
    const isActiveHuman = !isBiometric && slot.active;
    const isOnlyLocalKeychainHuman = !isBiometric && slot.keychain_backed && keychainHumanSlots.length <= 1 && !humanSlots.some((entry) => entry.slot_id !== slot.slot_id && !entry.requires_keyfile);
    if (isLastHuman) badges.append(makeBadge("Protected"));
    const remove = makeButton("Remove", () => {
      removeTarget = slot;
      byId("remove-slot-label").textContent = `${slotDisplayName(slot)} will be removed from this vault.`;
      openModal("remove-slot-modal", "remove-slot-form");
    }, "danger");
    remove.disabled = currentSlots.length <= 1 || isLastHuman || isActiveHuman || isOnlyLocalKeychainHuman;
    remove.title = isLastHuman
      ? "Required — Touch ID / Windows Hello cannot replace your last Master Password method"
      : isActiveHuman
        ? "Unlock with another Master Password / Backup method first before removing this active method"
        : isOnlyLocalKeychainHuman
          ? "This slot holds your OS Keychain device key for Master-Password-only unlock on this computer"
          : currentSlots.length <= 1 ? "You must keep at least one unlock method" : "";
    card.append(content, remove);
    list.append(card);
  }
}

async function refreshAll() {
  await Promise.all([refreshItems(), refreshFiles(), refreshFolders(), refreshSlots()]);
  populateLocationSelects();
  renderItems();
}

function friendlyError(error) {
  const text = String(error);
  if (text.includes("vault path already exists")) return "A vault file already exists at that location. Click 'Change…' to pick a new filename, or switch to 'Unlock existing'.";
  if (text.includes("authentication failed") || text.includes("vault data tampered")) return "Couldn't unlock this vault. Double-check your Master Password and make sure the selected Keyfile matches this vault.";
  return text;
}

function rememberKeyfile(path) {
  if (path) {
    setPathInput("unlock-keyfile", path);
    setPathInput("current-keyfile", path);
  }
}

function preferredHumanSlot() {
  const humanSlots = currentSlots.filter((slot) => !slot.label.startsWith("biometric:"));
  return (
    humanSlots.find((slot) => slot.active) ||
    humanSlots.find((slot) => slot.keychain_backed && !slot.has_yubikey) ||
    humanSlots.find((slot) => slot.keychain_backed) ||
    humanSlots.find((slot) => !slot.has_yubikey) ||
    humanSlots[0] ||
    null
  );
}

function configureCurrentAuth() {
  const slot = preferredHumanSlot();
  const keychainBacked = Boolean(slot?.keychain_backed && !manualCurrentKeyfileOverride);
  const known = manualCurrentKeyfileOverride ? pathValue("current-keyfile") : (pathValue("current-keyfile") || pathValue("unlock-keyfile"));
  const needsKeyfile = Boolean(slot?.requires_keyfile);
  const needsPicker = Boolean(needsKeyfile && !keychainBacked && !known);
  byId("current-keyfield-required").hidden = !needsPicker;
  byId("current-keyfile-note").hidden = !needsKeyfile || needsPicker;
  byId("current-keyfile-note-text").textContent = keychainBacked ? `Using device key from ${keychainName()}.` : `Using keyfile: ${filename(known)}.`;
  byId("change-current-keyfile").hidden = !needsKeyfile;
  byId("current-yubikey-fields").hidden = !slot?.has_yubikey;
}

function openModal(id, formId) {
  clearNotices();
  if (id.startsWith("recovery-qr-") && recoveryReturnEmergency) byId("emergency-keyfile-modal").hidden = true;
  activeModal = id;
  byId("modal-backdrop").hidden = false;
  document.querySelectorAll("#modal-backdrop > .modal").forEach((modal) => { modal.hidden = modal.id !== id; });
  if (formId) {
    const form = byId(formId);
    const submit = form.querySelector("button[type=submit]");
    if (submit) submit.before(byId("current-auth-fields"));
    else form.append(byId("current-auth-fields"));
    byId("current-auth-fields").hidden = false;
    configureCurrentAuth();
  }
  const modal = byId(id);
  const target = modal.querySelector("input:not([readonly]):not([type=checkbox]):not([type=radio]), select, button.primary");
  if (target) target.focus();
}

function closeModal(transitioningToAnotherModal = false) {
  clearNotices();
  stopRecoveryCamera();
  manualCurrentKeyfileOverride = false;
  if (!activeModal) return;
  const closing = activeModal;
  const modal = byId(closing);
  modal.querySelectorAll("[data-secret]").forEach((input) => { input.value = ""; });
  resetAllPasswordVisibility();
  modal.hidden = true;
  byId("current-auth-fields").hidden = true;
  byId("auth-fields-parking").append(byId("current-auth-fields"));
  byId("current-password").value = "";
  byId("current-fido-pin").value = "";
  byId("modal-backdrop").hidden = true;
  activeModal = null;
  if (closing === "recovery-qr-preview-modal") scrubRecoveryQr();
  if (closing === "recovery-qr-unlock-modal") {
    byId("recovery-code-input").value = "";
    recoveryInspection = null;
  }
  if (recoveryReturnEmergency && !transitioningToAnotherModal) {
    if (closing === "recovery-qr-preview-modal") {
      byId("emergency-ack").checked = true;
      byId("emergency-continue").disabled = false;
      byId("emergency-qr-complete").hidden = false;
      byId("emergency-keyfile-modal").hidden = false;
      byId("emergency-continue").focus();
    } else if (closing === "recovery-qr-generate-modal") {
      byId("emergency-keyfile-modal").hidden = false;
      byId("emergency-qr-open").focus();
    }
    recoveryReturnEmergency = false;
  }
}

function closeAllModals() {
  recoveryReturnEmergency = false;
  if (activeModal) closeModal();
  byId("emergency-keyfile-modal").hidden = true;
  byId("modal-backdrop").hidden = true;
}

function showEmergency(created) {
  clearNotices();
  const keychain = Boolean(created.stored_in_keychain);
  setPathInput("emergency-keyfile-path", created.keyfile_path || "");
  byId("emergency-badge").textContent = keychain ? "VAULT READY · DEVICE KEY SEALED IN OS KEYCHAIN" : "EMERGENCY RECOVERY KIT";
  byId("emergency-title").textContent = keychain ? "Create Your Off-Device Recovery Sheet (Optional)" : "Guard Your Keyfile Like Your House Keys";
  byId("emergency-callout-title").textContent = keychain ? `Your 512-bit device key is sealed in ${keychainName()}.` : "You need BOTH your Master Password and this Keyfile.";
  byId("emergency-callout-copy").textContent = keychain
    ? "There is zero .key file on disk. Because Coyote is zero-knowledge, if this computer is lost, wiped, or replaced, you will need a recovery backup alongside your Master Password."
    : "Keep this file separate from your vault. Coyote cannot recover it for you.";
  byId("emergency-keychain-recovery").hidden = !keychain;
  byId("emergency-manual-file").hidden = keychain;
  byId("emergency-ack-copy").textContent = keychain
    ? "I understand that without a Recovery QR (or backup unlock method in Security), losing this computer's OS Keychain makes my vault unrecoverable."
    : "I have saved my Emergency Keyfile in a safe place and understand my vault cannot be opened without it.";
  byId("emergency-ack").checked = false;
  byId("emergency-continue").disabled = true;
  byId("emergency-backup-status").hidden = true;
  byId("emergency-qr-complete").hidden = true;
  byId("emergency-keyfile-modal").hidden = false;
  byId(keychain ? "emergency-qr-open" : "emergency-backup").focus();
}

function closeEmergency() {
  if (!byId("emergency-ack").checked) return;
  byId("emergency-keyfile-modal").hidden = true;
  clearNotices();
  showView("vault");
}

async function runForm(form, busyLabel, action) {
  const submit = form.querySelector("button[type=submit]");
  const previous = submit?.textContent;
  if (submit) {
    submit.disabled = true;
    submit.textContent = busyLabel;
  }
  try { await action(); } catch (error) { notify(friendlyError(error), true); }
  finally {
    resetAllPasswordVisibility();
    if (submit) {
      submit.disabled = false;
      submit.textContent = previous;
    }
  }
}

byId("notice-close").addEventListener("click", clearNotices);
byId("show-unlock").addEventListener("click", () => selectAuthMode("unlock"));
byId("show-init").addEventListener("click", () => selectAuthMode("init"));
byId("retry-daemon").addEventListener("click", refreshStatus);
byId("show-password-unlock").addEventListener("click", () => {
  showMasterPassword = true;
  renderAuth();
  byId("unlock-password").focus();
});

byId("unlock-yubikey").addEventListener("change", () => { byId("unlock-yubikey-options").hidden = !byId("unlock-yubikey").checked; });
byId("unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearNotices();
  if (inspection?.password_requires_keyfile && !inspection?.keychain_key_enrolled && !pathValue("unlock-keyfile")) {
    formError("unlock-error", "Please select your .key Keyfile to unlock this vault.");
    return;
  }
  const submit = byId("unlock-submit");
  submit.disabled = true;
  submit.textContent = "Unlocking vault…";
  try {
    const response = await invoke("unlock_vault", {
      masterPassword: byId("unlock-password").value,
      keyfilePaths: pathValue("unlock-keyfile") ? [pathValue("unlock-keyfile")] : [],
      useYubikey: byId("unlock-yubikey").checked,
      yubikeySerial: byId("unlock-yubikey").checked ? serialArgument("unlock-serial") : null,
      fido2Pin: byId("unlock-yubikey").checked ? byId("unlock-fido-pin").value || null : null,
      vaultPath: pathValue("unlock-vault-path")
    });
    if (response.used_keychain) {
      setPathInput("unlock-keyfile", "");
      setPathInput("current-keyfile", "");
    } else {
      rememberKeyfile(pathValue("unlock-keyfile"));
    }
    userSwitchedVault = false;
    await refreshStatus();
  } catch (error) {
    formError("unlock-error", friendlyError(error));
  } finally {
    resetAllPasswordVisibility();
    byId("unlock-password").value = "";
    byId("unlock-fido-pin").value = "";
    submit.disabled = false;
    submit.textContent = "Unlock vault";
  }
});

byId("biometric-unlock").addEventListener("click", async () => {
  clearNotices();
  const button = byId("biometric-unlock");
  button.disabled = true;
  try {
    await invoke("unlock_biometric", { slotId: null, yubikeySerial: null, fido2Pin: byId("unlock-bio-fido-pin").value || null, vaultPath: pathValue("unlock-vault-path") });
    await refreshStatus();
  } catch (error) {
    showMasterPassword = true;
    renderAuth();
    byId("unlock-password").focus();
    formError("unlock-error", "Biometric unlock was not completed. You can use your Master Password instead.");
  } finally {
    resetAllPasswordVisibility();
    byId("unlock-bio-fido-pin").value = "";
    button.disabled = false;
  }
});

function updatePasswordHint() {
  const first = byId("init-password").value;
  const second = byId("init-confirm").value;
  if (!first && !second) byId("password-match-hint").textContent = "Use a long, memorable password. Both entries must match.";
  else if (first !== second) byId("password-match-hint").textContent = "Passwords do not match yet.";
  else if (first.length < 12) byId("password-match-hint").textContent = "Passwords match. A longer password is easier to remember and harder to guess.";
  else byId("password-match-hint").textContent = "Passwords match.";
}
byId("init-password").addEventListener("input", updatePasswordHint);
byId("init-confirm").addEventListener("input", updatePasswordHint);
byId("init-manual-keyfile").addEventListener("change", () => {
  byId("init-keyfile-row").hidden = !byId("init-manual-keyfile").checked;
});

byId("init-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearNotices();
  const password = byId("init-password").value;
  if (password !== byId("init-confirm").value) {
    formError("init-error", "Master passwords do not match. Please enter the same password twice.");
    return;
  }
  const manualKeyfile = byId("init-manual-keyfile").checked || !bootstrap.keychain_available;
  if (manualKeyfile && !pathValue("init-keyfile")) {
    formError("init-error", "Choose where to save your Emergency Keyfile (.key).");
    return;
  }
  const submit = byId("init-submit");
  submit.disabled = true;
  submit.textContent = "Creating encrypted vault…";
  let created = null;
  let postInitWarning = null;
  try {
    created = await invoke("init_vault", { masterPassword: password, label: "Primary", vaultPath: pathValue("init-vault-path"), keyfilePath: manualKeyfile ? pathValue("init-keyfile") : null, generateKeyfile: manualKeyfile, storeInKeychain: !manualKeyfile });
    if (created.keyfile_path) rememberKeyfile(created.keyfile_path);
    else {
      setPathInput("unlock-keyfile", "");
      setPathInput("current-keyfile", "");
    }
    if (byId("init-enable-biometric").checked && inspection?.biometric_available) {
      try {
        await invoke("enroll_biometric", { deviceLabel: defaultDeviceLabel(), currentPassword: password, keyfilePaths: created.keyfile_path ? [created.keyfile_path] : [], useYubikey: false, yubikeySerial: null, fido2Pin: null, yubikeySlot: null, yubikeyFido2: false, newYubikeySerial: null, newFido2Pin: null });
      } catch (_error) {
        postInitWarning = "Vault created. Biometric setup was cancelled; you can enable it later in Security.";
      }
    }
    setPathInput("unlock-vault-path", pathValue("init-vault-path"));
    userSwitchedVault = false;
    await Promise.all([refreshStatus(), inspectSelectedVault(), refreshSlots()]);
    showEmergency(created);
    if (postInitWarning) notify(postInitWarning);
    customInitVaultPath = false;
  } catch (error) {
    if (String(error).includes("vault path already exists")) byId("init-advanced").open = true;
    formError("init-error", friendlyError(error));
  } finally {
    resetAllPasswordVisibility();
    byId("init-password").value = "";
    byId("init-confirm").value = "";
    updatePasswordHint();
    submit.disabled = false;
    submit.textContent = "Create my encrypted vault";
  }
});

byId("lock-button").addEventListener("click", async () => {
  try {
    await invoke("lock_vault", { hard: sessionState === "soft_locked" });
    scrubAllSecrets();
    await inspectSelectedVault();
    await refreshStatus();
  } catch (error) { notify(friendlyError(error), true); }
});

document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => showView(button.dataset.view)));
function setPasswordVisibility(input, visible) {
  if (input instanceof HTMLTextAreaElement) input.classList.toggle("concealed", !visible);
  else input.type = visible ? "text" : "password";
  const button = document.querySelector(`[data-toggle-password="${input.id}"]`);
  if (!button) return;
  button.setAttribute("aria-pressed", String(visible));
  button.setAttribute("aria-label", visible ? "Hide password" : "Show password");
  button.title = visible ? "Hide password" : "Show password";
  const open = button.querySelector(".eye-open");
  const off = button.querySelector(".eye-off");
  if (open) open.hidden = visible;
  if (off) off.hidden = !visible;
}

function resetAllPasswordVisibility() {
  document.querySelectorAll("[data-secret]").forEach((input) => setPasswordVisibility(input, false));
}

function bindEyeToggle(button) {
  button.addEventListener("mousedown", (event) => event.preventDefault());
  button.addEventListener("click", async () => {
    const generation = detailGeneration;
    const input = byId(button.dataset.togglePassword);
    const visible = input instanceof HTMLTextAreaElement ? input.classList.contains("concealed") : input.type === "password";
    if (visible && currentItem && input.dataset.present === "true" && input.dataset.dirty !== "true" && !input.value) {
      try { await revealSelected(); } catch (error) { notify(friendlyError(error), true); return; }
      if (generation !== detailGeneration || sessionState !== "unlocked" || currentView !== "vault") return;
    }
    setPasswordVisibility(input, visible);
  });
}

document.querySelectorAll(".eye-toggle").forEach(bindEyeToggle);

document.querySelectorAll("[data-picker]").forEach((button) => {
  button.addEventListener("click", async () => {
    clearNotices();
    button.disabled = true;
    try {
      const save = button.dataset.picker === "save";
      const args = save ? { defaultName: button.dataset.defaultName || null, prompt: button.dataset.prompt || null, enforceDefaultExtension: true } : { prompt: button.dataset.prompt || null };
      const selected = await invoke(save ? "choose_save_file" : "choose_file", args);
      if (selected) {
        setPathInput(button.dataset.target, selected);
        if (button.dataset.target === "current-keyfile") configureCurrentAuth();
        if (button.dataset.target === "file-input" && byId("file-name").value.trim() === "") byId("file-name").value = filename(selected);
        if (button.dataset.target === "unlock-keyfile") setPathInput("current-keyfile", selected);
        if (button.dataset.target === "init-keyfile") {
          const warning = await invoke("check_risky_keyfile_path", { vaultPath: pathValue("init-vault-path"), keyfilePath: selected });
          byId("init-keyfile-warning").hidden = !warning;
          byId("init-keyfile-warning").textContent = warning || "";
        }
        if (button.dataset.target === "init-vault-path") {
          customInitVaultPath = true;
          byId("init-vault-friendly").textContent = formatFriendlyPath(selected);
          if (pathValue("init-keyfile")) {
            const warning = await invoke("check_risky_keyfile_path", { vaultPath: selected, keyfilePath: pathValue("init-keyfile") });
            byId("init-keyfile-warning").hidden = !warning;
            byId("init-keyfile-warning").textContent = warning || "";
          }
        }
        if (button.dataset.target === "unlock-vault-path") {
          userSwitchedVault = true;
          setPathInput("unlock-keyfile", "");
          showMasterPassword = false;
          await inspectSelectedVault();
        }
        renderAuth();
      }
    } catch (error) { notify(friendlyError(error), true); } finally { button.disabled = false; }
  });
});

document.querySelectorAll("[data-public-key-picker]").forEach((button) => {
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const selected = await invoke("choose_file", { prompt: "Select a Coyote recipient public key" });
      if (!selected) return;
      const bundle = await invoke("load_public_key", { path: selected });
      byId("invite-recipient").value = JSON.stringify(bundle);
    } catch (error) { notify(friendlyError(error), true); } finally { button.disabled = false; }
  });
});

byId("emergency-ack").addEventListener("change", () => { byId("emergency-continue").disabled = !byId("emergency-ack").checked; });
byId("emergency-continue").addEventListener("click", closeEmergency);
byId("emergency-backup").addEventListener("click", async () => {
  const destPath = await invoke("choose_save_file", { defaultName: "coyote-backup.key", prompt: "Save a backup copy of your Emergency Keyfile (.key)", enforceDefaultExtension: true });
  if (!destPath) return;
  try {
    await invoke("backup_keyfile", { sourcePath: pathValue("emergency-keyfile-path"), destPath });
    byId("emergency-backup-status").hidden = false;
  } catch (error) { notify(friendlyError(error), true); }
});
byId("emergency-reveal").addEventListener("click", async () => {
  try { await invoke("reveal_in_folder", { targetPath: pathValue("emergency-keyfile-path") }); } catch (error) { notify(friendlyError(error), true); }
});
byId("emergency-copy").addEventListener("click", async () => {
  await copyPublicText(pathValue("emergency-keyfile-path"), "Keyfile path copied.");
});

function newItem() {
  scrubDetail();
  byId("vault-empty").hidden = true;
  byId("vault-content").hidden = false;
  byId("delete-item").hidden = true;
  byId("item-tech-details").hidden = true;
  byId("item-password").placeholder = "Enter or generate a password";
  byId("item-form").hidden = false;
  byId("empty-detail").hidden = true;
  byId("item-title").focus();
}
byId("new-item").addEventListener("click", newItem);
byId("first-item").addEventListener("click", newItem);
byId("cancel-item").addEventListener("click", () => { scrubDetail(); renderItems(); });
byId("item-search").addEventListener("input", renderItems);
byId("copy-item-id").addEventListener("click", async () => {
  const id = byId("item-id").value;
  if (id) await copyPublicText(id, "Credential UUID copied.");
});
async function copy_secret(value, label) {
  try {
    try {
      await invoke("copy_secret", { secret: value });
    } catch (_nativeError) {
      await navigator.clipboard.writeText(value);
      const generation = ++copyGeneration;
      if (copyTimer) clearTimeout(copyTimer);
      copyTimer = setTimeout(async () => { if (generation === copyGeneration) await navigator.clipboard.writeText(""); }, 20000);
    }
    notify(label);
  } catch (error) { notify(friendlyError(error), true); }
}

async function copyFieldSecret(inputId, fetchRevealedFn, label) {
  try {
    const input = byId(inputId);
    if (input.value.length > 0) {
      await copy_secret(input.value, label);
      return;
    }
    if (input.dataset.dirty === "true") {
      notify("No secret to copy.");
      return;
    }
    if (!currentItem) return;
    const value = await fetchRevealedFn();
    if (!value) {
      notify("No secret is stored for this field.");
      return;
    }
    await copy_secret(value, label);
  } catch (error) { notify(friendlyError(error), true); }
}

byId("copy-password").addEventListener("click", async () => {
  try {
    await copyFieldSecret("item-password", async () => {
      const response = await invoke("get_item", { id: currentItem.id, reveal: true });
      return response.item.password || "";
    }, "Password copied; clipboard clears in 20 seconds.");
  } catch (error) { notify(friendlyError(error), true); }
});

document.querySelectorAll("[data-item-filter]").forEach((button) => button.addEventListener("click", () => {
  activeItemFilter = button.dataset.itemFilter;
  document.querySelectorAll("[data-item-filter]").forEach((entry) => entry.classList.toggle("active", entry === button));
  renderItems();
}));
byId("item-type").addEventListener("change", renderTypeFields);
byId("add-custom-field").addEventListener("click", () => addCustomField());

function revealedDetailValue(field) {
  return invoke("get_item", { id: currentItem.id, reveal: true }).then((response) => response.item.details?.[field] || "");
}

for (const [inputId, field, label] of [["card-number", "card_number", "Card number"], ["card-cvv", "cvv", "CVV"], ["card-pin", "pin", "PIN"], ["identity-id", "id_number", "Identity document number"]]) {
  byId(`copy-${inputId}`).addEventListener("click", () => copyFieldSecret(inputId, () => revealedDetailValue(field), `${label} copied; clipboard clears in 20 seconds.`));
}
byId("copy-ssh-private").addEventListener("click", () => copyFieldSecret("ssh-private-key", () => revealedDetailValue("private_key"), "Private key copied; clipboard clears in 20 seconds."));
byId("copy-ssh-public").addEventListener("click", () => copyPublicText(byId("ssh-public-key").value, "Public key copied."));
byId("copy-api-key").addEventListener("click", () => copyPublicText(byId("api-access-key-id").value, "Key ID copied."));
byId("copy-note").addEventListener("click", async () => {
  const value = byId("item-notes").value;
  if (!value) { notify("No note to copy."); return; }
  await copy_secret(value, "Note copied; clipboard clears in 20 seconds.");
});
byId("clear-totp").addEventListener("click", () => {
  const input = byId("item-totp");
  input.value = "";
  input.dataset.dirty = "true";
  input.dataset.present = "false";
  stopTotp();
  notify("Authenticator will be removed when you save.");
});

async function detectTotpDataUrl(dataUrl) {
  if (!window.BarcodeDetector) throw new Error("QR detection is unavailable in this WebView.");
  const detector = new BarcodeDetector({ formats: ["qr_code"] });
  const image = new Image();
  try {
    image.src = dataUrl;
    await image.decode();
    const codes = await detector.detect(image);
    const value = codes.map((code) => code.rawValue).find((value) => value.toLocaleLowerCase().startsWith("otpauth://totp"));
    if (!value) throw new Error("No TOTP authenticator QR code was found.");
    return value;
  } finally {
    image.src = "";
  }
}

byId("scan-totp-qr").addEventListener("click", async () => {
  try {
    const imagePath = await invoke("choose_file", { prompt: "Select a TOTP QR image" });
    if (!imagePath) return;
    let value;
    try {
      value = await invoke("decode_totp_qr_image_file", { imagePath });
    } catch (_nativeError) {
      const dataUrl = await invoke("read_qr_image_data_url", { imagePath });
      value = await detectTotpDataUrl(dataUrl);
    }
    const input = byId("item-totp");
    input.value = value;
    input.dataset.dirty = "true";
    input.dataset.present = "true";
    setPasswordVisibility(input, true);
    notify("TOTP authenticator scanned. Save the item to protect it.");
  } catch (error) { notify(friendlyError(error), true); }
});

byId("import-private-key").addEventListener("click", async () => {
  try {
    const keyPath = await invoke("choose_file", { prompt: "Import an SSH private key" });
    if (!keyPath) return;
    const value = await invoke("read_private_key_file", { keyPath });
    const input = byId("ssh-private-key");
    input.value = value;
    input.dataset.dirty = "true";
    input.dataset.present = "true";
    notify("Private key imported into the form. Save the item to protect it.");
  } catch (error) { notify(friendlyError(error), true); }
});

async function copyPublicText(value, label) {
  if (!value) {
    notify("Nothing to copy.");
    return;
  }
  copyGeneration += 1;
  if (copyTimer) clearTimeout(copyTimer);
  copyTimer = null;
  try {
    try {
      await invoke("copy_public_text", { text: value });
    } catch (_nativeError) {
      await navigator.clipboard.writeText(value);
    }
    notify(label);
  } catch (error) { notify(friendlyError(error), true); }
}

function randomIndex(size) {
  const limit = Math.floor(256 / size) * size;
  for (;;) {
    const values = new Uint8Array(1);
    window.crypto.getRandomValues(values);
    const value = values[0];
    if (value < limit) return value % size;
  }
}

function randomFrom(alphabet) {
  return alphabet[randomIndex(alphabet.length)];
}

byId("generate-password").addEventListener("click", () => {
  const groups = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%^&*()-_=+[]{};:,.?"];
  const alphabet = groups.join("");
  const characters = groups.map(randomFrom);
  while (characters.length < 24) characters.push(randomFrom(alphabet));
  for (let index = characters.length - 1; index > 0; index -= 1) {
    const other = randomIndex(index + 1);
    [characters[index], characters[other]] = [characters[other], characters[index]];
  }
  byId("item-password").value = characters.join("");
  byId("item-password").dataset.dirty = "true";
  setPasswordVisibility(byId("item-password"), true);
  notify("Generated a 24-character password. Save the credential to protect it.");
});

byId("item-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Saving item…", async () => {
    for (const id of ["item-notes", "ssh-public-key", "ssh-private-key", "api-scope"]) {
      byId(id).value = byId(id).value.replace(/\r\n?/g, "\n");
    }
    const id = byId("item-id").value;
    const type = byId("item-type").value;
    const stripHiddenTypeFields = !currentItem || currentItem.item_type !== type;
    const args = {
      title: byId("item-title").value,
      username: stripHiddenTypeFields && type !== "login" ? "" : byId("item-username").value,
      password: stripHiddenTypeFields && !["login", "ssh_key", "api_credential"].includes(type) ? "" : id ? secretArgument("item-password") : byId("item-password").value,
      itemType: type,
      totp: id ? secretArgument("item-totp") : byId("item-totp").value,
      details: detailsInput(),
      customFields: customFieldsInput(),
      url: stripHiddenTypeFields && !["login", "api_credential"].includes(type) ? null : optional(byId("item-url").value),
      notes: optional(byId("item-notes").value),
      folderId: (byId("item-folder").disabled ? currentItem?.folder_id : byId("item-folder").value) || null
    };
    let savedId = id;
    if (id) await invoke("update_item", { id, ...args });
    else {
      const response = await invoke("add_item", args);
      savedId = response.id;
    }
    await refreshItems();
    await selectItem(savedId);
    resetAllPasswordVisibility();
    notify("Item saved with fresh encryption.");
  });
});
byId("delete-item").addEventListener("click", () => {
  requestDelete(byId("delete-item"), async () => {
    if (!currentItem) return;
    try { await invoke("delete_item", { id: currentItem.id }); scrubDetail(); await refreshItems(); } catch (error) { notify(friendlyError(error), true); }
  });
});

byId("file-parent").addEventListener("change", syncFileFolderLock);
byId("file-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!pathValue("file-input")) {
    notify("Choose a file to encrypt first.", true);
    return;
  }
  await runForm(event.target, "Encrypting…", async () => {
    await invoke("add_file", { inputPath: pathValue("file-input"), filename: byId("file-name").value, mimeType: byId("file-mime").value, notes: optional(byId("file-notes").value), folderId: byId("file-folder").value || null, parentId: byId("file-parent").value || null });
    event.target.reset();
    syncFileFolderLock();
    byId("file-mime").value = "application/octet-stream";
    delete byId("file-input").dataset.path;
    await refreshFiles();
    await refreshItems();
    notify("File encrypted and stored.");
  });
});

byId("folder-create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Creating…", async () => {
    await invoke("create_folder", { name: byId("folder-name").value });
    byId("folder-name").value = "";
    await refreshFolders();
  });
});
byId("invite-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!byId("invite-folder").value) {
    notify("Create a shared folder first.", true);
    return;
  }
  let recipient;
  try {
    recipient = JSON.parse(byId("invite-recipient").value);
  } catch (_error) {
    notify("Paste a valid Coyote public-key JSON or click 'Choose public-key file…'.", true);
    return;
  }
  if (!pathValue("invite-output")) {
    notify("Choose where to save the encrypted invite file.", true);
    return;
  }
  await runForm(event.target, "Creating invite…", async () => {
    await invoke("invite_folder_member", { folderId: byId("invite-folder").value, memberLabel: byId("invite-label").value, recipient, outPath: pathValue("invite-output") });
    notify("Encrypted invite written.");
  });
});
byId("accept-invite-action").addEventListener("click", async () => {
  const inputPath = await invoke("choose_file", { prompt: "Choose a Coyote folder invite" });
  if (!inputPath) return;
  try { await invoke("accept_folder_invite", { inputPath }); await refreshFolders(); notify("Folder invite accepted."); } catch (error) { notify(friendlyError(error), true); }
});
byId("folder-sync-out-action").addEventListener("click", async () => {
  const folderId = byId("folder-sync-id").value;
  if (!folderId) { notify("Create or select a shared folder first.", true); return; }
  const outPath = await invoke("choose_save_file", { defaultName: "coyote.folder.json", prompt: "Export encrypted folder sync", enforceDefaultExtension: true });
  if (!outPath) return;
  try { await invoke("sync_out_folder", { folderId, outPath }); notify("Folder sync exported."); } catch (error) { notify(friendlyError(error), true); }
});
byId("folder-sync-in-action").addEventListener("click", async () => {
  const inputPath = await invoke("choose_file", { prompt: "Choose an encrypted folder sync file" });
  if (!inputPath) return;
  try { await invoke("sync_in_folder", { inputPath }); await refreshAll(); notify("Folder sync merged."); } catch (error) { notify(friendlyError(error), true); }
});

function currentAuthArgs() {
  const slot = preferredHumanSlot();
  const useKeychain = Boolean(slot?.keychain_backed && !manualCurrentKeyfileOverride);
  const selected = manualCurrentKeyfileOverride ? pathValue("current-keyfile") : (pathValue("current-keyfile") || pathValue("unlock-keyfile"));
  const needsKeyfile = Boolean(slot?.requires_keyfile);
  const needsYubikey = Boolean(slot?.has_yubikey);
  if (needsKeyfile && !useKeychain && !selected) throw new Error("Choose your active .key Keyfile first.");
  return {
    currentPassword: byId("current-password").value,
    keyfilePaths: !useKeychain && needsKeyfile && selected ? [selected] : [],
    useYubikey: needsYubikey,
    yubikeySerial: needsYubikey ? serialArgument("current-yubikey-serial") : null,
    fido2Pin: needsYubikey ? byId("current-fido-pin").value || null : null
  };
}

byId("migrate-keychain-open").addEventListener("click", () => openModal("migrate-keychain-modal", "migrate-keychain-form"));
byId("migrate-keychain-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Verifying and moving key…", async () => {
    const response = await invoke("migrate_keyfile_to_keychain", { ...currentAuthArgs(), shredSourceFiles: true });
    setPathInput("current-keyfile", "");
    setPathInput("unlock-keyfile", "");
    closeModal();
    await inspectSelectedVault();
    await refreshSlots();
    notify(response.shredded_paths?.length > 0
      ? `Device key moved to ${keychainName()}; the disk copy was shredded.`
      : `Device key saved to ${keychainName()}. Kept the disk .key file because another unlock slot on this vault still uses a disk keyfile.`);
  });
});

byId("enable-biometric-open").addEventListener("click", () => {
  if (!inspection?.biometric_available) { notify(`${biometricName()} is not available on this device.`, true); return; }
  byId("bio-device-label").value = defaultDeviceLabel();
  byId("bio-advanced-yubikey").checked = false;
  byId("bio-yubikey-fields").hidden = true;
  byId("bio-new-fido-pin").closest("label").hidden = byId("bio-new-hw-mode").value !== "fido2";
  openModal("enable-biometric-modal", "enable-biometric-form");
});
byId("bio-advanced-yubikey").addEventListener("change", () => { byId("bio-yubikey-fields").hidden = !byId("bio-advanced-yubikey").checked; });
byId("bio-new-hw-mode").addEventListener("change", () => { byId("bio-new-fido-pin").closest("label").hidden = byId("bio-new-hw-mode").value !== "fido2"; });
byId("enable-biometric-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Verify & Enable…", async () => {
    const advanced = byId("bio-advanced-yubikey").checked;
    const mode = byId("bio-new-hw-mode").value;
    await invoke("enroll_biometric", {
      deviceLabel: byId("bio-device-label").value,
      ...currentAuthArgs(),
      yubikeySlot: advanced && mode !== "fido2" ? Number(mode === "otp1" ? 1 : 2) : null,
      yubikeyFido2: advanced && mode === "fido2",
      newYubikeySerial: advanced ? parseSerial(byId("bio-new-serial").value) : null,
      newFido2Pin: advanced && mode === "fido2" ? byId("bio-new-fido-pin").value || null : null
    });
    closeModal();
    await refreshSlots();
    await inspectSelectedVault();
    notify(`${biometricName()} is enabled for this vault.`);
  });
});

byId("add-yubikey-open").addEventListener("click", () => openModal("add-yubikey-modal", "add-yubikey-form"));
byId("new-yubikey-mode").addEventListener("change", () => { byId("new-yubikey-pin-row").hidden = byId("new-yubikey-mode").value !== "fido2"; });
byId("add-yubikey-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Touch YubiKey & Add…", async () => {
    const mode = byId("new-yubikey-mode").value;
    const reuse = document.querySelector("input[name=new-yubikey-reuse]:checked")?.value === "yes";
    await invoke("add_unlock_slot", {
      label: byId("new-yubikey-label").value,
      ...currentAuthArgs(),
      newPassword: null,
      newKeyfilePath: null,
      generateKeyfile: false,
      reuseCurrentKeyfiles: reuse,
      yubikeySlot: mode !== "fido2" ? Number(mode === "otp1" ? 1 : 2) : null,
      yubikeyFido2: mode === "fido2",
      newYubikeySerial: parseSerial(byId("new-yubikey-serial").value),
      newFido2Pin: mode === "fido2" ? byId("new-yubikey-fido-pin").value || null : null
    });
    closeModal();
    await refreshSlots();
    notify("YubiKey added as a new unlock method.");
  });
});

byId("backup-slot-open").addEventListener("click", () => openModal("backup-keyfile-modal", "backup-keyfile-form"));
byId("backup-keyfile-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!pathValue("backup-keyfile-path")) {
    notify("Choose where to save your new Backup Keyfile (.key).", true);
    return;
  }
  await runForm(event.target, "Generating…", async () => {
    const response = await invoke("add_unlock_slot", {
      label: byId("backup-slot-label").value,
      ...currentAuthArgs(),
      newPassword: null,
      newKeyfilePath: pathValue("backup-keyfile-path"),
      generateKeyfile: true,
      reuseCurrentKeyfiles: false,
      yubikeySlot: null,
      yubikeyFido2: false,
      newYubikeySerial: null,
      newFido2Pin: null
    });
    closeModal();
    await refreshSlots();
    showEmergency({ keyfile_path: response.keyfile_path, stored_in_keychain: false });
  });
});

byId("rotate-password-open").addEventListener("click", () => openModal("rotate-password-modal", "rotate-password-form"));
byId("rotate-password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (byId("rotate-new-password").value !== byId("rotate-confirm-password").value) { notify("New Master Passwords do not match.", true); return; }
  await runForm(event.target, "Changing…", async () => {
    await invoke("rotate_master_password", { ...currentAuthArgs(), newPassword: byId("rotate-new-password").value });
    closeModal();
    notify("Master Password changed. Your other unlock methods are unchanged.");
  });
});

byId("remove-slot-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!removeTarget) return;
  await runForm(event.target, "Removing…", async () => {
    const isBiometric = removeTarget.label.startsWith("biometric:");
    await invoke("revoke_slot", { slotId: removeTarget.slot_id, allowActive: isBiometric && removeTarget.active, biometric: isBiometric, ...currentAuthArgs() });
    closeModal();
    await refreshSlots();
    await refreshStatus();
    notify("Unlock method removed.");
  });
});
document.querySelectorAll("[data-close-modal]").forEach((button) => button.addEventListener("click", () => closeModal()));
byId("change-current-keyfile").addEventListener("click", () => {
  manualCurrentKeyfileOverride = true;
  setPathInput("current-keyfile", "");
  configureCurrentAuth();
});

byId("sync-export-action").addEventListener("click", async () => {
  const outPath = await invoke("choose_save_file", { defaultName: "coyote.sync.json", prompt: "Export personal encrypted sync", enforceDefaultExtension: true });
  if (!outPath) return;
  try { await invoke("sync_export", { outPath }); notify("Encrypted sync file exported."); } catch (error) { notify(friendlyError(error), true); }
});
byId("sync-merge-action").addEventListener("click", async () => {
  const inputPath = await invoke("choose_file", { prompt: "Import a personal encrypted sync file" });
  if (!inputPath) return;
  try {
    const response = await invoke("sync_merge", { inputPath });
    const report = response.report;
    await refreshAll();
    const skipped = report.skipped_invalid > 0 ? ` Skipped ${report.skipped_invalid} invalid or stale peer bundle(s).` : "";
    notify(`Merged ${report.inserted} new, ${report.merged} updated items. ${report.unchanged} unchanged.${skipped}`);
  } catch (error) { notify(friendlyError(error), true); }
});
async function syncWithDirectory(folderId) {
  const syncDir = await invoke("choose_directory", { prompt: "Choose a shared sync folder on iCloud, Drive, Syncthing, or a NAS" });
  if (!syncDir) return;
  try {
    const response = await invoke("sync_directory", { syncDir, folderId });
    await refreshAll();
    const skipped = response.report.skipped_invalid > 0 ? ` Skipped ${response.report.skipped_invalid} invalid or stale peer bundle(s).` : "";
    notify(`Directory sync complete: ${response.report.inserted} new, ${response.report.merged} merged, ${response.report.unchanged} unchanged.${skipped}`);
  } catch (error) { notify(friendlyError(error), true); }
}
byId("directory-sync-action").addEventListener("click", () => syncWithDirectory(null));
byId("folder-sync-dir-action").addEventListener("click", () => {
  if (!byId("folder-sync-id").value) { notify("Create a shared folder first.", true); return; }
  syncWithDirectory(byId("folder-sync-id").value);
});

byId("copy-fingerprint").addEventListener("click", async () => {
  if (currentStatus?.public_key_fingerprint) await copyPublicText(currentStatus.public_key_fingerprint, "Public-key fingerprint copied.");
});
byId("save-public-key-action").addEventListener("click", async () => {
  const outPath = await invoke("choose_save_file", { defaultName: "coyote-public-key.json", prompt: "Save your sharing public key", enforceDefaultExtension: true });
  if (!outPath) return;
  try { await invoke("save_public_key", { outPath }); notify("Public key saved. Share it with someone you trust."); } catch (error) { notify(friendlyError(error), true); }
});

document.addEventListener("input", (event) => {
  const element = event.target;
  if (element instanceof HTMLElement && element.hasAttribute("data-item-secret")) element.dataset.dirty = "true";
  if (element instanceof HTMLElement && element.closest("form")) {
    element.closest("form").querySelectorAll(".inline-error").forEach((error) => {
      error.hidden = true;
      error.textContent = "";
    });
  }
  if (element instanceof HTMLInputElement && (element.hasAttribute("data-secret") || !["checkbox", "radio", "hidden"].includes(element.type))) {
    const cleaned = element.value.replace(/[\t\r\n]/g, "");
    if (cleaned !== element.value) element.value = cleaned;
  }
}, true);

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    if (activeModal) closeModal();
    else if (!byId("emergency-keyfile-modal").hidden) closeEmergency();
    return;
  }
  if (event.key !== "Tab" || event.metaKey || event.ctrlKey || event.altKey) return;
  event.preventDefault();
  event.stopPropagation();
  const visibleModals = document.querySelectorAll(".modal-backdrop:not([hidden]) .modal:not([hidden])");
  const container = visibleModals.length ? visibleModals.item(visibleModals.length - 1) : byId("app");
  const candidates = container.querySelectorAll("input:not([disabled]):not([type=hidden]):not([readonly]), button:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary");
  const list = Array.from(candidates).filter((element) => {
    if (element.tabIndex < 0 || element.closest("[hidden]") || element.getClientRects().length === 0) return false;
    const closed = element.closest("details:not([open])");
    return !closed || element === closed.querySelector("summary");
  });
  if (!list.length) return;
  const currentIndex = list.indexOf(document.activeElement);
  const nextIndex = currentIndex < 0 ? (event.shiftKey ? list.length - 1 : 0) : (currentIndex + (event.shiftKey ? -1 : 1) + list.length) % list.length;
  list[nextIndex].focus();
}, true);

let currentRecoveryQr = null;
let recoveryInspection = null;
let recoveryStream = null;
let recoveryScanBusy = false;
let recoveryScanTimer = null;
let recoveryReturnEmergency = false;

function stopRecoveryCamera() {
  if (recoveryScanTimer) clearTimeout(recoveryScanTimer);
  recoveryScanTimer = null;
  recoveryScanBusy = false;
  if (recoveryStream) recoveryStream.getTracks().forEach((track) => track.stop());
  recoveryStream = null;
  const video = byId("recovery-camera-preview");
  video.srcObject = null;
  video.hidden = true;
}

function scrubRecoveryQr() {
  currentRecoveryQr = null;
  const canvas = byId("recovery-qr-canvas");
  const context = canvas.getContext("2d");
  if (context) context.clearRect(0, 0, canvas.width, canvas.height);
  byId("recovery-grouped-code").textContent = "";
  byId("recovery-vault-name").textContent = "";
  byId("recovery-created").textContent = "";
  byId("recovery-mode-badge").textContent = "";
}

function renderRecoveryQr(qr) {
  currentRecoveryQr = qr;
  byId("recovery-vault-name").textContent = filename(currentStatus?.vault_path || pathValue("unlock-vault-path"));
  byId("recovery-created").textContent = `Created ${new Date().toLocaleDateString()}`;
  byId("recovery-mode-badge").textContent = qr.uses_separate_passphrase ? "Encrypted with Separate Recovery Passphrase" : "Encrypted with Master Password";
  byId("recovery-grouped-code").textContent = qr.grouped_code;
  const canvas = byId("recovery-qr-canvas");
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

function openRecoveryGenerator(fromEmergency) {
  recoveryReturnEmergency = fromEmergency;
  if (fromEmergency) byId("emergency-keyfile-modal").hidden = true;
  byId("recovery-tradeoff-ack").checked = false;
  byId("recovery-generate-submit").disabled = true;
  byId("recovery-new-passphrase").value = "";
  byId("recovery-confirm-passphrase").value = "";
  byId("recovery-separate-fields").hidden = true;
  const master = document.querySelector("input[name=recovery-qr-mode][value=master]");
  if (master) master.checked = true;
  openModal("recovery-qr-generate-modal", "recovery-qr-generate-form");
}

byId("recovery-qr-open").addEventListener("click", () => openRecoveryGenerator(false));
byId("emergency-qr-open").addEventListener("click", () => openRecoveryGenerator(true));
byId("recovery-tradeoff-ack").addEventListener("change", () => { byId("recovery-generate-submit").disabled = !byId("recovery-tradeoff-ack").checked; });
document.querySelectorAll("input[name=recovery-qr-mode]").forEach((radio) => radio.addEventListener("change", () => {
  byId("recovery-separate-fields").hidden = document.querySelector("input[name=recovery-qr-mode]:checked")?.value !== "separate";
}));

byId("recovery-qr-generate-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!byId("recovery-tradeoff-ack").checked) return;
  const separate = document.querySelector("input[name=recovery-qr-mode]:checked")?.value === "separate";
  const passphrase = byId("recovery-new-passphrase").value;
  if (separate && (!passphrase || passphrase !== byId("recovery-confirm-passphrase").value)) {
    notify("Enter and confirm a separate Recovery Passphrase.", true);
    return;
  }
  await runForm(event.target, "Generating encrypted QR…", async () => {
    const response = await invoke("generate_recovery_qr", { ...currentAuthArgs(), qrPassphrase: separate ? passphrase : null });
    const qr = response.qr;
    closeModal(true);
    openModal("recovery-qr-preview-modal");
    renderRecoveryQr(qr);
  });
});
byId("print-recovery-sheet").addEventListener("click", async () => {
  try { await invoke("print_window"); } catch (_error) { window.print(); }
});
byId("copy-recovery-code").addEventListener("click", async () => {
  if (currentRecoveryQr) await copyPublicText(currentRecoveryQr.grouped_code, "Encrypted text backup code copied.");
});
byId("save-recovery-png").addEventListener("click", async () => {
  if (!currentRecoveryQr) return;
  const button = byId("save-recovery-png");
  button.disabled = true;
  const sheet = document.createElement("canvas");
  sheet.width = 800;
  sheet.height = 1040;
  const context = sheet.getContext("2d");
  let pngBase64 = "";
  try {
    if (!context) throw new Error("Canvas rendering is unavailable.");
    context.fillStyle = "#ffffff";
    context.fillRect(0, 0, sheet.width, sheet.height);
    context.fillStyle = "#111111";
    context.textAlign = "center";
    context.font = "bold 28px sans-serif";
    context.fillText("Coyote Password-Encrypted Recovery Sheet", 400, 52);
    context.font = "18px sans-serif";
    context.fillText(filename(currentStatus?.vault_path || pathValue("unlock-vault-path")), 400, 88);
    context.font = "14px sans-serif";
    context.fillText(`Created ${new Date().toLocaleDateString()} · CYQ1`, 400, 116);
    context.font = "bold 16px sans-serif";
    context.fillText(currentRecoveryQr.uses_separate_passphrase ? "Encrypted with Separate Recovery Passphrase" : "Encrypted with Master Password", 400, 146);
    const qr = byId("recovery-qr-canvas");
    context.imageSmoothingEnabled = false;
    context.drawImage(qr, 0, 0, qr.width, qr.height, 145, 170, 509.6, 509.6);
    context.textAlign = "left";
    context.font = "16px monospace";
    const groups = currentRecoveryQr.grouped_code.split("-");
    for (let index = 0; index < groups.length; index += 5) {
      context.fillText(groups.slice(index, index + 5).join("-"), 60, 735 + Math.floor(index / 5) * 30);
    }
    context.textAlign = "center";
    context.font = "14px sans-serif";
    context.fillText("Store separately from your .vault file. The QR alone has no password-verification oracle.", 400, 1000);
    pngBase64 = sheet.toDataURL("image/png").split(",").pop() || "";
    const outPath = await invoke("choose_save_file", { defaultName: "coyote-recovery-qr.png", prompt: "Save Recovery QR Sheet (.png) — store separately from your .vault file", enforceDefaultExtension: true });
    if (outPath) {
      await invoke("save_recovery_png", { outPath, pngBase64 });
      notify("Recovery QR image saved. Move it off this computer or print and delete it.");
    }
  } catch (error) {
    notify(friendlyError(error), true);
  } finally {
    pngBase64 = "";
    if (context) context.clearRect(0, 0, sheet.width, sheet.height);
    sheet.width = 1;
    sheet.height = 1;
    button.disabled = false;
  }
});
byId("finish-recovery-preview").addEventListener("click", () => closeModal());

function normalizedRecoveryCode(value) {
  let upper = value.trim().toUpperCase();
  if (upper.length > 152 && upper.startsWith("CYQ1")) upper = upper.slice(4);
  return upper.replace(/[\s\-:]/g, "");
}

function resetRecoveryUnlock() {
  stopRecoveryCamera();
  recoveryInspection = null;
  byId("recovery-code-input").value = "";
  byId("recovery-code-valid").hidden = true;
  byId("recovery-passphrase-row").hidden = true;
  byId("recovery-master-password").value = byId("unlock-password").value;
  byId("recovery-qr-passphrase").value = "";
  byId("recovery-use-yubikey").checked = Boolean(inspection?.password_only_yubikey);
  byId("recovery-yubikey-fields").hidden = !byId("recovery-use-yubikey").checked;
  byId("recovery-restore-row").hidden = true;
  byId("recovery-restore-path-row").hidden = true;
  byId("recovery-save-keychain-label").textContent = `Save recovered key in ${keychainName()} (Recommended — zero .key file on disk)`;
  const keychainMode = document.querySelector('input[name="recovery-save-mode"][value="keychain"]');
  if (keychainMode) keychainMode.checked = Boolean(bootstrap.keychain_available);
  const sessionMode = document.querySelector('input[name="recovery-save-mode"][value="none"]');
  if (sessionMode && !bootstrap.keychain_available) sessionMode.checked = true;
  const defaultPath = bootstrap.default_keyfile_path || "";
  setPathInput("recovery-restore-path", defaultPath);
  byId("recovery-unlock-error").hidden = true;
}

function openRecoveryUnlock() {
  resetRecoveryUnlock();
  openModal("recovery-qr-unlock-modal");
}
byId("open-recovery-unlock").addEventListener("click", openRecoveryUnlock);
byId("pair-recovery-unlock").addEventListener("click", openRecoveryUnlock);
byId("unlock-use-file").addEventListener("click", () => {
  document.querySelector('[data-target="unlock-keyfile"][data-picker="open"]')?.click();
});
byId("clear-unlock-keyfile").addEventListener("click", () => {
  setPathInput("unlock-keyfile", "");
  setPathInput("current-keyfile", "");
  renderAuth();
});

function renderRecoveryInspection() {
  byId("recovery-code-valid").hidden = !recoveryInspection;
  byId("recovery-passphrase-row").hidden = !recoveryInspection?.uses_separate_passphrase;
  const canRestore = Boolean(recoveryInspection?.can_restore_keyfile);
  byId("recovery-restore-row").hidden = !canRestore;
  byId("recovery-save-keychain-option").hidden = !bootstrap.keychain_available;
  const mode = document.querySelector('input[name="recovery-save-mode"]:checked')?.value || "none";
  byId("recovery-restore-path-row").hidden = !canRestore || mode !== "disk";
}

async function validateRecoveryCode() {
  const code = normalizedRecoveryCode(byId("recovery-code-input").value);
  if (code.length !== 152) {
    recoveryInspection = null;
    renderRecoveryInspection();
    return;
  }
  try {
    const response = await invoke("inspect_recovery_qr", { qrCode: code });
    recoveryInspection = response.inspection;
    const grouped = code.match(/.{1,4}/g).join("-");
    if (byId("recovery-code-input").value !== code && byId("recovery-code-input").value !== grouped) {
      byId("recovery-code-input").value = grouped;
    }
    renderRecoveryInspection();
  } catch (_error) {
    recoveryInspection = null;
    renderRecoveryInspection();
  }
}
byId("recovery-code-input").addEventListener("input", validateRecoveryCode);
byId("recovery-use-yubikey").addEventListener("change", () => { byId("recovery-yubikey-fields").hidden = !byId("recovery-use-yubikey").checked; });
document.querySelectorAll('input[name="recovery-save-mode"]').forEach((radio) => radio.addEventListener("change", renderRecoveryInspection));

async function acceptScannedCode(code) {
  byId("recovery-code-input").value = code;
  await validateRecoveryCode();
  if (!recoveryInspection) byId("recovery-code-input").value = "";
  if (recoveryInspection) {
    stopRecoveryCamera();
    notify("Recovery QR code scanned and verified.");
  } else {
    notify("The image did not contain a valid CYQ1 Recovery Code.", true);
  }
}

async function decodeWithBarcodeDetector(dataUrl) {
  if (!window.BarcodeDetector) throw new Error("BarcodeDetector is unavailable; enter the printed backup code instead.");
  const image = new Image();
  try {
    image.src = dataUrl;
    await image.decode();
    const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
    const results = await detector.detect(image);
    const values = results.map((result) => result.rawValue).filter((value) => typeof value === "string");
    const value = values.find((entry) => normalizedRecoveryCode(entry).length === 152 || entry.toUpperCase().includes("CYQ1")) || values[0];
    if (!value) throw new Error("No QR code was found in this image.");
    return value;
  } finally {
    image.src = "";
  }
}

byId("scan-recovery-photo").addEventListener("click", async () => {
  const imagePath = await invoke("choose_file", { prompt: "Choose a photo or screenshot of your Recovery QR" });
  if (!imagePath) return;
  try {
    const decoded = await invoke("decode_qr_image_file", { imagePath });
    await acceptScannedCode(decoded);
  } catch (_nativeError) {
    try {
      const dataUrl = await invoke("read_qr_image_data_url", { imagePath });
      await acceptScannedCode(await decodeWithBarcodeDetector(dataUrl));
    } catch (error) {
      notify(`${friendlyError(error)} You can also type the printed 38-group code.`, true);
    }
  }
});

async function scanRecoveryFrame() {
  if (!recoveryStream || recoveryScanBusy) return;
  recoveryScanBusy = true;
  try {
    const video = byId("recovery-camera-preview");
    if (video.readyState >= 2) {
      let decoded = null;
      if (window.BarcodeDetector) {
        const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
        const results = await detector.detect(video);
        decoded = results.find((result) => result.rawValue)?.rawValue || null;
      } else if (navigator.userAgent.includes("Macintosh") || navigator.platform?.startsWith("Mac")) {
        const canvas = document.createElement("canvas");
        const scale = Math.min(1, 640 / video.videoWidth);
        canvas.width = Math.max(1, Math.round(video.videoWidth * scale));
        canvas.height = Math.max(1, Math.round(video.videoHeight * scale));
        const context = canvas.getContext("2d");
        if (context) context.drawImage(video, 0, 0, canvas.width, canvas.height);
        const png = canvas.toDataURL("image/png").split(",").pop() || "";
        decoded = await invoke("decode_qr_png_base64", { pngBase64: png });
        context?.clearRect(0, 0, canvas.width, canvas.height);
      } else {
        stopRecoveryCamera();
        byId("recovery-camera-status").textContent = "Live camera QR decoding is unavailable in this WebView. Use Scan QR Photo or enter the printed code.";
        byId("recovery-camera-status").hidden = false;
        return;
      }
      if (decoded) {
        await acceptScannedCode(decoded);
        return;
      }
    }
  } catch (_error) {
    byId("recovery-camera-status").textContent = "Camera scan is still looking. Photo Scan or Typed Code also works.";
    byId("recovery-camera-status").hidden = false;
  } finally {
    recoveryScanBusy = false;
  }
  if (recoveryStream) recoveryScanTimer = setTimeout(scanRecoveryFrame, 400);
}

byId("scan-recovery-camera").addEventListener("click", async () => {
  if (recoveryStream) {
    stopRecoveryCamera();
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    byId("recovery-camera-status").textContent = "Camera access is unavailable. Use Photo Scan or enter the printed code.";
    byId("recovery-camera-status").hidden = false;
    return;
  }
  try {
    recoveryStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
    const video = byId("recovery-camera-preview");
    video.srcObject = recoveryStream;
    video.hidden = false;
    await video.play();
    byId("recovery-camera-status").textContent = "Point the camera at your Recovery QR sheet.";
    byId("recovery-camera-status").hidden = false;
    scanRecoveryFrame();
  } catch (_error) {
    stopRecoveryCamera();
    byId("recovery-camera-status").textContent = "Camera permission was unavailable. Use Photo Scan or enter the printed code.";
    byId("recovery-camera-status").hidden = false;
  }
});

byId("recovery-qr-unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const code = normalizedRecoveryCode(byId("recovery-code-input").value);
  if (!recoveryInspection) await validateRecoveryCode();
  if (!recoveryInspection) {
    formError("recovery-unlock-error", "Enter a valid CYQ1 Recovery Code first.");
    return;
  }
  const masterPassword = byId("recovery-master-password").value;
  if (!masterPassword) {
    formError("recovery-unlock-error", "Enter your Master Password.");
    return;
  }
  const saveMode = recoveryInspection.can_restore_keyfile
    ? document.querySelector('input[name="recovery-save-mode"]:checked')?.value || "none"
    : "none";
  const enrollInKeychain = saveMode === "keychain";
  const restore = saveMode === "disk";
  const restorePath = restore ? pathValue("recovery-restore-path") : null;
  if (restore && !restorePath) {
    formError("recovery-unlock-error", "Choose where to restore your .key file.");
    return;
  }
  const submit = byId("recovery-unlock-submit");
  submit.disabled = true;
  submit.textContent = "Authenticating securely…";
  try {
    const useYubikey = byId("recovery-use-yubikey").checked;
    const response = await invoke("unlock_with_recovery_qr", {
      masterPassword,
      qrCode: code,
      qrPassphrase: recoveryInspection.uses_separate_passphrase ? byId("recovery-qr-passphrase").value : null,
      restoreKeyfilePath: restorePath,
      enrollInKeychain,
      useYubikey,
      yubikeySerial: useYubikey ? serialArgument("recovery-yubikey-serial") : null,
      fido2Pin: useYubikey ? byId("recovery-fido-pin").value || null : null,
      vaultPath: pathValue("unlock-vault-path")
    });
    if (response.restored_keyfile_path) rememberKeyfile(response.restored_keyfile_path);
    if (response.stored_in_keychain && !response.restored_keyfile_path) {
      setPathInput("unlock-keyfile", "");
      setPathInput("current-keyfile", "");
    }
    closeModal();
    await refreshStatus();
    notify(response.stored_in_keychain ? `Vault unlocked and device key sealed in ${keychainName()}.` : "Vault unlocked with your Recovery QR.");
  } catch (error) {
    formError("recovery-unlock-error", friendlyError(error));
  } finally {
    resetAllPasswordVisibility();
    byId("recovery-master-password").value = "";
    byId("recovery-qr-passphrase").value = "";
    byId("recovery-fido-pin").value = "";
    submit.disabled = false;
    submit.textContent = "Unlock & Restore Securely";
  }
});

async function start() {
  try {
    bootstrap = await invoke("desktop_bootstrap");
    const selected = bootstrap.remembered_vault_path || bootstrap.default_vault_path;
    setPathInput("unlock-vault-path", selected);
    setPathInput("init-vault-path", bootstrap.suggested_init_vault_path || bootstrap.default_vault_path);
    byId("init-vault-friendly").textContent = formatFriendlyPath(pathValue("init-vault-path"));
    setPathInput("init-keyfile", "");
    await refreshStatus();
    await inspectSelectedVault();
    if (sessionState !== "unlocked") {
      if (!inspection.vault_exists && sessionState === "cold_locked") selectAuthMode("init");
      else selectAuthMode("unlock");
      renderAuth();
    }
  } catch (error) {
    byId("daemon-error").hidden = false;
    byId("daemon-error-detail").textContent = friendlyError(error);
  } finally {
    startupComplete = true;
    setInterval(refreshStatus, 5000);
  }
}

function syncForegroundState() {
  if (!startupComplete) return;
  refreshStatus();
  if (sessionState === "unlocked" && currentItem?.has_totp && Date.now() >= totpExpiresAtMs - 1000) refreshTotpCode();
}

window.__TAURI__?.event?.listen?.("coyote-window-hidden", () => {
  const canSoftLock = sessionState === "soft_locked" || (sessionState === "unlocked" && Boolean(inspection?.biometric_available));
  scrubAllSecrets();
  closeAllModals();
  sessionState = canSoftLock ? "soft_locked" : "cold_locked";
  showMasterPassword = false;
  byId("navigation").hidden = true;
  byId("state-label").textContent = canSoftLock ? "Locked · quick resume" : "Locked";
  byId("state-dot").style.background = "#edb163";
  byId("lock-button").hidden = !canSoftLock;
  byId("lock-button").textContent = canSoftLock ? "Cold lock" : "Lock now";
  selectAuthMode("unlock");
  showView("auth");
  byId("auth-tabs").hidden = false;
  renderAuth();
  refreshStatus();
});

start();
window.addEventListener("focus", syncForegroundState);
document.addEventListener("visibilitychange", () => { if (!document.hidden) syncForegroundState(); });
