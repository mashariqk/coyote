// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

const invoke = window.__TAURI__.core.invoke;
const byId = (id) => document.getElementById(id);
const views = ["auth", "vault", "files", "folders", "security"];
const titles = { auth: "Welcome to Coyote", vault: "Your passwords", files: "Encrypted files", folders: "Shared folders", security: "Security & sync" };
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
  if (!/^[0-9]+$/.test(trimmed)) throw new Error("YubiKey serial must be a whole number from 0 to 4294967295.");
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 4294967295) throw new Error("YubiKey serial is out of range.");
  return parsed;
}

function serialArgument(id) {
  return parseSerial(byId(id).value);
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

function makeBadge(text, current = false) {
  const badge = document.createElement("span");
  badge.className = current ? "badge current" : "badge";
  badge.textContent = text;
  return badge;
}

function scrubDetail() {
  currentItem = null;
  for (const id of ["item-id", "item-title", "item-username", "item-password", "item-url", "item-notes"]) byId(id).value = "";
  byId("item-folder").value = "";
  byId("item-password").type = "password";
  byId("reveal-password").textContent = "Show";
  byId("item-form").hidden = true;
  byId("empty-detail").hidden = false;
}

function scrubAllSecrets() {
  document.querySelectorAll("[data-secret]").forEach((element) => { element.value = ""; });
  scrubDetail();
  copyGeneration += 1;
  if (copyTimer) clearTimeout(copyTimer);
}

function showView(name) {
  if (!views.includes(name)) return;
  clearNotices();
  if (name !== currentView) scrubDetail();
  currentView = name;
  for (const view of views) byId(`${view}-view`).hidden = view !== name;
  document.querySelectorAll("[data-view]").forEach((button) => button.classList.toggle("active", button.dataset.view === name));
  byId("view-title").textContent = titles[name];
}

function selectAuthMode(mode) {
  clearNotices();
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
  if (inspection.detected_keyfile_path && !pathValue("unlock-keyfile")) setPathInput("unlock-keyfile", inspection.detected_keyfile_path);
  byId("unlock-yubikey").checked = Boolean(inspection.password_only_yubikey);
  renderAuth();
  return inspection;
}

function renderAuth() {
  if (!inspection) return;
  const vaultPath = inspection.vault_path || pathValue("unlock-vault-path");
  byId("unlock-vault-name").textContent = filename(vaultPath);
  byId("unlock-vault-friendly").textContent = formatFriendlyPath(vaultPath);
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
  byId("keyfile-ready").hidden = !selected;
  byId("keyfile-required").hidden = !inspection.password_requires_keyfile || Boolean(selected);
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
}

async function refreshStatusOnce() {
  try {
    const response = await invoke("daemon_status");
    currentStatus = response.status;
    byId("daemon-error").hidden = true;
    if (currentStatus.vault_path && document.activeElement !== byId("unlock-vault-path")) setPathInput("unlock-vault-path", currentStatus.vault_path);
    const nextState = stateName(currentStatus);
    byId("state-label").textContent = nextState === "unlocked" ? "Unlocked" : nextState === "soft_locked" ? "Locked · quick resume" : "Locked";
    byId("state-dot").style.background = nextState === "unlocked" ? "#63d6ad" : "#edb163";
    byId("lock-button").hidden = nextState === "cold_locked";
    byId("lock-button").textContent = nextState === "soft_locked" ? "Cold lock" : "Lock now";
    if (nextState !== "unlocked") {
      if (sessionState === "unlocked" || currentItem) scrubAllSecrets();
      byId("navigation").hidden = true;
      showView("auth");
      byId("auth-tabs").hidden = false;
      showMasterPassword = false;
      renderAuth();
    } else {
      byId("navigation").hidden = false;
      if (sessionState !== "unlocked") {
        for (const id of ["unlock-password", "unlock-fido-pin", "unlock-bio-fido-pin"]) byId(id).value = "";
        selectAuthMode("unlock");
        showView("vault");
        await refreshAll();
      }
    }
    sessionState = nextState;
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

function populateLocationSelects() {
  const folders = allFolders.map((folder) => ({ value: folder.folder_id, label: folder.name }));
  for (const id of ["item-folder", "file-folder"]) fillSelect(id, [{ value: "", label: "Personal (Not shared)" }, ...folders]);
  for (const id of ["invite-folder", "folder-sync-id"]) fillSelect(id, folders);
  fillSelect("file-parent", [{ value: "", label: "Standalone file (not attached)" }, ...allItems.map((item) => ({ value: item.id, label: `${item.title} (${item.username})` }))]);
}

async function refreshItems() {
  const response = await invoke("list_items", { folderId: null });
  allItems = response.items;
  renderItems();
}

function renderItems() {
  const query = byId("item-search").value.toLocaleLowerCase();
  const list = byId("item-list");
  clearChildren(list);
  for (const item of allItems.filter((entry) => `${entry.title} ${entry.username}`.toLocaleLowerCase().includes(query))) {
    const row = document.createElement("tr");
    const location = document.createElement("span");
    location.textContent = item.folder_id ? folderName(item.folder_id) : "Personal";
    const locationCell = document.createElement("td");
    locationCell.append(location);
    if (item.attachment_count > 0) locationCell.append(makeBadge(`${item.attachment_count} file${item.attachment_count === 1 ? "" : "s"}`));
    row.append(makeCell(item.title), makeCell(item.username), locationCell);
    if (currentItem && currentItem.id === item.id) row.classList.add("selected");
    row.addEventListener("click", () => selectItem(item.id));
    list.append(row);
  }
  byId("vault-empty").hidden = allItems.length !== 0;
  byId("vault-content").hidden = allItems.length === 0;
}

async function selectItem(id) {
  scrubDetail();
  clearNotices();
  try {
    const response = await invoke("get_item", { id, reveal: false });
    currentItem = response.item;
    byId("item-id").value = currentItem.id;
    byId("item-title").value = currentItem.title;
    byId("item-username").value = currentItem.username;
    byId("item-url").value = currentItem.url || "";
    byId("item-notes").value = currentItem.notes || "";
    byId("item-folder").value = currentItem.folder_id || "";
    byId("item-form").hidden = false;
    byId("empty-detail").hidden = true;
    renderItems();
  } catch (error) { notify(friendlyError(error), true); }
}

async function revealSelected() {
  if (!currentItem) return;
  const response = await invoke("get_item", { id: currentItem.id, reveal: true });
  currentItem = response.item;
  byId("item-password").value = currentItem.password || "";
}

function formatBytes(value) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(value < 10240 ? 1 : 0)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

async function refreshFiles() {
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
        const destPath = await invoke("choose_save_file", { defaultName: file.filename, prompt: "Save a verified copy" });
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
        buttons.append(input, makeButton("Save name", save, "primary"), makeButton("Cancel", refreshFiles));
        input.focus();
        input.select();
      }),
      makeButton("Delete", async () => {
        try { await invoke("delete_file", { fileId: file.id }); await refreshFiles(); } catch (error) { notify(friendlyError(error), true); }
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
  if (slot.label === "primary" || slot.label === "Primary") return "Primary Key";
  if (slot.label.startsWith("biometric:")) return `${biometricName()} — ${slot.label.slice("biometric:".length)}`;
  return slot.label;
}

function slotBadges(slot) {
  const badges = [];
  if (slot.active) badges.push({ text: "Current Session", current: true });
  if (slot.label.startsWith("biometric:")) badges.push({ text: `${biometricName()} + ${slot.has_yubikey ? "YubiKey" : "Device Key"}`, current: false });
  else {
    const factors = ["Master Password"];
    if (slot.requires_keyfile) factors.push("Keyfile");
    if (slot.has_yubikey) factors.push("YubiKey");
    badges.push({ text: factors.join(" + "), current: false });
  }
  return badges;
}

async function refreshSlots() {
  const response = await invoke("list_slots");
  currentSlots = response.slots;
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
    const remove = makeButton("Remove", () => {
      removeTarget = slot;
      byId("remove-slot-label").textContent = `${slotDisplayName(slot)} will be removed from this vault.`;
      openModal("remove-slot-modal", "remove-slot-form");
    }, "danger");
    remove.disabled = currentSlots.length <= 1;
    remove.title = currentSlots.length <= 1 ? "You must keep at least one unlock method" : "";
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
  if (text.includes("authentication failed") || text.includes("vault data tampered")) return "Couldn't unlock this vault. Double-check your Master Password and make sure the selected Keyfile matches this vault.";
  return text;
}

function rememberKeyfile(path) {
  if (path) {
    setPathInput("unlock-keyfile", path);
    setPathInput("current-keyfile", path);
  }
}

function configureCurrentAuth() {
  const active = currentSlots.find((slot) => slot.active);
  const known = pathValue("current-keyfile") || pathValue("unlock-keyfile");
  const needsPicker = Boolean(active?.requires_keyfile && !known);
  byId("current-keyfield-required").hidden = !needsPicker;
  byId("current-keyfile-note").hidden = !active?.requires_keyfile || needsPicker;
  byId("current-yubikey-fields").hidden = !active?.has_yubikey;
}

function openModal(id, formId) {
  clearNotices();
  activeModal = id;
  byId("modal-backdrop").hidden = false;
  document.querySelectorAll("#modal-backdrop > .modal").forEach((modal) => { modal.hidden = modal.id !== id; });
  if (formId) {
    const form = byId(formId);
    form.prepend(byId("current-auth-fields"));
    byId("current-auth-fields").hidden = false;
    configureCurrentAuth();
  }
  const modal = byId(id);
  const target = modal.querySelector("input:not([readonly]):not([type=checkbox]):not([type=radio]), select, button.primary");
  if (target) target.focus();
}

function closeModal() {
  clearNotices();
  if (!activeModal) return;
  const modal = byId(activeModal);
  modal.querySelectorAll("[data-secret]").forEach((input) => { input.value = ""; });
  modal.hidden = true;
  byId("current-auth-fields").hidden = true;
  byId("modal-backdrop").hidden = true;
  activeModal = null;
}

function showEmergency(path) {
  clearNotices();
  setPathInput("emergency-keyfile-path", path);
  byId("emergency-ack").checked = false;
  byId("emergency-continue").disabled = true;
  byId("emergency-backup-status").hidden = true;
  byId("emergency-keyfile-modal").hidden = false;
  byId("emergency-backup").focus();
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
  if (inspection?.password_requires_keyfile && !pathValue("unlock-keyfile")) {
    formError("unlock-error", "Please select your .key Keyfile to unlock this vault.");
    return;
  }
  const submit = byId("unlock-submit");
  submit.disabled = true;
  submit.textContent = "Unlocking vault…";
  try {
    await invoke("unlock_vault", {
      masterPassword: byId("unlock-password").value,
      keyfilePaths: pathValue("unlock-keyfile") ? [pathValue("unlock-keyfile")] : [],
      useYubikey: byId("unlock-yubikey").checked,
      yubikeySerial: byId("unlock-yubikey").checked ? serialArgument("unlock-serial") : null,
      fido2Pin: byId("unlock-yubikey").checked ? byId("unlock-fido-pin").value || null : null,
      vaultPath: pathValue("unlock-vault-path")
    });
    rememberKeyfile(pathValue("unlock-keyfile"));
    await refreshStatus();
  } catch (error) {
    formError("unlock-error", friendlyError(error));
  } finally {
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

byId("init-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearNotices();
  const password = byId("init-password").value;
  if (password !== byId("init-confirm").value) {
    formError("init-error", "Master passwords do not match. Please enter the same password twice.");
    return;
  }
  const submit = byId("init-submit");
  submit.disabled = true;
  submit.textContent = "Creating encrypted vault…";
  let created = null;
  try {
    created = await invoke("init_vault", { masterPassword: password, label: "Primary", vaultPath: pathValue("init-vault-path"), keyfilePath: pathValue("init-keyfile"), generateKeyfile: true });
    rememberKeyfile(created.keyfile_path);
    if (byId("init-enable-biometric").checked && inspection?.biometric_available) {
      try {
        await invoke("enroll_biometric", { deviceLabel: defaultDeviceLabel(), currentPassword: password, keyfilePaths: [created.keyfile_path], useYubikey: false, yubikeySerial: null, fido2Pin: null, yubikeySlot: null, yubikeyFido2: false, newYubikeySerial: null, newFido2Pin: null });
      } catch (_error) {
        notify("Vault created. Biometric setup was cancelled; you can enable it later in Security.");
      }
    }
    await refreshStatus();
    showEmergency(created.keyfile_path);
  } catch (error) {
    formError("init-error", friendlyError(error));
  } finally {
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
document.querySelectorAll("[data-toggle-password]").forEach((button) => button.addEventListener("click", () => {
  const input = byId(button.dataset.togglePassword);
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  button.textContent = show ? "Hide" : "Show";
}));

document.querySelectorAll("[data-picker]").forEach((button) => {
  button.addEventListener("click", async () => {
    clearNotices();
    button.disabled = true;
    try {
      const save = button.dataset.picker === "save";
      const args = save ? { defaultName: button.dataset.defaultName || null, prompt: button.dataset.prompt || null } : { prompt: button.dataset.prompt || null };
      const selected = await invoke(save ? "choose_save_file" : "choose_file", args);
      if (selected) {
        setPathInput(button.dataset.target, selected);
        if (button.dataset.target === "file-input" && byId("file-name").value.trim() === "") byId("file-name").value = filename(selected);
        if (button.dataset.target === "unlock-keyfile") setPathInput("current-keyfile", selected);
        if (button.dataset.target === "unlock-vault-path") {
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
  const destPath = await invoke("choose_save_file", { defaultName: "coyote-backup.key", prompt: "Save a backup copy of your Emergency Keyfile (.key)" });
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
  try { await navigator.clipboard.writeText(pathValue("emergency-keyfile-path")); notify("Keyfile path copied."); } catch (error) { notify(friendlyError(error), true); }
});

function newItem() {
  scrubDetail();
  byId("item-form").hidden = false;
  byId("empty-detail").hidden = true;
  byId("item-title").focus();
}
byId("new-item").addEventListener("click", newItem);
byId("first-item").addEventListener("click", newItem);
byId("item-search").addEventListener("input", renderItems);
byId("reveal-password").addEventListener("click", async () => {
  try {
    if (currentItem && currentItem.password === null) await revealSelected();
    const field = byId("item-password");
    field.type = field.type === "password" ? "text" : "password";
    byId("reveal-password").textContent = field.type === "password" ? "Show" : "Hide";
  } catch (error) { notify(friendlyError(error), true); }
});
byId("copy-item-id").addEventListener("click", async () => {
  try {
    const id = byId("item-id").value;
    if (!id) return;
    await navigator.clipboard.writeText(id);
    notify("Credential UUID copied.");
  } catch (error) { notify(friendlyError(error), true); }
});
byId("copy-password").addEventListener("click", async () => {
  try {
    if (!currentItem) return;
    let password = currentItem.password;
    if (password === null) {
      const response = await invoke("get_item", { id: currentItem.id, reveal: true });
      password = response.item.password || "";
    }
    try {
      await invoke("copy_secret", { secret: password });
    } catch (_nativeError) {
      await navigator.clipboard.writeText(password);
      const generation = ++copyGeneration;
      if (copyTimer) clearTimeout(copyTimer);
      copyTimer = setTimeout(async () => { if (generation === copyGeneration) await navigator.clipboard.writeText(""); }, 20000);
    }
    notify("Password copied; clipboard clears in 20 seconds.");
  } catch (error) { notify(friendlyError(error), true); }
});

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
  byId("item-password").type = "text";
  byId("reveal-password").textContent = "Hide";
  notify("Generated a 24-character password. Save the credential to protect it.");
});

byId("item-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const id = byId("item-id").value;
    let password = byId("item-password").value;
    if (id && currentItem && currentItem.password === null && !password) {
      const existing = await invoke("get_item", { id, reveal: true });
      password = existing.item.password || "";
    }
    const args = { title: byId("item-title").value, username: byId("item-username").value, password, url: optional(byId("item-url").value), notes: optional(byId("item-notes").value), folderId: byId("item-folder").value || null };
    if (id) await invoke("update_item", { id, ...args }); else await invoke("add_item", args);
    scrubDetail();
    await refreshItems();
    notify("Password saved with fresh encryption.");
  } catch (error) { notify(friendlyError(error), true); }
});
byId("delete-item").addEventListener("click", async () => {
  if (!currentItem) return;
  try { await invoke("delete_item", { id: currentItem.id }); scrubDetail(); await refreshItems(); } catch (error) { notify(friendlyError(error), true); }
});

byId("file-parent").addEventListener("change", () => {
  const parent = allItems.find((item) => item.id === byId("file-parent").value);
  if (parent) byId("file-folder").value = parent.folder_id || "";
});
byId("file-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Encrypting…", async () => {
    await invoke("add_file", { inputPath: pathValue("file-input"), filename: byId("file-name").value, mimeType: byId("file-mime").value, notes: optional(byId("file-notes").value), folderId: byId("file-folder").value || null, parentId: byId("file-parent").value || null });
    event.target.reset();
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
  await runForm(event.target, "Creating invite…", async () => {
    const recipient = JSON.parse(byId("invite-recipient").value);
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
  const outPath = await invoke("choose_save_file", { defaultName: "coyote.folder.json", prompt: "Export encrypted folder sync" });
  if (!outPath) return;
  try { await invoke("sync_out_folder", { folderId, outPath }); notify("Folder sync exported."); } catch (error) { notify(friendlyError(error), true); }
});
byId("folder-sync-in-action").addEventListener("click", async () => {
  const inputPath = await invoke("choose_file", { prompt: "Choose an encrypted folder sync file" });
  if (!inputPath) return;
  try { await invoke("sync_in_folder", { inputPath }); await refreshAll(); notify("Folder sync merged."); } catch (error) { notify(friendlyError(error), true); }
});

function currentAuthArgs() {
  const active = currentSlots.find((slot) => slot.active);
  const selected = pathValue("current-keyfile") || pathValue("unlock-keyfile");
  return {
    currentPassword: byId("current-password").value,
    keyfilePaths: active?.requires_keyfile && selected ? [selected] : [],
    useYubikey: Boolean(active?.has_yubikey),
    yubikeySerial: active?.has_yubikey ? serialArgument("current-yubikey-serial") : null,
    fido2Pin: active?.has_yubikey ? byId("current-fido-pin").value || null : null
  };
}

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
    showEmergency(response.keyfile_path);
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
    await invoke("revoke_slot", { slotId: removeTarget.slot_id, allowActive: removeTarget.active, biometric: removeTarget.label.startsWith("biometric:"), ...currentAuthArgs() });
    closeModal();
    await refreshSlots();
    await refreshStatus();
    notify("Unlock method removed.");
  });
});
document.querySelectorAll("[data-close-modal]").forEach((button) => button.addEventListener("click", closeModal));
byId("change-current-keyfile").addEventListener("click", () => {
  setPathInput("current-keyfile", "");
  byId("current-keyfield-required").hidden = false;
  byId("current-keyfile-note").hidden = true;
});

byId("sync-export-action").addEventListener("click", async () => {
  const outPath = await invoke("choose_save_file", { defaultName: "coyote.sync.json", prompt: "Export personal encrypted sync" });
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
    notify(`Merged ${report.inserted} new, ${report.merged} updated items. ${report.unchanged} unchanged.`);
  } catch (error) { notify(friendlyError(error), true); }
});
byId("copy-fingerprint").addEventListener("click", async () => {
  if (!currentStatus?.public_key_fingerprint) return;
  try { await navigator.clipboard.writeText(currentStatus.public_key_fingerprint); notify("Public-key fingerprint copied."); } catch (error) { notify(friendlyError(error), true); }
});
byId("save-public-key-action").addEventListener("click", async () => {
  const outPath = await invoke("choose_save_file", { defaultName: "coyote-public-key.json", prompt: "Save your sharing public key" });
  if (!outPath) return;
  try { await invoke("save_public_key", { outPath }); notify("Public key saved. Share it with someone you trust."); } catch (error) { notify(friendlyError(error), true); }
});

document.addEventListener("input", (event) => {
  clearNotices();
  const element = event.target;
  if (element instanceof HTMLInputElement && (element.hasAttribute("data-secret") || !["checkbox", "radio", "hidden"].includes(element.type))) {
    const cleaned = element.value.replace(/[\t\r\n]/g, "");
    if (cleaned !== element.value) element.value = cleaned;
  }
}, true);

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    if (!byId("emergency-keyfile-modal").hidden) closeEmergency();
    else if (activeModal) closeModal();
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

async function start() {
  try {
    bootstrap = await invoke("desktop_bootstrap");
    const selected = bootstrap.remembered_vault_path || bootstrap.default_vault_path;
    setPathInput("unlock-vault-path", selected);
    setPathInput("init-vault-path", bootstrap.default_vault_path);
    setPathInput("init-keyfile", bootstrap.default_keyfile_path);
    await refreshStatus();
    await inspectSelectedVault();
    if (!inspection.vault_exists && sessionState === "cold_locked") selectAuthMode("init");
    else selectAuthMode("unlock");
    renderAuth();
  } catch (error) {
    byId("daemon-error").hidden = false;
    byId("daemon-error-detail").textContent = friendlyError(error);
  }
  setInterval(refreshStatus, 5000);
}

start();
