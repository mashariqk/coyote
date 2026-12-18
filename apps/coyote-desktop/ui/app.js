// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

const invoke = window.__TAURI__.core.invoke;
const byId = (id) => document.getElementById(id);
const views = ["auth", "vault", "files", "folders", "security"];
const titles = { auth: "Unlock your vault", vault: "Your credentials", files: "Encrypted files", folders: "Shared folders", security: "Security & sync" };
let sessionState = null;
let currentView = "auth";
let currentItem = null;
let allItems = [];
let copyTimer = null;
let copyGeneration = 0;
let noticeTimer = null;
let activeRefresh = null;
let refreshQueued = false;
let lastDaemonError = null;
let confirmationButton = null;
let confirmationTimer = null;

function notify(message, isError = false) {
  const element = byId("notice");
  element.textContent = message;
  element.classList.toggle("error", isError);
  element.classList.add("visible");
  if (noticeTimer) clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => element.classList.remove("visible"), 5000);
}

function optional(value) {
  const trimmed = value.trim();
  return trimmed.length ? trimmed : null;
}

function uuidOrNull(value) {
  return optional(value);
}

function parseSerial(value) {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isInteger(parsed) && parsed >= 0 && parsed <= 4294967295 ? parsed : null;
}

function serialArgument(id) {
  const raw = optional(byId(id).value);
  if (raw === null) return null;
  const parsed = parseSerial(raw);
  if (parsed === null) throw new Error("YubiKey serial must be an integer from 0 to 4294967295.");
  return parsed;
}

function clearChildren(element) {
  element.replaceChildren();
}

function scrubDetail() {
  currentItem = null;
  for (const id of ["item-id", "item-title", "item-username", "item-password", "item-url", "item-notes", "item-folder"]) byId(id).value = "";
  byId("item-password").type = "password";
  byId("reveal-password").textContent = "Reveal";
  byId("item-id-row").hidden = true;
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
  resetConfirmation();
  if (name !== currentView) scrubDetail();
  currentView = name;
  for (const view of views) byId(`${view}-view`).hidden = view !== name;
  document.querySelectorAll("[data-view]").forEach((button) => button.classList.toggle("active", button.dataset.view === name));
  byId("view-title").textContent = titles[name];
}

function stateName(status) {
  return status.state;
}

async function refreshStatusOnce() {
  try {
    const response = await invoke("daemon_status");
    lastDaemonError = null;
    byId("daemon-error").hidden = true;
    const status = response.status;
    if (status.vault_path && document.activeElement !== byId("unlock-vault-path")) {
      byId("unlock-vault-path").value = status.vault_path;
    }
    const nextState = stateName(status);
    byId("state-label").textContent = nextState.replace("_", " ");
    byId("state-dot").style.background = nextState === "unlocked" ? "#63d6ad" : "#edb163";
    byId("biometric-unlock").hidden = !status.biometric_available;
    byId("lock-button").hidden = nextState === "cold_locked";
    byId("lock-button").textContent = nextState === "soft_locked" ? "Cold lock" : "Lock now";
    if (nextState !== "unlocked") {
      if (sessionState === "unlocked" || currentItem) scrubAllSecrets();
      byId("navigation").hidden = true;
      showView("auth");
      byId("auth-tabs").hidden = false;
      selectAuthMode(byId("show-init").classList.contains("active") ? "init" : "unlock");
      byId("biometric-unlock").textContent = nextState === "soft_locked" ? "Resume with Biometrics" : "Unlock with Biometrics";
    } else {
      byId("navigation").hidden = false;
      if (sessionState !== "unlocked") {
        for (const id of ["unlock-password", "unlock-fido-pin"]) byId(id).value = "";
        selectAuthMode("unlock");
        showView("vault");
        await refreshAll();
      }
    }
    sessionState = nextState;
  } catch (error) {
    if (sessionState === "unlocked" || currentItem) scrubAllSecrets();
    sessionState = null;
    byId("state-label").textContent = "daemon unavailable";
    byId("state-dot").style.background = "#f0879b";
    byId("navigation").hidden = true;
    byId("lock-button").hidden = true;
    showView("auth");
    byId("auth-tabs").hidden = true;
    byId("unlock-panel").hidden = true;
    byId("init-panel").hidden = true;
    byId("daemon-error").hidden = false;
    byId("daemon-error-detail").textContent = String(error);
    if (lastDaemonError !== String(error)) notify(String(error), true);
    lastDaemonError = String(error);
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

function resetConfirmation() {
  if (confirmationButton && confirmationButton.dataset.originalLabel) confirmationButton.textContent = confirmationButton.dataset.originalLabel;
  confirmationButton = null;
  if (confirmationTimer) clearTimeout(confirmationTimer);
  confirmationTimer = null;
}

function confirmAction(button, action) {
  if (confirmationButton !== button) {
    resetConfirmation();
    confirmationButton = button;
    button.dataset.originalLabel = button.textContent;
    button.textContent = `Confirm ${button.dataset.originalLabel.toLocaleLowerCase()}`;
    confirmationTimer = setTimeout(resetConfirmation, 5000);
    return;
  }
  resetConfirmation();
  action();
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
    row.append(makeCell(item.title), makeCell(item.username), makeCell(String(item.revision)));
    if (currentItem && currentItem.id === item.id) row.classList.add("selected");
    row.addEventListener("click", () => selectItem(item.id));
    list.append(row);
  }
}

async function selectItem(id) {
  scrubDetail();
  try {
    const response = await invoke("get_item", { id, reveal: false });
    currentItem = response.item;
    byId("item-id").value = currentItem.id;
    byId("item-id-row").hidden = false;
    byId("item-title").value = currentItem.title;
    byId("item-username").value = currentItem.username;
    byId("item-url").value = currentItem.url || "";
    byId("item-notes").value = currentItem.notes || "";
    byId("item-folder").value = currentItem.folder_id || "";
    byId("item-form").hidden = false;
    byId("empty-detail").hidden = true;
    renderItems();
  } catch (error) { notify(String(error), true); }
}

async function revealSelected() {
  if (!currentItem) return;
  const response = await invoke("get_item", { id: currentItem.id, reveal: true });
  currentItem = response.item;
  byId("item-password").value = currentItem.password || "";
}

async function refreshFiles() {
  const response = await invoke("list_files", { folderId: null, attachedTo: null });
  const list = byId("file-list");
  clearChildren(list);
  for (const file of response.files) {
    const row = document.createElement("tr");
    row.append(makeCell(file.filename), makeCell(file.mime_type), makeCell(String(file.byte_len)));
    const actions = document.createElement("td");
    const buttons = document.createElement("div");
    buttons.className = "row";
    buttons.append(
      makeButton("Save", async () => {
        const destPath = await invoke("choose_save_file", { defaultName: file.filename });
        if (!destPath) return;
        try { await invoke("save_file", { fileId: file.id, destPath }); notify("Verified file saved."); } catch (error) { notify(String(error), true); }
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
          } catch (error) { notify(String(error), true); }
        };
        buttons.append(input, makeButton("Save name", save, "primary"), makeButton("Cancel", refreshFiles));
        input.focus();
        input.select();
      }),
      makeButton("Delete", (event) => {
        confirmAction(event.currentTarget, async () => {
          try { await invoke("delete_file", { fileId: file.id }); await refreshFiles(); } catch (error) { notify(String(error), true); }
        });
      }, "danger")
    );
    actions.append(buttons);
    row.append(actions);
    list.append(row);
  }
}

async function refreshFolders() {
  const response = await invoke("list_folders");
  const list = byId("folder-list");
  clearChildren(list);
  for (const folder of response.folders) {
    const card = document.createElement("div");
    card.className = "card";
    const title = document.createElement("strong");
    title.textContent = folder.name;
    const detail = document.createElement("small");
    detail.textContent = `${folder.folder_id} • epoch ${folder.key_epoch} • ${folder.member_count} members${folder.is_owner ? " • owner" : ""}`;
    card.append(title, detail, makeButton("Use for invite", () => { byId("invite-folder").value = folder.folder_id; byId("folder-sync-id").value = folder.folder_id; }));
    list.append(card);
  }
}

function clearCurrentSlotSecrets() {
  for (const id of ["bio-current-password", "bio-current-fido-pin", "bio-new-fido-pin"]) byId(id).value = "";
}

async function refreshSlots() {
  const response = await invoke("list_slots");
  const list = byId("slot-list");
  clearChildren(list);
  for (const slot of response.slots) {
    const card = document.createElement("div");
    card.className = "card";
    const title = document.createElement("strong");
    title.textContent = slot.label;
    const detail = document.createElement("small");
    detail.textContent = `${slot.slot_id} • keyfile: ${slot.requires_keyfile} • YubiKey: ${slot.has_yubikey}${slot.active ? " • active" : ""}`;
    card.append(title, detail, makeButton("Revoke slot", (event) => {
      confirmAction(event.currentTarget, async () => {
        try {
          const currentPassword = byId("bio-current-password").value;
          if (!currentPassword) { notify("Enter the current master password in the enrollment panel first.", true); return; }
          await invoke("revoke_slot", { slotId: slot.slot_id, allowActive: slot.active, biometric: slot.label.startsWith("biometric:"), currentPassword, keyfilePaths: byId("bio-keyfile").value ? [byId("bio-keyfile").value] : [], useYubikey: byId("bio-current-yubikey").checked, yubikeySerial: serialArgument("bio-current-serial"), fido2Pin: byId("bio-current-fido-pin").value || null });
          await refreshSlots();
          await refreshStatus();
          notify("Slot revoked.");
        } catch (error) { notify(String(error), true); } finally { clearCurrentSlotSecrets(); }
      });
    }, "danger"));
    list.append(card);
  }
}

async function refreshAll() {
  await Promise.all([refreshItems(), refreshFiles(), refreshFolders(), refreshSlots()]);
}

function selectAuthMode(mode) {
  const unlock = mode === "unlock";
  byId("unlock-panel").hidden = !unlock;
  byId("init-panel").hidden = unlock;
  byId("show-unlock").classList.toggle("active", unlock);
  byId("show-init").classList.toggle("active", !unlock);
  byId("show-unlock").setAttribute("aria-selected", String(unlock));
  byId("show-init").setAttribute("aria-selected", String(!unlock));
  byId("view-title").textContent = unlock ? "Unlock your vault" : "Create your vault";
}
byId("show-unlock").addEventListener("click", () => selectAuthMode("unlock"));
byId("show-init").addEventListener("click", () => selectAuthMode("init"));
byId("retry-daemon").addEventListener("click", refreshStatus);

document.querySelectorAll("[data-picker]").forEach((button) => {
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const save = button.dataset.picker === "save";
      const selected = await invoke(save ? "choose_save_file" : "choose_file", save ? { defaultName: button.dataset.defaultName || null } : {});
      if (selected) {
        const input = byId(button.dataset.target);
        input.value = selected;
        input.title = selected;
        if (button.dataset.target === "file-input" && byId("file-name").value.trim() === "") {
          byId("file-name").value = selected.split(/[\\/]/).pop() || "";
        }
      }
    } catch (error) { notify(String(error), true); } finally { button.disabled = false; }
  });
});

document.querySelectorAll("[data-clear]").forEach((button) => {
  button.addEventListener("click", () => {
    const input = byId(button.dataset.clear);
    input.value = "";
    input.removeAttribute("title");
    input.focus();
  });
});

document.querySelectorAll("[data-public-key-picker]").forEach((button) => {
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const selected = await invoke("choose_file", {});
      if (!selected) return;
      const bundle = await invoke("load_public_key", { path: selected });
      byId("invite-recipient").value = JSON.stringify(bundle);
    } catch (error) { notify(String(error), true); } finally { button.disabled = false; }
  });
});

function prefillBiometricKeyfile(sourceId) {
  const keyfile = byId(sourceId).value;
  if (keyfile && byId("bio-keyfile").value === "") {
    byId("bio-keyfile").value = keyfile;
    byId("bio-keyfile").title = keyfile;
  }
}

byId("unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await invoke("unlock_vault", { masterPassword: byId("unlock-password").value, keyfilePaths: byId("unlock-keyfile").value ? [byId("unlock-keyfile").value] : [], useYubikey: byId("unlock-yubikey").checked, yubikeySerial: serialArgument("unlock-serial"), fido2Pin: byId("unlock-fido-pin").value || null, vaultPath: optional(byId("unlock-vault-path").value) });
    prefillBiometricKeyfile("unlock-keyfile");
    await refreshStatus();
  } catch (error) { notify(String(error), true); } finally {
    byId("unlock-password").value = "";
    byId("unlock-fido-pin").value = "";
  }
});

byId("biometric-unlock").addEventListener("click", async () => {
  try {
    await invoke("unlock_biometric", { slotId: null, yubikeySerial: serialArgument("unlock-serial"), fido2Pin: byId("unlock-fido-pin").value || null, vaultPath: optional(byId("unlock-vault-path").value) });
    await refreshStatus();
  } catch (error) { notify(String(error), true); } finally {
    byId("unlock-password").value = "";
    byId("unlock-fido-pin").value = "";
  }
});

byId("init-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    if (byId("init-password").value !== byId("init-confirm").value) { notify("Master passwords do not match.", true); return; }
    await invoke("init_vault", { masterPassword: byId("init-password").value, label: byId("init-label").value, vaultPath: optional(byId("init-vault-path").value), keyfilePath: optional(byId("init-keyfile").value), generateKeyfile: true });
    prefillBiometricKeyfile("init-keyfile");
    byId("unlock-vault-path").value = byId("init-vault-path").value;
    byId("unlock-keyfile").value = byId("init-keyfile").value;
    notify("Vault initialized. Keep the generated keyfile safe.");
    await refreshStatus();
  } catch (error) { notify(String(error), true); } finally {
    byId("init-password").value = "";
    byId("init-confirm").value = "";
  }
});

byId("lock-button").addEventListener("click", async (event) => {
  try {
    await invoke("lock_vault", { hard: sessionState === "soft_locked" || event.altKey });
    scrubAllSecrets();
    await refreshStatus();
  } catch (error) { notify(String(error), true); }
});

document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => showView(button.dataset.view)));
byId("item-search").addEventListener("input", renderItems);
byId("new-item").addEventListener("click", () => {
  scrubDetail();
  currentItem = null;
  byId("item-form").hidden = false;
  byId("empty-detail").hidden = true;
  byId("item-title").focus();
});
byId("reveal-password").addEventListener("click", async () => {
  try {
    if (currentItem && currentItem.password === null) await revealSelected();
    const field = byId("item-password");
    field.type = field.type === "password" ? "text" : "password";
    byId("reveal-password").textContent = field.type === "password" ? "Reveal" : "Hide";
  } catch (error) { notify(String(error), true); }
});
byId("copy-item-id").addEventListener("click", async () => {
  try {
    const id = byId("item-id").value;
    if (!id) return;
    await navigator.clipboard.writeText(id);
    notify("Credential UUID copied.");
  } catch (error) { notify(String(error), true); }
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
      copyTimer = setTimeout(async () => {
        if (generation === copyGeneration) await navigator.clipboard.writeText("");
      }, 20000);
    }
    notify("Password copied; clipboard clears in 20 seconds.");
  } catch (error) { notify(String(error), true); }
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
    const args = { title: byId("item-title").value, username: byId("item-username").value, password, url: optional(byId("item-url").value), notes: optional(byId("item-notes").value), folderId: uuidOrNull(byId("item-folder").value) };
    if (id) await invoke("update_item", { id, ...args }); else await invoke("add_item", args);
    scrubDetail();
    await refreshItems();
    notify("Credential saved with a fresh encryption subkey.");
  } catch (error) { notify(String(error), true); }
});
byId("delete-item").addEventListener("click", (event) => {
  if (!currentItem) return;
  confirmAction(event.currentTarget, async () => {
    try { await invoke("delete_item", { id: currentItem.id }); scrubDetail(); await refreshItems(); } catch (error) { notify(String(error), true); }
  });
});

byId("file-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await invoke("add_file", { inputPath: byId("file-input").value, filename: byId("file-name").value, mimeType: byId("file-mime").value, notes: optional(byId("file-notes").value), folderId: uuidOrNull(byId("file-folder").value), parentId: uuidOrNull(byId("file-parent").value) });
    event.target.reset();
    byId("file-mime").value = "application/octet-stream";
    await refreshFiles();
  } catch (error) { notify(String(error), true); }
});

byId("folder-create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try { await invoke("create_folder", { name: byId("folder-name").value }); byId("folder-name").value = ""; await refreshFolders(); } catch (error) { notify(String(error), true); }
});
byId("invite-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const recipient = JSON.parse(byId("invite-recipient").value);
    await invoke("invite_folder_member", { folderId: byId("invite-folder").value, memberLabel: byId("invite-label").value, recipient, outPath: byId("invite-output").value });
    notify("Encrypted invite written.");
  } catch (error) { notify(String(error), true); }
});
byId("accept-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try { await invoke("accept_folder_invite", { inputPath: byId("accept-input").value }); await refreshFolders(); } catch (error) { notify(String(error), true); }
});
byId("folder-sync-out-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try { await invoke("sync_out_folder", { folderId: byId("folder-sync-id").value, outPath: byId("folder-sync-output").value }); notify("Folder sync exported."); } catch (error) { notify(String(error), true); }
});
byId("folder-sync-in-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try { await invoke("sync_in_folder", { inputPath: byId("folder-sync-input").value }); await refreshAll(); } catch (error) { notify(String(error), true); }
});
byId("pubkey-export-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const exported = await invoke("save_public_key", { outPath: byId("pubkey-output").value });
    notify(`Public key exported to ${exported}.`);
  } catch (error) { notify(String(error), true); }
});
byId("sync-export-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try { await invoke("sync_export", { outPath: byId("sync-output").value }); notify("Personal sync exported."); } catch (error) { notify(String(error), true); }
});
byId("sync-merge-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try { await invoke("sync_merge", { inputPath: byId("sync-input").value }); await refreshAll(); } catch (error) { notify(String(error), true); }
});
byId("biometric-enroll-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const mode = byId("bio-new-hw-mode").value;
    await invoke("enroll_biometric", {
      deviceLabel: byId("bio-label").value,
      currentPassword: byId("bio-current-password").value,
      keyfilePaths: byId("bio-keyfile").value ? [byId("bio-keyfile").value] : [],
      useYubikey: byId("bio-current-yubikey").checked,
      yubikeySerial: serialArgument("bio-current-serial"),
      fido2Pin: byId("bio-current-fido-pin").value || null,
      yubikeySlot: mode === "otp1" ? 1 : mode === "otp2" ? 2 : null,
      yubikeyFido2: mode === "fido2",
      newYubikeySerial: mode === "none" ? null : serialArgument("bio-new-serial"),
      newFido2Pin: byId("bio-new-fido-pin").value || null
    });
    await refreshSlots();
    notify("Biometric device slot enrolled.");
  } catch (error) { notify(String(error), true); } finally { clearCurrentSlotSecrets(); }
});

refreshStatus();
setInterval(refreshStatus, 5000);
