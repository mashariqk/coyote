// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Stateless personal folders, shared vaults, member sharing/unsharing, Coyote Drop, encrypted files table, and multi-vault profile switcher helpers for Coyote Desktop.
 *
 * Stateless ES module: never caches `window`, `document`, or DOM nodes at module
 * evaluation time so auxiliary-window boots (`?aux_mini_boot=1`) remain isolated.
 */

/**
 * Resolves a shared folder UUID to its decrypted display name from `sharedFolderNameById` or
 * `allFolders`, defaulting to `"Personal"` when unshared.
 * @param {string|null|undefined} id - Shared folder UUID.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Shared folder name or `"Personal"`.
 */
export function folderName(ctx, id) {
  return ctx.c.sharedFolderNameById.get(id)
    || ctx.s.allFolders.find((folder) => folder.folder_id === id)?.name
    || "Personal";
}

/**
 * Replaces all `<option>` children of a `<select>` element with `{ value, label }` entries while
 * preserving the previously selected value when still present.
 * @param {string} id - DOM ID of the target `<select>` element.
 * @param {Array<{value: string, label: string}>} entries - Ordered option descriptors to render.
 * @param {string|null} [selected=null] - Explicit option value to select instead of the prior DOM value.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `<option>` nodes on the target `<select>`.
 */
export function fillSelect(ctx, id, entries, selected = null) {
  const select = ctx.byId(id);
  const previous = selected ?? select.value;
  ctx.f.clearChildren(select);
  for (const entry of entries) {
    const option = ctx.doc.createElement("option");
    option.value = entry.value;
    option.textContent = entry.label;
    select.append(option);
  }
  if (entries.some((entry) => entry.value === previous)) select.value = previous;
}

/**
 * Locks `#file-folder` to the parent item's shared folder whenever an encrypted file upload is
 * attached to a specific parent item in `#file-parent`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes `#file-folder` value and `disabled` state.
 */
export function syncFileFolderLock(ctx) {
  const parentId = ctx.byId("file-parent").value;
  const parent = parentId ? ctx.c.itemsById.get(parentId) : null;
  if (parent) ctx.byId("file-folder").value = parent.folder_id || "";
  ctx.byId("file-folder").disabled = parentId !== "";
}

/**
 * Streams up to `MAX_SELECT_ITEM_OPTIONS` (200) matching active item summaries from `coyoted` via
 * `query_items` to populate `#file-parent` in `pagedVaultMode` without loading full 50k+ snapshots,
 * preserving any currently selected parent item via `get_item_summary` if outside the top slice.
 * @param {string} query - Lowercased filter string from `#file-parent-filter`.
 * @param {string} currentSelected - Currently selected parent item UUID, or `""`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after updating `#file-parent` options and folder lock state.
 */
export async function populateFileParentSelectPaged(ctx, query, currentSelected) {
  const select = ctx.byId("file-parent");
  if (!select || ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.pagedFileParentSeq;
  try {
    const response = await ctx.invoke("query_items", {
      query: {
        scope: { kind: "all" },
        search_query: query,
        sort_by: ctx.s.desktopPreferences.sort_by || "title_asc",
        require_favorites: false,
        require_totp: false,
        require_files: false,
        exclude_expired: false,
        now_unix: Math.floor(Date.now() / 1000),
        offset: 0,
        limit: ctx.c.MAX_SELECT_ITEM_OPTIONS,
        selected_id: null,
        include_sidebar_metrics: false
      }
    });
    if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.pagedFileParentSeq || ctx.s.sessionState !== "unlocked") return;
    const page = response?.page;
    const pageItems = Array.isArray(page?.items) ? page.items : [];
    const totalMatches = Number(page?.total_matched || pageItems.length);
    const entries = [{ value: "", label: "Standalone file (not attached)" }];
    let includedSelected = !currentSelected;
    for (const item of pageItems) {
      ctx.c.itemsById.set(item.id, item);
      entries.push({
        value: item.id,
        label: `${item.title}${item.subtitle ? ` (${item.subtitle})` : ""}`
      });
      if (item.id === currentSelected) includedSelected = true;
    }
    if (!includedSelected && currentSelected) {
      let selItem = ctx.c.itemsById.get(currentSelected) || null;
      if (!selItem) {
        const sumResp = await ctx.invoke("get_item_summary", { id: currentSelected }).catch(() => null);
        if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.pagedFileParentSeq || ctx.s.sessionState !== "unlocked") return;
        selItem = sumResp?.item || null;
        if (selItem) ctx.c.itemsById.set(selItem.id, selItem);
      }
      if (selItem && selItem.trashed_at_unix == null) {
        entries.splice(1, 0, {
          value: selItem.id,
          label: `${selItem.title}${selItem.subtitle ? ` (${selItem.subtitle})` : ""}`
        });
      }
    }
    ctx.f.fillSelect("file-parent", entries, currentSelected);
    if (totalMatches > ctx.c.MAX_SELECT_ITEM_OPTIONS) {
      const hint = ctx.doc.createElement("option");
      hint.value = "";
      hint.disabled = true;
      hint.textContent = `Showing ${ctx.c.MAX_SELECT_ITEM_OPTIONS} of ${totalMatches} items — type above to filter`;
      select.append(hint);
    }
    ctx.f.syncFileFolderLock();
  } catch (_error) {
    // Keep existing options on transient error.
  }
}

/**
 * Populates the `#file-parent` attachment target `<select>` (capped at 200 filterable items),
 * delegating to `populateFileParentSelectPaged` in `pagedVaultMode` or scanning `cachedSortOrder`
 * in local-index mode.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#file-parent` options and toggles `#file-parent-filter` visibility.
 */
export function populateFileParentSelect(ctx) {
  const select = ctx.byId("file-parent");
  if (!select) return;
  const filterEl = ctx.byId("file-parent-filter");
  if (filterEl) {
    filterEl.hidden = ctx.s.sidebarMetrics.activeCount <= 30;
  }
  const query = (filterEl?.value || "").trim().toLocaleLowerCase();
  const currentSelected = select.value;
  if (ctx.s.pagedVaultMode) {
    ctx.f.populateFileParentSelectPaged(query, currentSelected);
    return;
  }
  const entries = [{ value: "", label: "Standalone file (not attached)" }];
  ctx.f.ensureCachedSortOrder();
  let matched = 0;
  let totalMatches = 0;
  let includedSelected = !currentSelected;
  for (const idx of ctx.s.cachedSortOrder.indices) {
    const item = ctx.s.allItems[idx];
    if (!item || item.trashed_at_unix != null) continue;
    if (query) {
      const entry = ctx.s.indexedEntries[idx];
      if (!entry || !entry.searchBlob.includes(query)) continue;
    }
    totalMatches += 1;
    if (matched < ctx.c.MAX_SELECT_ITEM_OPTIONS) {
      entries.push({
        value: item.id,
        label: `${item.title}${item.subtitle ? ` (${item.subtitle})` : ""}`
      });
      matched += 1;
      if (item.id === currentSelected) includedSelected = true;
    }
  }
  if (!includedSelected && currentSelected && ctx.c.itemsById.has(currentSelected)) {
    const selItem = ctx.c.itemsById.get(currentSelected);
    if (selItem && selItem.trashed_at_unix == null) {
      entries.splice(1, 0, {
        value: selItem.id,
        label: `${selItem.title}${selItem.subtitle ? ` (${selItem.subtitle})` : ""}`
      });
    }
  }
  ctx.f.fillSelect("file-parent", entries, currentSelected);
  if (totalMatches > ctx.c.MAX_SELECT_ITEM_OPTIONS) {
    const hint = ctx.doc.createElement("option");
    hint.value = "";
    hint.disabled = true;
    hint.textContent = `Showing ${ctx.c.MAX_SELECT_ITEM_OPTIONS} of ${totalMatches} items — type above to filter`;
    select.append(hint);
  }
  ctx.f.syncFileFolderLock();
}

/**
 * Refreshes shared-folder and personal-folder `<select>` menus across the item composer, file
 * uploader, and shared-folder invite/sync/revoke forms, plus `#file-parent` when appropriate.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Repopulates folder and parent-item `<select>` controls.
 */
export function populateLocationSelects(ctx) {
  const folders = ctx.s.allFolders.map((folder) => ({ value: folder.folder_id, label: folder.name }));
  for (const id of ["item-folder", "file-folder"]) ctx.f.fillSelect(id, [{ value: "", label: "Personal · Not shared" }, ...folders]);
  for (const id of ["invite-folder", "folder-sync-id", "revoke-member-folder"]) ctx.f.fillSelect(id, folders);
  ctx.f.fillSelect("item-personal-folder", [{ value: "", label: "All Items · Unfiled" }, ...ctx.s.allPersonalFolders.map((folder) => ({ value: folder.folder_id, label: folder.name }))]);
  if (ctx.s.currentView === "files" || (!ctx.s.pagedVaultMode && ctx.s.allItems.length <= ctx.c.MAX_SELECT_ITEM_OPTIONS)) {
    ctx.f.populateFileParentSelect();
  }
}

/**
 * Formats a byte count into a human-readable `B`, `KB`, or `MB` string for file tables, item
 * attachment badges, and size-sorted rows.
 * @param {number} value - Raw size in bytes.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Formatted byte-size label.
 */
export function formatBytes(ctx, value) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(value < 10240 ? 1 : 0)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * Returns a shallow-copied array of non-trashed encrypted files sorted according to `#sort-files`
 * (`name_asc`, `size_desc`, `size_asc`, or `updated_desc`).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Array<Object>} Sorted active encrypted file metadata records.
 */
export function sortedActiveFiles(ctx) {
  const mode = ctx.byId("sort-files")?.value || "name_asc";
  return [...ctx.s.allFiles].sort((a, b) => {
    switch (mode) {
      case "size_desc": return (b.byte_len || 0) - (a.byte_len || 0) || a.filename.localeCompare(b.filename);
      case "size_asc": return (a.byte_len || 0) - (b.byte_len || 0) || a.filename.localeCompare(b.filename);
      case "updated_desc": return (b.updated_at_unix || 0) - (a.updated_at_unix || 0) || a.filename.localeCompare(b.filename);
      default: return a.filename.localeCompare(b.filename, undefined, { sensitivity: "base" }) || a.id.localeCompare(b.id);
    }
  });
}

/**
 * Renders the `#file-list` table and `#files-summary-count` in `#files-view`, wiring verified
 * export (`save_file`), inline filename rename (`update_file`), and two-step delete (`delete_file`)
 * actions for each encrypted file.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#file-list` rows and resets any armed delete confirmation buttons.
 */
export function renderFilesTable(ctx) {
  ctx.s.filesTableDirty = false;
  ctx.doc.querySelectorAll("[data-delete-confirming]").forEach(ctx.f.resetDeleteButton);
  const totalBytes = ctx.s.allFiles.reduce((sum, file) => sum + Number(file.byte_len || 0), 0);
  if (ctx.byId("files-summary-count")) {
    ctx.byId("files-summary-count").textContent = ctx.s.allFiles.length > 0
      ? `${ctx.s.allFiles.length} encrypted file${ctx.s.allFiles.length === 1 ? "" : "s"} · ${ctx.f.formatBytes(totalBytes)} total`
      : "0 encrypted files";
  }
  const list = ctx.byId("file-list");
  ctx.f.clearChildren(list);
  const sorted = ctx.f.sortedActiveFiles();
  const visibleFiles = sorted.slice(0, ctx.s.filesRenderLimit);
  for (const file of visibleFiles) {
    const row = ctx.doc.createElement("tr");
    const actions = ctx.doc.createElement("td");
    const buttons = ctx.doc.createElement("div");
    buttons.className = "row";
    buttons.append(
      ctx.f.makeButton("Save", async () => {
        const epoch = ctx.s.workspaceEpoch;
        const destPath = await ctx.invoke("choose_save_file", { defaultName: file.filename, prompt: "Save a verified copy", enforceDefaultExtension: false });
        if (!destPath || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
        try { await ctx.invoke("save_file", { fileId: file.id, destPath }); ctx.f.notify("Verified file saved."); } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
      }),
      ctx.f.makeButton("Rename", () => {
        ctx.f.clearChildren(buttons);
        const input = ctx.doc.createElement("input");
        input.value = file.filename;
        input.maxLength = 255;
        input.setAttribute("aria-label", "New filename");
        const save = async () => {
          try {
            await ctx.invoke("update_file", { fileId: file.id, filename: input.value, mimeType: file.mime_type, notes: file.notes, folderId: file.folder_id, parentId: file.parent_id });
            await ctx.f.refreshFiles();
          } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
        };
        input.addEventListener("keydown", (event) => {
          if (event.key === "Enter") {
            event.preventDefault();
            save();
          } else if (event.key === "Escape") {
            event.preventDefault();
            ctx.f.renderFilesTable();
          }
        });
        buttons.append(input, ctx.f.makeButton("Save name", save, "primary"), ctx.f.makeButton("Cancel", ctx.f.renderFilesTable));
        input.focus();
        input.select();
      }),
      ...(file.folder_id ? [ctx.f.makeButton("Unshare to Personal", async () => {
        try { await ctx.f.unshareSharedFile(file.id, file.parent_id); } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
      })] : []),
      ctx.f.makeButton("Delete", (event) => {
        ctx.f.requestDelete(event.currentTarget, async () => {
          try { await ctx.invoke("delete_file", { fileId: file.id }); await Promise.all([ctx.f.refreshFiles(), ctx.f.refreshItems(), ctx.f.refreshStatus()]); } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
        });
      }, "danger")
    );
    actions.append(buttons);
    row.append(ctx.f.makeCell(file.filename), ctx.f.makeCell(file.folder_id ? ctx.f.folderName(file.folder_id) : "Personal"), ctx.f.makeCell(ctx.f.formatBytes(file.byte_len)), actions);
    list.append(row);
  }
  if (sorted.length > visibleFiles.length) {
    const remaining = sorted.length - visibleFiles.length;
    const step = Math.min(ctx.c.FILES_PAGE_SIZE, remaining);
    const moreRow = ctx.doc.createElement("tr");
    const moreCell = ctx.doc.createElement("td");
    moreCell.colSpan = 4;
    moreCell.append(
      ctx.f.makeButton(`Show ${step} more files (${remaining} remaining)`, () => {
        ctx.s.filesRenderLimit += ctx.c.FILES_PAGE_SIZE;
        ctx.f.renderFilesTable();
      }, "ghost files-load-more")
    );
    moreRow.append(moreCell);
    list.append(moreRow);
  }
}

/**
 * Queries encrypted file metadata via `list_files` guarded by `workspaceEpoch` and
 * `filesRefreshSeq`, separating active files (`allFiles`) from trashed files and deferring
 * `#file-list` DOM construction until `#files-view` is active.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once file collections (and `#file-list` if visible) are updated.
 */
export async function refreshFiles(ctx) {
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.filesRefreshSeq;
  const response = await ctx.invoke("list_files", { folderId: null, attachedTo: null });
  if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.filesRefreshSeq || ctx.s.sessionState !== "unlocked") return;
  ctx.s.allVaultFiles = Array.isArray(response.files) ? response.files : [];
  ctx.s.allFiles = ctx.s.allVaultFiles.filter((file) => file.trashed_at_unix == null);
  ctx.s.filesRenderLimit = ctx.c.FILES_PAGE_SIZE;
  const totalBytes = ctx.s.allFiles.reduce((sum, file) => sum + Number(file.byte_len || 0), 0);
  if (ctx.byId("files-summary-count")) {
    ctx.byId("files-summary-count").textContent = ctx.s.allFiles.length > 0
      ? `${ctx.s.allFiles.length} encrypted file${ctx.s.allFiles.length === 1 ? "" : "s"} · ${ctx.f.formatBytes(totalBytes)} total`
      : "0 encrypted files";
  }
  if (ctx.s.currentView === "files") {
    ctx.f.renderFilesTable();
  } else {
    ctx.s.filesTableDirty = true;
  }
}

/**
 * Fetches shared folders via `list_folders` guarded by `workspaceEpoch` and `foldersRefreshSeq`,
 * updates folder name caches, renders shared-folder cards with quick-invite buttons in
 * `#folder-list`, and updates location selects unless deferred.
 * @param {Object} [options={}] - Refresh options (`deferRender` to skip intermediate index/select rebuilds).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `allFolders` and `#folder-list` are synchronized.
 */
export async function refreshFolders(ctx, options = {}) {
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.foldersRefreshSeq;
  const response = await ctx.invoke("list_folders");
  if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.foldersRefreshSeq || ctx.s.sessionState !== "unlocked") return;
  ctx.s.allFolders = Array.isArray(response.folders) ? response.folders : [];
  ctx.f.syncFolderNameCaches();
  if (!options.deferRender && !ctx.s.pagedVaultMode) {
    ctx.f.rebuildSearchIndex();
  }
  const list = ctx.byId("folder-list");
  ctx.f.clearChildren(list);
  for (const folder of ctx.s.allFolders) {
    const card = ctx.doc.createElement("div");
    card.className = "card folder-card";
    const text = ctx.doc.createElement("div");
    const title = ctx.doc.createElement("strong");
    title.textContent = folder.name;
    const detail = ctx.doc.createElement("small");
    detail.textContent = `Epoch ${folder.key_epoch} · ${folder.member_count} member${folder.member_count === 1 ? "" : "s"}${folder.is_owner ? " · Owner" : ""}`;
    text.append(title, detail);
    card.append(text, ctx.f.makeButton("Invite", () => {
      ctx.byId("invite-folder").value = folder.folder_id;
      ctx.byId("folder-sync-id").value = folder.folder_id;
      ctx.byId("invite-label").focus();
    }));
    list.append(card);
  }
  if (!options.deferRender) {
    ctx.f.populateLocationSelects();
  }
}

/**
 * Unshares a shared-folder file into standalone personal scope (`parent_id = null`), prompting
 * for parent-item Step-Up verification if required, and refreshes the file list.
 * @param {string} fileId - UUID of the shared-folder file to unshare.
 * @param {string|null} [parentItemId=null] - Optional parent item UUID for Step-Up retries.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the file is moved to personal scope.
 */
export async function unshareSharedFile(ctx, fileId, parentItemId = null) {
  const epoch = ctx.s.workspaceEpoch;
  try {
    const response = await ctx.invoke("unshare_folder_file", { fileId });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    await Promise.all([ctx.f.refreshFiles(), ctx.f.syncGenerationAfterLocalMutation()]);
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    ctx.f.notify(`Moved file to Personal Vault (${response.file_id || "done"}).`);
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    if (ctx.f.isStepUpRequiredError(error) && parentItemId) {
      ctx.f.openItemStepUpPrompt(parentItemId, () => ctx.f.unshareSharedFile(fileId, parentItemId));
      return;
    }
    throw error;
  }
}

/**
 * Unshares a shared-folder item into Personal Vault scope (prompting for Step-Up auth when
 * `require_step_up` is enabled) and selects the newly minted personal copy.
 * @param {string} itemId - UUID of the shared-folder item to unshare.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the personal clone is created and displayed.
 */
export async function unshareCurrentSharedItem(ctx, itemId) {
  if (!itemId || ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  ctx.f.closeInspectorMenu();
  try {
    const response = await ctx.invoke("unshare_folder_item", { id: itemId });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    const newId = response.id;
    await Promise.all([ctx.f.refreshItems(), ctx.f.refreshFiles(), ctx.f.syncGenerationAfterLocalMutation()]);
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    if (newId) await ctx.f.selectItem(newId, true);
    ctx.f.notify("Moved item to Personal Vault.");
  } catch (error) {
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(itemId, () => ctx.f.unshareCurrentSharedItem(itemId));
      return;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Clears all inputs, tokens, generated passphrases, and decrypted payload DOM nodes inside the
 * Coyote Drop create and open modals so no secret persists after close or lock.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void}
 */
export function scrubCoyoteDropModals(ctx) {
  ctx.s.coyoteDropModalGeneration += 1;
  ctx.invoke("clear_locked_drop_secrets").catch(() => {});
  for (const id of [
    "drop-create-token-output",
    "drop-create-passphrase-output",
    "drop-create-note",
    "drop-open-token",
    "drop-open-passphrase"
  ]) {
    const el = ctx.byId(id);
    if (el) el.value = "";
  }
  if (ctx.byId("drop-create-contact-path")) ctx.f.setPathInput("drop-create-contact-path", "");
  if (ctx.byId("drop-create-result")) ctx.byId("drop-create-result").hidden = true;
  if (ctx.byId("drop-create-passphrase-row")) ctx.byId("drop-create-passphrase-row").hidden = true;
  if (ctx.byId("drop-open-result")) {
    ctx.f.clearChildren(ctx.byId("drop-open-result"));
    ctx.byId("drop-open-result").hidden = true;
  }
}

/**
 * Clears any previously rendered sealed `CYDP1-` token and generated passphrase inside
 * `#coyote-drop-create-modal` and bumps `coyoteDropModalGeneration` whenever protection mode or
 * expiry TTL changes so stale output is never copied after switching options.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void}
 */
export function clearCoyoteDropCreateOutput(ctx) {
  ctx.s.coyoteDropModalGeneration += 1;
  if (ctx.byId("drop-create-token-output")) ctx.byId("drop-create-token-output").value = "";
  if (ctx.byId("drop-create-passphrase-output")) ctx.byId("drop-create-passphrase-output").value = "";
  if (ctx.byId("drop-create-passphrase-row")) ctx.byId("drop-create-passphrase-row").hidden = true;
  if (ctx.byId("drop-create-result")) ctx.byId("drop-create-result").hidden = true;
}

/**
 * Opens `#coyote-drop-create-modal` initialized for `currentItem`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void}
 */
export function openCoyoteDropCreateModal(ctx) {
  if (!ctx.s.currentItem || ctx.s.currentItem.trashed_at_unix != null || ctx.s.sessionState !== "unlocked") return;
  ctx.f.closeInspectorMenu();
  ctx.f.scrubCoyoteDropModals();
  ctx.byId("drop-create-mode").value = "passphrase";
  ctx.byId("drop-create-contact-row").hidden = true;
  ctx.byId("drop-create-ttl").value = "twenty_four_hours";
  ctx.f.openModal("coyote-drop-create-modal");
}

/**
 * Submits the active Coyote Drop creation form for `itemId`, preserving the caller's selected
 * mode, contact path, TTL, and note across Step-Up retries while rejecting stale post-`await`
 * responses if the modal closed or session locked.
 * @param {string} itemId - UUID of the item to seal.
 * @param {Object} draft - Captured form parameters (`usePassphrase`, `contactPath`, `ttl`, `note`).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the drop token is rendered or retry prompt opened.
 */
export async function submitCoyoteDropCreate(ctx, itemId, draft) {
  const epoch = ctx.s.workspaceEpoch;
  const gen = ctx.s.coyoteDropModalGeneration;
  try {
    const res = await ctx.f.createCoyoteDropShare(
      itemId,
      draft.usePassphrase,
      draft.contactPath,
      draft.ttl,
      draft.note
    );
    if (gen !== ctx.s.coyoteDropModalGeneration || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "coyote-drop-create-modal") {
      return;
    }
    ctx.byId("drop-create-token-output").value = res.token || "";
    ctx.byId("drop-create-passphrase-row").hidden = !res.passphrase;
    ctx.byId("drop-create-passphrase-output").value = res.passphrase || "";
    ctx.byId("drop-create-result").hidden = false;
    ctx.f.notify("Coyote Drop created.");
  } catch (error) {
    if (gen !== ctx.s.coyoteDropModalGeneration || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "coyote-drop-create-modal") {
      return;
    }
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(itemId, () => {
        if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
        ctx.f.openModal("coyote-drop-create-modal");
        ctx.byId("drop-create-mode").value = draft.usePassphrase ? "passphrase" : "pqc";
        ctx.byId("drop-create-contact-row").hidden = draft.usePassphrase;
        ctx.f.setPathInput("drop-create-contact-path", draft.contactPath || "");
        ctx.byId("drop-create-ttl").value = draft.ttl;
        ctx.byId("drop-create-note").value = draft.note || "";
        return ctx.f.submitCoyoteDropCreate(itemId, draft);
      });
      return;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Opens `#coyote-drop-open-modal` in a clean reset state.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void}
 */
export function openCoyoteDropOpenModal(ctx) {
  ctx.f.scrubCoyoteDropModals();
  ctx.f.openModal("coyote-drop-open-modal");
}

/**
 * Seals `itemId` into a serverless `CYDP1-` Coyote Drop token using either PQC Contact Card mode
 * or a freshly generated 5-word EFF passphrase.
 * @param {string} itemId - UUID of the active vault item to share.
 * @param {boolean} usePassphrase - `true` for 5-word EFF passphrase mode, `false` for PQC Contact Card.
 * @param {string|null} recipientContactPath - `.coyote-contact` path when `usePassphrase` is `false`.
 * @param {string} ttl - Drop TTL (`one_hour`, `twenty_four_hours`, `seven_days`, `thirty_days`).
 * @param {string|null} senderNote - Optional note for the recipient (`<= 512` chars).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<object>} Daemon `CoyoteDropCreated` response payload.
 */
export async function createCoyoteDropShare(ctx, itemId, usePassphrase, recipientContactPath, ttl, senderNote) {
  return ctx.invoke("create_coyote_drop", {
    itemId,
    recipientContactPath: recipientContactPath || null,
    usePassphrase: Boolean(usePassphrase),
    ttl: ttl || "twenty_four_hours",
    senderNote: senderNote || null,
    outputPath: null
  });
}

/**
 * Decrypts an inline `CYDP1-` Coyote Drop token or `.coyote-drop` file via `coyoted`.
 * Passphrase-mode drops decrypt even while the vault is locked.
 * @param {string} tokenOrPath - Inline `CYDP1-...` token or path to a `.coyote-drop` file.
 * @param {string|null} passphrase - Optional passphrase for `mode = 2` drops.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<object>} Daemon `CoyoteDropOpened` response payload.
 */
export async function openCoyoteDropShare(ctx, tokenOrPath, passphrase) {
  return ctx.invoke("open_coyote_drop", {
    tokenOrPath,
    passphrase: passphrase || null
  });
}

/**
 * Converts a decrypted `CoyoteDropPayload` into canonical `add_item` Tauri command arguments,
 * stripping any vault-local `item_link` custom fields and defaulting imported SSH keys to
 * `ssh_agent_enabled: false` until explicitly opted in.
 * @param {object} payload - Decrypted `CoyoteDropPayload` returned by `open_coyote_drop`.
 * @param {object} ctx - Per-window controller context.
 * @returns {object} Command argument map ready for `invoke("add_item", ...)`.
 */
export function buildAddItemArgsFromDropPayload(ctx, payload) {
  const itemType = payload?.item_type || "login";
  const rawDetails = payload?.details || null;
  let details = null;
  if (rawDetails && rawDetails.kind === "payment_card") {
    details = {
      kind: "payment_card",
      cardholder_name: rawDetails.cardholder_name || "",
      brand: rawDetails.brand || null,
      card_number: rawDetails.card_number || null,
      expiry_month: rawDetails.expiry_month ?? null,
      expiry_year: rawDetails.expiry_year ?? null,
      cvv: rawDetails.cvv || null,
      pin: rawDetails.pin || null,
      billing_zip: rawDetails.billing_zip || null
    };
  } else if (rawDetails && rawDetails.kind === "identity") {
    details = {
      kind: "identity",
      full_name: rawDetails.full_name || "",
      email: rawDetails.email || null,
      phone: rawDetails.phone || null,
      company: rawDetails.company || null,
      address_line1: rawDetails.address_line1 || null,
      address_line2: rawDetails.address_line2 || null,
      city: rawDetails.city || null,
      state_or_region: rawDetails.state_or_region || null,
      postal_code: rawDetails.postal_code || null,
      country: rawDetails.country || null,
      id_number: rawDetails.id_number || null
    };
  } else if (rawDetails && rawDetails.kind === "ssh_key") {
    details = {
      kind: "ssh_key",
      public_key: rawDetails.public_key || "",
      private_key: rawDetails.private_key || null,
      fingerprint: rawDetails.fingerprint || null,
      key_type: rawDetails.key_type || null,
      ssh_agent_enabled: false
    };
  } else if (rawDetails && rawDetails.kind === "api_credential") {
    details = {
      kind: "api_credential",
      access_key_id: rawDetails.access_key_id || "",
      scope: rawDetails.scope || null,
      expires_at_unix: rawDetails.expires_at_unix ?? null
    };
  }
  const customFields = (Array.isArray(payload?.custom_fields) ? payload.custom_fields : [])
    .filter((cf) => cf && cf.kind !== "item_link" && String(cf.label || "").trim().length > 0)
    .map((cf) => ({
      label: cf.label,
      kind: cf.kind || "text",
      value: cf.value ?? "",
      existing_index: null
    }));
  return {
    title: payload?.title || "Coyote Drop",
    username: payload?.username || "",
    password: payload?.password || "",
    itemType,
    totp: payload?.totp || null,
    details,
    customFields,
    url: payload?.url || null,
    notes: payload?.notes || null,
    folderId: null,
    favorite: false,
    personalFolderId: null,
    tags: [],
    requireStepUp: false
  };
}

/**
 * Saves an opened Coyote Drop payload into the active unlocked Personal Vault via `add_item`,
 * closes and scrubs `#coyote-drop-open-modal`, refreshes the item summary in `O(1)`, and selects
 * the saved item unless an unsaved editor draft is open.
 * @param {object} payload - Decrypted `CoyoteDropPayload` snapshot to save.
 * @param {HTMLButtonElement|null} buttonEl - Trigger button disabled while saving.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once saved and refreshed or error reported.
 */
export async function saveOpenedCoyoteDropToPersonalVault(ctx, payload, buttonEl) {
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const gen = ctx.s.coyoteDropModalGeneration;
  if (buttonEl) {
    buttonEl.disabled = true;
    buttonEl.textContent = "Saving…";
  }
  try {
    const response = await ctx.invoke("add_item", ctx.f.buildAddItemArgsFromDropPayload(payload));
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    if (gen === ctx.s.coyoteDropModalGeneration && ctx.s.activeModal === "coyote-drop-open-modal") {
      ctx.f.closeModal();
    }
    const savedId = response?.id;
    if (savedId) {
      await Promise.all([
        ctx.f.refreshSingleItemSummary(savedId),
        ctx.f.syncGenerationAfterLocalMutation()
      ]);
      if (epoch === ctx.s.workspaceEpoch && ctx.s.sessionState === "unlocked" && !ctx.f.hasDirtyOpenItemForm()) {
        await ctx.f.selectItem(savedId, true);
      }
    }
    ctx.f.notify("Saved copy to Personal Vault.");
  } catch (error) {
    if (buttonEl && buttonEl.isConnected) {
      buttonEl.disabled = false;
      buttonEl.textContent = "Save Copy to Personal Vault";
    }
    if (epoch === ctx.s.workspaceEpoch) {
      ctx.f.notify(ctx.f.friendlyError(error), true);
    }
  }
}

/**
 * Renders every populated field of a decrypted `CoyoteDropPayload` (all 6 item categories, TOTP
 * seed, multi-line notes, category details, and custom fields) inside `#drop-open-result` strictly
 * via `createElement` + `textContent` with concealed `copy_secret` / `copyPublicText` actions and
 * an unlocked `"Save Copy to Personal Vault"` action.
 * @param {object} payload - Decrypted `CoyoteDropPayload` object returned by `open_coyote_drop`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates and reveals `#drop-open-result`.
 */
export function renderOpenedCoyoteDropResult(ctx, payload) {
  const box = ctx.byId("drop-open-result");
  if (!box) return;
  ctx.f.clearChildren(box);
  const itemType = payload?.item_type || "login";

  const header = ctx.doc.createElement("div");
  header.className = "drop-result-header";
  header.append(ctx.f.makeBadge(ctx.f.itemTypeLabel(itemType)));
  const titleEl = ctx.doc.createElement("strong");
  titleEl.textContent = payload?.title || "Coyote Drop";
  header.append(titleEl);
  box.append(header);

  if (payload?.sender_note) {
    const noteBox = ctx.doc.createElement("p");
    noteBox.className = "muted drop-result-multiline";
    noteBox.textContent = `Sender note: ${payload.sender_note}`;
    box.append(noteBox);
  }

  const fieldsList = ctx.doc.createElement("div");
  fieldsList.className = "drop-result-fields";

  const appendPublicField = (label, value, options = {}) => {
    if (value === null || value === undefined || value === "") return;
    const textValue = String(value);
    const row = ctx.doc.createElement("div");
    row.className = "drop-result-field";
    const meta = ctx.doc.createElement("div");
    meta.className = "drop-result-field-copy";
    const labelEl = ctx.doc.createElement("span");
    labelEl.className = "eyebrow";
    labelEl.textContent = label;
    const valueEl = ctx.doc.createElement(options.multiline ? "pre" : "div");
    valueEl.className = options.multiline ? "drop-result-value drop-result-multiline" : "drop-result-value";
    if (options.mono) valueEl.classList.add("mono");
    valueEl.textContent = textValue;
    meta.append(labelEl, valueEl);
    const actions = ctx.doc.createElement("div");
    actions.className = "row";
    if (options.copyable !== false) {
      actions.append(
        ctx.f.makeButton("Copy", () => ctx.f.copyPublicText(textValue, `${label} copied.`), "secondary")
      );
    }
    row.append(meta, actions);
    fieldsList.append(row);
  };

  const appendSecretField = (label, secretValue, options = {}) => {
    if (secretValue === null || secretValue === undefined || secretValue === "") return;
    const textValue = String(secretValue);
    let revealed = false;
    const row = ctx.doc.createElement("div");
    row.className = "drop-result-field";
    const meta = ctx.doc.createElement("div");
    meta.className = "drop-result-field-copy";
    const labelEl = ctx.doc.createElement("span");
    labelEl.className = "eyebrow";
    labelEl.textContent = label;
    const valueEl = ctx.doc.createElement(options.multiline ? "pre" : "div");
    valueEl.className = options.multiline ? "drop-result-value drop-result-multiline" : "drop-result-value";
    if (options.mono) valueEl.classList.add("mono");
    valueEl.textContent = "••••••••••••";
    meta.append(labelEl, valueEl);
    const actions = ctx.doc.createElement("div");
    actions.className = "row";
    const toggleBtn = ctx.f.makeButton("Reveal", () => {
      revealed = !revealed;
      valueEl.textContent = revealed ? textValue : "••••••••••••";
      toggleBtn.textContent = revealed ? "Hide" : "Reveal";
    }, "secondary");
    const copyBtn = ctx.f.makeButton(
      options.copyLabel || "Copy",
      () => ctx.f.copy_secret(textValue, `${label} copied.`, { allowWhileLockedDrop: true }),
      "secondary"
    );
    actions.append(toggleBtn, copyBtn);
    row.append(meta, actions);
    fieldsList.append(row);
  };

  appendPublicField(itemType === "ssh_key" ? "Username / Host" : "Username", payload?.username);
  const passwordLabel = itemType === "api_credential"
    ? "API Secret / Token"
    : itemType === "ssh_key"
      ? "Key Passphrase"
      : "Password";
  appendSecretField(passwordLabel, payload?.password, {
    mono: true,
    copyLabel: itemType === "login" ? "Copy Password" : "Copy Secret"
  });
  appendSecretField("2FA Secret (TOTP)", payload?.totp, { mono: true, copyLabel: "Copy 2FA Seed" });
  appendPublicField("Website / URL", payload?.url);

  const details = payload?.details || null;
  if (details && details.kind === "payment_card") {
    appendPublicField("Cardholder", details.cardholder_name);
    appendPublicField("Brand", details.brand, { copyable: false });
    appendSecretField("Card Number", details.card_number, { mono: true });
    if (details.expiry_month != null || details.expiry_year != null) {
      const mm = details.expiry_month != null ? String(details.expiry_month).padStart(2, "0") : "--";
      const yy = details.expiry_year != null ? String(details.expiry_year) : "----";
      appendPublicField("Expiry", `${mm} / ${yy}`);
    }
    appendSecretField("CVV", details.cvv, { mono: true });
    appendSecretField("PIN", details.pin, { mono: true });
    appendPublicField("Billing ZIP", details.billing_zip);
  } else if (details && details.kind === "identity") {
    appendPublicField("Full Name", details.full_name);
    appendPublicField("Email", details.email);
    appendPublicField("Phone", details.phone);
    appendPublicField("Company", details.company);
    const addrParts = [
      details.address_line1,
      details.address_line2,
      [details.city, details.state_or_region, details.postal_code].filter(Boolean).join(", "),
      details.country
    ].filter(Boolean);
    if (addrParts.length > 0) {
      appendPublicField("Address", addrParts.join("\n"), { multiline: true });
    }
    appendSecretField("ID / Passport #", details.id_number, { mono: true });
  } else if (details && details.kind === "ssh_key") {
    appendPublicField("Key Type", details.key_type, { copyable: false });
    appendPublicField("Fingerprint", details.fingerprint, { mono: true });
    appendPublicField("Public Key", details.public_key, { multiline: true, mono: true });
    appendSecretField("Private Key", details.private_key, { multiline: true, mono: true });
  } else if (details && details.kind === "api_credential") {
    appendPublicField("Access Key ID", details.access_key_id, { mono: true });
    appendPublicField("Scope", details.scope, { multiline: true });
    if (details.expires_at_unix != null) {
      const expDate = new Date(Number(details.expires_at_unix) * 1000);
      const expLabel = Number.isFinite(expDate.getTime())
        ? expDate.toISOString().slice(0, 10)
        : String(details.expires_at_unix);
      appendPublicField("Expires", expLabel, { copyable: false });
    }
  }

  if (payload?.notes) {
    if (itemType === "secure_note") {
      appendSecretField("Secure Note", payload.notes, { multiline: true, copyLabel: "Copy Note" });
    } else {
      appendPublicField("Notes", payload.notes, { multiline: true });
    }
  }

  const customFields = (Array.isArray(payload?.custom_fields) ? payload.custom_fields : [])
    .filter((cf) => cf && cf.kind !== "item_link");
  for (const cf of customFields) {
    const label = cf.label || "Custom Field";
    if (cf.kind === "hidden") {
      appendSecretField(label, cf.value, { mono: true });
    } else {
      appendPublicField(label, cf.value);
    }
  }

  box.append(fieldsList);

  if (ctx.s.sessionState === "unlocked") {
    const saveRow = ctx.doc.createElement("div");
    saveRow.className = "row drop-result-actions";
    const saveBtn = ctx.f.makeButton(
      "Save Copy to Personal Vault",
      () => ctx.f.saveOpenedCoyoteDropToPersonalVault(payload, saveBtn),
      "primary"
    );
    saveRow.append(saveBtn);
    box.append(saveRow);
  }

  box.hidden = false;
}

/**
 * Opens `#shared-step-up-modal` to collect human Master Password + Device Key Step-Up
 * confirmation before crossing a Shared Vault cryptographic boundary (moving an item into a
 * shared folder, inviting a member, or revoking/rotating a shared folder key).
 * @param {string} title - Modal heading text.
 * @param {string} copy - Explanatory security copy describing the shared-folder operation.
 * @param {string} submitLabel - Primary submit button label.
 * @param {string} busyLabel - Submit button label shown while the async operation runs.
 * @param {Function} operation - Async callback receiving `currentAuthArgs()` upon submission.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Stores `pendingSharedStepUp` and opens `#shared-step-up-modal`.
 */
export function openSharedStepUpModal(ctx, title, copy, submitLabel, busyLabel, operation) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.byId("shared-step-up-title").textContent = title;
  ctx.byId("shared-step-up-copy").textContent = copy;
  ctx.byId("shared-step-up-submit").textContent = submitLabel;
  ctx.s.pendingSharedStepUp = { busyLabel, operation };
  ctx.f.openModal("shared-step-up-modal", "shared-step-up-form");
}

/**
 * Prompts the user to pick a shared cloud/NAS sync directory and invokes `sync_data_directory`
 * for `folderId`, refreshing workspace state and reporting inserted/merged/skipped shard counts.
 * @param {string} folderId - Shared folder UUID to synchronize.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after syncing the shared folder and refreshing the workspace.
 */
export async function syncSharedFolder(ctx, folderId) {
  const epoch = ctx.s.workspaceEpoch;
  const sharedDir = await ctx.invoke("choose_folder", { prompt: "Choose the shared sync folder on iCloud, Dropbox, OneDrive, Syncthing, or a NAS" });
  if (!sharedDir || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
  try {
    const response = await ctx.invoke("sync_data_directory", { folderId, sharedDir });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    await ctx.f.syncGenerationAfterLocalMutation();
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    await ctx.f.refreshAll();
    const skipped = response.report.skipped_invalid > 0 ? ` Skipped ${response.report.skipped_invalid} invalid or stale peer shard(s).` : "";
    ctx.f.notify(`Shared folder sync complete: ${response.report.inserted} new, ${response.report.merged} merged, ${response.report.unchanged} unchanged.${skipped}`);
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
}

/**
 * Closes `#folder-context-menu`, empties its dynamic menu items, and clears `aria-expanded` and
 * `.menu-open` highlights on the originating personal-folder sidebar row.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Hides `#folder-context-menu` and resets folder menu tracking state.
 */
export function closeFolderContextMenu(ctx) {
  const menu = ctx.byId("folder-context-menu");
  if (menu) {
    menu.hidden = true;
    ctx.f.clearChildren(menu);
  }
  if (ctx.s.activeFolderMenuTrigger) {
    ctx.s.activeFolderMenuTrigger.setAttribute("aria-expanded", "false");
    ctx.s.activeFolderMenuTrigger = null;
  }
  if (ctx.s.activeFolderMenuRow) {
    ctx.s.activeFolderMenuRow.classList.remove("menu-open");
    ctx.s.activeFolderMenuRow = null;
  }
  ctx.s.activeFolderMenuTarget = null;
}

/**
 * Populates and opens `#delete-personal-folder-modal` for `folder`, reassuring the user that
 * deleting a Personal Folder leaves its encrypted items safely in `All Items`.
 * @param {Object|null} folder - Personal folder object (`{folder_id, name}`) to confirm deleting.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Configures and opens `#delete-personal-folder-modal` when unlocked.
 */
export function openDeletePersonalFolderModal(ctx, folder) {
  if (!folder || ctx.s.sessionState !== "unlocked") return;
  ctx.byId("delete-personal-folder-id").value = folder.folder_id;
  ctx.byId("delete-personal-folder-title").textContent = `Delete "${folder.name}"?`;
  ctx.byId("delete-personal-folder-copy").textContent = `"${folder.name}" will be removed. Any items inside it are never deleted—they stay safely encrypted in All Items.`;
  ctx.f.openModal("delete-personal-folder-modal");
}

/**
 * Builds and positions the `#folder-context-menu` (`Rename Folder…` and `Delete Folder…`) anchored
 * to a Personal Folder row's `⋯` button or right-click pointer coordinates within viewport bounds.
 * @param {Object} folder - Target personal folder record (`{folder_id, name}`).
 * @param {{x: number, y: number}|null} [anchorPoint=null] - Optional contextmenu cursor coordinates.
 * @param {HTMLButtonElement|null} [triggerBtn=null] - Originating `.folder-more-btn` element.
 * @param {HTMLElement|null} [rowEl=null] - Originating `.nav-folder-row` container element.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Renders, positions, and focuses `#folder-context-menu` (or toggles closed).
 */
export function openFolderContextMenu(ctx, folder, anchorPoint = null, triggerBtn = null, rowEl = null) {
  if (ctx.s.sessionState !== "unlocked" || !folder) return;
  const menu = ctx.byId("folder-context-menu");
  if (!menu) return;
  if (!menu.hidden && ctx.s.activeFolderMenuTarget?.folder_id === folder.folder_id && !anchorPoint && ctx.s.activeFolderMenuTrigger === triggerBtn) {
    ctx.f.closeFolderContextMenu();
    return;
  }
  ctx.f.closeFolderContextMenu();
  ctx.f.closeInspectorMenu();
  ctx.f.closeNewItemMenu();
  ctx.f.closeVaultSwitcherMenu();
  ctx.s.activeFolderMenuTarget = folder;
  ctx.s.activeFolderMenuTrigger = triggerBtn || null;
  ctx.s.activeFolderMenuRow = rowEl || null;
  if (ctx.s.activeFolderMenuTrigger) ctx.s.activeFolderMenuTrigger.setAttribute("aria-expanded", "true");
  if (ctx.s.activeFolderMenuRow) ctx.s.activeFolderMenuRow.classList.add("menu-open");

  const addMenuAction = (label, symbol, handler, danger = false) => {
    const btn = ctx.doc.createElement("button");
    btn.type = "button";
    btn.setAttribute("role", "menuitem");
    if (danger) btn.className = "menu-danger";
    btn.append(ctx.f.svgIcon(symbol));
    const span = ctx.doc.createElement("span");
    span.textContent = label;
    btn.append(span);
    btn.addEventListener("click", (event) => {
      event.stopPropagation();
      ctx.f.closeFolderContextMenu();
      handler();
    });
    menu.append(btn);
  };

  addMenuAction("Rename Folder…", "edit-pencil-symbol", () => ctx.f.openPersonalFolder(folder));
  const divider = ctx.doc.createElement("div");
  divider.className = "menu-divider";
  divider.setAttribute("role", "separator");
  menu.append(divider);
  addMenuAction("Delete Folder…", "trash-symbol", () => ctx.f.openDeletePersonalFolderModal(folder), true);

  const rect = triggerBtn?.getBoundingClientRect?.() || rowEl?.getBoundingClientRect?.() || { left: 180, bottom: 200, right: 210, top: 172 };
  const viewportWidth = Number(ctx.win.innerWidth) || 1100;
  const viewportHeight = Number(ctx.win.innerHeight) || 760;
  const rawX = anchorPoint ? anchorPoint.x : Math.max(12, rect.right - 8);
  const rawY = anchorPoint ? anchorPoint.y : rect.bottom + 4;
  menu.style.left = `${Math.max(10, Math.min(rawX, viewportWidth - 210))}px`;
  menu.style.top = `${Math.max(10, Math.min(rawY, viewportHeight - 140))}px`;
  menu.hidden = false;
  menu.querySelector('button[role="menuitem"]')?.focus();
}

/**
 * Fetches encrypted Personal Folders via `list_personal_folders` guarded by `workspaceEpoch` and
 * `personalFoldersRefreshSeq`, refreshes folder name caches, and rebuilds the search index and
 * sidebar unless `options.deferRender` is set.
 * @param {Object} [options={}] - Refresh options (`deferRender` to coalesce with `refreshAll`).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `allPersonalFolders` is updated.
 */
export async function refreshPersonalFolders(ctx, options = {}) {
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.personalFoldersRefreshSeq;
  const response = await ctx.invoke("list_personal_folders");
  if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.personalFoldersRefreshSeq || ctx.s.sessionState !== "unlocked") return;
  ctx.s.allPersonalFolders = Array.isArray(response.folders) ? response.folders : [];
  ctx.f.syncFolderNameCaches();
  if (!options.deferRender) {
    if (!ctx.s.pagedVaultMode) {
      ctx.f.rebuildSearchIndex();
    }
    ctx.f.renderSidebar();
  }
}

/**
 * Configures and opens `#personal-folder-modal` for either creating a new encrypted Personal
 * Folder (`folder === null`) or renaming an existing Personal Folder.
 * @param {Object|null} [folder=null] - Existing personal folder (`{folder_id, name}`) to rename, or `null` to create.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates form controls and opens `#personal-folder-modal`.
 */
export function openPersonalFolder(ctx, folder = null) {
  ctx.byId("personal-folder-id").value = folder?.folder_id || "";
  ctx.byId("personal-folder-name").value = folder?.name || "";
  ctx.byId("personal-folder-title").textContent = folder ? "Rename Personal Folder" : "New Personal Folder";
  ctx.byId("personal-folder-description").textContent = folder ? "Only the encrypted folder name changes. Items stay exactly where they are." : "Organize your items without sharing them. Folder names are encrypted.";
  ctx.byId("personal-folder-form").querySelector("[type=submit]").textContent = folder ? "Rename folder" : "Create folder";
  ctx.f.openModal("personal-folder-modal");
}

/**
 * Hides `#vault-switcher-menu` and resets `aria-expanded="false"` on `#vault-switcher`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Closes the vault profile switcher popover.
 */
export function closeVaultSwitcherMenu(ctx) {
  ctx.byId("vault-switcher-menu").hidden = true;
  ctx.byId("vault-switcher").setAttribute("aria-expanded", "false");
}

/**
 * Hard-locks any currently unlocked or soft-locked daemon session (`lock_vault`, `hard: true`),
 * scrubs all in-memory and DOM secrets, and hides `#vault-switcher` before changing vault profiles.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the previous vault session is locked and scrubbed.
 */
export async function lockForProfileSwitch(ctx) {
  ctx.f.closeVaultSwitcherMenu();
  ctx.f.exitCompactWindowIfNeeded();
  if (ctx.s.sessionState === "unlocked" || ctx.s.sessionState === "soft_locked") {
    await ctx.invoke("lock_vault", { hard: true });
  }
  ctx.f.scrubAllSecrets();
  ctx.s.sessionState = "cold_locked";
  ctx.byId("vault-switcher").hidden = true;
  ctx.f.closeVaultSwitcherMenu();
}

/**
 * Guards unsaved `#item-form` drafts, hard-locks and scrubs the active workspace via
 * `lockForProfileSwitch()`, selects `profileId` on `#auth-view`, inspects the target profile, and
 * refreshes daemon status.
 * @param {string} profileId - Target registered vault `profile_id` to switch to.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft discard was already confirmed.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `#auth-view` is ready to unlock `profileId`.
 */
export async function switchToProfile(ctx, profileId, skipUnsavedGuard = false) {
  if (!skipUnsavedGuard && ctx.f.hasDirtyOpenItemForm()) {
    ctx.f.closeVaultSwitcherMenu();
    ctx.f.guardUnsavedItemDraft(() => ctx.f.switchToProfile(profileId, true));
    return;
  }
  await ctx.f.lockForProfileSwitch();
  ctx.s.userSwitchedVault = true;
  ctx.byId("unlock-profile-id").value = profileId;
  ctx.f.setPathInput("unlock-keyfile", "");
  ctx.f.setPathInput("current-keyfile", "");
  ctx.s.showMasterPassword = false;
  ctx.f.selectAuthMode("unlock");
  ctx.f.showView("auth");
  await ctx.f.inspectSelectedProfile();
  await ctx.f.refreshStatus();
}

/**
 * Guards unsaved `#item-form` drafts, hard-locks and scrubs the active session, transitions to
 * `#auth-view`, and opens `#connect-vault-modal` to pair an existing Vault Data Folder with CYQ1.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft discard was already confirmed.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the session is locked and `#connect-vault-modal` is open.
 */
export async function openConnectFromSwitcher(ctx, skipUnsavedGuard = false) {
  if (skipUnsavedGuard !== true && ctx.f.hasDirtyOpenItemForm()) {
    ctx.f.closeVaultSwitcherMenu();
    ctx.f.guardUnsavedItemDraft(() => ctx.f.openConnectFromSwitcher(true));
    return;
  }
  await ctx.f.lockForProfileSwitch();
  ctx.s.userSwitchedVault = true;
  ctx.f.selectAuthMode("unlock");
  ctx.f.showView("auth");
  ctx.f.openConnectVault();
}

/**
 * Guards unsaved `#item-form` drafts, hard-locks and scrubs the active session, switches
 * `#auth-view` into `"init"` mode, and focuses `#init-display-name` to create an additional vault.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft discard was already confirmed.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `#init-panel` is focused in `#auth-view`.
 */
export async function createNewVaultProfile(ctx, skipUnsavedGuard = false) {
  if (skipUnsavedGuard !== true && ctx.f.hasDirtyOpenItemForm()) {
    ctx.f.closeVaultSwitcherMenu();
    ctx.f.guardUnsavedItemDraft(() => ctx.f.createNewVaultProfile(true));
    return;
  }
  await ctx.f.lockForProfileSwitch();
  ctx.s.userSwitchedVault = true;
  ctx.f.selectAuthMode("init");
  ctx.f.showView("auth");
  ctx.byId("init-display-name").focus();
}

/**
 * Renders profile quick-switch pill buttons (`#unlock-vault-quick-switch`) on `#auth-view` when
 * two or more vault profiles are registered in `profiles.json`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#unlock-vault-quick-switch` pills.
 */
export function renderVaultQuickSwitch(ctx) {
  const container = ctx.byId("unlock-vault-quick-switch");
  ctx.f.clearChildren(container);
  container.hidden = ctx.s.registeredProfiles.length <= 1;
  if (ctx.s.registeredProfiles.length <= 1) return;
  const activeId = ctx.f.selectedProfileId();
  for (const profile of ctx.s.registeredProfiles) {
    const active = profile.profile_id === activeId;
    const button = ctx.f.makeButton(`${profile.display_name}${active ? " · Current" : ""}`, async () => {
      if (!active) await ctx.f.switchToProfile(profile.profile_id);
    }, "vault-quick-pill");
    button.setAttribute("title", ctx.f.formatFriendlyPath(profile.data_dir));
    container.append(button);
  }
}

/**
 * Populates the unlocked `#vault-switcher-menu` popover with registered vault profiles (badging
 * the active profile) plus `Connect Existing Vault Folder…` and `Create New Vault…` actions.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#vault-switcher-menu` menuitem buttons.
 */
export function renderVaultSwitcherMenu(ctx) {
  const menu = ctx.byId("vault-switcher-menu");
  ctx.f.clearChildren(menu);
  const activeId = ctx.s.currentStatus?.active_profile_id || ctx.f.selectedProfileId();
  for (const profile of ctx.s.registeredProfiles) {
    const active = profile.profile_id === activeId;
    const button = ctx.f.makeButton(`${profile.display_name} · ${ctx.f.formatFriendlyPath(profile.data_dir)}`, async () => {
      if (active) ctx.f.closeVaultSwitcherMenu();
      else await ctx.f.switchToProfile(profile.profile_id);
    }, "profile-menu-item");
    button.setAttribute("role", "menuitem");
    if (active) button.append(ctx.f.makeBadge("Current", true));
    menu.append(button);
  }
  const divider = ctx.doc.createElement("div");
  divider.className = "menu-divider";
  divider.setAttribute("role", "separator");
  menu.append(divider);
  for (const [label, handler] of [["Connect Existing Vault Folder…", ctx.f.openConnectFromSwitcher], ["Create New Vault…", ctx.f.createNewVaultProfile]]) {
    const button = ctx.f.makeButton(label, handler, "profile-menu-item");
    button.setAttribute("role", "menuitem");
    menu.append(button);
  }
}
