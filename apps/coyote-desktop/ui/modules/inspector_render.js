// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Stateless virtualized item-list rendering, detail inspector, search/sort index, quick-access & mini-item surfaces, TOTP display, linked items, and Large Type overlay helpers for Coyote Desktop.
 *
 * Stateless ES module: never caches `window`, `document`, or DOM nodes at module
 * evaluation time so auxiliary-window boots (`?aux_mini_boot=1`) remain isolated.
 */

import {
  DOMAIN_MONOGRAM_PALETTES,
  KNOWN_WEBSITE_BRANDS,
  applySeedVariantToDescriptor,
  defaultTypeSymbol,
  deriveMonogramFromLabel,
  fnv1aHash,
  registrableBrandToken
} from "./brand_icons.js";
import { formatPasskeySummaryLabel } from "./passkeys_ssh_ui.js";

/**
 * Advances `detailGeneration`, stops live TOTP timers, clears `currentItem`, wipes all hydrated
 * `#item-form` inputs, custom fields, password history entries, and revealed Inspector secrets,
 * and restores the right-hand pane to `#empty-detail`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs composer and Inspector DOM state and resets `itemFormDirty`.
 */
export function scrubDetail(ctx) {
  ctx.s.detailGeneration += 1;
  ctx.f.clearPendingLinkFilterTimers();
  ctx.f.stopTotp();
  ctx.f.resetDeleteButton(ctx.byId("delete-item"));
  ctx.f.resetDeleteButton(ctx.byId("clear-password-history"));
  ctx.s.currentItem = null;
  const formEl = ctx.byId("item-form");
  const needFormScrub = ctx.s.itemFormHydrated || Boolean(formEl && !formEl.hidden);
  if (needFormScrub) {
    ctx.byId("item-folder").disabled = false;
    ctx.byId("item-folder").title = "";
    if (ctx.byId("item-ssh-agent-enabled")) ctx.byId("item-ssh-agent-enabled").checked = false;
  for (const id of ["item-id", "item-title", "item-username", "item-password", "item-totp", "item-url", "item-notes", "card-holder", "card-brand", "card-exp-month", "card-exp-year", "card-number", "card-cvv", "card-pin", "card-billing-zip", "identity-full-name", "identity-email", "identity-phone", "identity-company", "identity-address1", "identity-address2", "identity-city", "identity-region", "identity-postal", "identity-country", "identity-id", "ssh-public-key", "ssh-private-key", "ssh-fingerprint", "ssh-key-type", "api-access-key-id", "api-scope", "api-expires-date", "item-tag-entry"]) {
      const input = ctx.byId(id);
      input.value = "";
      input.dataset.present = "false";
      input.placeholder = "";
      delete input.dataset.dirty;
    }
    if (formEl) {
      formEl.querySelectorAll("[data-custom-brand] [data-custom-option]").forEach((option) => option.remove());
    }
    ctx.byId("item-folder").value = "";
    ctx.byId("item-type").value = "login";
    if (ctx.byId("ssh-algorithm")) {
      ctx.byId("ssh-algorithm").value = "ed25519";
      ctx.f.syncSshAlgorithmLabel();
    }
    ctx.f.scrubDynamicFieldInputs(ctx.byId("custom-field-list"));
    ctx.f.clearChildren(ctx.byId("custom-field-list"));
    ctx.byId("item-favorite").checked = false;
    if (ctx.byId("item-require-step-up")) ctx.byId("item-require-step-up").checked = false;
    ctx.byId("item-personal-folder").value = "";
    if (formEl) formEl.hidden = true;
    ctx.f.setTagChips([]);
    ctx.f.closeAliasPopover(false);
    ctx.f.renderTypeFields();
    ctx.f.resetAllPasswordVisibility();
    ctx.s.itemFormHydrated = false;
  } else {
    ctx.byId("item-id").value = "";
  }
  if (ctx.s.historyLoaded || ctx.byId("password-history-panel").open) {
    ctx.f.scrubDynamicFieldInputs(ctx.byId("password-history-list"));
    ctx.f.clearChildren(ctx.byId("password-history-list"));
    ctx.byId("password-history-panel").open = false;
    ctx.s.historyLoaded = false;
  }
  ctx.byId("password-history-panel").hidden = true;
  ctx.c.revealedInspectorFields.clear();
  ctx.byId("inspector-title").textContent = "";
  ctx.byId("inspector-subtitle").textContent = "";
  ctx.f.clearChildren(ctx.byId("inspector-badges"));
  ctx.f.clearChildren(ctx.byId("inspector-metadata"));
  ctx.f.clearChildren(ctx.byId("linked-items-list"));
  ctx.byId("linked-items-section").hidden = true;
  ctx.f.clearChildren(ctx.byId("inspector-fields"));
  ctx.f.clearChildren(ctx.byId("item-attachment-list"));
  ctx.byId("inspector-content").hidden = true;
  if (ctx.byId("inspector-trash-banner")) ctx.byId("inspector-trash-banner").hidden = true;
  if (ctx.byId("inspector-trash-date")) ctx.byId("inspector-trash-date").textContent = "";
  ctx.byId("item-tech-details").hidden = false;
  if (ctx.byId("menu-authorize-ssh-agent")) ctx.byId("menu-authorize-ssh-agent").hidden = true;
  ctx.byId("inspector-export-public").hidden = true;
  ctx.s.itemFormDirty = false;
  ctx.f.syncSelectedItemRowHighlight(null);
  ctx.byId("empty-detail").hidden = false;
}

/**
 * Hydrates `sidebarMetrics` (active, favorite, trash, per-category, per-personal-folder, and
 * sorted tag counts) from pre-aggregated metrics returned by `query_items` in `pagedVaultMode`.
 * @param {Object|null} metrics - Daemon-computed `sidebar_metrics` payload.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Replaces `sidebarMetrics` maps and counters in place.
 */
export function applyDaemonSidebarMetrics(ctx, metrics) {
  if (!metrics) return;
  const byCategory = new Map();
  for (const entry of metrics.by_category || []) {
    byCategory.set(entry.item_type, Number(entry.count || 0));
  }
  const byPersonalFolder = new Map();
  for (const entry of metrics.by_personal_folder || []) {
    byPersonalFolder.set(entry.folder_id, Number(entry.count || 0));
  }
  const tagCounts = new Map();
  const sortedTags = [];
  for (const entry of metrics.sorted_tags || []) {
    const count = Number(entry.count || 0);
    tagCounts.set(entry.tag, count);
    sortedTags.push([entry.tag, count]);
  }
  ctx.s.sidebarMetrics = {
    activeCount: Number(metrics.active_count || 0),
    favoriteCount: Number(metrics.favorite_count || 0),
    trashCount: Number(metrics.trash_count || 0),
    byCategory,
    byPersonalFolder,
    tagCounts,
    sortedTags
  };
}

/**
 * Merges a 200-item `query_items` viewport slice into `pagedWindowItems` and bounded `itemsById`
 * caches, updating total match counts, selection index, and prev/next keyboard neighbor IDs.
 * @param {Object|null} page - Paged query result returned by `query_items`.
 * @param {boolean} [replaceWindow=true] - Whether to clear `pagedWindowItems` before inserting the slice.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates paged viewport caches, neighbor pointers, and optional `sidebarMetrics`.
 */
export function applyPagedQueryPage(ctx, page, replaceWindow = true) {
  if (!page) return;
  if (page.sidebar_metrics) {
    ctx.f.applyDaemonSidebarMetrics(page.sidebar_metrics);
  }
  if (replaceWindow || ctx.c.pagedWindowItems.size > ctx.c.PAGED_QUERY_WINDOW_SIZE * 4) {
    ctx.c.pagedWindowItems.clear();
  }
  const offset = Number(page.offset || 0);
  const items = Array.isArray(page.items) ? page.items : [];
  for (let idx = 0; idx < items.length; idx += 1) {
    const summary = items[idx];
    ctx.c.pagedWindowItems.set(offset + idx, summary);
    ctx.c.itemsById.set(summary.id, summary);
  }
  if (ctx.c.itemsById.size > ctx.c.PAGED_QUERY_WINDOW_SIZE * 5) {
    const keepSelected = ctx.s.currentItem?.id ? ctx.c.itemsById.get(ctx.s.currentItem.id) : null;
    ctx.c.itemsById.clear();
    if (keepSelected) ctx.c.itemsById.set(keepSelected.id, keepSelected);
    for (const summary of ctx.c.pagedWindowItems.values()) {
      ctx.c.itemsById.set(summary.id, summary);
    }
  }
  ctx.s.pagedTotalMatched = Number(page.total_matched || 0);
  ctx.s.pagedScopeTotal = Number(page.scope_total || 0);
  ctx.s.pagedTotalItems = Number(page.total_items || 0);
  ctx.s.pagedSelectedIndex = typeof page.selected_index === "number" ? page.selected_index : null;
  ctx.s.pagedPrevItemId = page.prev_item_id || null;
  ctx.s.pagedNextItemId = page.next_item_id || null;
  ctx.s.pagedFirstActiveItemId = page.first_active_item_id || null;
}

/**
 * Updates `pagedSelectedIndex`, `pagedPrevItemId`, and `pagedNextItemId` from already-cached
 * `pagedWindowItems` entries when the user selects an item within the loaded virtual window.
 * @param {string|null} selectedId - UUID of the newly selected vault item.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Refreshes cached neighbor pointers if `selectedId` resides in `pagedWindowItems`.
 */
export function updatePagedSelectionNeighborsFromCache(ctx, selectedId) {
  if (!ctx.s.pagedVaultMode || !selectedId) return;
  for (const [idx, summary] of ctx.c.pagedWindowItems.entries()) {
    if (summary.id === selectedId) {
      ctx.s.pagedSelectedIndex = idx;
      ctx.s.pagedPrevItemId = ctx.c.pagedWindowItems.get(idx - 1)?.id || null;
      ctx.s.pagedNextItemId = ctx.c.pagedWindowItems.get(idx + 1)?.id || null;
      return;
    }
  }
}

/**
 * Synchronizes `#vault-view` chrome, empty states, item count captions, filter reset controls,
 * and the virtualized `#item-list` viewport when operating in `pagedVaultMode` (> 2,000 items).
 * @param {boolean} [forceVirtual=false] - Whether to reset virtual window indices and force row rebuild.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#item-list` virtualized rows and vault toolbar indicators.
 */
export function renderPagedVaultDom(ctx, forceVirtual = false) {
  const searchValue = ctx.byId("item-search").value;
  ctx.byId("clear-search").hidden = searchValue.length === 0;
  const list = ctx.byId("item-list");
  if (forceVirtual) {
    ctx.s.renderedItemCount = 0;
    ctx.s.virtualStartIndex = 0;
    ctx.s.virtualEndIndex = 0;
  }
  const useVirtual = ctx.s.pagedTotalMatched > 0;
  list.classList.toggle("virtualized-list", useVirtual);
  if (useVirtual) {
    ctx.f.renderVirtualItemWindow(true);
  } else {
    ctx.f.clearChildren(list);
    list.style.paddingTop = "";
    list.style.paddingBottom = "";
  }
  const showEmpty = ctx.s.pagedTotalItems === 0 && ctx.s.activeScope.kind === "all" && ctx.byId("item-form").hidden;
  ctx.byId("vault-empty").hidden = !showEmpty;
  ctx.byId("vault-content").hidden = showEmpty;
  ctx.byId("filtered-empty").hidden = !(ctx.s.pagedTotalItems > 0 && ctx.s.pagedTotalMatched === 0);
  ctx.byId("item-list").hidden = ctx.s.pagedTotalMatched === 0;
  const filtering = Boolean(searchValue.trim()) || ctx.c.quickFilters.size > 0 || !["all", "trash"].includes(ctx.s.activeScope.kind);
  ctx.byId("item-count").textContent = filtering && ctx.s.pagedTotalMatched !== ctx.s.pagedScopeTotal
    ? `${ctx.s.pagedTotalMatched} of ${ctx.s.pagedScopeTotal} items`
    : `${ctx.s.pagedTotalMatched} item${ctx.s.pagedTotalMatched === 1 ? "" : "s"}`;
  ctx.byId("active-scope-label").textContent = ctx.f.scopeLabel();
  ctx.byId("reset-filters").hidden = !searchValue && ctx.s.activeScope.kind === "all" && ctx.c.quickFilters.size === 0;
  ctx.byId("empty-trash").hidden = ctx.s.activeScope.kind !== "trash" || ctx.s.pagedTotalMatched === 0;
  ctx.doc.querySelectorAll("[data-quick-filter]").forEach((button) => {
    button.classList.toggle("active", ctx.c.quickFilters.has(button.dataset.quickFilter));
  });
}

/**
 * Requests a 200-item slice (`query_items`) from `coyoted` for the active scope, search query,
 * quick filters, sort order, and scroll offset, guarded by `workspaceEpoch` and `pagedQuerySeq`.
 * @param {Object} [options={}] - Viewport query options (`offset`, `resetScroll`, `replaceWindow`, `includeSidebarMetrics`, `deferDom`).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<boolean>} Resolves to `true` if the response was current and applied, or `false` if stale/locked.
 */
export async function queryPagedVaultViewport(ctx, options = {}) {
  if (ctx.s.sessionState !== "unlocked") return false;
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.pagedQuerySeq;
  const list = ctx.byId("item-list");
  if (options.resetScroll && list) {
    list.scrollTop = 0;
  }
  const scrollTop = Math.max(0, Number(list?.scrollTop) || 0);
  const approxFirstVisible = Math.floor(scrollTop / ctx.c.VIRTUAL_ROW_PITCH_PX);
  const requestedOffset = typeof options.offset === "number"
    ? Math.max(0, options.offset)
    : Math.max(0, approxFirstVisible - 48);
  const response = await ctx.invoke("query_items", {
    query: {
      scope: ctx.f.buildDaemonItemScope(),
      search_query: ctx.byId("item-search")?.value || "",
      sort_by: ctx.s.desktopPreferences.sort_by || "title_asc",
      require_favorites: ctx.c.quickFilters.has("favorites"),
      require_totp: ctx.c.quickFilters.has("totp"),
      require_files: ctx.c.quickFilters.has("files"),
      exclude_expired: ctx.c.quickFilters.has("active_only"),
      now_unix: Math.floor(Date.now() / 1000),
      offset: requestedOffset,
      limit: ctx.c.PAGED_QUERY_WINDOW_SIZE,
      selected_id: ctx.s.currentItem?.id || null,
      include_sidebar_metrics: Boolean(options.includeSidebarMetrics)
    }
  });
  if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.pagedQuerySeq || ctx.s.sessionState !== "unlocked") {
    return false;
  }
  ctx.f.applyPagedQueryPage(response?.page, options.replaceWindow !== false);
  if (!options.deferDom) {
    if (options.includeSidebarMetrics) {
      ctx.f.renderSidebar();
    }
    ctx.f.renderPagedVaultDom(true);
  }
  return true;
}

/**
 * Streams an adjacent 200-item window from `coyoted` during virtualized `#item-list` scrolling,
 * coalescing concurrent scroll requests via `pagedScrollInFlightCount` and `pagedScrollPendingCheck`.
 * @param {number} targetOffset - Starting 0-based item index to prefetch into `pagedWindowItems`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Initiates non-blocking `queryPagedVaultViewport` prefetch and re-renders on completion.
 */
export function fetchPagedScrollWindow(ctx, targetOffset) {
  if (!ctx.s.pagedVaultMode || ctx.s.sessionState !== "unlocked") return;
  if (ctx.s.pagedScrollInFlightCount > 0) {
    ctx.s.pagedScrollPendingCheck = true;
    return;
  }
  ctx.s.pagedScrollInFlightCount += 1;
  ctx.f.queryPagedVaultViewport({
    offset: Math.max(0, targetOffset),
    replaceWindow: false,
    includeSidebarMetrics: false
  })
    .catch(() => {})
    .finally(() => {
      ctx.s.pagedScrollInFlightCount = Math.max(0, ctx.s.pagedScrollInFlightCount - 1);
      if (ctx.s.pagedScrollPendingCheck && ctx.s.pagedVaultMode && ctx.s.sessionState === "unlocked") {
        ctx.s.pagedScrollPendingCheck = false;
        ctx.f.renderVirtualItemWindow(false);
      }
    });
}

/**
 * Batch-fetches missing `ItemSummary` records in 512-ID chunks via `get_item_summaries` in
 * `pagedVaultMode` (used by Lookout and harvest-incident views) and records absent IDs in
 * `missingSummaryIds` to prevent repeated lookups.
 * @param {Array<string>} ids - Candidate item UUIDs needed in `itemsById`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once all available summaries are cached or the epoch changes.
 */
export async function ensureSummariesCachedForIds(ctx, ids) {
  if (!ctx.s.pagedVaultMode || ctx.s.sessionState !== "unlocked" || !Array.isArray(ids) || ids.length === 0) return;
  const missing = [];
  const seen = new Set();
  for (const id of ids) {
    if (id && !ctx.c.itemsById.has(id) && !ctx.c.missingSummaryIds.has(id) && !seen.has(id)) {
      seen.add(id);
      missing.push(id);
    }
  }
  if (missing.length === 0) return;
  const epoch = ctx.s.workspaceEpoch;
  for (let offset = 0; offset < missing.length; offset += 512) {
    const chunk = missing.slice(offset, offset + 512);
    try {
      const response = await ctx.invoke("get_item_summaries", { ids: chunk });
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      const returned = new Set();
      for (const item of response?.items || []) {
        ctx.c.itemsById.set(item.id, item);
        ctx.c.missingSummaryIds.delete(item.id);
        returned.add(item.id);
      }
      for (const requestedId of chunk) {
        if (!returned.has(requestedId)) {
          ctx.c.missingSummaryIds.add(requestedId);
        }
      }
    } catch (_error) {
      return;
    }
  }
}

/**
 * Performs an `O(1)` point refresh of a single mutated item via `get_item_summary` (updating the
 * local search index or re-querying the current 200-item paged viewport) without reloading a full
 * 50,000-item vault list.
 * @param {string} id - UUID of the created or modified vault item.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after updating summary caches, sidebar counts, and `#item-list`.
 */
export async function refreshSingleItemSummary(ctx, id) {
  if (!id || ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  if (ctx.s.pagedVaultMode) {
    try {
      const sumResp = await ctx.invoke("get_item_summary", { id }).catch(() => null);
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      if (sumResp?.item) {
        ctx.c.itemsById.set(sumResp.item.id, sumResp.item);
        ctx.c.missingSummaryIds.delete(sumResp.item.id);
      }
      await ctx.f.queryPagedVaultViewport({ includeSidebarMetrics: true, resetScroll: false });
      if (ctx.s.currentView === "files") ctx.f.populateFileParentSelect();
      return;
    } catch (_pagedErr) {
      // Fall back to full refreshItems below.
    }
  }
  try {
    const response = await ctx.invoke("get_item_summary", { id });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    if (response?.item) {
      ctx.f.upsertLocalItemSummary(response.item);
      if (ctx.s.currentView === "files") ctx.f.populateFileParentSelect();
      ctx.f.renderSidebar();
      ctx.f.renderItems();
      return;
    }
  } catch (_fallbackError) {
    // Fall back to full refresh if summary lookup failed or item vanished.
  }
  await ctx.f.refreshItems();
}

/**
 * Refreshes the vault item listing, automatically switching into `pagedVaultMode` (`query_items`)
 * when `currentStatus.item_count > PAGED_VAULT_THRESHOLD` (2,000) or fetching `list_items` and
 * rebuilding the local conjunctive search index for standard-sized vaults.
 * @param {Object} [options={}] - Refresh options (`deferRender` to coalesce parallel `refreshAll` renders).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once item state is synchronized for the active `workspaceEpoch`.
 */
export async function refreshItems(ctx, options = {}) {
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.itemsRefreshSeq;
  const usePaged = Number(ctx.s.currentStatus?.item_count || 0) > ctx.c.PAGED_VAULT_THRESHOLD;
  if (usePaged) {
    if (!ctx.s.pagedVaultMode) {
      ctx.s.pagedVaultMode = true;
      ctx.s.allItems = [];
      ctx.s.indexedEntries = [];
      ctx.c.itemArrayIndexById.clear();
      ctx.c.incomingLinksById.clear();
      ctx.s.cachedSortOrder = { sortBy: "", indices: [] };
    }
    const ok = await ctx.f.queryPagedVaultViewport({
      includeSidebarMetrics: true,
      resetScroll: false,
      deferDom: Boolean(options.deferRender)
    });
    if (!ok || epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.itemsRefreshSeq || ctx.s.sessionState !== "unlocked") return;
    if (!options.deferRender) {
      ctx.f.populateLocationSelects();
    }
    return;
  }
  if (ctx.s.pagedVaultMode) {
    ctx.s.pagedVaultMode = false;
    ctx.c.pagedWindowItems.clear();
    ctx.s.pagedTotalMatched = 0;
    ctx.s.pagedScopeTotal = 0;
    ctx.s.pagedTotalItems = 0;
  }
  const response = await ctx.invoke("list_items", { folderId: null });
  if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.itemsRefreshSeq || ctx.s.sessionState !== "unlocked") return;
  ctx.s.allItems = Array.isArray(response.items) ? response.items : [];
  if (!options.deferRender) {
    ctx.f.rebuildSearchIndex();
    ctx.f.populateLocationSelects();
    ctx.f.renderItems();
  }
}

/**
 * Updates `.selected` and `aria-selected` attributes across currently mounted `.item-row` DOM
 * nodes in `#item-list` without rebuilding the list.
 * @param {string|null} selectedId - UUID of the selected item, or `null` when cleared.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Toggles selection state on rendered `#item-list` children.
 */
export function syncSelectedItemRowHighlight(ctx, selectedId) {
  const list = ctx.byId("item-list");
  if (!list) return;
  for (const row of list.children) {
    if (!row.dataset?.itemId) continue;
    const isSelected = Boolean(selectedId && row.dataset.itemId === selectedId);
    row.classList.toggle("selected", isSelected);
    row.setAttribute("aria-selected", String(isSelected));
  }
}

/**
 * Constructs a single `.item-row` option element (offline brand/monogram avatar, title, favorite
 * star, subtitle, and expiry/2FA/attachment/size/folder badges) free of inline copy buttons or
 * row overflow menus.
 * @param {Object} item - Decrypted `ItemSummary` object to render.
 * @param {number} nowUnix - Current UNIX timestamp in seconds for live expiration badging.
 * @param {boolean} sortBySize - Whether size sorting is active (to show byte-size badges on fileless items).
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLDivElement} Accessible `.item-row` element wired for click and Enter/Space selection.
 */
export function buildItemRowElement(ctx, item, nowUnix, sortBySize) {
  const row = ctx.doc.createElement("div");
  row.className = "item-row";
  row.setAttribute("role", "option");
  row.tabIndex = 0;
  row.dataset.itemId = item.id;
  row.setAttribute("aria-selected", String(ctx.s.currentItem?.id === item.id));
  row.classList.toggle("selected", ctx.s.currentItem?.id === item.id);
  row.append(ctx.f.itemAvatar(item.item_type, false, item));
  const main = ctx.doc.createElement("div");
  main.className = "item-row-main";
  const title = ctx.doc.createElement("div");
  title.className = "item-row-title";
  const name = ctx.doc.createElement("span");
  name.textContent = item.title;
  title.append(name);
  if (item.favorite) {
    const star = ctx.doc.createElement("span");
    star.className = "favorite-mark";
    star.textContent = "★";
    star.title = "Favorite";
    title.append(star);
  }
  const subtitle = ctx.doc.createElement("div");
  subtitle.className = "item-row-subtitle";
  subtitle.textContent = item.subtitle || item.username || item.url || ctx.f.itemTypeLabel(item.item_type);
  main.append(title, subtitle);
  const badges = ctx.doc.createElement("div");
  badges.className = "item-row-badges";
  if (ctx.f.isItemExpired(item, nowUnix)) {
    const expiredBadge = ctx.f.makeBadge("Expired");
    expiredBadge.classList.add("expired-badge");
    badges.append(expiredBadge);
  }
  if (item.has_totp) badges.append(ctx.f.makeBadge("2FA"));
  if (item.attachment_count) {
    const sizeSuffix = item.attachment_bytes ? ` · ${ctx.f.formatBytes(item.attachment_bytes)}` : "";
    badges.append(ctx.f.makeBadge(`${item.attachment_count} file${item.attachment_count === 1 ? "" : "s"}${sizeSuffix}`));
  } else if (sortBySize) {
    const sizeBadge = ctx.f.makeBadge(ctx.f.formatBytes(ctx.f.itemTotalBytes(item)));
    sizeBadge.classList.add("size-badge");
    badges.append(sizeBadge);
  }
  if (item.personal_folder_id) badges.append(ctx.f.makeBadge(ctx.f.personalFolderName(item.personal_folder_id)));
  if (item.folder_id) badges.append(ctx.f.makeBadge(ctx.f.folderName(item.folder_id)));
  main.append(badges);
  row.append(main);
  row.addEventListener("click", () => {
    ctx.f.selectItem(item.id);
  });
  row.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      ctx.f.selectItem(item.id);
    }
  });
  return row;
}

/**
 * Renders a constant-DOM virtualized slice of `.item-row` elements inside `#item-list` using a
 * 60 px row pitch (`VIRTUAL_ROW_PITCH_PX`) and 24-row overscan (`VIRTUAL_OVERSCAN_ROWS`) for
 * both `pagedVaultMode` and >1,000-item local lists.
 * @param {boolean} [force=false] - Whether to bypass the 8-row scroll hysteresis check and re-render immediately.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#item-list` top/bottom spacer padding and visible row children.
 */
export function renderVirtualItemWindow(ctx, force = false) {
  const list = ctx.byId("item-list");
  if (!list) return;
  if (ctx.s.pagedVaultMode) {
    if (ctx.s.pagedTotalMatched <= 0) return;
    const scrollTop = Math.max(0, Number(list.scrollTop) || 0);
    const viewportPx = Math.max(360, Number(list.clientHeight) || 720);
    const firstVisible = Math.floor(scrollTop / ctx.c.VIRTUAL_ROW_PITCH_PX);
    const visibleCount = Math.ceil(viewportPx / ctx.c.VIRTUAL_ROW_PITCH_PX);
    const nextStart = Math.max(0, firstVisible - ctx.c.VIRTUAL_OVERSCAN_ROWS);
    const nextEnd = Math.min(ctx.s.pagedTotalMatched, firstVisible + visibleCount + ctx.c.VIRTUAL_OVERSCAN_ROWS);
    let missingAny = false;
    for (let idx = nextStart; idx < nextEnd; idx += 1) {
      if (!ctx.c.pagedWindowItems.has(idx)) {
        missingAny = true;
        break;
      }
    }
    if (missingAny) {
      ctx.f.fetchPagedScrollWindow(Math.max(0, firstVisible - 60));
    }
    if (!force && !missingAny && Math.abs(nextStart - ctx.s.virtualStartIndex) < 8 && nextEnd <= ctx.s.virtualEndIndex && nextStart >= ctx.s.virtualStartIndex) {
      return;
    }
    const nowUnix = Math.floor(Date.now() / 1000);
    const sortBySize = ctx.s.desktopPreferences.sort_by === "size_desc" || ctx.s.desktopPreferences.sort_by === "size_asc";
    const nodes = [];
    let firstPresent = -1;
    let lastPresent = -1;
    for (let idx = nextStart; idx < nextEnd; idx += 1) {
      const item = ctx.c.pagedWindowItems.get(idx);
      if (!item) {
        if (firstPresent >= 0) break;
        continue;
      }
      if (firstPresent < 0) firstPresent = idx;
      lastPresent = idx;
      nodes.push(ctx.f.buildItemRowElement(item, nowUnix, sortBySize));
    }
    if (firstPresent >= 0) {
      ctx.s.virtualStartIndex = firstPresent;
      ctx.s.virtualEndIndex = lastPresent + 1;
      ctx.s.renderedItemCount = ctx.s.virtualEndIndex;
      list.style.paddingTop = `${4 + firstPresent * ctx.c.VIRTUAL_ROW_PITCH_PX}px`;
      list.style.paddingBottom = `${18 + (ctx.s.pagedTotalMatched - (lastPresent + 1)) * ctx.c.VIRTUAL_ROW_PITCH_PX}px`;
      list.replaceChildren(...nodes);
    } else {
      ctx.s.virtualStartIndex = nextStart;
      ctx.s.virtualEndIndex = nextStart;
      list.style.paddingTop = `${4 + nextStart * ctx.c.VIRTUAL_ROW_PITCH_PX}px`;
      list.style.paddingBottom = `${18 + Math.max(0, ctx.s.pagedTotalMatched - nextStart) * ctx.c.VIRTUAL_ROW_PITCH_PX}px`;
      ctx.f.clearChildren(list);
    }
    return;
  }
  if (ctx.s.filteredItems.length <= ctx.c.VIRTUAL_LIST_THRESHOLD) return;
  const scrollTop = Math.max(0, Number(list.scrollTop) || 0);
  const viewportPx = Math.max(360, Number(list.clientHeight) || 720);
  const firstVisible = Math.floor(scrollTop / ctx.c.VIRTUAL_ROW_PITCH_PX);
  const visibleCount = Math.ceil(viewportPx / ctx.c.VIRTUAL_ROW_PITCH_PX);
  const nextStart = Math.max(0, firstVisible - ctx.c.VIRTUAL_OVERSCAN_ROWS);
  const nextEnd = Math.min(ctx.s.filteredItems.length, firstVisible + visibleCount + ctx.c.VIRTUAL_OVERSCAN_ROWS);
  if (!force && Math.abs(nextStart - ctx.s.virtualStartIndex) < 8 && nextEnd <= ctx.s.virtualEndIndex && nextStart >= ctx.s.virtualStartIndex) {
    return;
  }
  ctx.s.virtualStartIndex = nextStart;
  ctx.s.virtualEndIndex = nextEnd;
  ctx.s.renderedItemCount = nextEnd;
  const nowUnix = Math.floor(Date.now() / 1000);
  const sortBySize = ctx.s.desktopPreferences.sort_by === "size_desc" || ctx.s.desktopPreferences.sort_by === "size_asc";
  const nodes = [];
  for (let idx = ctx.s.virtualStartIndex; idx < ctx.s.virtualEndIndex; idx += 1) {
    nodes.push(ctx.f.buildItemRowElement(ctx.s.filteredItems[idx], nowUnix, sortBySize));
  }
  list.style.paddingTop = `${4 + ctx.s.virtualStartIndex * ctx.c.VIRTUAL_ROW_PITCH_PX}px`;
  list.style.paddingBottom = `${18 + (ctx.s.filteredItems.length - ctx.s.virtualEndIndex) * ctx.c.VIRTUAL_ROW_PITCH_PX}px`;
  list.replaceChildren(...nodes);
}

/**
 * Appends the next 200-item batch (`ITEM_RENDER_BATCH_SIZE`) of `.item-row` elements to
 * `#item-list` when `filteredItems.length <= VIRTUAL_LIST_THRESHOLD` (1,000 items).
 * @param {number|null} [minTargetCount=null] - Optional minimum total row count to ensure is rendered (e.g. around a selected item).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Appends `.item-row` nodes and advances `renderedItemCount`.
 */
export function appendNextItemBatch(ctx, minTargetCount = null) {
  const list = ctx.byId("item-list");
  if (!list || ctx.s.filteredItems.length > ctx.c.VIRTUAL_LIST_THRESHOLD || ctx.s.renderedItemCount >= ctx.s.filteredItems.length) return;
  const nowUnix = Math.floor(Date.now() / 1000);
  const sortBySize = ctx.s.desktopPreferences.sort_by === "size_desc" || ctx.s.desktopPreferences.sort_by === "size_asc";
  const target = Math.min(
    ctx.s.filteredItems.length,
    Math.max(ctx.s.renderedItemCount + ctx.c.ITEM_RENDER_BATCH_SIZE, minTargetCount || 0)
  );
  const batch = [];
  for (let idx = ctx.s.renderedItemCount; idx < target; idx += 1) {
    batch.push(ctx.f.buildItemRowElement(ctx.s.filteredItems[idx], nowUnix, sortBySize));
  }
  if (batch.length > 0) list.append(...batch);
  ctx.s.renderedItemCount = target;
}

/**
 * Filters, sorts, and renders `#item-list` along with empty states, scope captions, item counts,
 * Trash purge controls, and quick-filter pill states, using paged viewport queries in
 * `pagedVaultMode`, 60 px virtualization above 1,000 items, or 200-item incremental batches below.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes `#vault-view` list DOM with active filters and search input.
 */
export function renderItems(ctx) {
  const searchValue = ctx.byId("item-search").value;
  ctx.byId("clear-search").hidden = searchValue.length === 0;
  if (ctx.s.pagedVaultMode) {
    ctx.byId("active-scope-label").textContent = ctx.f.scopeLabel();
    ctx.byId("reset-filters").hidden = !searchValue && ctx.s.activeScope.kind === "all" && ctx.c.quickFilters.size === 0;
    ctx.doc.querySelectorAll("[data-quick-filter]").forEach((button) => {
      button.classList.toggle("active", ctx.c.quickFilters.has(button.dataset.quickFilter));
    });
    ctx.f.queryPagedVaultViewport({
      resetScroll: true,
      includeSidebarMetrics: false
    }).catch((error) => ctx.f.notify(ctx.f.friendlyError(error), true));
    return;
  }
  ctx.s.filteredItems = ctx.f.filteredVaultItems();
  const list = ctx.byId("item-list");
  ctx.f.clearChildren(list);
  ctx.s.renderedItemCount = 0;
  ctx.s.virtualStartIndex = 0;
  ctx.s.virtualEndIndex = 0;
  const useVirtual = ctx.s.filteredItems.length > ctx.c.VIRTUAL_LIST_THRESHOLD;
  list.classList.toggle("virtualized-list", useVirtual);
  if (useVirtual) {
    ctx.f.renderVirtualItemWindow(true);
  } else {
    list.style.paddingTop = "";
    list.style.paddingBottom = "";
    const selectedIdx = ctx.s.currentItem ? ctx.s.filteredItems.findIndex((entry) => entry.id === ctx.s.currentItem.id) : -1;
    const initialTarget = selectedIdx >= ctx.c.ITEM_RENDER_BATCH_SIZE ? selectedIdx + 40 : ctx.c.ITEM_RENDER_BATCH_SIZE;
    ctx.f.appendNextItemBatch(initialTarget);
  }
  const showEmpty = ctx.s.allItems.length === 0 && ctx.s.activeScope.kind === "all" && ctx.byId("item-form").hidden;
  ctx.byId("vault-empty").hidden = !showEmpty;
  ctx.byId("vault-content").hidden = showEmpty;
  ctx.byId("filtered-empty").hidden = !(ctx.s.allItems.length > 0 && ctx.s.filteredItems.length === 0);
  ctx.byId("item-list").hidden = ctx.s.filteredItems.length === 0;
  const scopeTotal = ctx.s.activeScope.kind === "trash" ? ctx.s.sidebarMetrics.trashCount : ctx.s.sidebarMetrics.activeCount;
  const filtering = Boolean(searchValue.trim()) || ctx.c.quickFilters.size > 0 || !["all", "trash"].includes(ctx.s.activeScope.kind);
  ctx.byId("item-count").textContent = filtering && ctx.s.filteredItems.length !== scopeTotal
    ? `${ctx.s.filteredItems.length} of ${scopeTotal} items`
    : `${ctx.s.filteredItems.length} item${ctx.s.filteredItems.length === 1 ? "" : "s"}`;
  ctx.byId("active-scope-label").textContent = ctx.f.scopeLabel();
  ctx.byId("reset-filters").hidden = !searchValue && ctx.s.activeScope.kind === "all" && ctx.c.quickFilters.size === 0;
  ctx.byId("empty-trash").hidden = ctx.s.activeScope.kind !== "trash" || ctx.s.filteredItems.length === 0;
  ctx.doc.querySelectorAll("[data-quick-filter]").forEach((button) => button.classList.toggle("active", ctx.c.quickFilters.has(button.dataset.quickFilter)));
  if (!ctx.byId("vault-empty").hidden) ctx.byId("vault-content").hidden = true;
  else ctx.byId("vault-content").hidden = false;
}

/**
 * Fetches unrevealed metadata for vault item `id` (`get_item` with `reveal: false`), guarding any
 * unsaved `#item-form` draft and verifying `detailGeneration` and active/Trash scope alignment
 * before rendering the read-only Inspector.
 * @param {string} id - Vault item UUID to inspect.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft confirmation was already satisfied.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `#inspector-content` and selection highlights are updated.
 */
export async function selectItem(ctx, id, skipUnsavedGuard = false) {
  if (!skipUnsavedGuard && ctx.f.hasDirtyOpenItemForm()) {
    ctx.f.guardUnsavedItemDraft(() => ctx.f.selectItem(id, true));
    return;
  }
  ctx.f.scrubDetail();
  const generation = ctx.s.detailGeneration;
  ctx.f.clearNotices();
  try {
    const response = await ctx.invoke("get_item", { id, reveal: false });
    if (generation !== ctx.s.detailGeneration || ctx.s.sessionState !== "unlocked" || ctx.s.currentView !== "vault") return;
    const itemTrashed = response.item?.trashed_at_unix != null;
    if ((ctx.s.activeScope.kind === "trash") !== itemTrashed) {
      return;
    }
    ctx.s.currentItem = response.item;
    ctx.f.updatePagedSelectionNeighborsFromCache(ctx.s.currentItem.id);
    ctx.f.startTotp();
    ctx.f.renderInspector();
    ctx.f.syncSelectedItemRowHighlight(ctx.s.currentItem.id);
  } catch (error) {
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(id, () => ctx.f.selectItem(id, true));
      return;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Populates an unmodified empty secret `<input>` / `<textarea>` with a newly revealed secret
 * string and marks `dataset.present = "true"`.
 * @param {string} id - DOM ID of the target secret control.
 * @param {string|null|undefined} value - Plaintext secret fetched from `coyoted`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Writes `value` into the clean input without marking it user-dirtied.
 */
export function revealCleanInput(ctx, id, value) {
  const input = ctx.byId(id);
  if (input.dataset.dirty !== "true" && input.value === "" && value !== null && value !== undefined) {
    input.value = value;
    input.dataset.present = "true";
  }
}

/**
 * Fetches a single stored secret field from `coyoted` via `reveal_item_secret` when the user
 * clicks an eye toggle inside `#item-form`, checks Velocity Guard posture, and populates the
 * input only if `detailGeneration` and `currentItem` still match.
 * @param {string} inputId - DOM ID of the secret input being revealed in `#item-form`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<boolean>} Resolves to `true` if the secret was revealed into the input; otherwise `false`.
 */
export async function revealSelected(ctx, inputId) {
  if (!ctx.s.currentItem) return false;
  const input = ctx.byId(inputId);
  const field = ctx.f.copyFieldNameForInput(input);
  if (!field) return false;
  const targetId = ctx.s.currentItem.id;
  const generation = ctx.s.detailGeneration;
  try {
    const value = await ctx.invoke("reveal_item_secret", { id: targetId, field });
    ctx.f.checkVelocityAfterSecretAccess();
    if (generation !== ctx.s.detailGeneration || ctx.s.currentItem?.id !== targetId || ctx.s.sessionState !== "unlocked") return false;
    ctx.f.revealCleanInput(inputId, value);
    return true;
  } catch (error) {
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(targetId, () => ctx.f.revealSelected(inputId));
      return false;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
    return false;
  }
}

/**
 * Synchronizes `aria-pressed`, accessible tooltip/label text, and open/slashed eye SVG icons on
 * the Inspector `#reveal-totp` button.
 * @param {boolean} revealed - Whether live 2FA digits are currently revealed.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#reveal-totp` attributes and icon visibility.
 */
export function syncTotpEyeIcon(ctx, revealed) {
  const button = ctx.byId("reveal-totp");
  if (!button) return;
  button.setAttribute("aria-pressed", String(revealed));
  button.setAttribute("aria-label", revealed ? "Hide 2FA code" : "Show 2FA code");
  button.title = revealed ? "Hide 2FA code" : "Show 2FA code";
  const openIcon = button.querySelector(".eye-open");
  const offIcon = button.querySelector(".eye-off");
  if (openIcon) openIcon.hidden = revealed;
  if (offIcon) offIcon.hidden = !revealed;
}

/**
 * Clears the Inspector TOTP countdown interval, discards `totpSnapshot`, resets `#totp-code` to
 * masked bullets (`••• •••`), and hides `#live-totp`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Stops live 2FA timers and scrubs TOTP digits from the Inspector DOM.
 */
export function stopTotp(ctx) {
  if (ctx.s.totpTimer) clearInterval(ctx.s.totpTimer);
  ctx.s.totpTimer = null;
  ctx.s.totpSnapshot = null;
  ctx.s.totpExpiresAtMs = 0;
  ctx.s.totpRefreshing = false;
  ctx.s.totpRevealed = false;
  ctx.f.syncTotpEyeIcon(false);
  if (ctx.byId("live-totp")) ctx.byId("live-totp").hidden = true;
  if (ctx.byId("totp-code")) ctx.byId("totp-code").textContent = "••• •••";
  if (ctx.byId("totp-issuer")) ctx.byId("totp-issuer").textContent = "Authenticator · Click eye to show or copy";
  if (ctx.byId("totp-countdown")) ctx.byId("totp-countdown").textContent = "2FA";
  if (ctx.byId("totp-progress-bar")) ctx.byId("totp-progress-bar").style.width = "0%";
}

/**
 * Formats and renders the active 6- or 8-digit live TOTP code, issuer caption, remaining seconds,
 * and progress bar width inside `#live-totp` while `totpRevealed` is true.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#totp-code`, `#totp-issuer`, `#totp-countdown`, and `#totp-progress-bar`.
 */
export function renderTotpSnapshot(ctx) {
  if (!ctx.s.totpSnapshot || !ctx.s.totpRevealed) return;
  const code = ctx.s.totpSnapshot.code || "";
  ctx.byId("totp-code").textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;
  ctx.byId("totp-issuer").textContent = ctx.s.totpSnapshot.issuer || ctx.s.currentItem?.title || "Authenticator";
  ctx.byId("totp-countdown").textContent = `${ctx.s.totpSnapshot.seconds_remaining}s`;
  ctx.byId("totp-progress-bar").style.width = `${Math.max(0, Math.min(100, ctx.s.totpSnapshot.seconds_remaining / ctx.s.totpSnapshot.period * 100))}%`;
}

/**
 * Requests a fresh TOTP code snapshot from `coyoted` via `generate_totp` for `currentItem`,
 * triggers a Velocity Guard status check, and updates `#live-totp` if revealed.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<boolean>} Resolves to `true` when a valid snapshot is stored for `currentItem`; otherwise `false`.
 */
export async function refreshTotpCode(ctx) {
  if (!ctx.s.currentItem?.has_totp || ctx.s.sessionState !== "unlocked" || ctx.s.totpRefreshing) return false;
  ctx.s.totpRefreshing = true;
  const id = ctx.s.currentItem.id;
  const generation = ctx.s.detailGeneration;
  try {
    const snapshot = await ctx.invoke("generate_totp", { id });
    ctx.f.checkVelocityAfterSecretAccess();
    if (generation !== ctx.s.detailGeneration || !ctx.s.currentItem || ctx.s.currentItem.id !== id || ctx.s.sessionState !== "unlocked") return false;
    ctx.s.totpSnapshot = snapshot;
    ctx.s.totpExpiresAtMs = Date.now() + snapshot.seconds_remaining * 1000;
    if (ctx.s.totpRevealed) ctx.f.renderTotpSnapshot();
    return true;
  } catch (error) {
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(id, () => ctx.f.refreshTotpCode());
      return false;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
    if (!ctx.s.totpRevealed || ctx.s.sessionState !== "unlocked" || !ctx.s.currentItem?.has_totp) {
      ctx.f.stopTotp();
    }
    return false;
  } finally {
    ctx.s.totpRefreshing = false;
  }
}

/**
 * Prepares the `#live-totp` banner in its masked state (`••• •••`) when `currentItem.has_totp` is
 * true without fetching live TOTP digits until an explicit user reveal or copy gesture.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Resets prior TOTP timers and un-hides `#live-totp` in masked mode when applicable.
 */
export function startTotp(ctx) {
  ctx.f.stopTotp();
  if (!ctx.s.currentItem?.has_totp || ctx.s.sessionState !== "unlocked") return;
  ctx.byId("live-totp").hidden = false;
  ctx.byId("totp-issuer").textContent = `${ctx.s.currentItem.title || "Authenticator"} · Click eye to show or copy`;
}

/**
 * Toggles live 2FA visibility in the Inspector: scrubs digits and stops the 1-second timer when
 * hiding, or fetches `refreshTotpCode()` and starts automatic period rollover updates when revealing.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once TOTP reveal state and countdown timers are updated.
 */
export async function toggleTotpReveal(ctx) {
  if (!ctx.s.currentItem?.has_totp || ctx.s.sessionState !== "unlocked") return;
  if (ctx.s.totpRevealed) {
    if (ctx.s.totpTimer) clearInterval(ctx.s.totpTimer);
    ctx.s.totpTimer = null;
    ctx.s.totpSnapshot = null;
    ctx.s.totpExpiresAtMs = 0;
    ctx.s.totpRevealed = false;
    ctx.f.syncTotpEyeIcon(false);
    ctx.byId("totp-code").textContent = "••• •••";
    ctx.byId("totp-issuer").textContent = `${ctx.s.currentItem.title || "Authenticator"} · Click eye to show or copy`;
    ctx.byId("totp-countdown").textContent = "2FA";
    ctx.byId("totp-progress-bar").style.width = "0%";
    return;
  }
  ctx.s.totpRevealed = true;
  ctx.f.syncTotpEyeIcon(true);
  const ok = await ctx.f.refreshTotpCode();
  if (!ok || !ctx.s.totpRevealed) return;
  if (ctx.s.totpTimer) clearInterval(ctx.s.totpTimer);
  ctx.s.totpTimer = setInterval(() => {
    if (!ctx.s.totpRevealed || !ctx.s.totpSnapshot || !ctx.s.currentItem?.has_totp || ctx.s.sessionState !== "unlocked") return;
    const remaining = Math.ceil((ctx.s.totpExpiresAtMs - Date.now()) / 1000);
    if (remaining <= 0) ctx.f.refreshTotpCode();
    else {
      ctx.s.totpSnapshot.seconds_remaining = remaining;
      ctx.f.renderTotpSnapshot();
    }
  }, 1000);
}

/**
 * Fetches previous passwords for `currentItem` via `get_password_history` when
 * `#password-history-panel` is expanded, rendering masked readonly inputs with eye toggles,
 * concealed clipboard copy buttons, and one-click form restore actions.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after rendering `#password-history-list` and checking Velocity Guard state.
 */
export async function loadPasswordHistory(ctx) {
  if (!ctx.s.currentItem || ctx.s.historyLoaded || !ctx.byId("password-history-panel").open) return;
  const targetId = ctx.s.currentItem.id;
  const generation = ctx.s.detailGeneration;
  try {
    const response = await ctx.invoke("get_password_history", { id: targetId });
    ctx.f.checkVelocityAfterSecretAccess();
    if (generation !== ctx.s.detailGeneration || ctx.s.sessionState !== "unlocked" || ctx.s.currentView !== "vault" || ctx.s.currentItem?.id !== targetId || !ctx.byId("password-history-panel").open) return;
    const list = ctx.byId("password-history-list");
    ctx.f.scrubDynamicFieldInputs(list);
    ctx.f.clearChildren(list);
    for (const entry of response.entries) {
      const container = ctx.doc.createElement("div");
      container.className = "history-entry";
      const timestamp = ctx.doc.createElement("time");
      timestamp.textContent = new Date(entry.replaced_at_unix * 1000).toLocaleString();
      const field = ctx.doc.createElement("div");
      field.className = "password-field";
      const input = ctx.doc.createElement("input");
      input.type = "password";
      input.readOnly = true;
      input.value = entry.password;
      input.dataset.secret = "true";
      input.setAttribute("aria-label", "Previous password");
      field.append(input, ctx.f.makeEyeToggle(input));
      const actions = ctx.doc.createElement("div");
      actions.className = "row";
      actions.append(
        ctx.f.makeButton("Copy", () => ctx.f.copy_secret(entry.password, `Previous password copied; clipboard clears in ${ctx.s.desktopPreferences.clipboard_clear_seconds} seconds.`), "icon")
      );
      if (ctx.s.currentItem.trashed_at_unix == null && ["login", "ssh_key", "api_credential"].includes(ctx.s.currentItem.item_type)) actions.append(
        ctx.f.makeButton("Restore", () => {
          ctx.f.editCurrentItem();
          const password = ctx.byId("item-password");
          password.value = entry.password;
          password.dataset.dirty = "true";
          ctx.s.itemFormDirty = true;
          ctx.f.setPasswordVisibility(password, true);
          ctx.f.notify("Restored previous password into form — click Save to apply.");
        }, "secondary")
      );
      container.append(timestamp, field, actions);
      list.append(container);
    }
    ctx.s.historyLoaded = true;
  } catch (error) {
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(targetId, () => ctx.f.loadPasswordHistory());
      return;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Returns the logical byte size of a vault item for size sorting and Inspector metadata, using
 * daemon-computed `total_size_bytes` when present or summing attached active file bytes and text fields.
 * @param {Object|null} item - Vault item summary or full item record.
 * @param {object} ctx - Per-window controller context.
 * @returns {number} Total logical byte footprint of the item and its active attachments.
 */
export function itemTotalBytes(ctx, item) {
  if (!item) return 0;
  if (typeof item.total_size_bytes === "number" && Number.isFinite(item.total_size_bytes)) {
    return item.total_size_bytes;
  }
  const attached = ctx.s.allFiles
    .filter((file) => file.parent_id === item.id && file.trashed_at_unix == null)
    .reduce((sum, file) => sum + Number(file.byte_len || 0), 0);
  const logical = (item.title?.length || 0) + (item.username?.length || 0) + (item.url?.length || 0) + (item.notes?.length || 0);
  return attached + logical;
}

/**
 * Computes the UNIX expiration timestamp (in seconds) for an item from `item.expires_at_unix`,
 * `api_credential` `details.expires_at_unix`, or the last UTC second of a `payment_card` expiry month.
 * @param {Object|null} item - Vault item summary or full item record.
 * @param {object} ctx - Per-window controller context.
 * @returns {number|null} Expiration UNIX timestamp in seconds, or `null` if non-expiring.
 */
export function itemExpiresAtUnix(ctx, item) {
  if (!item) return null;
  if (typeof item.expires_at_unix === "number" && Number.isFinite(item.expires_at_unix)) {
    return item.expires_at_unix;
  }
  const details = item.details;
  if (item.item_type === "api_credential" && typeof details?.expires_at_unix === "number") {
    return details.expires_at_unix;
  }
  if (item.item_type === "payment_card" && details?.expiry_year && details?.expiry_month) {
    const year = Number(details.expiry_year);
    const month = Number(details.expiry_month);
    if (Number.isInteger(year) && Number.isInteger(month) && month >= 1 && month <= 12) {
      return Math.floor(Date.UTC(year, month, 0, 23, 59, 59) / 1000);
    }
  }
  return null;
}

/**
 * Determines whether a payment card or API credential has passed its expiration timestamp as of `nowUnix`.
 * @param {Object|null} item - Vault item summary or full item record.
 * @param {number} [nowUnix=Math.floor(Date.now() / 1000)] - Reference UNIX timestamp in seconds.
 * @param {object} ctx - Per-window controller context.
 * @returns {boolean} `true` if the item has a finite expiration timestamp `<= nowUnix`; otherwise `false`.
 */
export function isItemExpired(ctx, item, nowUnix = Math.floor(Date.now() / 1000)) {
  const expiresAt = ctx.f.itemExpiresAtUnix(item);
  return expiresAt !== null && expiresAt <= nowUnix;
}

/**
 * Extracts a lowercased hostname (or bracket-stripped IPv6 literal) without scheme, credentials,
 * port, or path from a raw URL string for offline brand matching and search indexing.
 * @param {string|null|undefined} rawUrl - Raw item URL or endpoint string.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Normalized lowercase host token, or `""` if none is present.
 */
export function extractUrlHost(ctx, rawUrl) {
  if (!rawUrl) return "";
  const trimmed = String(rawUrl).trim().toLocaleLowerCase();
  if (!trimmed || ctx.f.isBareUrlSchemeOnly(trimmed)) return "";
  const withoutScheme = trimmed.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  const authority = withoutScheme.split(/[/?#]/)[0] || "";
  const hostPort = authority.includes("@") ? authority.split("@").pop() : authority;
  if (!hostPort) return "";
  if (hostPort.startsWith("[")) {
    const endBracket = hostPort.indexOf("]");
    return endBracket > 1 ? hostPort.slice(1, endBracket) : hostPort.replace(/^\[|\]$/g, "");
  }
  return hostPort.replace(/:\d+$/, "");
}

/**
 * Returns space-delimited search keyword synonyms for a vault item category so natural queries
 * like `"card"`, `"token"`, or `"ed25519"` match relevant item types.
 * @param {string} itemType - Internal vault item category code.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Lowercase space-separated alias keywords for `itemType`.
 */
export function itemTypeSearchAliases(ctx, itemType) {
  return ({
    login: "login password account website site",
    payment_card: "card payment credit debit visa mastercard amex",
    secure_note: "note secure memo",
    identity: "identity passport ssn address person profile",
    ssh_key: "ssh key ed25519 ecdsa nistp256 nistp384 pubkey keypair",
    api_credential: "api token key credential secret access"
  })[itemType] || "item";
}

/**
 * Splits text into lowercase Unicode alphanumeric/dot/underscore/hyphen word tokens for prefix
 * scoring and brand keyword matching.
 * @param {string|null|undefined} text - Input string to tokenize.
 * @param {object} ctx - Per-window controller context.
 * @returns {Array<string>} Non-empty lowercase word tokens.
 */
export function tokenizeWords(ctx, text) {
  if (!text) return [];
  return String(text)
    .toLocaleLowerCase()
    .split(/[^\p{L}\p{N}._-]+/u)
    .filter(Boolean);
}

/**
 * Rebuilds the `personalFolderNameById` and `sharedFolderNameById` lookup `Map`s from
 * `allPersonalFolders` and `allFolders` for `O(1)` folder name resolution during rendering and indexing.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Repopulates `personalFolderNameById` and `sharedFolderNameById`.
 */
export function syncFolderNameCaches(ctx) {
  ctx.c.personalFolderNameById.clear();
  for (const folder of ctx.s.allPersonalFolders) {
    ctx.c.personalFolderNameById.set(folder.folder_id, folder.name);
  }
  ctx.c.sharedFolderNameById.clear();
  for (const folder of ctx.s.allFolders) {
    ctx.c.sharedFolderNameById.set(folder.folder_id, folder.name);
  }
}

/**
 * Pre-computes normalized lowercase title words, URL host segments, username, tags, personal and
 * shared folder names, custom-field labels, and category aliases for fast conjunctive local search.
 * @param {Object} item - Vault `ItemSummary` or item object to index.
 * @param {object} ctx - Per-window controller context.
 * @returns {Object} Pre-indexed search entry stored in `indexedEntries`.
 */
export function buildIndexedEntryForItem(ctx, item) {
  const titleLower = (item.title || "").toLocaleLowerCase();
  const titleWords = ctx.f.tokenizeWords(titleLower);
  const urlLower = (item.url || "").toLocaleLowerCase();
  const hostLower = ctx.f.extractUrlHost(item.url);
  const hostParts = hostLower.split(".").filter(Boolean);
  const usernameLower = (item.username || "").toLocaleLowerCase();
  const subtitleLower = (item.subtitle || "").toLocaleLowerCase();
  const tagsLower = (item.tags || []).map((tag) => String(tag).toLocaleLowerCase());
  const personalLower = item.personal_folder_id
    ? (ctx.c.personalFolderNameById.get(item.personal_folder_id) || ctx.f.personalFolderName(item.personal_folder_id)).toLocaleLowerCase()
    : "";
  const sharedLower = item.folder_id
    ? (ctx.c.sharedFolderNameById.get(item.folder_id) || ctx.f.folderName(item.folder_id)).toLocaleLowerCase()
    : "";
  const folderLower = `${personalLower} ${sharedLower}`.trim();
  const customLabels = Array.isArray(item.custom_field_labels)
    ? item.custom_field_labels
    : (item.custom_fields || []).map((field) => field.label || "");
  const customLabelsLower = customLabels.join(" ").toLocaleLowerCase();
  const typeAliases = `${ctx.f.itemTypeLabel(item.item_type).toLocaleLowerCase()} ${ctx.f.itemTypeSearchAliases(item.item_type)}`;
  const aliasTokens = typeAliases.split(/\s+/).filter(Boolean);
  const searchBlob = `${titleLower} ${hostLower} ${urlLower} ${usernameLower} ${subtitleLower} ${tagsLower.join(" ")} ${folderLower} ${customLabelsLower} ${typeAliases}`;
  return {
    titleLower,
    titleWords,
    urlLower,
    hostLower,
    hostParts,
    usernameLower,
    subtitleLower,
    tagsLower,
    folderLower,
    customLabelsLower,
    typeAliases,
    aliasTokens,
    searchBlob
  };
}

/**
 * Incrementally adjusts `sidebarMetrics` counters (active, favorite, trash, category, personal
 * folder, and tag counts) by `delta` (`+1` or `-1`) during index builds and `O(1)` point updates.
 * @param {Object|null} item - Item summary being added to or removed from metrics.
 * @param {number} delta - Signed count delta (`+1` when adding, `-1` when removing).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Mutates `sidebarMetrics` counts in place.
 */
export function adjustSidebarMetricsForItem(ctx, item, delta) {
  if (!item) return;
  if (item.trashed_at_unix != null) {
    ctx.s.sidebarMetrics.trashCount = Math.max(0, ctx.s.sidebarMetrics.trashCount + delta);
    return;
  }
  ctx.s.sidebarMetrics.activeCount = Math.max(0, ctx.s.sidebarMetrics.activeCount + delta);
  if (item.favorite) {
    ctx.s.sidebarMetrics.favoriteCount = Math.max(0, ctx.s.sidebarMetrics.favoriteCount + delta);
  }
  const prevCat = ctx.s.sidebarMetrics.byCategory.get(item.item_type) || 0;
  ctx.s.sidebarMetrics.byCategory.set(item.item_type, Math.max(0, prevCat + delta));
  if (item.personal_folder_id) {
    const prevPf = ctx.s.sidebarMetrics.byPersonalFolder.get(item.personal_folder_id) || 0;
    ctx.s.sidebarMetrics.byPersonalFolder.set(item.personal_folder_id, Math.max(0, prevPf + delta));
  }
  for (const tag of item.tags || []) {
    const nextCount = (ctx.s.sidebarMetrics.tagCounts.get(tag) || 0) + delta;
    if (nextCount <= 0) ctx.s.sidebarMetrics.tagCounts.delete(tag);
    else ctx.s.sidebarMetrics.tagCounts.set(tag, nextCount);
  }
}

/**
 * Sorts active `[tag, count]` pairs in `sidebarMetrics.tagCounts` using `TITLE_COLLATOR` and
 * stores the ordered array in `sidebarMetrics.sortedTags`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `sidebarMetrics.sortedTags`.
 */
export function finalizeSortedSidebarTags(ctx) {
  ctx.s.sidebarMetrics.sortedTags = [...ctx.s.sidebarMetrics.tagCounts.entries()]
    .sort(([left], [right]) => ctx.c.TITLE_COLLATOR.compare(left, right));
}

/**
 * Records reverse item-link edges (`targetId -> [sourceItemId, ...]`) in `incomingLinksById` from
 * `item.linked_item_ids` so the Inspector can display `"Linked from"` relationships in `O(1)`.
 * @param {Object} item - Item summary whose outbound `linked_item_ids` should be registered.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Inserts `item.id` into `incomingLinksById` adjacency lists.
 */
export function registerIncomingLinksForItem(ctx, item) {
  for (const targetId of item.linked_item_ids || []) {
    let sources = ctx.c.incomingLinksById.get(targetId);
    if (!sources) {
      sources = [];
      ctx.c.incomingLinksById.set(targetId, sources);
    }
    if (!sources.includes(item.id)) sources.push(item.id);
  }
}

/**
 * Removes reverse item-link edges originating from `item.id` out of `incomingLinksById` prior to
 * replacing or deleting an item summary in local-index mode.
 * @param {Object|null} item - Previous item summary whose outbound links are being retired.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Prunes `item.id` from `incomingLinksById`.
 */
export function unregisterIncomingLinksForItem(ctx, item) {
  for (const targetId of item?.linked_item_ids || []) {
    const sources = ctx.c.incomingLinksById.get(targetId);
    if (!sources) continue;
    const filtered = sources.filter((sourceId) => sourceId !== item.id);
    if (filtered.length === 0) ctx.c.incomingLinksById.delete(targetId);
    else ctx.c.incomingLinksById.set(targetId, filtered);
  }
}

/**
 * Rebuilds `itemsById`, `itemArrayIndexById`, `incomingLinksById`, `indexedEntries`, and
 * `sidebarMetrics` across `allItems` in a single linear pass and invalidates `cachedSortOrder`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Recomputes all client-side search indices and sidebar aggregates.
 */
export function rebuildSearchIndex(ctx) {
  ctx.f.syncFolderNameCaches();
  ctx.c.itemsById.clear();
  ctx.c.itemArrayIndexById.clear();
  ctx.c.incomingLinksById.clear();
  ctx.s.indexedEntries = new Array(ctx.s.allItems.length);
  ctx.s.sidebarMetrics = {
    activeCount: 0,
    favoriteCount: 0,
    trashCount: 0,
    byCategory: new Map(),
    byPersonalFolder: new Map(),
    tagCounts: new Map(),
    sortedTags: []
  };
  for (let idx = 0; idx < ctx.s.allItems.length; idx += 1) {
    const item = ctx.s.allItems[idx];
    ctx.c.itemsById.set(item.id, item);
    ctx.c.itemArrayIndexById.set(item.id, idx);
    ctx.s.indexedEntries[idx] = ctx.f.buildIndexedEntryForItem(item);
    ctx.f.adjustSidebarMetricsForItem(item, 1);
    ctx.f.registerIncomingLinksForItem(item);
  }
  ctx.f.finalizeSortedSidebarTags();
  ctx.s.cachedSortOrder = { sortBy: "", indices: [] };
}

/**
 * Performs an `O(1)` incremental insert or replacement of a single `ItemSummary` inside
 * `allItems`, `indexedEntries`, `itemsById`, `incomingLinksById`, and `sidebarMetrics`, avoiding
 * full-array re-indexing after single-item edits or favorite toggles.
 * @param {Object} summary - Fresh `ItemSummary` returned by `get_item_summary` or local mutation.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates local item caches, sidebar metrics, and invalidates `cachedSortOrder`.
 */
export function upsertLocalItemSummary(ctx, summary) {
  if (!summary?.id) return;
  if (ctx.c.itemsById.size !== ctx.s.allItems.length || ctx.s.indexedEntries.length !== ctx.s.allItems.length) {
    ctx.f.rebuildSearchIndex();
  }
  const existingIdx = ctx.c.itemArrayIndexById.get(summary.id);
  const nextEntry = ctx.f.buildIndexedEntryForItem(summary);
  if (existingIdx !== undefined) {
    const previous = ctx.s.allItems[existingIdx];
    ctx.f.adjustSidebarMetricsForItem(previous, -1);
    ctx.f.unregisterIncomingLinksForItem(previous);
    ctx.s.allItems[existingIdx] = summary;
    ctx.s.indexedEntries[existingIdx] = nextEntry;
  } else {
    const newIdx = ctx.s.allItems.length;
    ctx.s.allItems.push(summary);
    ctx.s.indexedEntries.push(nextEntry);
    ctx.c.itemArrayIndexById.set(summary.id, newIdx);
  }
  ctx.c.itemsById.set(summary.id, summary);
  ctx.f.adjustSidebarMetricsForItem(summary, 1);
  ctx.f.registerIncomingLinksForItem(summary);
  ctx.f.finalizeSortedSidebarTags();
  ctx.s.cachedSortOrder = { sortBy: "", indices: [] };
}

/**
 * Removes a deleted item's `ItemSummary` from `allItems`, `indexedEntries`, `itemsById`,
 * `itemArrayIndexById`, `incomingLinksById`, and `sidebarMetrics`, re-indexing subsequent array
 * positions and invalidating `cachedSortOrder`.
 * @param {string} id - UUID of the permanently deleted item.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Purges `id` from client-side item and sidebar caches.
 */
export function removeLocalItemSummary(ctx, id) {
  if (!id) return;
  if (ctx.c.itemsById.size !== ctx.s.allItems.length || ctx.s.indexedEntries.length !== ctx.s.allItems.length) {
    ctx.f.rebuildSearchIndex();
  }
  const existingIdx = ctx.c.itemArrayIndexById.get(id);
  if (existingIdx === undefined) return;
  const previous = ctx.s.allItems[existingIdx];
  ctx.f.adjustSidebarMetricsForItem(previous, -1);
  ctx.f.unregisterIncomingLinksForItem(previous);
  ctx.s.allItems.splice(existingIdx, 1);
  ctx.s.indexedEntries.splice(existingIdx, 1);
  ctx.c.itemsById.delete(id);
  ctx.c.itemArrayIndexById.delete(id);
  for (let idx = existingIdx; idx < ctx.s.allItems.length; idx += 1) {
    ctx.c.itemArrayIndexById.set(ctx.s.allItems[idx].id, idx);
  }
  ctx.f.finalizeSortedSidebarTags();
  ctx.s.cachedSortOrder = { sortBy: "", indices: [] };
}

/**
 * Parses a raw search box query into conjunctive free-text terms and structured operator tokens
 * (`has:2fa`/`has:totp`, `has:file`, `is:fav`, `is:expired`/`is:active`, `tag:`/`#`, `type:`, and
 * `in:`/`folder:`).
 * @param {string} rawQuery - User-entered search string from `#item-search` or `#quick-access-search`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Object} Structured query predicate and normalized free-text terms.
 */
export function parseSearchQuery(ctx, rawQuery) {
  const tokens = String(rawQuery || "").trim().toLocaleLowerCase().split(/\s+/).filter(Boolean);
  const terms = [];
  const tagFilters = [];
  const typeFilters = [];
  const folderFilters = [];
  let requireTotp = false;
  let requireFiles = false;
  let requireFavorite = false;
  let expiryFilter = null;

  for (const token of tokens) {
    if (token === "has:2fa" || token === "has:totp") requireTotp = true;
    else if (token === "has:file" || token === "has:files" || token === "has:attachment") requireFiles = true;
    else if (token === "is:fav" || token === "is:favorite" || token === "is:starred") requireFavorite = true;
    else if (token === "is:expired") expiryFilter = "expired";
    else if (token === "is:active" || token === "-is:expired") expiryFilter = "active";
    else if (token.startsWith("tag:") && token.length > 4) tagFilters.push(token.slice(4).replace(/^#+/, ""));
    else if (token.startsWith("#") && token.length > 1) tagFilters.push(token.slice(1));
    else if (token.startsWith("type:") && token.length > 5) typeFilters.push(token.slice(5));
    else if ((token.startsWith("in:") && token.length > 3) || (token.startsWith("folder:") && token.length > 7)) {
      folderFilters.push(token.includes(":") ? token.split(":").slice(1).join(":") : token);
    } else {
      terms.push(token);
    }
  }
  return {
    hasQuery: tokens.length > 0,
    rawLower: tokens.join(" "),
    terms,
    tagFilters,
    typeFilters,
    folderFilters,
    requireTotp,
    requireFiles,
    requireFavorite,
    expiryFilter
  };
}

/**
 * Evaluates a pre-indexed item entry against a parsed conjunctive query, enforcing operator
 * filters and expired-item exclusion rules and computing a relevance score across title, URL host,
 * username, tags, folder names, custom-field labels, and type aliases.
 * @param {Object} item - Candidate vault `ItemSummary`.
 * @param {Object} entry - Corresponding `indexedEntries` record for `item`.
 * @param {Object} parsed - Structured query object produced by `parseSearchQuery`.
 * @param {number} nowUnix - Current UNIX timestamp in seconds for expiration checks.
 * @param {boolean} [excludeExpiredByDefault=false] - Whether to exclude expired credentials unless `is:expired` was queried.
 * @param {object} ctx - Per-window controller context.
 * @returns {number} Non-negative relevance score when matched, or `-1` when filtered out.
 */
export function scoreIndexedEntry(ctx, item, entry, parsed, nowUnix, excludeExpiredByDefault = false) {
  if (!entry) return -1;
  const expired = ctx.f.isItemExpired(item, nowUnix);
  if (parsed.expiryFilter === "expired" && !expired) return -1;
  if (parsed.expiryFilter === "active" && expired) return -1;
  if (excludeExpiredByDefault && parsed.expiryFilter !== "expired" && expired) return -1;
  if (parsed.requireTotp && !item.has_totp) return -1;
  if (parsed.requireFiles && !(item.attachment_count > 0)) return -1;
  if (parsed.requireFavorite && !item.favorite) return -1;

  for (const tag of parsed.tagFilters) {
    if (!entry.tagsLower.some((candidate) => candidate.includes(tag))) return -1;
  }
  for (const typeTerm of parsed.typeFilters) {
    const aliasTokens = entry.aliasTokens || entry.typeAliases.split(/\s+/).filter(Boolean);
    const typeMatch = item.item_type === typeTerm
      || item.item_type.startsWith(typeTerm)
      || aliasTokens.some((tok) => tok === typeTerm || tok.startsWith(typeTerm));
    if (!typeMatch) return -1;
  }
  for (const folderTerm of parsed.folderFilters) {
    if (!entry.folderLower.includes(folderTerm)) return -1;
  }

  let score = 0;
  for (const term of parsed.terms) {
    if (!entry.searchBlob.includes(term)) return -1;
    if (entry.titleLower === term) score += 240;
    else if (entry.titleLower.startsWith(term)) score += 160;
    else if (entry.titleWords.some((word) => word.startsWith(term))) score += 125;
    else if (entry.titleLower.includes(term)) score += 85;

    if (entry.hostLower === term || entry.hostParts.includes(term)) score += 170;
    else if (entry.hostLower.startsWith(term) || entry.hostParts.some((part) => part.startsWith(term))) score += 130;
    else if (entry.urlLower.includes(term)) score += 65;

    if (entry.usernameLower === term) score += 110;
    else if (entry.usernameLower.startsWith(term)) score += 80;
    else if (entry.usernameLower.includes(term) || entry.subtitleLower.includes(term)) score += 45;

    if (entry.tagsLower.some((tag) => tag === term || tag.startsWith(term))) score += 75;
    if (entry.folderLower.includes(term)) score += 40;
    if (entry.customLabelsLower.includes(term)) score += 35;
    const aliasTokens = entry.aliasTokens || entry.typeAliases.split(" ");
    if (aliasTokens.some((alias) => alias.startsWith(term))) score += 25;
  }

  if (parsed.terms.length > 1 && entry.titleLower.startsWith(parsed.rawLower)) score += 90;
  if (item.favorite) score += 6;
  if (expired && parsed.expiryFilter !== "expired") score -= 60;
  return score;
}

/**
 * Clones an inline `<svg aria-hidden="true"><use href="#..."/></svg>` sprite reference node
 * without using HTML-string parsing or inline namespace URLs.
 * @param {string} symbol - Sprite `<symbol>` ID inside `index.html` (without leading `#`).
 * @param {object} ctx - Per-window controller context.
 * @returns {SVGElement} Cloned `<svg>` icon element referencing `#${symbol}`.
 */
export function svgIcon(ctx, symbol) {
  const template = ctx.byId("collapse-sidebar").querySelector("svg");
  const svg = template.cloneNode(false);
  svg.setAttribute("aria-hidden", "true");
  const use = template.querySelector("use").cloneNode(false);
  use.setAttribute("href", `#${symbol}`);
  svg.append(use);
  return svg;
}

/**
 * Resolves a personal folder UUID to its decrypted display name from `personalFolderNameById` or
 * `allPersonalFolders`, returning `"Unfiled"` when unassigned or missing.
 * @param {string|null|undefined} id - Personal folder UUID.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Personal folder display name or `"Unfiled"`.
 */
export function personalFolderName(ctx, id) {
  return ctx.c.personalFolderNameById.get(id)
    || ctx.s.allPersonalFolders.find((folder) => folder.folder_id === id)?.name
    || "Unfiled";
}

/**
 * Reads the persisted user-regenerated avatar style seed (`1..16`, or `0` for default) for
 * `itemId` from `desktopPreferences.item_icon_seeds`.
 * @param {string|null|undefined} itemId - Vault item UUID.
 * @param {object} ctx - Per-window controller context.
 * @returns {number} Non-negative integer icon variant seed.
 */
export function itemIconVariantSeed(ctx, itemId) {
  if (!itemId) return 0;
  const raw = ctx.s.desktopPreferences?.item_icon_seeds?.[itemId];
  return Number.isInteger(raw) && raw > 0 ? raw : 0;
}

/**
 * Resolves an offline brand SVG or deterministic domain/IP/title monogram descriptor for a URL
 * and item title (zero remote favicon requests), matching `KNOWN_WEBSITE_BRANDS` by domain or
 * title keyword before falling back to IPv4/IPv6/`localhost`/domain/title monograms.
 * @param {string} rawUrl - Item URL or host string.
 * @param {boolean} [allowGenericDomainMonogram=true] - Whether to synthesize a monogram when no curated brand matches.
 * @param {string} [itemTitle=""] - Item title for keyword matching and monogram fallback.
 * @param {number} [variantSeed=0] - Optional user-cycled icon style seed (`item_icon_seeds`).
 * @param {object} ctx - Per-window controller context.
 * @returns {Object|null} Brand/monogram avatar descriptor, or `null` when default category icon should be used.
 */
export function resolveWebsiteBrand(ctx, rawUrl, allowGenericDomainMonogram = true, itemTitle = "", variantSeed = 0) {
  const host = ctx.f.extractUrlHost(rawUrl);
  const titleLower = String(itemTitle || "").trim().toLocaleLowerCase();
  const titleTokens = ctx.f.tokenizeWords(titleLower);
  const isIpv4 = Boolean(host && /^[0-9.]+$/.test(host));
  const isIpv6 = Boolean(host && host.includes(":"));

  if (host && !isIpv4 && !isIpv6) {
    for (const [domains, descriptor] of KNOWN_WEBSITE_BRANDS) {
      if (domains.some((domain) => host === domain || host.endsWith(`.${domain}`))) {
        return applySeedVariantToDescriptor({ host, ...descriptor }, variantSeed, itemTitle);
      }
    }
  }

  if (titleTokens.length > 0) {
    for (const [domains, descriptor] of KNOWN_WEBSITE_BRANDS) {
      const keywords = descriptor.keywords || [];
      if (keywords.some((kw) => titleTokens.includes(kw) || titleLower === kw)) {
        return applySeedVariantToDescriptor({ host: host || domains[0], ...descriptor }, variantSeed, itemTitle);
      }
    }
  }

  if (!allowGenericDomainMonogram) return null;

  let monogram = "";
  let hashKey = host || titleLower;
  if (isIpv4 || isIpv6) {
    monogram = deriveMonogramFromLabel(itemTitle) || "IP";
    hashKey = `${host}:${titleLower}`;
  } else if (host === "localhost") {
    monogram = deriveMonogramFromLabel(itemTitle) || "LH";
    hashKey = `localhost:${titleLower}`;
  } else if (host) {
    const brandToken = registrableBrandToken(host);
    monogram = deriveMonogramFromLabel(brandToken);
  } else if (itemTitle) {
    monogram = deriveMonogramFromLabel(itemTitle);
  }
  if (!monogram) return null;
  const basePalette = DOMAIN_MONOGRAM_PALETTES[fnv1aHash(hashKey) % DOMAIN_MONOGRAM_PALETTES.length];
  return applySeedVariantToDescriptor(
    { host: host || "site", monogram, ...basePalette },
    variantSeed,
    itemTitle
  );
}

/**
 * Populates an `.item-avatar` DOM element with either an offline brand SVG / domain monogram
 * (applying `--brand-bg`, `--brand-fg`, `--brand-border` CSS custom properties) or the default
 * item-category SVG icon.
 * @param {HTMLElement} avatar - Target `.item-avatar` container element.
 * @param {string} type - Vault item category identifier.
 * @param {boolean} [large=false] - Whether to attach an `aria-label` describing the item type.
 * @param {Object|string|null} [itemOrUrl=null] - Item summary/detail object (`{id, title, url}`) or raw URL string.
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLElement} The mutated `avatar` element for chaining.
 */
export function applyAvatarToElement(ctx, avatar, type, large = false, itemOrUrl = null) {
  const rawUrl = typeof itemOrUrl === "string" ? itemOrUrl : (itemOrUrl?.url || "");
  const itemTitle = typeof itemOrUrl === "object" && itemOrUrl ? (itemOrUrl.title || "") : "";
  const itemId = typeof itemOrUrl === "object" && itemOrUrl ? (itemOrUrl.id || "") : "";
  const variantSeed = ctx.f.itemIconVariantSeed(itemId);
  const typeSymbol = defaultTypeSymbol(type);

  let brand = ["login", "api_credential"].includes(type)
    ? ctx.f.resolveWebsiteBrand(
        rawUrl,
        type === "login" || Boolean(ctx.f.extractUrlHost(rawUrl)),
        itemTitle,
        variantSeed
      )
    : null;

  if (!brand && variantSeed > 0) {
    const fallbackMonogram = deriveMonogramFromLabel(itemTitle) || ctx.f.itemTypeLabel(type).slice(0, 2).toUpperCase();
    const basePalette = DOMAIN_MONOGRAM_PALETTES[fnv1aHash(itemId || itemTitle || type) % DOMAIN_MONOGRAM_PALETTES.length];
    brand = applySeedVariantToDescriptor(
      { host: type, symbol: typeSymbol, monogram: fallbackMonogram, ...basePalette },
      variantSeed,
      itemTitle,
      typeSymbol
    );
  }

  ctx.f.clearChildren(avatar);
  if (brand) {
    avatar.className = `item-avatar ${type} brand-avatar`;
    avatar.dataset.brandHost = brand.host;
    avatar.dataset.iconSeed = String(variantSeed);
    if (typeof avatar.style?.setProperty === "function") {
      avatar.style.setProperty("--brand-bg", brand.bg);
      avatar.style.setProperty("--brand-fg", brand.fg);
      avatar.style.setProperty("--brand-border", brand.border);
    }
    if (brand.symbol) {
      avatar.append(ctx.f.svgIcon(brand.symbol));
    } else {
      const span = ctx.doc.createElement("span");
      span.className = "domain-monogram";
      span.textContent = brand.monogram;
      avatar.append(span);
    }
  } else {
    avatar.className = `item-avatar ${type}`;
    delete avatar.dataset.brandHost;
    delete avatar.dataset.iconSeed;
    if (typeof avatar.style?.removeProperty === "function") {
      avatar.style.removeProperty("--brand-bg");
      avatar.style.removeProperty("--brand-fg");
      avatar.style.removeProperty("--brand-border");
    }
    avatar.append(ctx.f.svgIcon(typeSymbol));
  }
  if (large) avatar.setAttribute("aria-label", ctx.f.itemTypeLabel(type));
  return avatar;
}

/**
 * Advances `currentItem`'s offline avatar style seed (`1..16`) in `desktopPreferences.item_icon_seeds`,
 * persists preferences via `savePreferences`, and immediately updates both `#inspector-icon` and
 * the active `#item-list` row avatar.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the new icon seed is saved and rendered.
 */
export async function regenerateCurrentItemIcon(ctx) {
  if (!ctx.s.currentItem || ctx.s.currentItem.trashed_at_unix != null || ctx.s.sessionState !== "unlocked") return;
  ctx.f.closeInspectorMenu();
  const itemId = ctx.s.currentItem.id;
  const nextSeed = (ctx.f.itemIconVariantSeed(itemId) % 16) + 1;
  const nextSeeds = {
    ...(ctx.s.desktopPreferences.item_icon_seeds || {}),
    [itemId]: nextSeed
  };
  await ctx.f.savePreferences({ item_icon_seeds: nextSeeds });
  if (ctx.s.currentItem?.id === itemId && ctx.s.sessionState === "unlocked") {
    ctx.f.applyAvatarToElement(ctx.byId("inspector-icon"), ctx.s.currentItem.item_type, false, ctx.s.currentItem);
    const activeRowAvatar = ctx.byId("item-list")?.querySelector(`[data-item-id="${itemId}"] .item-avatar`);
    if (activeRowAvatar) {
      ctx.f.applyAvatarToElement(activeRowAvatar, ctx.s.currentItem.item_type, false, ctx.s.currentItem);
    }
    ctx.f.notify("Icon style regenerated.");
  }
}

/**
 * Creates a fresh `<div class="item-avatar">` element populated via `applyAvatarToElement`.
 * @param {string} type - Vault item category identifier.
 * @param {boolean} [large=false] - Whether to label the avatar for assistive technologies.
 * @param {Object|string|null} [itemOrUrl=null] - Item object (`{id, title, url}`) or raw URL string.
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLDivElement} Constructed `.item-avatar` element.
 */
export function itemAvatar(ctx, type, large = false, itemOrUrl = null) {
  const avatar = ctx.doc.createElement("div");
  return ctx.f.applyAvatarToElement(avatar, type, large, itemOrUrl);
}

/**
 * Formats a tag string with a single leading `#` prefix for display in sidebar pills, Inspector
 * badges, and composer tag chips.
 * @param {string} tag - Raw tag name.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} `#`-prefixed tag label.
 */
export function formatTag(ctx, tag) {
  return `#${String(tag).replace(/^#+/, "")}`;
}

/**
 * Computes the human-readable heading caption for `activeScope` (`All Items`, `Favorites`,
 * `Trash`, category plural label, `Folder: ...`, `Shared: ...`, or `Tag: #...`).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Display label for `#active-scope-label`.
 */
export function scopeLabel(ctx) {
  if (ctx.s.activeScope.kind === "trash") return "Trash";
  if (ctx.s.activeScope.kind === "favorites") return "Favorites";
  if (ctx.s.activeScope.kind === "category") return ctx.c.CATEGORY_VIEWS.find(([type]) => type === ctx.s.activeScope.id)?.[1] || "Items";
  if (ctx.s.activeScope.kind === "personal") return `Folder: ${ctx.f.personalFolderName(ctx.s.activeScope.id)}`;
  if (ctx.s.activeScope.kind === "shared") return `Shared: ${ctx.f.folderName(ctx.s.activeScope.id)}`;
  if (ctx.s.activeScope.kind === "tag") return `Tag: ${ctx.f.formatTag(ctx.s.activeScope.id)}`;
  return "All Items";
}

/**
 * Renders all `#navigation` sidebar counters and dynamic lists (`All Items`, `Favorites`, `Trash`,
 * category rows, Personal Folders with context-menu triggers, Shared Folders with member counts,
 * and sorted `#tag` buttons) and synchronizes active navigation button highlights.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds sidebar navigation sections from `sidebarMetrics` and folder lists.
 */
export function renderSidebar(ctx) {
  if (!ctx.s.pagedVaultMode && ctx.c.itemsById.size !== ctx.s.allItems.length) {
    ctx.f.rebuildSearchIndex();
  } else {
    ctx.f.syncFolderNameCaches();
  }
  ctx.f.closeFolderContextMenu();
  ctx.byId("all-count").textContent = String(ctx.s.sidebarMetrics.activeCount);
  ctx.byId("favorite-count").textContent = String(ctx.s.sidebarMetrics.favoriteCount);
  ctx.byId("trash-count").textContent = String(ctx.s.sidebarMetrics.trashCount);
  const categoryNav = ctx.byId("category-nav");
  ctx.f.clearChildren(categoryNav);
  for (const [type, label, symbol] of ctx.c.CATEGORY_VIEWS) {
    const button = ctx.f.makeButton("", () => {
      if (type === "files") ctx.f.guardUnsavedItemDraft(() => ctx.f.showView("files"));
      else ctx.f.setActiveScope("category", type);
    });
    button.title = label;
    button.dataset.category = type;
    button.classList.add(`category-${type}`);
    button.classList.toggle("active", type !== "files" && ctx.s.activeScope.kind === "category" && ctx.s.activeScope.id === type && ctx.s.currentView === "vault");
    button.append(ctx.f.svgIcon(symbol));
    const text = ctx.doc.createElement("span");
    text.textContent = label;
    const count = ctx.doc.createElement("span");
    count.className = "count-pill";
    count.textContent = String(type === "files" ? ctx.s.allFiles.length : (ctx.s.sidebarMetrics.byCategory.get(type) || 0));
    button.append(text, count);
    categoryNav.append(button);
  }
  const personalNav = ctx.byId("personal-folder-nav");
  ctx.f.clearChildren(personalNav);
  for (const folder of ctx.s.allPersonalFolders) {
    const selected = ctx.s.activeScope.kind === "personal" && ctx.s.activeScope.id === folder.folder_id && ctx.s.currentView === "vault";
    const row = ctx.doc.createElement("div");
    row.className = `nav-folder-row${selected ? " active" : ""}`;
    row.dataset.personalFolderId = folder.folder_id;

    const button = ctx.f.makeButton("", () => ctx.f.setActiveScope("personal", folder.folder_id), "nav-folder-select");
    button.classList.toggle("active", selected);
    button.title = folder.name;
    button.append(ctx.f.svgIcon("folder-symbol"));
    const text = ctx.doc.createElement("span");
    text.textContent = folder.name;
    const count = ctx.doc.createElement("span");
    count.className = "count-pill";
    count.textContent = String(ctx.s.sidebarMetrics.byPersonalFolder.get(folder.folder_id) || 0);
    button.append(text, count);

    const moreBtn = ctx.doc.createElement("button");
    moreBtn.type = "button";
    moreBtn.className = "folder-more-btn";
    moreBtn.title = `Folder options for ${folder.name}`;
    moreBtn.setAttribute("aria-label", `Folder options for ${folder.name}`);
    moreBtn.setAttribute("aria-haspopup", "menu");
    moreBtn.setAttribute("aria-expanded", "false");
    moreBtn.append(ctx.f.svgIcon("more-dots-symbol"));
    moreBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      ctx.f.openFolderContextMenu(folder, null, moreBtn, row);
    });
    button.addEventListener("contextmenu", (event) => {
      event.preventDefault();
      ctx.f.openFolderContextMenu(folder, { x: event.clientX, y: event.clientY }, moreBtn, row);
    });

    row.append(button, moreBtn);
    personalNav.append(row);
  }
  const sharedNav = ctx.byId("shared-folder-nav");
  ctx.f.clearChildren(sharedNav);
  for (const folder of ctx.s.allFolders) {
    const selected = ctx.s.activeScope.kind === "shared" && ctx.s.activeScope.id === folder.folder_id && ctx.s.currentView === "vault";
    const button = ctx.f.makeButton("", () => ctx.f.setActiveScope("shared", folder.folder_id));
    button.title = `${folder.name} · ${folder.member_count} members`;
    button.classList.toggle("active", selected);
    button.append(ctx.f.svgIcon("shield-symbol"));
    const text = ctx.doc.createElement("span");
    text.textContent = folder.name;
    const count = ctx.doc.createElement("span");
    count.className = "count-pill";
    count.textContent = String(folder.member_count);
    button.append(text, count);
    sharedNav.append(button);
  }
  ctx.byId("manage-sharing").hidden = ctx.s.activeScope.kind !== "shared";
  const tagNav = ctx.byId("tag-nav");
  ctx.f.clearChildren(tagNav);
  for (const [tag, countValue] of ctx.s.sidebarMetrics.sortedTags) {
    const button = ctx.f.makeButton("", () => ctx.f.setActiveScope("tag", tag));
    button.title = ctx.f.formatTag(tag);
    button.classList.toggle("active", ctx.s.activeScope.kind === "tag" && ctx.s.activeScope.id === tag && ctx.s.currentView === "vault");
    button.append(ctx.f.svgIcon("tag-symbol"));
    const text = ctx.doc.createElement("span");
    text.textContent = ctx.f.formatTag(tag);
    const count = ctx.doc.createElement("span");
    count.className = "count-pill";
    count.textContent = String(countValue);
    button.append(text, count);
    tagNav.append(button);
  }
  ctx.doc.querySelectorAll("#navigation [data-view]").forEach((button) => {
    const selected = button.dataset.view === ctx.s.currentView && (ctx.s.currentView !== "vault" || (button.dataset.scope || "all") === (ctx.s.activeScope.kind === "favorites" ? "favorites" : ["all", "trash"].includes(ctx.s.activeScope.kind) ? ctx.s.activeScope.kind : "none"));
    button.classList.toggle("active", selected);
  });
  ctx.doc.querySelectorAll("[data-view=security]").forEach((button) => button.classList.toggle("active", ctx.s.currentView === "security"));
}

/**
 * Transitions the vault item browser to scope `(kind, id)`, guarding unsaved `#item-form` drafts,
 * scrubbing the read-only Inspector when crossing the active/Trash boundary, resetting search and
 * quick filters, updating `#new-item-split`, and re-rendering the sidebar and item list.
 * @param {string} kind - Scope type (`"all"`, `"favorites"`, `"trash"`, `"category"`, `"personal"`, `"shared"`, or `"tag"`).
 * @param {string|null} [id=null] - Category code, folder UUID, or tag name for parameterized scopes.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft confirmation has already been approved.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `activeScope` and refreshes `#vault-view`.
 */
export function setActiveScope(ctx, kind, id = null, skipUnsavedGuard = false) {
  if (!skipUnsavedGuard && ctx.f.hasDirtyOpenItemForm()) {
    ctx.f.guardUnsavedItemDraft(() => ctx.f.setActiveScope(kind, id, true));
    return;
  }
  const crossingTrashBoundary = (ctx.s.activeScope.kind === "trash") !== (kind === "trash");
  ctx.s.activeScope = { kind, id };
  if (crossingTrashBoundary && ctx.byId("item-form")?.hidden) {
    ctx.f.scrubDetail();
  }
  if (ctx.s.pagedVaultMode) {
    ctx.c.pagedWindowItems.clear();
    ctx.f.clearChildren(ctx.byId("item-list"));
    if (ctx.byId("empty-trash")) ctx.byId("empty-trash").hidden = kind !== "trash";
  }
  ctx.c.quickFilters.clear();
  ctx.byId("item-search").value = "";
  ctx.f.closeNewItemMenu();
  ctx.f.closeFolderContextMenu();
  ctx.f.showView("vault");
  ctx.f.updateNewItemSplitButton();
  ctx.f.renderSidebar();
  ctx.f.renderItems();
}

/**
 * Performs deterministic ASCII tie-breaker comparison between two item UUID strings.
 * @param {string} leftId - Left item UUID.
 * @param {string} rightId - Right item UUID.
 * @param {object} ctx - Per-window controller context.
 * @returns {number} `-1`, `0`, or `1` ordering result.
 */
export function compareIdsAscii(ctx, leftId, rightId) {
  return leftId < rightId ? -1 : leftId > rightId ? 1 : 0;
}

/**
 * Compares two `ItemSummary` records according to `desktopPreferences.sort_by` (`title_asc`,
 * `title_desc`, `updated_desc`, `updated_asc`, `type_asc`, `size_desc`, or `size_asc`), or by
 * `trashed_at_unix` descending when viewing Trash.
 * @param {Object} a - First item summary to compare.
 * @param {Object} b - Second item summary to compare.
 * @param {object} ctx - Per-window controller context.
 * @returns {number} Negative, zero, or positive sort comparator result.
 */
export function compareItemsBySortOrder(ctx, a, b) {
  const titleOrder = () => ctx.c.TITLE_COLLATOR.compare(a.title || "", b.title || "") || ctx.f.compareIdsAscii(a.id, b.id);
  if (ctx.s.activeScope.kind === "trash") {
    return (b.trashed_at_unix || 0) - (a.trashed_at_unix || 0) || titleOrder();
  }
  switch (ctx.s.desktopPreferences.sort_by) {
    case "title_desc":
      return ctx.c.TITLE_COLLATOR.compare(b.title || "", a.title || "") || ctx.f.compareIdsAscii(a.id, b.id);
    case "updated_desc":
      return b.updated_at_unix - a.updated_at_unix || titleOrder();
    case "updated_asc":
      return a.updated_at_unix - b.updated_at_unix || titleOrder();
    case "type_asc":
      return ctx.c.TITLE_COLLATOR.compare(ctx.f.itemTypeLabel(a.item_type), ctx.f.itemTypeLabel(b.item_type)) || titleOrder();
    case "size_desc":
      return ctx.f.itemTotalBytes(b) - ctx.f.itemTotalBytes(a) || titleOrder();
    case "size_asc":
      return ctx.f.itemTotalBytes(a) - ctx.f.itemTotalBytes(b) || titleOrder();
    default:
      return titleOrder();
  }
}

/**
 * Lazily computes and caches the sorted array indices of `allItems` for the active sort mode
 * (`TITLE_COLLATOR` + `compareItemsBySortOrder`), reusing `cachedSortOrder.indices` across
 * keystrokes until items or sort preferences change.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Array<number>} Ordered indices into `allItems` for the current sort key.
 */
export function ensureCachedSortOrder(ctx) {
  if (ctx.s.indexedEntries.length !== ctx.s.allItems.length || ctx.c.itemsById.size !== ctx.s.allItems.length) {
    ctx.f.rebuildSearchIndex();
  }
  const sortModeKey = ctx.s.activeScope.kind === "trash"
    ? "trash_desc"
    : (ctx.s.desktopPreferences.sort_by || "title_asc");
  if (ctx.s.cachedSortOrder.sortBy === sortModeKey && ctx.s.cachedSortOrder.indices.length === ctx.s.allItems.length) {
    return ctx.s.cachedSortOrder.indices;
  }
  const indices = Array.from({ length: ctx.s.allItems.length }, (_, idx) => idx);
  indices.sort((leftIdx, rightIdx) => ctx.f.compareItemsBySortOrder(ctx.s.allItems[leftIdx], ctx.s.allItems[rightIdx]));
  ctx.s.cachedSortOrder = { sortBy: sortModeKey, indices };
  return indices;
}

/**
 * Filters `allItems` in `ensureCachedSortOrder()` order by `activeScope`, active/Trash boundary,
 * quick-filter pills (`favorites`, `totp`, `files`, `active_only`), and `parseSearchQuery`
 * conjunctive relevance scoring.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Array<Object>} Matching `ItemSummary` array ordered by relevance (with query) or sort preference.
 */
export function filteredVaultItems(ctx) {
  const orderedIndices = ctx.f.ensureCachedSortOrder();
  const parsed = ctx.f.parseSearchQuery(ctx.byId("item-search").value);
  const nowUnix = Math.floor(Date.now() / 1000);
  const hideExpired = ctx.c.quickFilters.has("active_only");
  const wantTrash = ctx.s.activeScope.kind === "trash";
  const reqFav = ctx.c.quickFilters.has("favorites");
  const reqTotp = ctx.c.quickFilters.has("totp");
  const reqFiles = ctx.c.quickFilters.has("files");

  if (!parsed.hasQuery) {
    const matched = [];
    for (let pos = 0; pos < orderedIndices.length; pos += 1) {
      const item = ctx.s.allItems[orderedIndices[pos]];
      if (wantTrash !== (item.trashed_at_unix != null)) continue;
      const scopeMatch = ctx.s.activeScope.kind === "all" || wantTrash ||
        (ctx.s.activeScope.kind === "favorites" && item.favorite) ||
        (ctx.s.activeScope.kind === "category" && item.item_type === ctx.s.activeScope.id) ||
        (ctx.s.activeScope.kind === "personal" && item.personal_folder_id === ctx.s.activeScope.id) ||
        (ctx.s.activeScope.kind === "shared" && item.folder_id === ctx.s.activeScope.id) ||
        (ctx.s.activeScope.kind === "tag" && (item.tags || []).includes(ctx.s.activeScope.id));
      if (!scopeMatch) continue;
      if (reqFav && !item.favorite) continue;
      if (reqTotp && !item.has_totp) continue;
      if (reqFiles && !(item.attachment_count > 0)) continue;
      if (hideExpired && ctx.f.isItemExpired(item, nowUnix)) continue;
      matched.push(item);
    }
    return matched;
  }

  const scored = [];
  for (let pos = 0; pos < orderedIndices.length; pos += 1) {
    const idx = orderedIndices[pos];
    const item = ctx.s.allItems[idx];
    if (wantTrash !== (item.trashed_at_unix != null)) continue;
    const scopeMatch = ctx.s.activeScope.kind === "all" || wantTrash ||
      (ctx.s.activeScope.kind === "favorites" && item.favorite) ||
      (ctx.s.activeScope.kind === "category" && item.item_type === ctx.s.activeScope.id) ||
      (ctx.s.activeScope.kind === "personal" && item.personal_folder_id === ctx.s.activeScope.id) ||
      (ctx.s.activeScope.kind === "shared" && item.folder_id === ctx.s.activeScope.id) ||
      (ctx.s.activeScope.kind === "tag" && (item.tags || []).includes(ctx.s.activeScope.id));
    if (!scopeMatch) continue;
    if (reqFav && !item.favorite) continue;
    if (reqTotp && !item.has_totp) continue;
    if (reqFiles && !(item.attachment_count > 0)) continue;
    if (hideExpired && ctx.f.isItemExpired(item, nowUnix)) continue;
    const score = ctx.f.scoreIndexedEntry(item, ctx.s.indexedEntries[idx], parsed, nowUnix, hideExpired);
    if (score >= 0) scored.push({ item, score });
  }
  scored.sort((left, right) => right.score - left.score);
  return scored.map((entry) => entry.item);
}

/**
 * Clears `#item-search`, empties `quickFilters`, resets `activeScope` to `All Items`, updates the
 * context-aware `#new-item-split` button, and re-renders the sidebar and item list.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Restores unfiltered `All Items` browsing state.
 */
export function resetSearchAndFilters(ctx) {
  ctx.byId("item-search").value = "";
  ctx.c.quickFilters.clear();
  ctx.s.activeScope = { kind: "all", id: null };
  ctx.f.closeNewItemMenu();
  ctx.f.updateNewItemSplitButton();
  ctx.f.renderSidebar();
  ctx.f.renderItems();
}

/**
 * Pipes a stored item secret directly from `coyoted` into the concealed native OS clipboard via
 * `copy_item_secret` without exposing plaintext to JavaScript, starts `#clipboard-timer-pill`,
 * and triggers a Velocity Guard status check.
 * @param {string} id - Vault item UUID.
 * @param {string|Object} field - Daemon `SecretFieldSelector` identifying which secret field to copy.
 * @param {string} label - Human-readable prefix for the copy confirmation toast.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<boolean>} Resolves to `true` on successful native copy, or `false` on error.
 */
export async function copyItemSecret(ctx, id, field, label) {
  try {
    const countdown = await ctx.invoke("copy_item_secret", { id, field });
    ctx.f.startClipboardCountdown(countdown);
    ctx.f.notify(`${label}. Clipboard clears in ${countdown.clear_after_secs} seconds.`);
    ctx.f.checkVelocityAfterSecretAccess();
    return true;
  } catch (error) {
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(id, () => ctx.f.copyItemSecret(id, field, label));
      return false;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
    return false;
  }
}

/**
 * Starts the 1-second `#clipboard-timer-pill` countdown badge and circular SVG progress ring
 * tracking when the Rust bridge will automatically scrub the copied secret from the OS clipboard.
 * @param {{generation: number, clear_after_secs: number}} view - Clipboard countdown metadata returned by `copy_secret` / `copy_item_secret`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Reveals `#clipboard-timer-pill` and updates `activeRustClipboardGeneration`.
 */
export function startClipboardCountdown(ctx, view) {
  if (ctx.s.clipboardUiTimer) clearInterval(ctx.s.clipboardUiTimer);
  ctx.s.copyGeneration += 1;
  ctx.s.activeRustClipboardGeneration = Number(view.generation || 0);
  ctx.s.clipboardGeneration = Math.max(view.generation, ctx.s.copyGeneration);
  ctx.s.clipboardExpiresAt = Date.now() + view.clear_after_secs * 1000;
  const update = () => {
    const remaining = Math.max(0, Math.ceil((ctx.s.clipboardExpiresAt - Date.now()) / 1000));
    ctx.byId("clipboard-timer-pill").hidden = remaining <= 0 || ctx.s.activeRustClipboardGeneration <= 0;
    ctx.byId("clipboard-timer-label").textContent = `Clipboard clears in ${remaining}s`;
    ctx.byId("clipboard-ring").style.strokeDashoffset = String(81.68 * (1 - remaining / view.clear_after_secs));
    if (remaining <= 0) {
      clearInterval(ctx.s.clipboardUiTimer);
      ctx.s.clipboardUiTimer = null;
    }
  };
  update();
  ctx.s.clipboardUiTimer = setInterval(update, 1000);
}

/**
 * Stops `clipboardUiTimer`, zeroes `activeRustClipboardGeneration`, increments
 * `clipboardGeneration`, and hides `#clipboard-timer-pill`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Clears and hides the clipboard auto-clear countdown UI.
 */
export function hideClipboardCountdown(ctx) {
  if (ctx.s.clipboardUiTimer) clearInterval(ctx.s.clipboardUiTimer);
  ctx.s.clipboardUiTimer = null;
  ctx.s.activeRustClipboardGeneration = 0;
  ctx.s.clipboardGeneration += 1;
  ctx.byId("clipboard-timer-pill").hidden = true;
  ctx.byId("clipboard-timer-label").textContent = "";
}

/**
 * Generates a fresh TOTP snapshot for item `id` via `generate_totp`, copies the code into the
 * concealed OS clipboard via `copy_secret`, and runs `checkVelocityAfterSecretAccess()`.
 * @param {string} id - Vault item UUID with TOTP configured.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the live 2FA code is copied or an error toast is displayed.
 */
export async function copyTotpFor(ctx, id) {
  if (ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  try {
    const snapshot = await ctx.invoke("generate_totp", { id });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    await ctx.f.copy_secret(snapshot.code, `2FA code copied; clipboard clears in ${ctx.s.desktopPreferences.clipboard_clear_seconds} seconds.`);
    ctx.f.checkVelocityAfterSecretAccess();
  } catch (error) {
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(id, () => ctx.f.copyTotpFor(id));
      return;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Builds an interactive single-click copyable `.inspector-field` row in the read-only Inspector
 * with masked secret bullets (`••••••••••••`), zero-JS-exposure native copy when unrevealed,
 * inline `"✓ Copied"` feedback, Large Type (`Aa`) launch, and eye-icon secret reveal/re-masking.
 * @param {string} label - Field label displayed above or beside the value.
 * @param {Object} [options={}] - Field configuration (`value`, `display`, `secret`, `field`, `fieldKey`, `code`, `status`).
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLDivElement} Accessible `.inspector-field` row element.
 */
export function inspectorField(ctx, label, options = {}) {
  const row = ctx.doc.createElement("div");
  row.className = "inspector-field";
  row.tabIndex = 0;
  row.setAttribute("role", "button");
  row.setAttribute("aria-label", `Copy ${label}`);
  const labelElement = ctx.doc.createElement("span");
  labelElement.className = "inspector-field-label";
  labelElement.textContent = label;
  if (options.status) labelElement.append(ctx.f.makeBadge(options.status));
  const value = ctx.doc.createElement("span");
  value.className = `inspector-field-value${options.secret ? " masked" : ""}${options.code ? " code" : ""}`;
  const itemId = ctx.s.currentItem.id;
  const revealed = options.secret ? ctx.c.revealedInspectorFields.get(options.fieldKey) : null;
  value.textContent = revealed || options.display || (options.secret ? "••••••••••••" : options.value || "");
  const indicator = ctx.doc.createElement("span");
  indicator.className = "field-copy-indicator";
  indicator.textContent = "Copy";
  const actions = ctx.doc.createElement("div");
  actions.className = "inspector-field-actions";
  actions.append(indicator);
  row.append(labelElement, value, actions);
  const copy = async () => {
    const generation = ctx.s.detailGeneration;
    let copied = false;
    if (options.secret && !ctx.c.revealedInspectorFields.has(options.fieldKey)) copied = await ctx.f.copyItemSecret(itemId, options.field, `${label} copied`);
    else if (options.secret) copied = await ctx.f.copy_secret(ctx.c.revealedInspectorFields.get(options.fieldKey), `${label} copied.`);
    else copied = await ctx.f.copyPublicText(options.value, `${label} copied.`);
    if (!copied || generation !== ctx.s.detailGeneration || ctx.s.currentItem?.id !== itemId || ctx.s.sessionState !== "unlocked") return;
    indicator.textContent = "✓ Copied";
    row.classList.add("copied");
    setTimeout(() => { indicator.textContent = "Copy"; row.classList.remove("copied"); }, 1500);
  };
  row.addEventListener("click", copy);
  row.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); copy(); } });
  const largeType = ctx.f.makeButton("Aa", (event) => { event.stopPropagation(); ctx.f.showLargeType(label, options); }, "field-large-type");
  largeType.title = "Show in Large Type";
  largeType.setAttribute("aria-label", `${label} in Large Type`);
  actions.append(largeType);
  if (options.secret) {
    const eye = ctx.f.makeButton("", async (event) => {
      event.stopPropagation();
      const use = eye.querySelector("use");
      if (ctx.c.revealedInspectorFields.has(options.fieldKey)) {
        ctx.c.revealedInspectorFields.delete(options.fieldKey);
        value.textContent = options.display || "••••••••••••";
        value.classList.add("masked");
        use?.setAttribute("href", "#eye-open-symbol");
        eye.setAttribute("aria-label", `Reveal ${label}`);
        eye.title = `Reveal ${label}`;
        return;
      }
      const generation = ctx.s.detailGeneration;
      try {
        const secret = await ctx.invoke("reveal_item_secret", { id: itemId, field: options.field });
        ctx.f.checkVelocityAfterSecretAccess();
        if (generation !== ctx.s.detailGeneration || ctx.s.currentItem?.id !== itemId || ctx.s.sessionState !== "unlocked") return;
        ctx.c.revealedInspectorFields.set(options.fieldKey, secret);
        value.textContent = secret;
        value.classList.remove("masked");
        use?.setAttribute("href", "#eye-off-symbol");
        eye.setAttribute("aria-label", `Hide ${label}`);
        eye.title = `Hide ${label}`;
      } catch (error) {
        if (ctx.f.isStepUpRequiredError(error)) {
          ctx.f.openItemStepUpPrompt(itemId, async () => {
            const secret = await ctx.invoke("reveal_item_secret", { id: itemId, field: options.field });
            ctx.f.checkVelocityAfterSecretAccess();
            if (generation !== ctx.s.detailGeneration || ctx.s.currentItem?.id !== itemId || ctx.s.sessionState !== "unlocked") return;
            ctx.c.revealedInspectorFields.set(options.fieldKey, secret);
            value.textContent = secret;
            value.classList.remove("masked");
            use?.setAttribute("href", "#eye-off-symbol");
            eye.setAttribute("aria-label", `Hide ${label}`);
            eye.title = `Hide ${label}`;
          });
          return;
        }
        ctx.f.notify(ctx.f.friendlyError(error), true);
      }
    }, "field-eye");
    eye.append(ctx.f.svgIcon(revealed ? "eye-off-symbol" : "eye-open-symbol"));
    eye.setAttribute("aria-label", revealed ? `Hide ${label}` : `Reveal ${label}`);
    eye.title = revealed ? `Hide ${label}` : `Reveal ${label}`;
    if (revealed) value.classList.remove("masked");
    actions.append(eye);
  }
  return row;
}

/**
 * Formats a UNIX expiration timestamp into a human-readable status caption (`Expired · <date>`,
 * `Expiring in N days · <date>`, or `Valid until <date>`) with `expired` and `soon` flags.
 * @param {number|null|undefined} timestamp - Expiration UNIX timestamp in seconds.
 * @param {object} ctx - Per-window controller context.
 * @returns {{text: string, expired: boolean, soon?: boolean}} Formatted expiration summary and status flags.
 */
export function expiryDescription(ctx, timestamp) {
  if (!Number.isFinite(timestamp)) return { text: "No expiration", expired: false };
  const remaining = timestamp * 1000 - Date.now();
  const date = new Date(timestamp * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  if (remaining <= 0) return { text: `Expired · ${date}`, expired: true };
  if (remaining <= 30 * 86400000) return { text: `Expiring in ${Math.ceil(remaining / 86400000)} days · ${date}`, expired: false, soon: true };
  return { text: `Valid until ${date}`, expired: false, soon: false };
}

/**
 * Evaluates a payment card's `(month, year)` expiration against the current UTC month, returning
 * formatted `MM / YYYY` text and an `"Expired"` or `"Expiring soon"` badge label when applicable.
 * @param {number|string|null|undefined} month - Card expiration month (`1..12`).
 * @param {number|string|null|undefined} year - Four-digit card expiration year.
 * @param {object} ctx - Per-window controller context.
 * @returns {{value: string, status: string|null}} Display text and optional warning badge label.
 */
export function cardExpiryStatus(ctx, month, year) {
  const current = new Date();
  const currentMonth = current.getUTCFullYear() * 12 + current.getUTCMonth();
  const cardMonth = Number(year) * 12 + Number(month) - 1;
  const label = `${String(month || "").padStart(2, "0")} / ${year || ""}`;
  return {
    value: `${cardMonth < currentMonth ? "Expired" : cardMonth <= currentMonth + 2 ? "Expires soon" : "Valid through"} · ${label}`,
    status: cardMonth < currentMonth ? "Expired" : cardMonth <= currentMonth + 2 ? "Expiring soon" : null
  };
}

/**
 * Populates `#inspector-fields` with single-click copyable `.inspector-field` rows tailored to
 * `currentItem.item_type` (`login`, `payment_card`, `identity`, `ssh_key`, `api_credential`, or
 * `secure_note`), website/endpoint URL, notes, and non-link custom fields.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#inspector-fields` children for `currentItem`.
 */
export function renderInspectorFields(ctx) {
  const fields = ctx.byId("inspector-fields");
  ctx.f.clearChildren(fields);
  const item = ctx.s.currentItem;
  const details = item.details || {};
  const add = (label, options) => fields.append(ctx.f.inspectorField(label, options));
  if (item.item_type === "login") {
    if (item.username) add("Username", { value: item.username });
    if (item.has_password) add("Password", { secret: true, field: "primary_secret", fieldKey: "password" });
    if (item.passkey) add("Passkey", { value: `${formatPasskeySummaryLabel({ passkey_rp_id: item.passkey.rp_id, passkey_algorithm: item.passkey.algorithm })} (${item.passkey.user_name || "account"})` });
  } else if (item.item_type === "payment_card") {
    if (details.cardholder_name) add("Cardholder", { value: details.cardholder_name });
    if (details.has_card_number || details.card_last4) add("Card number", { secret: true, field: "primary_secret", fieldKey: "card_number", display: `${details.brand ? `${details.brand} ` : ""}•••• •••• •••• ${details.card_last4 || "••••"}`, code: true });
    if (details.has_cvv) add("CVV", { secret: true, field: "card_cvv", fieldKey: "cvv" });
    if (details.has_pin) add("PIN", { secret: true, field: "card_pin", fieldKey: "pin" });
    if (details.expiry_month || details.expiry_year) { const expiry = ctx.f.cardExpiryStatus(details.expiry_month, details.expiry_year); add("Expires", { value: expiry.value, status: expiry.status }); }
    if (details.billing_zip) add("Billing ZIP", { value: details.billing_zip });
  } else if (item.item_type === "identity") {
    for (const [key, label] of [["full_name", "Full name"], ["email", "Email"], ["phone", "Phone"], ["company", "Company"], ["address_line1", "Address"], ["address_line2", "Address line 2"], ["city", "City"], ["state_or_region", "State / Region"], ["postal_code", "Postal code"], ["country", "Country"]]) if (details[key]) add(label, { value: details[key] });
    if (details.has_id_number) add("Government ID / Passport", { secret: true, field: "primary_secret", fieldKey: "identity_id" });
  } else if (item.item_type === "ssh_key") {
    if (details.key_type) add("Key type", { value: details.key_type });
    if (details.fingerprint) add("Fingerprint", { value: details.fingerprint, code: true });
    add("SSH Agent", { value: details.ssh_agent_enabled ? "Enabled (opted in)" : "Disabled" });
    if (details.public_key) add("Public key", { value: details.public_key, code: true });
    if (details.has_private_key) add("Private key", { secret: true, field: "primary_secret", fieldKey: "private_key" });
  } else if (item.item_type === "api_credential") {
    if (item.username || details.access_key_id) add("Key ID / Client ID", { value: details.access_key_id || item.username });
    if (item.has_password) add("API Secret", { secret: true, field: "primary_secret", fieldKey: "password" });
    if (details.scope) add("Scope", { value: details.scope });
    if (details.expires_at_unix) { const expiry = ctx.f.expiryDescription(details.expires_at_unix); add("Expiration", { value: expiry.text, status: expiry.expired ? "Expired" : expiry.soon ? "Expiring soon" : null }); }
  } else if (item.item_type === "secure_note" && (item.notes || item.has_password)) {
    add("Secure Note", { secret: true, field: "primary_secret", fieldKey: "note" });
  }
  if (item.url) add(item.item_type === "api_credential" ? "Endpoint / Host" : "Website", { value: item.url });
  if (item.notes && item.item_type !== "secure_note") add("Notes", { value: item.notes });
  for (const [index, field] of (item.custom_fields || []).entries()) {
    if (field.kind === "item_link") continue;
    const fieldKey = `custom-${index}`;
    add(field.label, field.kind === "hidden" ? { secret: true, field: { custom_field: { index } }, fieldKey } : { value: field.value || "" });
  }
}

/**
 * Renders active encrypted file attachments belonging to `currentItem` inside
 * `#item-attachment-list` (with `Save Copy…` and two-step `Remove` actions), hiding the section
 * when `currentItem` is in Trash.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#item-attachments` visibility and `#item-attachment-list` rows.
 */
export function renderInspectorAttachments(ctx) {
  if (!ctx.s.currentItem) return;
  const itemId = ctx.s.currentItem.id;
  const generation = ctx.s.detailGeneration;
  const isTrashed = ctx.s.currentItem.trashed_at_unix != null;
  if (isTrashed) {
    ctx.byId("item-attachments").hidden = true;
    ctx.f.clearChildren(ctx.byId("item-attachment-list"));
    return;
  }
  const files = ctx.s.allFiles.filter((file) => file.parent_id === itemId && file.trashed_at_unix == null);
  ctx.byId("item-attachments").hidden = false;
  const list = ctx.byId("item-attachment-list");
  ctx.f.clearChildren(list);
  for (const file of files) {
    const row = ctx.doc.createElement("div");
    row.className = "attachment-row";
    row.append(ctx.f.svgIcon("file-symbol"));
    const description = ctx.doc.createElement("div");
    const title = ctx.doc.createElement("strong");
    title.textContent = file.filename;
    const size = ctx.doc.createElement("small");
    size.textContent = ctx.f.formatBytes(file.byte_len);
    description.append(title, size);
    row.append(description, ctx.f.makeButton("Save Copy…", async () => {
      const epoch = ctx.s.workspaceEpoch;
      const destPath = await ctx.invoke("choose_save_file", { defaultName: file.filename, prompt: "Save a verified copy", enforceDefaultExtension: false });
      if (!destPath || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      try { await ctx.invoke("save_file", { fileId: file.id, destPath }); ctx.f.notify("Verified file saved."); } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
    }));
    if (file.folder_id) {
      row.append(ctx.f.makeButton("Unshare to Personal", async () => {
        try {
          await ctx.f.unshareSharedFile(file.id, itemId);
          if (generation === ctx.s.detailGeneration && ctx.s.currentItem?.id === itemId && ctx.s.sessionState === "unlocked") ctx.f.renderInspectorAttachments();
        } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
      }));
    }
    row.append(ctx.f.makeButton("Remove", (event) => ctx.f.requestDelete(event.currentTarget, async () => {
      try {
        await ctx.invoke("delete_file", { fileId: file.id });
        await Promise.all([ctx.f.refreshFiles(), ctx.f.refreshSingleItemSummary(itemId), ctx.f.syncGenerationAfterLocalMutation()]);
        if (generation === ctx.s.detailGeneration && ctx.s.currentItem?.id === itemId && ctx.s.sessionState === "unlocked") ctx.f.renderInspectorAttachments();
      } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
    }), "danger"));
    list.append(row);
  }
  if (!files.length) {
    const empty = ctx.doc.createElement("p");
    empty.className = "subtle-tip";
    empty.textContent = "No files attached. Keep important documents with this item.";
    list.append(empty);
  }
}

/**
 * Renders the complete read-only right-hand Inspector pane (`#inspector-content`) for
 * `currentItem`: offline brand/monogram avatar, badges, clickable tag pills, favorite star, Trash
 * banner, `#inspector-more-menu` contextual copy/action items, revision/size metadata, fields,
 * attachments, and bidirectional linked items.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes `#inspector-content` with `currentItem`.
 */
export function renderInspector(ctx) {
  if (!ctx.s.currentItem) return;
  ctx.byId("inspector-content").hidden = false;
  ctx.byId("item-form").hidden = true;
  ctx.byId("empty-detail").hidden = true;
  ctx.byId("item-id").value = ctx.s.currentItem.id;
  ctx.byId("password-history-panel").hidden = !(ctx.s.currentItem.id && ctx.s.currentItem.password_history_count > 0);
  ctx.byId("password-history-panel").querySelector("summary").textContent = `Password history (${ctx.s.currentItem.password_history_count || 0})`;
  const avatar = ctx.byId("inspector-icon");
  ctx.f.applyAvatarToElement(avatar, ctx.s.currentItem.item_type, false, ctx.s.currentItem);
  ctx.byId("inspector-title").textContent = ctx.s.currentItem.title;
  ctx.byId("inspector-subtitle").textContent = ctx.s.currentItem.subtitle || ctx.s.currentItem.username || ctx.f.itemTypeLabel(ctx.s.currentItem.item_type);
  const badges = ctx.byId("inspector-badges");
  ctx.f.clearChildren(badges);
  badges.append(ctx.f.makeBadge(ctx.f.itemTypeLabel(ctx.s.currentItem.item_type)));
  if (ctx.f.isItemExpired(ctx.s.currentItem)) {
    const expiredBadge = ctx.f.makeBadge("Expired");
    expiredBadge.classList.add("expired-badge");
    badges.append(expiredBadge);
  }
  if (ctx.s.currentItem.personal_folder_id) badges.append(ctx.f.makeBadge(ctx.f.personalFolderName(ctx.s.currentItem.personal_folder_id)));
  if (ctx.s.currentItem.folder_id) badges.append(ctx.f.makeBadge(ctx.f.folderName(ctx.s.currentItem.folder_id)));
  if (ctx.s.currentItem.require_step_up) {
    const stepUpBadge = ctx.f.makeBadge("Step-Up");
    stepUpBadge.classList.add("step-up-badge");
    badges.append(stepUpBadge);
  }
  for (const tag of ctx.s.currentItem.tags || []) badges.append(ctx.f.makeButton(ctx.f.formatTag(tag), () => ctx.f.setActiveScope("tag", tag), "tag-pill-link"));
  const isTrashed = ctx.s.currentItem.trashed_at_unix != null;
  if (ctx.byId("inspector-regenerate-icon")) ctx.byId("inspector-regenerate-icon").hidden = isTrashed;
  if (ctx.byId("menu-regenerate-icon")) ctx.byId("menu-regenerate-icon").hidden = isTrashed;
  ctx.byId("inspector-favorite").hidden = isTrashed;
  ctx.byId("inspector-favorite").setAttribute("aria-pressed", String(Boolean(ctx.s.currentItem.favorite)));
  ctx.byId("inspector-favorite").title = ctx.s.currentItem.favorite ? "Remove from Favorites" : "Add to Favorites";
  if (ctx.byId("menu-authorize-ssh-agent")) {
    ctx.byId("menu-authorize-ssh-agent").hidden = isTrashed || ctx.s.currentItem.item_type !== "ssh_key" || !ctx.s.currentItem.details?.ssh_agent_enabled;
  }
  ctx.byId("inspector-export-public").hidden = ctx.s.currentItem.item_type !== "ssh_key" || !ctx.s.currentItem.details?.public_key;
  ctx.byId("inspector-trash-banner").hidden = !isTrashed;
  const primaryLabel = !isTrashed && ctx.f.primarySecretFieldKeyForItem(ctx.s.currentItem) ? ctx.f.primarySecretMenuLabel(ctx.s.currentItem) : null;
  const secondaryInfo = !isTrashed ? ctx.f.secondaryPublicMenuInfo(ctx.s.currentItem) : null;
  const hasTotpCopy = !isTrashed && Boolean(ctx.s.currentItem.has_totp);
  if (ctx.byId("menu-copy-primary")) {
    ctx.byId("menu-copy-primary").hidden = !primaryLabel;
    if (primaryLabel) ctx.byId("menu-copy-primary").textContent = primaryLabel;
  }
  if (ctx.byId("menu-copy-secondary")) {
    ctx.byId("menu-copy-secondary").hidden = !secondaryInfo;
    if (secondaryInfo) ctx.byId("menu-copy-secondary").textContent = secondaryInfo.label;
  }
  if (ctx.byId("menu-copy-totp")) {
    ctx.byId("menu-copy-totp").hidden = !hasTotpCopy;
  }
  if (ctx.byId("menu-copy-divider")) {
    ctx.byId("menu-copy-divider").hidden = !(primaryLabel || secondaryInfo || hasTotpCopy);
  }
  ctx.byId("menu-move-trash").hidden = isTrashed;
  ctx.byId("edit-item").hidden = isTrashed;
  ctx.byId("menu-open-browser").hidden = isTrashed || !ctx.s.currentItem.url;
  ctx.byId("menu-open-mini").hidden = isTrashed;
  ctx.byId("menu-attach-file").hidden = isTrashed;
  if (ctx.byId("menu-share-drop")) ctx.byId("menu-share-drop").hidden = isTrashed;
  if (ctx.byId("menu-unshare-item")) ctx.byId("menu-unshare-item").hidden = isTrashed || !ctx.s.currentItem.folder_id;
  ctx.byId("attach-current-file").hidden = isTrashed;
  ctx.byId("large-type-menu").hidden = !ctx.f.itemHasLargeTypeValue();
  ctx.byId("inspector-trash-date").textContent = isTrashed ? `Moved to Trash on ${new Date(ctx.s.currentItem.trashed_at_unix * 1000).toLocaleString()}` : "";
  ctx.f.closeInspectorMenu();
  ctx.f.clearChildren(ctx.byId("inspector-metadata"));
  const metadata = ctx.doc.createElement("span");
  metadata.textContent = `Updated ${new Date(ctx.s.currentItem.updated_at_unix * 1000).toLocaleString()} · Revision ${ctx.s.currentItem.revision} · Size ${ctx.f.formatBytes(ctx.f.itemTotalBytes(ctx.s.currentItem))}`;
  ctx.byId("inspector-metadata").append(metadata);
  ctx.f.renderInspectorFields();
  ctx.f.renderInspectorAttachments();
  ctx.f.renderLinkedItems();
}

/**
 * Navigates to a linked vault item `targetId` (resolving its summary via `get_item_summary` in
 * `pagedVaultMode` if uncached), switching scope to `trash` or `all` to match the target item's
 * state before calling `selectItem(targetId)`.
 * @param {string} targetId - Destination linked item UUID.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the linked item is selected in the Inspector.
 */
export async function openLinkedItem(ctx, targetId) {
  const epoch = ctx.s.workspaceEpoch;
  let target = ctx.c.itemsById.get(targetId) || ctx.s.allItems.find((item) => item.id === targetId) || null;
  if (!target && ctx.s.pagedVaultMode) {
    const resp = await ctx.invoke("get_item_summary", { id: targetId }).catch(() => null);
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    target = resp?.item || null;
    if (target) {
      ctx.c.itemsById.set(target.id, target);
      ctx.c.missingSummaryIds.delete(target.id);
    }
  }
  if (!target) { ctx.f.notify("The linked item is no longer in this vault.", true); return; }
  ctx.f.setActiveScope(target.trashed_at_unix != null ? "trash" : "all");
  await ctx.f.selectItem(targetId);
}

/**
 * Appends a clickable `.linked-item-row` button (offline brand avatar, title, subtitle, and
 * relationship label) to `#linked-items-list`.
 * @param {HTMLElement} list - `#linked-items-list` container element.
 * @param {Object} target - Linked target `ItemSummary` object.
 * @param {string} linkLabel - Outbound custom-field label or `"Linked from"`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Appends the constructed linked-item button to `list`.
 */
export function appendLinkedItemRow(ctx, list, target, linkLabel) {
  const row = ctx.f.makeButton("", () => ctx.f.openLinkedItem(target.id), "linked-item-row");
  row.append(ctx.f.itemAvatar(target.item_type, false, target));
  const text = ctx.doc.createElement("span");
  const title = ctx.doc.createElement("strong");
  title.textContent = target.title;
  const subtitle = ctx.doc.createElement("small");
  subtitle.textContent = target.subtitle || target.username || ctx.f.itemTypeLabel(target.item_type);
  text.append(title, subtitle);
  const label = ctx.doc.createElement("span");
  label.className = "link-label";
  label.textContent = linkLabel;
  row.append(text, label);
  list.append(row);
}

/**
 * Fetches outbound and inbound linked item summaries for `itemId` from `coyoted` via
 * `get_linked_items` in `pagedVaultMode` and renders them inside `#linked-items-section`.
 * @param {string} itemId - Inspected item UUID.
 * @param {number} generation - `detailGeneration` token captured when rendering the Inspector.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `#linked-items-list` and section visibility are updated.
 */
export async function renderLinkedItemsPaged(ctx, itemId, generation) {
  const epoch = ctx.s.workspaceEpoch;
  try {
    const response = await ctx.invoke("get_linked_items", { id: itemId });
    if (epoch !== ctx.s.workspaceEpoch || generation !== ctx.s.detailGeneration || ctx.s.sessionState !== "unlocked" || ctx.s.currentItem?.id !== itemId) return;
    const section = ctx.byId("linked-items-section");
    const list = ctx.byId("linked-items-list");
    ctx.f.clearChildren(list);
    const links = Array.isArray(response?.links) ? response.links : [];
    for (const edge of links) {
      if (!edge?.item) continue;
      ctx.c.itemsById.set(edge.item.id, edge.item);
      ctx.f.appendLinkedItemRow(list, edge.item, edge.label);
    }
    section.hidden = list.children.length === 0;
  } catch (_error) {
    // Keep linked items section hidden on transient failure.
  }
}

/**
 * Renders bidirectional item relationships (outbound `item_link` custom fields and inbound
 * `incomingLinksById` references) in `#linked-items-section` for `currentItem`, using
 * `renderLinkedItemsPaged` in `pagedVaultMode`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates `#linked-items-list` and toggles `#linked-items-section`.
 */
export function renderLinkedItems(ctx) {
  const section = ctx.byId("linked-items-section");
  const list = ctx.byId("linked-items-list");
  ctx.f.clearChildren(list);
  if (!ctx.s.currentItem) { section.hidden = true; return; }
  if (ctx.s.pagedVaultMode) {
    section.hidden = true;
    ctx.f.renderLinkedItemsPaged(ctx.s.currentItem.id, ctx.s.detailGeneration);
    return;
  }
  const links = [];
  for (const field of ctx.s.currentItem.custom_fields || []) {
    if (field.kind === "item_link" && field.value) links.push({ targetId: field.value, label: field.label });
  }
  for (const sourceId of ctx.c.incomingLinksById.get(ctx.s.currentItem.id) || []) {
    links.push({ targetId: sourceId, label: "Linked from" });
  }
  for (const link of links) {
    const target = ctx.c.itemsById.get(link.targetId);
    if (!target) continue;
    ctx.f.appendLinkedItemRow(list, target, link.label);
  }
  section.hidden = list.children.length === 0;
}

/**
 * Hides `#inspector-more-menu` and resets `aria-expanded="false"` on `#inspector-more-button`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Closes the Inspector `⋯` overflow menu.
 */
export function closeInspectorMenu(ctx) {
  ctx.byId("inspector-more-menu").hidden = true;
  ctx.byId("inspector-more-button").setAttribute("aria-expanded", "false");
}

/**
 * Toggles the `#inspector-more-menu` overflow menu in the Inspector header, closing competing
 * folder/new-item menus and focusing the first visible menu action when opened.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Toggles `#inspector-more-menu` visibility and `aria-expanded`.
 */
export function toggleInspectorMenu(ctx) {
  ctx.f.closeFolderContextMenu();
  ctx.f.closeNewItemMenu();
  const menu = ctx.byId("inspector-more-menu");
  menu.hidden = !menu.hidden;
  ctx.byId("inspector-more-button").setAttribute("aria-expanded", String(!menu.hidden));
  if (!menu.hidden) menu.querySelector("button:not([hidden])")?.focus();
}

/**
 * Checks whether `currentItem` has at least one secret or primary text field eligible for
 * character-indexed Large Type display.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {boolean} `true` if Large Type can display a value for `currentItem`; otherwise `false`.
 */
export function itemHasLargeTypeValue(ctx) {
  const details = ctx.s.currentItem?.details;
  return Boolean(ctx.s.currentItem && (ctx.s.currentItem.has_password || ctx.s.currentItem.username || ctx.s.currentItem.notes || details?.has_private_key || details?.has_card_number || details?.has_id_number));
}

/**
 * Zeroes `largeTypeState.value`, clears `largeTypeState`, and removes all `.large-type-tile` DOM
 * nodes and headings from `#large-type-modal`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs Large Type secret characters from memory and DOM.
 */
export function clearLargeType(ctx) {
  if (ctx.s.largeTypeState) ctx.s.largeTypeState.value = "";
  ctx.s.largeTypeState = null;
  ctx.f.clearChildren(ctx.byId("large-type-grid"));
  ctx.byId("large-type-title").textContent = "";
  ctx.byId("large-type-subtitle").textContent = "";
}

/**
 * Renders `largeTypeState.value` as 1-indexed, character-classified (`.digit`, `.letter`,
 * `.symbol`) `.large-type-tile` elements inside `#large-type-grid`, grouped into 4-character blocks
 * when `#large-type-grouped` is checked.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#large-type-grid` character tiles.
 */
export function renderLargeType(ctx) {
  const grid = ctx.byId("large-type-grid");
  ctx.f.clearChildren(grid);
  if (!ctx.s.largeTypeState) return;
  const grouped = ctx.byId("large-type-grouped").checked;
  let group = null;
  for (const [index, character] of [...ctx.s.largeTypeState.value].entries()) {
    if (!group || (grouped && index % 4 === 0)) {
      group = ctx.doc.createElement("span");
      group.className = "large-type-group";
      grid.append(group);
    }
    const tile = ctx.doc.createElement("span");
    tile.className = `large-type-tile ${/[0-9]/.test(character) ? "digit" : /[a-zA-Z]/.test(character) ? "letter" : "symbol"}`;
    const glyph = ctx.doc.createElement("span");
    glyph.className = "large-type-character";
    glyph.textContent = /\s/.test(character) ? "␣" : character;
    const number = ctx.doc.createElement("small");
    number.className = "large-type-index";
    number.textContent = String(index + 1);
    tile.append(glyph, number);
    group.append(tile);
  }
}

/**
 * Opens `#large-type-modal` for an Inspector field (`label`), lazily revealing secret fields via
 * `reveal_item_secret` (and checking Velocity Guard state) when not already revealed in
 * `revealedInspectorFields`.
 * @param {string} label - Field title shown in `#large-type-title`.
 * @param {Object} [options={}] - Field descriptor (`value`, `secret`, `field`, `fieldKey`).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `largeTypeState` is populated and `#large-type-modal` is rendered.
 */
export async function showLargeType(ctx, label, options = {}) {
  if (!ctx.s.currentItem) return;
  const itemId = ctx.s.currentItem.id;
  const generation = ctx.s.detailGeneration;
  try {
    let value = options.value || "";
    if (options.secret) {
      value = ctx.c.revealedInspectorFields.get(options.fieldKey) || "";
      if (!value) {
        value = await ctx.invoke("reveal_item_secret", { id: itemId, field: options.field });
        ctx.f.checkVelocityAfterSecretAccess();
      }
    }
    if (!value) { ctx.f.notify("This field has no value to show."); return; }
    if (generation !== ctx.s.detailGeneration || ctx.s.currentItem?.id !== itemId || ctx.s.sessionState !== "unlocked") return;
    ctx.s.largeTypeState = { value, secret: Boolean(options.secret), label };
    ctx.byId("large-type-title").textContent = label;
    ctx.byId("large-type-subtitle").textContent = ctx.s.currentItem.title;
    ctx.byId("large-type-grouped").checked = true;
    ctx.f.openModal("large-type-modal");
    ctx.f.renderLargeType();
  } catch (error) {
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(itemId, () => ctx.f.showLargeType(label, options));
      return;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Identifies the primary secret field key (`"password"`, `"card_number"`, `"identity_id"`,
 * `"private_key"`, or `"note"`) present on `item`, or `null` if the item currently holds no
 * primary secret.
 * @param {Object|null} item - Vault item summary or detail object.
 * @param {object} ctx - Per-window controller context.
 * @returns {string|null} Logical secret field key, or `null` when absent.
 */
export function primarySecretFieldKeyForItem(ctx, item) {
  if (!item) return null;
  if (item.item_type === "payment_card") {
    return (item.details ? item.details.has_card_number : item.has_password) ? "card_number" : null;
  }
  if (item.item_type === "identity") {
    return (item.details ? item.details.has_id_number : item.has_password) ? "identity_id" : null;
  }
  if (item.item_type === "ssh_key") {
    return (item.details ? item.details.has_private_key : item.has_password) ? "private_key" : null;
  }
  if (item.item_type === "secure_note") {
    return (item.has_password || Boolean(item.notes)) ? "note" : null;
  }
  if (item.has_password) return "password";
  return null;
}

/**
 * Returns the category-specific action caption (`Copy Password`, `Copy Card Number`,
 * `Copy Secure Note`, `Copy Private Key`, `Copy API Secret`, or `Copy Government ID`) for
 * `#menu-copy-primary` in `#inspector-more-menu`.
 * @param {Object|null} item - Currently inspected vault item.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Menu button label for copying `item`'s primary secret.
 */
export function primarySecretMenuLabel(ctx, item) {
  switch (item?.item_type) {
    case "login": return "Copy Password";
    case "payment_card": return "Copy Card Number";
    case "secure_note": return "Copy Secure Note";
    case "ssh_key": return "Copy Private Key";
    case "api_credential": return "Copy API Secret";
    case "identity": return "Copy Government ID";
    default: return "Copy Secret";
  }
}

/**
 * Determines the secondary copy action descriptor (`{ kind, label }`) for `#menu-copy-secondary`
 * in `#inspector-more-menu` (`Copy Username`, `Copy Public Key`, `Copy Key ID`, `Copy CVV`, or
 * `Copy Email`), or `null` when unavailable.
 * @param {Object|null} item - Currently inspected vault item.
 * @param {object} ctx - Per-window controller context.
 * @returns {{kind: string, label: string}|null} Secondary menu copy descriptor, or `null`.
 */
export function secondaryPublicMenuInfo(ctx, item) {
  if (!item) return null;
  if (item.item_type === "login" && item.username) {
    return { kind: "username", label: "Copy Username" };
  }
  if (item.item_type === "ssh_key" && (item.details ? Boolean(item.details.public_key) : true)) {
    return { kind: "ssh_public", label: "Copy Public Key" };
  }
  if (item.item_type === "api_credential" && (item.details?.access_key_id || item.username || item.subtitle)) {
    return { kind: "api_key_id", label: "Copy Key ID" };
  }
  if (item.item_type === "payment_card" && (item.details ? Boolean(item.details.has_cvv) : true)) {
    return { kind: "card_cvv", label: "Copy CVV" };
  }
  if (item.item_type === "identity" && (item.details?.email || String(item.subtitle || "").includes("@"))) {
    return { kind: "identity_email", label: "Copy Email" };
  }
  return null;
}

/**
 * Copies `item`'s secondary field as described by `secondaryPublicMenuInfo(item)`, using
 * `copyItemSecret` for payment-card CVVs and `copyPublicText` (fetching unrevealed item details if
 * needed) for usernames, SSH public keys, API key IDs, and identity emails.
 * @param {Object} item - Vault item whose secondary field should be copied.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the secondary field copy completes.
 */
export async function copyItemSecondaryField(ctx, item) {
  const info = ctx.f.secondaryPublicMenuInfo(item);
  if (!info || ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  if (info.kind === "username") {
    await ctx.f.copyPublicText(item.username, "Username copied.");
  } else if (info.kind === "ssh_public") {
    if (item.details?.public_key) {
      await ctx.f.copyPublicText(item.details.public_key, "Public key copied.");
    } else {
      await ctx.f.copySshPublicKey(item.id);
    }
  } else if (info.kind === "api_key_id") {
    const direct = item.details?.access_key_id || item.username;
    if (direct) {
      await ctx.f.copyPublicText(direct, "Key ID copied.");
    } else {
      try {
        const response = await ctx.invoke("get_item", { id: item.id, reveal: false });
        if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
        await ctx.f.copyPublicText(response.item?.details?.access_key_id || response.item?.username || "", "Key ID copied.");
      } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
    }
  } else if (info.kind === "card_cvv") {
    await ctx.f.copyItemSecret(item.id, "card_cvv", "CVV copied");
  } else if (info.kind === "identity_email") {
    if (item.details?.email) {
      await ctx.f.copyPublicText(item.details.email, "Email copied.");
    } else {
      try {
        const response = await ctx.invoke("get_item", { id: item.id, reveal: false });
        if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
        await ctx.f.copyPublicText(response.item?.details?.email || "", "Email copied.");
      } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
    }
  }
}
