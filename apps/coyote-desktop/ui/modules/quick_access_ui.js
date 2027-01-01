// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Stateless Quick Access search overlay, floating mini-item detail card, quick TOTP controls, and auxiliary window surface helpers for Coyote Desktop.
 *
 * Stateless ES module: never caches `window`, `document`, or DOM nodes at module
 * evaluation time so auxiliary-window boots (`?aux_mini_boot=1`) remain isolated.
 */

import { formatPasskeySummaryLabel } from "./passkeys_ssh_ui.js";

/**
 * Synchronizes `aria-pressed`, accessible labels, and open/slashed eye icons on the Quick Access
 * `#quick-reveal-totp` toggle button.
 * @param {boolean} revealed - Whether the Quick Access 2FA code is currently visible.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#quick-reveal-totp` attributes and child icon visibility.
 */
export function syncQuickTotpEyeIcon(ctx, revealed) {
  const button = ctx.byId("quick-reveal-totp");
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
 * Advances `quickDetailGeneration`, stops the Quick Access TOTP interval timer, clears revealed
 * Quick Access secret fields, and returns `#quick-access-modal` from detail card view to search.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs `#quick-access-detail` DOM nodes and resets Quick Access TOTP state.
 */
export function scrubQuickAccessDetail(ctx) {
  ctx.s.quickDetailGeneration += 1;
  if (ctx.s.quickDetailTotpTimer) {
    clearInterval(ctx.s.quickDetailTotpTimer);
    ctx.s.quickDetailTotpTimer = null;
  }
  ctx.s.quickDetailTotpExpiresAtMs = 0;
  ctx.s.quickDetailItem = null;
  ctx.s.quickDetailTotpSnapshot = null;
  ctx.s.quickDetailTotpRevealed = false;
  ctx.c.revealedQuickFields.clear();
  if (ctx.byId("quick-detail-title")) ctx.byId("quick-detail-title").textContent = "";
  if (ctx.byId("quick-detail-subtitle")) ctx.byId("quick-detail-subtitle").textContent = "";
  if (ctx.byId("quick-detail-badges")) ctx.f.clearChildren(ctx.byId("quick-detail-badges"));
  if (ctx.byId("quick-detail-fields")) ctx.f.clearChildren(ctx.byId("quick-detail-fields"));
  if (ctx.byId("quick-detail-totp")) ctx.byId("quick-detail-totp").hidden = true;
  if (ctx.byId("quick-totp-code")) ctx.byId("quick-totp-code").textContent = "••• •••";
  ctx.f.syncQuickTotpEyeIcon(false);
  if (ctx.byId("quick-access-detail")) ctx.byId("quick-access-detail").hidden = true;
  if (ctx.byId("quick-access-browse")) ctx.byId("quick-access-browse").hidden = false;
}

/**
 * Filters built-in `>` command-palette actions (`New Login`, `Generate Password`,
 * `Generate SSH Key`, `Import from 1Password`, `Run Lookout`, `Toggle Mini Window`, `Lock Vault`,
 * `Lock & Require Master Password`) against `query`.
 * @param {string} query - Lowercased command query string without the leading `>`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Array<{command: string, title: string, subtitle: string, symbol: string}>} Matching Quick Access command entries.
 */
export function quickAccessCommands(ctx, query) {
  return [
    ["new", "New Login", "Create an encrypted login", "login-symbol"],
    ["generator", "Generate Password", "Passwords, passphrases, and PINs", "refresh-symbol"],
    ["ssh", "Generate SSH Key", "Ed25519 or ECDSA P-256 / P-384 keypair", "key-symbol"],
    ["import", "Import from 1Password", "Preview a complete .1pux graph", "file-symbol"],
    ["lookout", "Run Lookout", "Audit this vault locally", "health-symbol"],
    ["mini", "Toggle Mini Window", "A compact always-on-top launcher", "window-symbol"],
    ["lock", "Lock Vault", "Clear secrets and lock immediately", "lock-symbol"],
    ["lock_password", "Lock & Require Master Password", "Require Master Password on next unlock", "key-symbol"]
  ].filter((entry) => entry[1].toLocaleLowerCase().includes(query)).map(([command, title, subtitle, symbol]) => ({ command, title, subtitle, symbol }));
}

/**
 * Renders `quickAccessResults` rows inside `#quick-access-results` with offline brand avatars,
 * command icons, expired/folder badges, and quick `Open ↗` / `Copy` buttons, highlighting
 * `quickAccessIndex`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#quick-access-results` option elements.
 */
export function renderQuickAccessResultsList(ctx) {
  ctx.s.quickAccessIndex = Math.min(ctx.s.quickAccessIndex, Math.max(0, ctx.s.quickAccessResults.length - 1));
  const list = ctx.byId("quick-access-results");
  ctx.f.clearChildren(list);
  ctx.s.quickAccessResults.forEach((result, index) => {
    const row = ctx.doc.createElement("div");
    row.className = `quick-result${index === ctx.s.quickAccessIndex ? " active" : ""}${result.command ? " command" : ""}`;
    row.setAttribute("role", "option");
    row.setAttribute("aria-selected", String(index === ctx.s.quickAccessIndex));
    if (result.item) row.append(ctx.f.itemAvatar(result.item.item_type, false, result.item));
    else row.append(ctx.f.svgIcon(result.symbol));
    const text = ctx.doc.createElement("div");
    text.className = "quick-result-main";
    const title = ctx.doc.createElement("strong");
    title.textContent = result.title;
    const subtitle = ctx.doc.createElement("small");
    subtitle.textContent = result.subtitle;
    text.append(title, subtitle);
    row.append(text);
    if (result.expired) {
      const expiredBadge = ctx.f.makeBadge("Expired");
      expiredBadge.classList.add("expired-badge");
      row.append(expiredBadge);
    }
    if (result.item?.personal_folder_id) row.append(ctx.f.makeBadge(ctx.f.personalFolderName(result.item.personal_folder_id)));
    if (result.item) {
      const quickBtns = ctx.doc.createElement("div");
      quickBtns.className = "quick-result-actions";
      if (result.item.url) {
        quickBtns.append(ctx.f.makeButton("Open ↗", (event) => {
          event.stopPropagation();
          ctx.f.openItemWebsite(result.item.id, ctx.c.windowRole === "quick-access");
        }));
      }
      quickBtns.append(ctx.f.makeButton("Copy", (event) => {
        event.stopPropagation();
        ctx.s.quickAccessIndex = index;
        ctx.f.executeQuickAccess("copy_secret");
      }));
      row.append(quickBtns);
    }
    row.addEventListener("mouseenter", () => { ctx.s.quickAccessIndex = index; ctx.doc.querySelectorAll(".quick-result").forEach((entry, position) => entry.classList.toggle("active", position === index)); });
    row.addEventListener("click", () => { ctx.s.quickAccessIndex = index; ctx.f.executeQuickAccess("inspect"); });
    list.append(row);
  });
}

/**
 * Streams up to 30 matching active items from `coyoted` via `query_items` for `#quick-access-modal`
 * in `pagedVaultMode` (excluding expired credentials unless `is:expired` is queried), appending
 * matching folders and tags in the main window.
 * @param {string} query - Trimmed lowercase Quick Access search query.
 * @param {number} nowUnix - Current UNIX timestamp in seconds.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `quickAccessResults` and `#quick-access-results` are updated.
 */
export async function renderQuickAccessPaged(ctx, query, nowUnix) {
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.pagedQuickAccessSeq;
  const parsed = ctx.f.parseSearchQuery(query);
  try {
    const response = await ctx.invoke("query_items", {
      query: {
        scope: { kind: "all" },
        search_query: query,
        sort_by: ctx.s.desktopPreferences.sort_by || "title_asc",
        require_favorites: false,
        require_totp: false,
        require_files: false,
        exclude_expired: parsed.expiryFilter !== "expired",
        now_unix: nowUnix,
        offset: 0,
        limit: 30,
        selected_id: null,
        include_sidebar_metrics: false
      }
    });
    if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.pagedQuickAccessSeq || ctx.s.sessionState !== "unlocked" || ctx.s.activeModal !== "quick-access-modal") return;
    const pageItems = Array.isArray(response?.page?.items) ? response.page.items : [];
    const items = pageItems.map((item) => {
      ctx.c.itemsById.set(item.id, item);
      return {
        item,
        expired: ctx.f.isItemExpired(item, nowUnix),
        title: item.title,
        subtitle: item.subtitle || item.username || item.url || ctx.f.itemTypeLabel(item.item_type),
        symbol: "item"
      };
    });
    const folders = ctx.c.windowRole === "main" ? ctx.s.allPersonalFolders.filter((folder) => !query || folder.name.toLocaleLowerCase().includes(query)).map((folder) => ({ folder, title: folder.name, subtitle: "Personal Folder", symbol: "folder-symbol" })) : [];
    const shared = ctx.c.windowRole === "main" ? ctx.s.allFolders.filter((folder) => !query || folder.name.toLocaleLowerCase().includes(query)).map((folder) => ({ shared: folder, title: folder.name, subtitle: "Shared Folder", symbol: "shield-symbol" })) : [];
    const tags = ctx.c.windowRole === "main" ? ctx.s.sidebarMetrics.sortedTags.map(([tag]) => tag).filter((tag) => !query || tag.toLocaleLowerCase().includes(query)).map((tag) => ({ tag, title: ctx.f.formatTag(tag), subtitle: "Tag", symbol: "tag-symbol" })) : [];
    ctx.s.quickAccessResults = [...items, ...folders, ...shared, ...tags].slice(0, 30);
    ctx.f.renderQuickAccessResultsList();
  } catch (_error) {
    // Preserve previous results on transient IPC failure.
  }
}

/**
 * Populates `#quick-access-results` from `#quick-access-search`: renders `>` palette commands when
 * prefixed with `>`, queries `renderQuickAccessPaged` in `pagedVaultMode`, or scores active
 * local items (excluding trashed and default-expired entries) plus folders and tags.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `quickAccessResults` and renders `#quick-access-results` (or starts paged query).
 */
export function renderQuickAccess(ctx) {
  const raw = ctx.byId("quick-access-search").value;
  const query = (raw.startsWith(">") ? raw.slice(1) : raw).trim().toLocaleLowerCase();
  const nowUnix = Math.floor(Date.now() / 1000);
  if (raw.startsWith(">")) {
    ctx.s.quickAccessResults = ctx.f.quickAccessCommands(query);
    ctx.f.renderQuickAccessResultsList();
    return;
  }
  if (ctx.s.pagedVaultMode) {
    ctx.f.renderQuickAccessPaged(query, nowUnix);
    return;
  }
  const orderedIndices = ctx.f.ensureCachedSortOrder();
  const parsed = ctx.f.parseSearchQuery(query);
  const items = [];
  for (let pos = 0; pos < orderedIndices.length; pos += 1) {
    const idx = orderedIndices[pos];
    const item = ctx.s.allItems[idx];
    if (item.trashed_at_unix != null) continue;
    const expired = ctx.f.isItemExpired(item, nowUnix);
    const score = parsed.hasQuery
      ? ctx.f.scoreIndexedEntry(item, ctx.s.indexedEntries[idx], parsed, nowUnix, true)
      : expired
        ? -1
        : (item.favorite ? 20 : 0);
    if (score < 0) continue;
    items.push({
      item,
      score,
      expired,
      title: item.title,
      subtitle: item.subtitle || item.username || item.url || ctx.f.itemTypeLabel(item.item_type),
      symbol: "item"
    });
    if (!parsed.hasQuery && items.length >= 60) break;
  }
  items.sort((left, right) => right.score - left.score);
  const folders = ctx.c.windowRole === "main" ? ctx.s.allPersonalFolders.filter((folder) => !query || folder.name.toLocaleLowerCase().includes(query)).map((folder) => ({ folder, title: folder.name, subtitle: "Personal Folder", symbol: "folder-symbol" })) : [];
  const shared = ctx.c.windowRole === "main" ? ctx.s.allFolders.filter((folder) => !query || folder.name.toLocaleLowerCase().includes(query)).map((folder) => ({ shared: folder, title: folder.name, subtitle: "Shared Folder", symbol: "shield-symbol" })) : [];
  const tags = ctx.c.windowRole === "main" ? ctx.s.sidebarMetrics.sortedTags.map(([tag]) => tag).filter((tag) => !query || tag.toLocaleLowerCase().includes(query)).map((tag) => ({ tag, title: ctx.f.formatTag(tag), subtitle: "Tag", symbol: "tag-symbol" })) : [];
  ctx.s.quickAccessResults = [...items.slice(0, 30), ...folders, ...shared, ...tags].slice(0, 30);
  ctx.f.renderQuickAccessResultsList();
}

/**
 * Scrubs any previous Quick Access detail state, resets `#quick-access-search`, opens
 * `#quick-access-modal`, renders initial active/favorite results, and focuses the search box.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Opens `#quick-access-modal` in browse/search mode when unlocked.
 */
export function openQuickAccess(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.f.scrubQuickAccessDetail();
  ctx.byId("quick-access-search").value = "";
  ctx.s.quickAccessIndex = 0;
  ctx.f.openModal("quick-access-modal");
  ctx.f.renderQuickAccess();
  ctx.byId("quick-access-search").focus();
}

/**
 * Constructs a single-click copyable `.inspector-field` row inside the Quick Access / `mini-item`
 * detail card (`#quick-detail-fields`), supporting concealed `copyItemSecret` copies and
 * eye-button secret reveal via `reveal_item_secret`.
 * @param {string} itemId - UUID of the inspected Quick Access item.
 * @param {string} label - Field label caption.
 * @param {Object} [options={}] - Row options (`value`, `display`, `secret`, `field`, `fieldKey`, `code`).
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLDivElement} Interactive `.inspector-field` row for Quick Access detail view.
 */
export function quickDetailFieldRow(ctx, itemId, label, options = {}) {
  const row = ctx.doc.createElement("div");
  row.className = "inspector-field";
  row.tabIndex = 0;
  row.setAttribute("role", "button");
  row.setAttribute("aria-label", `Copy ${label}`);
  const labelElement = ctx.doc.createElement("span");
  labelElement.className = "inspector-field-label";
  labelElement.textContent = label;
  const value = ctx.doc.createElement("span");
  value.className = `inspector-field-value${options.secret ? " masked" : ""}${options.code ? " code" : ""}`;
  const revealed = options.secret ? ctx.c.revealedQuickFields.get(options.fieldKey) : null;
  value.textContent = revealed || options.display || (options.secret ? "••••••••••••" : options.value || "");
  const indicator = ctx.doc.createElement("span");
  indicator.className = "field-copy-indicator";
  indicator.textContent = "Copy";
  const actions = ctx.doc.createElement("div");
  actions.className = "inspector-field-actions";
  actions.append(indicator);
  row.append(labelElement, value, actions);
  const copy = async () => {
    const generation = ctx.s.quickDetailGeneration;
    let copied = false;
    if (options.secret && !ctx.c.revealedQuickFields.has(options.fieldKey)) copied = await ctx.f.copyItemSecret(itemId, options.field, `${label} copied`);
    else if (options.secret) copied = await ctx.f.copy_secret(ctx.c.revealedQuickFields.get(options.fieldKey), `${label} copied.`);
    else copied = await ctx.f.copyPublicText(options.value, `${label} copied.`);
    if (!copied || generation !== ctx.s.quickDetailGeneration || ctx.s.quickDetailItem?.id !== itemId || ctx.s.sessionState !== "unlocked") return;
    indicator.textContent = "✓ Copied";
    row.classList.add("copied");
    setTimeout(() => { indicator.textContent = "Copy"; row.classList.remove("copied"); }, 1500);
  };
  row.addEventListener("click", copy);
  row.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); copy(); } });
  if (options.secret) {
    const eye = ctx.f.makeButton("", async (event) => {
      event.stopPropagation();
      const use = eye.querySelector("use");
      if (ctx.c.revealedQuickFields.has(options.fieldKey)) {
        ctx.c.revealedQuickFields.delete(options.fieldKey);
        value.textContent = options.display || "••••••••••••";
        value.classList.add("masked");
        use?.setAttribute("href", "#eye-open-symbol");
        eye.setAttribute("aria-label", `Reveal ${label}`);
        return;
      }
      const generation = ctx.s.quickDetailGeneration;
      try {
        const secret = await ctx.invoke("reveal_item_secret", { id: itemId, field: options.field });
        ctx.f.checkVelocityAfterSecretAccess();
        if (generation !== ctx.s.quickDetailGeneration || ctx.s.quickDetailItem?.id !== itemId || ctx.s.sessionState !== "unlocked") return;
        ctx.c.revealedQuickFields.set(options.fieldKey, secret);
        value.textContent = secret;
        value.classList.remove("masked");
        use?.setAttribute("href", "#eye-off-symbol");
        eye.setAttribute("aria-label", `Hide ${label}`);
      } catch (error) {
        if (ctx.f.isStepUpRequiredError(error)) {
          ctx.f.openItemStepUpPrompt(itemId, async () => {
            const secret = await ctx.invoke("reveal_item_secret", { id: itemId, field: options.field });
            ctx.f.checkVelocityAfterSecretAccess();
            if (generation !== ctx.s.quickDetailGeneration || ctx.s.quickDetailItem?.id !== itemId || ctx.s.sessionState !== "unlocked") return;
            ctx.c.revealedQuickFields.set(options.fieldKey, secret);
            value.textContent = secret;
            value.classList.remove("masked");
            use?.setAttribute("href", "#eye-off-symbol");
            eye.setAttribute("aria-label", `Hide ${label}`);
          });
          return;
        }
        ctx.f.notify(ctx.f.friendlyError(error), true);
      }
    }, "field-eye");
    eye.append(ctx.f.svgIcon("eye-open-symbol"));
    eye.setAttribute("aria-label", `Reveal ${label}`);
    actions.append(eye);
  }
  return row;
}

/**
 * Switches `#quick-access-modal` from search results to `#quick-access-detail` for `item`,
 * rendering its offline brand avatar, badges, contextual primary/secondary copy buttons, browser
 * and pop-out mini-window actions, masked live 2FA bar, and copyable field rows.
 * @param {Object} item - Unrevealed item record returned by `get_item`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates `#quick-access-detail` and sets `quickDetailItem`.
 */
export function renderQuickAccessDetailCard(ctx, item) {
  ctx.s.quickDetailItem = item;
  ctx.byId("quick-access-browse").hidden = true;
  ctx.byId("quick-access-detail").hidden = false;
  ctx.byId("quick-detail-back").hidden = ctx.c.windowRole === "mini-item";
  ctx.byId("quick-detail-pin").hidden = ctx.c.windowRole !== "mini-item";
  ctx.byId("quick-detail-pin").textContent = ctx.s.miniAlwaysOnTop ? "Pinned on top" : "Pin on top";
  ctx.byId("quick-open-mini").hidden = ctx.c.windowRole === "mini-item";

  const avatar = ctx.byId("quick-detail-icon");
  ctx.f.applyAvatarToElement(avatar, item.item_type, false, item);
  ctx.byId("quick-detail-title").textContent = item.title;
  ctx.byId("quick-detail-subtitle").textContent = item.subtitle || item.username || item.url || ctx.f.itemTypeLabel(item.item_type);

  const badges = ctx.byId("quick-detail-badges");
  ctx.f.clearChildren(badges);
  badges.append(ctx.f.makeBadge(ctx.f.itemTypeLabel(item.item_type)));
  if (ctx.f.isItemExpired(item)) {
    const exp = ctx.f.makeBadge("Expired");
    exp.classList.add("expired-badge");
    badges.append(exp);
  }
  if (item.personal_folder_id) badges.append(ctx.f.makeBadge(ctx.f.personalFolderName(item.personal_folder_id)));
  if (item.folder_id) badges.append(ctx.f.makeBadge(ctx.f.folderName(item.folder_id)));

  const hasPrimarySecret = Boolean(ctx.f.primarySecretFieldKeyForItem(item));
  ctx.byId("quick-copy-secret").hidden = !hasPrimarySecret;
  ctx.byId("quick-copy-secret-label").textContent = item.item_type === "login"
    ? "Copy Password"
    : item.item_type === "payment_card"
      ? "Copy Card #"
      : item.item_type === "ssh_key"
        ? "Copy Private Key"
        : item.item_type === "secure_note"
          ? "Copy Note"
          : "Copy Secret";

  const hasSecondary = Boolean(item.username || (item.item_type === "ssh_key" && item.details?.public_key) || (item.item_type === "api_credential" && item.details?.access_key_id));
  ctx.byId("quick-copy-username").hidden = !hasSecondary;
  ctx.byId("quick-copy-username-label").textContent = item.item_type === "ssh_key"
    ? "Copy Public Key"
    : item.item_type === "api_credential"
      ? "Copy Key ID"
      : "Copy Username";

  ctx.byId("quick-open-browser").hidden = !item.url;
  ctx.byId("quick-detail-totp").hidden = !item.has_totp;
  ctx.byId("quick-totp-code").textContent = "••• •••";
  ctx.byId("quick-totp-issuer").textContent = `${item.title || "Authenticator"} · Click eye to show or copy`;
  ctx.f.syncQuickTotpEyeIcon(false);

  const fields = ctx.byId("quick-detail-fields");
  ctx.f.clearChildren(fields);
  const details = item.details || {};
  const add = (label, opts) => fields.append(ctx.f.quickDetailFieldRow(item.id, label, opts));
  if (item.item_type === "login") {
    if (item.username) add("Username", { value: item.username });
    if (item.has_password) add("Password", { secret: true, field: "primary_secret", fieldKey: "password" });
    if (item.passkey) add("Passkey", { value: `${formatPasskeySummaryLabel({ passkey_rp_id: item.passkey.rp_id, passkey_algorithm: item.passkey.algorithm })} (${item.passkey.user_name || "account"})` });
  } else if (item.item_type === "payment_card") {
    if (details.cardholder_name) add("Cardholder", { value: details.cardholder_name });
    if (details.has_card_number || details.card_last4) add("Card number", { secret: true, field: "primary_secret", fieldKey: "card_number", display: `${details.brand ? `${details.brand} ` : ""}•••• •••• •••• ${details.card_last4 || "••••"}`, code: true });
    if (details.has_cvv) add("CVV", { secret: true, field: "card_cvv", fieldKey: "cvv" });
    if (details.has_pin) add("PIN", { secret: true, field: "card_pin", fieldKey: "pin" });
  } else if (item.item_type === "ssh_key") {
    if (details.public_key) add("Public key", { value: details.public_key, code: true });
    if (details.has_private_key) add("Private key", { secret: true, field: "primary_secret", fieldKey: "private_key" });
  } else if (item.item_type === "api_credential") {
    if (details.access_key_id || item.username) add("Key ID", { value: details.access_key_id || item.username });
    if (item.has_password) add("API Secret", { secret: true, field: "primary_secret", fieldKey: "password" });
  } else if (item.item_type === "identity") {
    if (details.full_name) add("Full name", { value: details.full_name });
    if (details.email) add("Email", { value: details.email });
    if (details.has_id_number) add("Government ID", { secret: true, field: "primary_secret", fieldKey: "identity_id" });
  } else if (item.item_type === "secure_note" && (item.notes || item.has_password)) {
    add("Secure Note", { secret: true, field: "primary_secret", fieldKey: "note" });
  }
  if (item.url) add("Website", { value: item.url });
  for (const [index, field] of (item.custom_fields || []).entries()) {
    if (field.kind === "item_link") continue;
    add(field.label, field.kind === "hidden" ? { secret: true, field: { custom_field: { index } }, fieldKey: `custom-${index}` } : { value: field.value || "" });
  }
}

/**
 * Fetches active item `id` via `get_item` (`reveal: false`) guarded by `quickDetailGeneration`,
 * rejects trashed items, renders `renderQuickAccessDetailCard`, and focuses its primary action.
 * @param {string} id - Vault item UUID to display in `#quick-access-detail` or `mini-item` window.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the Quick Access detail card is hydrated.
 */
export async function openQuickAccessItemDetail(ctx, id) {
  if (ctx.s.sessionState !== "unlocked" || !id) return;
  ctx.f.scrubQuickAccessDetail();
  const generation = ctx.s.quickDetailGeneration;
  if (ctx.s.activeModal !== "quick-access-modal") ctx.f.openModal("quick-access-modal");
  try {
    const response = await ctx.invoke("get_item", { id, reveal: false });
    if (generation !== ctx.s.quickDetailGeneration || ctx.s.sessionState !== "unlocked") return;
    if (response.item?.trashed_at_unix != null) {
      ctx.f.scrubQuickAccessDetail();
      ctx.f.notify("This item is in Trash.", true);
      return;
    }
    ctx.f.renderQuickAccessDetailCard(response.item);
    const primaryAction = !ctx.byId("quick-copy-secret").hidden ? ctx.byId("quick-copy-secret") : ctx.byId("quick-open-browser");
    if (!primaryAction.hidden) primaryAction.focus();
  } catch (error) {
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Navigates back from `#quick-access-detail` to `#quick-access-browse` search results (or hides
 * the standalone `mini-item` window where no search list exists).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Scrubs Quick Access detail state and restores search focus (or dismisses `mini-item`).
 */
export function returnToQuickAccessSearch(ctx) {
  if (ctx.c.windowRole === "mini-item") {
    ctx.f.dismissQuickAccessSurface();
    return;
  }
  ctx.f.scrubQuickAccessDetail();
  ctx.f.renderQuickAccess();
  ctx.byId("quick-access-search").focus();
}

/**
 * Scrubs Quick Access detail secrets and either hides the standalone `quick-access` / `mini-item`
 * auxiliary native window (`hide_auxiliary_window`) or closes `#quick-access-modal` in `main`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the Quick Access surface is scrubbed and dismissed.
 */
export async function dismissQuickAccessSurface(ctx) {
  ctx.f.scrubQuickAccessDetail();
  if (ctx.c.windowRole !== "main") {
    await ctx.invoke("hide_auxiliary_window").catch(() => {});
  } else {
    ctx.f.closeModal();
  }
}

/**
 * Hydrates the standalone `quick-access` or `mini-item` auxiliary window after unlock or
 * background vault-generation refresh, loading `miniItemTargetId` (or the Quick Access search/card)
 * before calling `markAuxiliaryWindowReady()` so hidden auxiliary windows reveal cleanly.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the auxiliary surface is hydrated and revealed.
 */
export async function syncAuxiliaryWindowSurface(ctx) {
  if (ctx.c.windowRole === "main" || ctx.s.sessionState !== "unlocked") return;
  if (ctx.c.windowRole === "mini-item") {
    const targetId = ctx.s.miniItemTargetId
      || (ctx.s.pagedVaultMode ? ctx.s.pagedFirstActiveItemId : ctx.s.allItems.find((entry) => entry.trashed_at_unix == null)?.id)
      || null;
    if (targetId) await ctx.f.openQuickAccessItemDetail(targetId);
    else ctx.f.openQuickAccess();
  } else if (ctx.c.windowRole === "quick-access") {
    if (ctx.s.quickDetailItem?.id) await ctx.f.openQuickAccessItemDetail(ctx.s.quickDetailItem.id);
    else ctx.f.openQuickAccess();
  }
  await ctx.f.markAuxiliaryWindowReady();
}

/**
 * Launches the item's validated web URL in the OS default browser via `open_item_url` on the Rust
 * bridge, optionally dismissing the floating `quick-access` window afterward.
 * @param {string} id - Vault item UUID whose URL should be opened.
 * @param {boolean} [hideAuxAfter=false] - Whether to dismiss a standalone `quick-access` window after launch.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the browser launch command completes.
 */
export async function openItemWebsite(ctx, id, hideAuxAfter = false) {
  try {
    await ctx.invoke("open_item_url", { id });
    if (hideAuxAfter && ctx.c.windowRole === "quick-access") {
      await ctx.f.dismissQuickAccessSurface();
    } else {
      ctx.f.notify("Opened website in your default browser.");
    }
  } catch (error) {
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Spawns or retargets the standalone always-on-top `mini-item` floating window for item `id` via
 * `open_mini_item_window`, closing `#quick-access-modal` in the main window if open.
 * @param {string} id - Active vault item UUID to display in `mini-item`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after requesting the `mini-item` auxiliary window.
 */
export async function popOutMiniItem(ctx, id) {
  if (!id || ctx.s.sessionState !== "unlocked") return;
  try {
    await ctx.invoke("open_mini_item_window", { id });
    if (ctx.c.windowRole === "main" && ctx.s.activeModal === "quick-access-modal") ctx.f.closeModal();
  } catch (error) {
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Copies `quickDetailItem`'s primary secret directly from `coyoted` to the concealed OS clipboard
 * via `copyItemSecret`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the primary secret copy completes.
 */
export async function copyQuickDetailSecret(ctx) {
  if (!ctx.s.quickDetailItem) return;
  await ctx.f.copyItemSecret(ctx.s.quickDetailItem.id, "primary_secret", "Secret copied");
}

/**
 * Copies `quickDetailItem`'s secondary public identifier (OpenSSH public key, API access key ID,
 * or login username) to the clipboard via `copyPublicText`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the public identifier is copied.
 */
export async function copyQuickDetailUsername(ctx) {
  if (!ctx.s.quickDetailItem) return;
  if (ctx.s.quickDetailItem.item_type === "ssh_key" && ctx.s.quickDetailItem.details?.public_key) {
    await ctx.f.copyPublicText(ctx.s.quickDetailItem.details.public_key, "Public key copied.");
  } else {
    const value = ctx.s.quickDetailItem.details?.access_key_id || ctx.s.quickDetailItem.username || "";
    await ctx.f.copyPublicText(value, "Username / Key ID copied.");
  }
}

/**
 * Opens `quickDetailItem.url` in the system browser via `openItemWebsite`, auto-dismissing the
 * floating `quick-access` window when invoked from tray Quick Access.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after launching the item website.
 */
export async function openQuickDetailWebsite(ctx) {
  if (!ctx.s.quickDetailItem?.url) return;
  await ctx.f.openItemWebsite(ctx.s.quickDetailItem.id, ctx.c.windowRole === "quick-access");
}

/**
 * Pops `quickDetailItem` out into the standalone `mini-item` floating window via `popOutMiniItem`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after opening the `mini-item` window.
 */
export async function openQuickDetailMiniWindow(ctx) {
  if (!ctx.s.quickDetailItem) return;
  await ctx.f.popOutMiniItem(ctx.s.quickDetailItem.id);
}

/**
 * Reveals and selects `quickDetailItem` inside the 3-pane `main` Coyote window (invoking
 * `open_item_in_main_window` from auxiliary windows, or closing the modal and calling `selectItem`
 * directly in `main`).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the item is focused in the main window.
 */
export async function openQuickDetailInMainApp(ctx) {
  const id = ctx.s.quickDetailItem?.id || null;
  if (ctx.c.windowRole !== "main") {
    try {
      await ctx.invoke("open_item_in_main_window", { id });
    } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
    return;
  }
  ctx.f.closeModal();
  if (id) {
    ctx.f.setActiveScope("all");
    await ctx.f.selectItem(id);
  }
}

/**
 * Formats and renders the revealed 6- or 8-digit TOTP code and remaining-seconds caption inside
 * `#quick-detail-totp` on the Quick Access / `mini-item` detail card.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#quick-totp-code` and `#quick-totp-issuer`.
 */
export function renderQuickDetailTotpSnapshot(ctx) {
  if (!ctx.s.quickDetailTotpSnapshot || !ctx.s.quickDetailTotpRevealed) return;
  const code = ctx.s.quickDetailTotpSnapshot.code || "";
  ctx.byId("quick-totp-code").textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;
  ctx.byId("quick-totp-issuer").textContent = `${ctx.s.quickDetailTotpSnapshot.issuer || ctx.s.quickDetailItem?.title || "Authenticator"} · ${ctx.s.quickDetailTotpSnapshot.seconds_remaining}s`;
}

/**
 * Fetches a fresh TOTP snapshot via `generate_totp` for `quickDetailItem` guarded by
 * `quickDetailGeneration`, checks Velocity Guard posture, and updates `#quick-detail-totp`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<boolean>} Resolves to `true` when a current TOTP snapshot was stored; otherwise `false`.
 */
export async function refreshQuickDetailTotpCode(ctx) {
  if (!ctx.s.quickDetailItem?.has_totp || ctx.s.sessionState !== "unlocked") return false;
  const generation = ctx.s.quickDetailGeneration;
  const itemId = ctx.s.quickDetailItem.id;
  try {
    const snapshot = await ctx.invoke("generate_totp", { id: itemId });
    ctx.f.checkVelocityAfterSecretAccess();
    if (generation !== ctx.s.quickDetailGeneration || ctx.s.quickDetailItem?.id !== itemId || ctx.s.sessionState !== "unlocked") return false;
    ctx.s.quickDetailTotpSnapshot = snapshot;
    ctx.s.quickDetailTotpExpiresAtMs = Date.now() + snapshot.seconds_remaining * 1000;
    if (ctx.s.quickDetailTotpRevealed) ctx.f.renderQuickDetailTotpSnapshot();
    return true;
  } catch (error) {
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(itemId, () => ctx.f.refreshQuickDetailTotpCode());
      return false;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
    return false;
  }
}

/**
 * Toggles live 2FA visibility on `#quick-detail-totp`: masks digits and stops `quickDetailTotpTimer`
 * when hiding, or fetches `refreshQuickDetailTotpCode()` and starts 1-second rollover updates when showing.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once Quick Access TOTP reveal state is updated.
 */
export async function toggleQuickDetailTotpReveal(ctx) {
  if (!ctx.s.quickDetailItem?.has_totp || ctx.s.sessionState !== "unlocked") return;
  if (ctx.s.quickDetailTotpRevealed) {
    if (ctx.s.quickDetailTotpTimer) {
      clearInterval(ctx.s.quickDetailTotpTimer);
      ctx.s.quickDetailTotpTimer = null;
    }
    ctx.s.quickDetailTotpRevealed = false;
    ctx.s.quickDetailTotpSnapshot = null;
    ctx.s.quickDetailTotpExpiresAtMs = 0;
    ctx.byId("quick-totp-code").textContent = "••• •••";
    ctx.byId("quick-totp-issuer").textContent = `${ctx.s.quickDetailItem.title || "Authenticator"} · Click eye to show or copy`;
    ctx.f.syncQuickTotpEyeIcon(false);
    return;
  }
  ctx.s.quickDetailTotpRevealed = true;
  ctx.f.syncQuickTotpEyeIcon(true);
  const ok = await ctx.f.refreshQuickDetailTotpCode();
  if (!ok || !ctx.s.quickDetailTotpRevealed) return;
  if (ctx.s.quickDetailTotpTimer) clearInterval(ctx.s.quickDetailTotpTimer);
  ctx.s.quickDetailTotpTimer = setInterval(() => {
    if (!ctx.s.quickDetailTotpRevealed || !ctx.s.quickDetailTotpSnapshot || !ctx.s.quickDetailItem?.has_totp || ctx.s.sessionState !== "unlocked") return;
    const remaining = Math.ceil((ctx.s.quickDetailTotpExpiresAtMs - Date.now()) / 1000);
    if (remaining <= 0) ctx.f.refreshQuickDetailTotpCode();
    else {
      ctx.s.quickDetailTotpSnapshot.seconds_remaining = remaining;
      ctx.f.renderQuickDetailTotpSnapshot();
    }
  }, 1000);
}

/**
 * Generates and copies a live 2FA code for `quickDetailItem` into the concealed clipboard via
 * `copyTotpFor`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the 2FA code is copied.
 */
export async function copyQuickDetailTotp(ctx) {
  if (!ctx.s.quickDetailItem?.has_totp) return;
  await ctx.f.copyTotpFor(ctx.s.quickDetailItem.id);
}

/**
 * Toggles always-on-top window pinning (`miniAlwaysOnTop`) on the `mini-item` window via
 * `set_quick_access_window` and updates `#quick-detail-pin` button text.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after updating native window always-on-top state.
 */
export async function toggleMiniItemAlwaysOnTop(ctx) {
  ctx.s.miniAlwaysOnTop = !ctx.s.miniAlwaysOnTop;
  try {
    await ctx.invoke("set_quick_access_window", { compact: true, alwaysOnTop: ctx.s.miniAlwaysOnTop });
    ctx.byId("quick-detail-pin").textContent = ctx.s.miniAlwaysOnTop ? "Pinned on top" : "Pin on top";
  } catch (error) {
    ctx.s.miniAlwaysOnTop = !ctx.s.miniAlwaysOnTop;
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Copies the secondary public field of a Quick Access item (`copySshPublicKey` for SSH keys or
 * `item.username` via `copyPublicText`).
 * @param {Object} item - Vault item summary selected in Quick Access.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the public field is copied or a notice is shown.
 */
export async function quickSecondaryCopy(ctx, item) {
  if (item.item_type === "ssh_key") await ctx.f.copySshPublicKey(item.id);
  else if (item.username) await ctx.f.copyPublicText(item.username, "Username / Key ID copied.");
  else ctx.f.notify("This item has no public username or key to copy.");
}

/**
 * Executes the chosen keyboard or pointer action (`inspect`, `view`, `browser`, `secondary`,
 * `totp`, or `copy_secret`) on the highlighted `quickAccessResults[quickAccessIndex]` entry
 * (navigating to folders/tags, running `>` commands, or acting on active vault items).
 * @param {string} action - Action verb to perform on the selected Quick Access result.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the Quick Access command, navigation, or copy completes.
 */
export async function executeQuickAccess(ctx, action) {
  const result = ctx.s.quickAccessResults[ctx.s.quickAccessIndex];
  if (!result) return;
  if (result.folder) { ctx.f.closeModal(); ctx.f.setActiveScope("personal", result.folder.folder_id); return; }
  if (result.shared) { ctx.f.closeModal(); ctx.f.setActiveScope("shared", result.shared.folder_id); return; }
  if (result.tag) { ctx.f.closeModal(); ctx.f.setActiveScope("tag", result.tag); return; }
  if (result.command) {
    if (ctx.c.windowRole !== "main" && !["lock", "lock_password"].includes(result.command)) {
      await ctx.invoke("open_item_in_main_window", { id: null }).catch(() => {});
      return;
    }
    ctx.f.closeModal();
    if (result.command === "new") ctx.f.openItemComposer("login");
    if (result.command === "generator") ctx.f.openGenerator();
    if (result.command === "ssh") { ctx.f.openItemComposer("ssh_key"); await ctx.f.generateSshKey(); }
    if (result.command === "import") ctx.f.open1PuxImport();
    if (result.command === "lookout") { ctx.f.showView("lookout"); ctx.f.openLookoutStepUpModal(); }
    if (result.command === "mini") await ctx.f.toggleCompactWindow();
    if (result.command === "lock") await ctx.f.lockWorkspace(false);
    if (result.command === "lock_password") await ctx.f.lockWorkspace(true);
    return;
  }
  const item = ctx.s.pagedVaultMode
    ? ((ctx.c.itemsById.get(result.item?.id) || result.item)?.trashed_at_unix == null ? (ctx.c.itemsById.get(result.item?.id) || result.item) : null)
    : ctx.s.allItems.find((candidate) => candidate.id === result.item?.id && candidate.trashed_at_unix == null);
  if (!item) {
    ctx.f.renderQuickAccess();
    ctx.f.notify("That item is no longer active.", true);
    return;
  }
  if (action === "inspect") {
    await ctx.f.openQuickAccessItemDetail(item.id);
  } else if (action === "view") {
    if (ctx.c.windowRole !== "main") await ctx.invoke("open_item_in_main_window", { id: item.id }).catch(() => {});
    else { ctx.f.closeModal(); ctx.f.setActiveScope("all"); await ctx.f.selectItem(item.id); }
  } else if (action === "browser") {
    if (item.url) await ctx.f.openItemWebsite(item.id, ctx.c.windowRole === "quick-access");
    else ctx.f.notify("This item does not have a website URL.");
  } else if (action === "secondary") await ctx.f.quickSecondaryCopy(item);
  else if (action === "totp") await ctx.f.copyTotpFor(item.id);
  else if (item.has_password || ["payment_card", "secure_note", "identity", "ssh_key"].includes(item.item_type)) await ctx.f.copyItemSecret(item.id, "primary_secret", "Secret copied");
  else await ctx.f.quickSecondaryCopy(item);
}

/**
 * Toggles compact always-on-top mini-launcher mode on the main window via
 * `set_quick_access_window`, resetting scope to `All Items` and focusing `#item-search`.
 * @param {boolean} [force] - Optional explicit boolean state (`true` for compact, `false` for full 3-pane).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after resizing/reconfiguring the window and updating `.compact-quick-access`.
 */
export async function toggleCompactWindow(ctx, force) {
  ctx.s.compactWindow = typeof force === "boolean" ? force : !ctx.s.compactWindow;
  try {
    await ctx.invoke("set_quick_access_window", { compact: ctx.s.compactWindow, alwaysOnTop: ctx.s.miniAlwaysOnTop });
    ctx.doc.body.classList.toggle("compact-quick-access", ctx.s.compactWindow);
    if (ctx.s.compactWindow) {
      ctx.s.activeScope = { kind: "all", id: null };
      ctx.f.showView("vault");
      ctx.byId("item-search").value = "";
      ctx.f.renderItems();
    }
    ctx.byId("mini-pin-toggle").textContent = ctx.s.miniAlwaysOnTop ? "Pinned on top" : "Pin on top";
    ctx.byId("item-search").focus();
  } catch (error) { ctx.s.compactWindow = !ctx.s.compactWindow; ctx.f.notify(ctx.f.friendlyError(error), true); }
}
