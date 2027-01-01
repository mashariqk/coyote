// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Stateless item composer form rendering, custom fields, tag chips, linked-item pickers, password/SSH generators, SimpleLogin alias popover, and trash/attachment helpers for Coyote Desktop.
 *
 * Stateless ES module: never caches `window`, `document`, or DOM nodes at module
 * evaluation time so auxiliary-window boots (`?aux_mini_boot=1`) remain isolated.
 */

import { PASSPHRASE_WORDS } from "../wordlist.js";
import { registrableBrandToken } from "./brand_icons.js";
import { sshAlgorithmFromKeyType, sshAlgorithmLabel } from "./passkeys_ssh_ui.js";

/**
 * Collapses accidentally duplicated leading web URL scheme prefixes (`HTTP_PREFIX` /
 * `HTTPS_PREFIX`) when a user pastes a full URL over the prefilled login scheme prefix.
 * @param {string} raw - Raw URL field text entered or pasted by the user.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Deduplicated URL string preserving the user's chosen scheme.
 */
export function sanitizeWebsiteInputWhileTyping(ctx, raw) {
  let value = String(raw || "");
  const lower = value.toLocaleLowerCase();
  for (const [dup, trimLen] of [
    [ctx.c.HTTPS_PREFIX + ctx.c.HTTPS_PREFIX, ctx.c.HTTPS_PREFIX.length],
    [ctx.c.HTTPS_PREFIX + ctx.c.HTTP_PREFIX, ctx.c.HTTPS_PREFIX.length],
    [ctx.c.HTTP_PREFIX + ctx.c.HTTPS_PREFIX, ctx.c.HTTP_PREFIX.length],
    [ctx.c.HTTP_PREFIX + ctx.c.HTTP_PREFIX, ctx.c.HTTP_PREFIX.length]
  ]) {
    if (lower.startsWith(dup)) {
      value = value.slice(trimLen);
      break;
    }
  }
  return value;
}

/**
 * Checks whether a URL string is empty or consists solely of a bare scheme prefix without a
 * hostname or authority segment.
 * @param {string} raw - Candidate URL string to inspect.
 * @param {object} ctx - Per-window controller context.
 * @returns {boolean} `true` if the value is empty or only a bare scheme token; otherwise `false`.
 */
export function isBareUrlSchemeOnly(ctx, raw) {
  const lower = String(raw || "").trim().toLocaleLowerCase();
  return !lower || lower === ctx.c.HTTPS_PREFIX || lower === ctx.c.HTTP_PREFIX || lower === "https:" || lower === "http:" || lower === "://";
}

/**
 * Sanitizes a website or endpoint input prior to saving an item, discarding bare scheme
 * placeholders and prepending `HTTPS_PREFIX` to schemeless `login` URLs.
 * @param {string} raw - Raw `#item-url` control value.
 * @param {string} itemType - Vault item category identifier (such as `"login"` or `"api_credential"`).
 * @param {object} ctx - Per-window controller context.
 * @returns {string|null} Normalized URL string ready for persistence, or `null` if empty.
 */
export function normalizeWebsiteUrlForSave(ctx, raw, itemType) {
  const deduped = ctx.f.sanitizeWebsiteInputWhileTyping(String(raw || "").trim()).trim();
  if (ctx.f.isBareUrlSchemeOnly(deduped)) return null;
  if (itemType === "login" && !/^[a-z][a-z0-9+.-]*:\/\//i.test(deduped)) {
    return `${ctx.c.HTTPS_PREFIX}${deduped}`;
  }
  return deduped;
}

/**
 * Synchronizes the SSH keypair generator button caption and `#ssh-key-type` / `#ssh-public-key`
 * placeholders with the currently selected `#ssh-algorithm` option.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates SSH composer labels and placeholders in `#item-form`.
 */
export function syncSshAlgorithmLabel(ctx) {
  const select = ctx.byId("ssh-algorithm");
  const algorithm = select?.value || "ed25519";
  if (ctx.byId("generate-ssh-key-label")) {
    ctx.byId("generate-ssh-key-label").textContent = `Generate ${sshAlgorithmLabel(algorithm)} Keypair`;
  }
  const keyPrefix = algorithm === "ecdsa_p256"
    ? "ecdsa-sha2-nistp256"
    : algorithm === "ecdsa_p384"
      ? "ecdsa-sha2-nistp384"
      : "ssh-ed25519";
  if (ctx.byId("ssh-key-type")) ctx.byId("ssh-key-type").placeholder = keyPrefix;
  if (ctx.byId("ssh-public-key")) ctx.byId("ssh-public-key").placeholder = `${keyPrefix} AAAA…`;
}

/**
 * Refreshes the offline brand or monogram avatar preview (`#item-type-avatar`) in the item
 * composer header based on the active `#item-type`, `#item-url`, and `#item-title` inputs.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#item-type-avatar` via `applyAvatarToElement`.
 */
export function updateComposerAvatar(ctx) {
  const avatarTarget = ctx.byId("item-type-avatar");
  if (!avatarTarget) return;
  const type = ctx.byId("item-type")?.value || "login";
  const rawUrl = ["login", "api_credential"].includes(type) ? ctx.byId("item-url")?.value || "" : "";
  const urlCandidate = ctx.f.isBareUrlSchemeOnly(rawUrl) ? "" : rawUrl;
  const titleCandidate = ctx.byId("item-title")?.value || "";
  const idCandidate = ctx.byId("item-id")?.value || "";
  ctx.f.applyAvatarToElement(avatarTarget, type, false, {
    id: idCandidate,
    url: urlCandidate,
    title: titleCandidate
  });
}

/**
 * Reconfigures `#item-form` for the selected `#item-type`, toggling category-specific field
 * groups, disabling hidden controls, adjusting password/URL/TOTP/Secure Note visibility and
 * placeholders, updating the submit label, and syncing folder organization locks.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Mutates `#item-form` field groups, labels, and control states in place.
 */
export function renderTypeFields(ctx) {
  const type = ctx.byId("item-type").value;
  if (type !== "login") ctx.f.closeAliasPopover(false);
  if (ctx.byId("item-url") && !ctx.byId("item-form").hidden) {
    const currentUrl = ctx.byId("item-url").value;
    if (type === "login" && !ctx.byId("item-id").value && !currentUrl.trim()) {
      ctx.byId("item-url").value = ctx.c.HTTPS_PREFIX;
    } else if (type !== "login" && currentUrl.trim().toLocaleLowerCase() === ctx.c.HTTPS_PREFIX) {
      ctx.byId("item-url").value = "";
    }
  }
  ctx.f.updateComposerAvatar();
  ctx.doc.querySelectorAll("[data-item-group]").forEach((group) => {
    group.hidden = group.dataset.itemGroup !== type;
    group.querySelectorAll("input, select, textarea").forEach((control) => { control.disabled = group.hidden; });
  });
  const showLoginUsername = type === "login";
  const showPassword = ["login", "ssh_key", "api_credential"].includes(type);
  const showTotp = ["login", "api_credential"].includes(type) || Boolean(ctx.s.currentItem?.has_totp) || Boolean(ctx.byId("item-totp").value);
  ctx.byId("item-password-row").hidden = !showPassword;
  ctx.byId("generate-password").hidden = type === "ssh_key";
  ctx.byId("totp-setup").hidden = !showTotp;
  if (ctx.byId("composer-credentials-card")) {
    ctx.byId("composer-credentials-card").hidden = !(showLoginUsername || showPassword || showTotp);
  }
  if (ctx.byId("item-password-label")) {
    ctx.byId("item-password-label").textContent = type === "ssh_key"
      ? "Key passphrase (optional)"
      : type === "api_credential"
        ? "API Secret / Token"
        : "Password";
  }
  const pwInput = ctx.byId("item-password");
  if (pwInput && !(ctx.s.currentItem && pwInput.dataset.present === "true" && !pwInput.value)) {
    pwInput.placeholder = type === "ssh_key"
      ? "Optional OpenSSH passphrase"
      : type === "api_credential"
        ? "Enter API secret or bearer token"
        : "Enter or generate password";
  }
  ctx.byId("item-url-row").hidden = !["login", "api_credential"].includes(type);
  ctx.byId("item-url-label").textContent = type === "api_credential" ? "Endpoint / Host" : "Website";
  ctx.byId("item-url").placeholder = type === "api_credential" ? "api.example.com" : "example.com";
  const isSecureNote = type === "secure_note";
  ctx.byId("item-notes").rows = isSecureNote ? 10 : 4;
  ctx.byId("copy-note").hidden = !isSecureNote;
  ctx.byId("toggle-item-notes").hidden = !isSecureNote;
  if (!isSecureNote) {
    ctx.byId("item-notes").classList.remove("concealed");
    if (!ctx.byId("item-notes").placeholder || ctx.byId("item-notes").placeholder.includes("••••••••••••")) {
      ctx.byId("item-notes").placeholder = "Add any notes about this item here.";
    }
  } else if (ctx.s.currentItem?.item_type === "secure_note" && ctx.byId("item-notes").dataset.present === "true" && !ctx.byId("item-notes").value) {
    ctx.byId("item-notes").classList.add("concealed");
    ctx.byId("item-notes").placeholder = "•••••••••••• (stored — click the eye icon or type to replace)";
  }
  if (type === "ssh_key") ctx.f.syncSshAlgorithmLabel();
  if (ctx.byId("save-item-label")) {
    ctx.byId("save-item-label").textContent = ctx.byId("item-id").value
      ? "Save Changes"
      : `Create ${ctx.f.itemTypeFullLabel(type)}`;
  }
  ctx.f.renderOrganizationControls();
}

/**
 * Resolves the outbound IPC value for a secret form field: returns `null` when editing an
 * existing item whose secret input was never dirtied and remains unrevealed, preserving the
 * stored ciphertext in `coyoted` without round-tripping plaintext through JS.
 * @param {string} id - DOM ID of the secret `<input>` or `<textarea>`.
 * @param {object} ctx - Per-window controller context.
 * @returns {string|null} New/updated secret string, or `null` to keep the existing stored secret.
 */
export function secretArgument(ctx, id) {
  const input = ctx.byId(id);
  if (ctx.s.currentItem && input.dataset.dirty !== "true" && input.value.length === 0) return null;
  return input.value;
}

/**
 * Serializes all `.custom-field-row` entries in `#custom-field-list` into the daemon's custom
 * field payload format, preserving unrevealed clean hidden secrets via `value: null` and
 * `existing_index`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Array<{label: string, kind: string, value: string|null, existing_index: number|null}>} Ordered custom field descriptors for `add_item` / `update_item`.
 */
export function customFieldsInput(ctx) {
  return Array.from(ctx.byId("custom-field-list").children).map((row) => {
    const value = row.querySelector("[data-custom-value]");
    return {
      label: row.querySelector("[data-custom-label]").value,
      kind: row.querySelector("[data-custom-kind]").value,
      value: value.dataset.dirty !== "true" && value.dataset.present === "true" && !value.value ? null : value.value,
      existing_index: row.dataset.existingIndex === undefined ? null : Number(row.dataset.existingIndex)
    };
  });
}

/**
 * Disables browser autocomplete, autocorrect, autocapitalize, and spellcheck on a technical or
 * secret `<input>` / `<select>` element to prevent OS text-prediction leakage.
 * @param {HTMLElement} input - Form control element to harden.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Sets technical input attributes directly on `input`.
 */
export function setTechnicalFieldAttributes(ctx, input) {
  input.autocomplete = "off";
  input.autocorrect = false;
  input.autocapitalize = "off";
  input.spellcheck = false;
  input.setAttribute("autocorrect", "off");
  input.setAttribute("autocapitalize", "off");
  input.setAttribute("spellcheck", "false");
}

/**
 * Appends a two-tier `.custom-field-row` (`text`, `hidden`, `url`, or filterable `item_link`) to
 * `#custom-field-list` (capped at 32 custom fields), wiring eye-toggle secret reveal, secret
 * generator launch, type switching guards, field copy, and row removal.
 * @param {Object|null} [field=null] - Existing custom field record (`label`, `kind`, `value`, `has_secret`) when hydrating an item, or `null` for a blank row.
 * @param {number|null} [existingIndex=null] - Original 0-based custom field index on `currentItem` for preserving unrevealed hidden values.
 * @param {object} ctx - Per-window controller context.
 * @returns {HTMLDivElement|null} Newly appended `.custom-field-row` element, or `null` if the 32-field cap was reached.
 */
export function addCustomField(ctx, field = null, existingIndex = null) {
  const list = ctx.byId("custom-field-list");
  if (list.children.length >= 32) {
    ctx.f.notify("A maximum of 32 custom fields is supported.", true);
    return null;
  }
  const row = ctx.doc.createElement("div");
  row.className = "custom-field-row";
  if (existingIndex !== null) row.dataset.existingIndex = String(existingIndex);

  const top = ctx.doc.createElement("div");
  top.className = "custom-field-top";

  const label = ctx.doc.createElement("input");
  label.dataset.customLabel = "true";
  label.setAttribute("aria-label", "Custom field label");
  label.maxLength = 128;
  label.value = field?.label || "";

  const kind = ctx.doc.createElement("select");
  kind.dataset.customKind = "true";
  kind.setAttribute("aria-label", "Custom field type");
  for (const [optValue, text] of [
    ["text", "Text"],
    ["hidden", "Hidden Secret"],
    ["url", "Website"],
    ["item_link", "Linked Item"]
  ]) {
    const option = ctx.doc.createElement("option");
    option.value = optValue;
    option.textContent = text;
    kind.append(option);
  }
  kind.value = field?.kind || "text";

  const bottom = ctx.doc.createElement("div");
  bottom.className = "custom-field-bottom";

  const valueWrap = ctx.doc.createElement("div");
  valueWrap.className = "password-field borderless-password-field";
  let value = ctx.doc.createElement("input");
  value.dataset.customValue = "true";
  ctx.f.setTechnicalFieldAttributes(value);
  value.setAttribute("aria-label", "Custom field value");
  value.type = kind.value === "hidden" ? "password" : "text";
  value.value = field?.value || "";
  value.dataset.present = String(Boolean(field?.has_secret || field?.kind === "item_link"));

  const genSecretBtn = ctx.f.makeButton("", () => {
    if (value.id) ctx.f.openGenerator(value.id);
  }, "circle-icon-btn accent-soft-btn");
  genSecretBtn.append(ctx.f.svgIcon("wand-symbol"));
  genSecretBtn.title = "Generate secret";
  genSecretBtn.setAttribute("aria-label", "Generate custom field secret");

  const syncKind = () => {
    if (kind.value !== "hidden" && value.dataset.itemSecret === "true" && value.dataset.present === "true" && !value.value) {
      kind.value = "hidden";
      ctx.f.notify("Click the eye icon to reveal a hidden field before changing its type, or click Remove.", true);
      return;
    }
    label.placeholder = kind.value === "hidden"
      ? "Secret label (e.g. Recovery code, PIN)"
      : kind.value === "url"
        ? "Website label (e.g. Admin portal)"
        : kind.value === "item_link"
          ? "Relationship label (e.g. Deploy SSH key)"
          : "Field label (e.g. Account ID)";
    const previous = value;
    const previousValue = previous.value;
    let linkFilterInput = null;
    if (kind.value === "item_link") {
      value = ctx.doc.createElement("select");
      value.className = "borderless-select";
      value.setAttribute("aria-label", "Linked vault item");
      ctx.f.populateItemLinkSelect(value, previousValue, "");
      if ((ctx.s.pagedVaultMode ? ctx.s.sidebarMetrics.activeCount : ctx.s.allItems.length) > ctx.c.MAX_SELECT_ITEM_OPTIONS) {
        linkFilterInput = ctx.doc.createElement("input");
        linkFilterInput.type = "search";
        linkFilterInput.className = "item-link-filter-input";
        linkFilterInput.placeholder = "Filter linked item…";
        linkFilterInput.setAttribute("aria-label", "Filter linked vault items");
        ctx.f.setTechnicalFieldAttributes(linkFilterInput);
        const selectTarget = value;
        let filterDebounceId = null;
        linkFilterInput.addEventListener("input", () => {
          if (filterDebounceId !== null) {
            clearTimeout(filterDebounceId);
            ctx.c.activeItemLinkFilterTimers.delete(filterDebounceId);
          }
          const scheduledEpoch = ctx.s.workspaceEpoch;
          filterDebounceId = setTimeout(() => {
            ctx.c.activeItemLinkFilterTimers.delete(filterDebounceId);
            filterDebounceId = null;
            if (ctx.s.sessionState !== "unlocked" || scheduledEpoch !== ctx.s.workspaceEpoch || !selectTarget.isConnected) {
              return;
            }
            ctx.f.populateItemLinkSelect(selectTarget, selectTarget.value, linkFilterInput.value);
          }, ctx.c.LINK_FILTER_DEBOUNCE_MS);
          ctx.c.activeItemLinkFilterTimers.add(filterDebounceId);
        });
      }
    } else {
      value = ctx.doc.createElement("input");
      value.className = "borderless-input";
      value.type = kind.value === "hidden" ? "password" : "text";
      value.value = previousValue;
      value.placeholder = kind.value === "hidden"
        ? (!previousValue && previous.dataset.present === "true" ? "•••••••••••• (stored — click eye to reveal)" : "Enter or generate hidden secret")
        : kind.value === "url"
          ? "portal.example.com"
          : "Enter field value";
    }
    value.dataset.customValue = "true";
    ctx.f.setTechnicalFieldAttributes(value);
    value.dataset.present = String(kind.value === "item_link" || previous.dataset.present === "true");
    value.dataset.dirty = "true";
    if (previous.id) value.id = previous.id;
    if (previous.dataset.dirty !== "true") delete value.dataset.dirty;
    ctx.f.clearChildren(valueWrap);
    if (kind.value === "hidden") {
      value.dataset.secret = "true";
      value.dataset.itemSecret = "true";
      valueWrap.append(value, ctx.f.makeEyeToggle(value));
      genSecretBtn.hidden = false;
    } else {
      if (linkFilterInput) valueWrap.append(linkFilterInput);
      valueWrap.append(value);
      genSecretBtn.hidden = true;
    }
  };
  syncKind();

  const copy = ctx.f.makeButton("", async () => {
    if (kind.value === "hidden") await ctx.f.copyFieldSecret(value.id, `Hidden field copied; clipboard clears in ${ctx.s.desktopPreferences.clipboard_clear_seconds} seconds.`);
    else await ctx.f.copyPublicText(value.value, "Custom field copied.");
  }, "circle-icon-btn");
  copy.append(ctx.f.svgIcon("copy-symbol"));
  copy.setAttribute("aria-label", "Copy custom field");
  copy.title = "Copy custom field";

  const remove = ctx.f.makeButton("", () => {
    value.value = "";
    row.remove();
    ctx.s.itemFormDirty = true;
  }, "circle-icon-btn");
  remove.append(ctx.f.svgIcon("minus-circle-symbol"));
  remove.setAttribute("aria-label", "Remove custom field");
  remove.title = "Remove custom field";

  kind.addEventListener("change", syncKind);
  top.append(label, kind, copy, remove);
  bottom.append(valueWrap, genSecretBtn);
  row.append(top, bottom);
  list.append(row);
  return row;
}

/**
 * Collects category-specific structured details (`payment_card`, `identity`, `ssh_key`, or
 * `api_credential`) from `#item-form` controls for `add_item` / `update_item` IPC submission.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Object|null} Tagged details payload matching `#item-type`, or `null` for `login` / `secure_note`.
 */
export function detailsInput(ctx) {
  switch (ctx.byId("item-type").value) {
    case "payment_card": return { kind: "payment_card", cardholder_name: ctx.byId("card-holder").value, brand: ctx.f.optional(ctx.byId("card-brand").value), card_number: ctx.f.secretArgument("card-number"), expiry_month: ctx.f.parseOptionalInt("card-exp-month", "Expiry month", 1, 12), expiry_year: ctx.f.parseOptionalInt("card-exp-year", "Expiry year", 2000, 2200), cvv: ctx.f.secretArgument("card-cvv"), pin: ctx.f.secretArgument("card-pin"), billing_zip: ctx.f.optional(ctx.byId("card-billing-zip").value) };
    case "identity": return { kind: "identity", full_name: ctx.byId("identity-full-name").value, email: ctx.f.optional(ctx.byId("identity-email").value), phone: ctx.f.optional(ctx.byId("identity-phone").value), company: ctx.f.optional(ctx.byId("identity-company").value), address_line1: ctx.f.optional(ctx.byId("identity-address1").value), address_line2: ctx.f.optional(ctx.byId("identity-address2").value), city: ctx.f.optional(ctx.byId("identity-city").value), state_or_region: ctx.f.optional(ctx.byId("identity-region").value), postal_code: ctx.f.optional(ctx.byId("identity-postal").value), country: ctx.f.optional(ctx.byId("identity-country").value), id_number: ctx.f.secretArgument("identity-id") };
    case "ssh_key": return { kind: "ssh_key", public_key: ctx.byId("ssh-public-key").value, private_key: ctx.f.secretArgument("ssh-private-key"), fingerprint: ctx.f.optional(ctx.byId("ssh-fingerprint").value), key_type: ctx.f.optional(ctx.byId("ssh-key-type").value), ssh_agent_enabled: Boolean(ctx.byId("item-ssh-agent-enabled")?.checked) };
    case "api_credential": return { kind: "api_credential", access_key_id: ctx.byId("api-access-key-id").value, scope: ctx.f.optional(ctx.byId("api-scope").value), expires_at_unix: ctx.f.apiExpiryInput() };
    default: return null;
  }
}

/**
 * Zeroes the `.value` of every `<input>` and `<textarea>` inside a dynamic container prior to
 * detaching its DOM subtree so transient plaintext does not linger in detached form controls.
 * @param {Element|null} container - Parent container holding dynamic secret or history inputs.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Clears `.value` on all descendant inputs and textareas.
 */
export function scrubDynamicFieldInputs(ctx, container) {
  if (!container) return;
  container.querySelectorAll("input, textarea").forEach((element) => {
    element.value = "";
  });
}

/**
 * Lazily hydrates `#item-form` controls from `currentItem` (title, type, credentials, masked
 * secret placeholders, custom fields, category details, tags, folder locks, and password history
 * count) while keeping unrevealed secrets masked on the daemon side.
 * @param {Object} [options={}] - Hydration options (`preserveRevealed` to retain an active revealed TOTP display).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates `#item-form` fields and resets password visibility toggles.
 */
export function fillCurrentItemForm(ctx, options = {}) {
  if (!ctx.s.currentItem) return;
  ctx.s.itemFormHydrated = true;
  ctx.byId("item-id").value = ctx.s.currentItem.id;
  ctx.byId("item-title").value = ctx.s.currentItem.title;
  ctx.byId("item-type").value = ctx.s.currentItem.item_type;
  ctx.byId("item-username").value = ctx.s.currentItem.username;
  ctx.byId("item-url").value = ctx.s.currentItem.url || "";
  if (ctx.s.currentItem.item_type === "secure_note") {
    ctx.f.setSecretField("item-notes", ctx.s.currentItem.notes, ctx.s.currentItem.has_password || Boolean(ctx.s.currentItem.notes));
    if (!ctx.s.currentItem.notes && ctx.s.currentItem.has_password) {
      ctx.byId("item-notes").placeholder = "•••••••••••• (stored — click the eye icon or type to replace)";
    }
  } else {
    ctx.byId("item-notes").value = ctx.s.currentItem.notes || "";
    ctx.byId("item-notes").dataset.present = "false";
    delete ctx.byId("item-notes").dataset.dirty;
    ctx.byId("item-notes").placeholder = "Optional";
  }
  ctx.byId("item-folder").value = ctx.s.currentItem.folder_id || "";
  ctx.byId("item-favorite").checked = Boolean(ctx.s.currentItem.favorite);
  if (ctx.byId("item-require-step-up")) ctx.byId("item-require-step-up").checked = Boolean(ctx.s.currentItem.require_step_up);
  ctx.byId("item-personal-folder").value = ctx.s.currentItem.personal_folder_id || "";
  ctx.f.setTagChips(ctx.s.currentItem.tags || []);
  const lockedToSharedFolder = Boolean(ctx.s.currentItem.folder_id);
  ctx.byId("item-folder").disabled = lockedToSharedFolder;
  ctx.byId("item-folder").title = lockedToSharedFolder
    ? "Shared-folder items stay in their folder; delete and re-add to move out."
    : "";
  ctx.f.setSecretField("item-password", ctx.s.currentItem.password, ctx.s.currentItem.has_password);
  if (ctx.s.currentItem.password === null) ctx.byId("item-password").placeholder = "•••••••••••• (stored — click the eye icon or type to replace)";
  ctx.f.setSecretField("item-totp", ctx.s.currentItem.totp, ctx.s.currentItem.has_totp);
  ctx.f.scrubDynamicFieldInputs(ctx.byId("custom-field-list"));
  ctx.f.clearChildren(ctx.byId("custom-field-list"));
  for (const [index, field] of (ctx.s.currentItem.custom_fields || []).entries()) ctx.f.addCustomField(field, index);
  const details = ctx.s.currentItem.details;
  ctx.byId("card-holder").value = details?.cardholder_name || "";
  const customBrand = details?.brand || "";
  if (customBrand && !Array.from(ctx.byId("card-brand").options).some((option) => option.value === customBrand)) {
    const option = ctx.doc.createElement("option");
    option.value = customBrand;
    option.textContent = customBrand;
    option.dataset.customOption = "true";
    ctx.byId("card-brand").append(option);
  }
  ctx.byId("card-brand").value = customBrand;
  ctx.byId("card-exp-month").value = details?.expiry_month || "";
  ctx.byId("card-exp-year").value = details?.expiry_year || "";
  ctx.byId("card-billing-zip").value = details?.billing_zip || "";
  ctx.f.setSecretField("card-number", details?.card_number, details?.has_card_number);
  if (!details?.card_number && details?.card_last4) ctx.byId("card-number").placeholder = `•••••••••••• (stored, ending ${details.card_last4})`;
  ctx.f.setSecretField("card-cvv", details?.cvv, details?.has_cvv);
  ctx.f.setSecretField("card-pin", details?.pin, details?.has_pin);
  for (const [id, value] of [["identity-full-name", details?.full_name], ["identity-email", details?.email], ["identity-phone", details?.phone], ["identity-company", details?.company], ["identity-address1", details?.address_line1], ["identity-address2", details?.address_line2], ["identity-city", details?.city], ["identity-region", details?.state_or_region], ["identity-postal", details?.postal_code], ["identity-country", details?.country]]) ctx.byId(id).value = value || "";
  ctx.f.setSecretField("identity-id", details?.id_number, details?.has_id_number);
  ctx.byId("ssh-public-key").value = details?.public_key || "";
  ctx.byId("ssh-fingerprint").value = details?.fingerprint || "";
  ctx.byId("ssh-key-type").value = details?.key_type || "";
  if (ctx.byId("item-ssh-agent-enabled")) ctx.byId("item-ssh-agent-enabled").checked = Boolean(details?.ssh_agent_enabled);
  if (ctx.byId("ssh-algorithm")) {
    ctx.byId("ssh-algorithm").value = sshAlgorithmFromKeyType(details?.key_type);
    ctx.f.syncSshAlgorithmLabel();
  }
  ctx.f.setSecretField("ssh-private-key", details?.private_key, details?.has_private_key);
  ctx.byId("api-access-key-id").value = details?.access_key_id || "";
  ctx.byId("api-scope").value = details?.scope || "";
  ctx.f.setApiExpiry(details?.expires_at_unix);
  ctx.byId("password-history-panel").hidden = !(ctx.s.currentItem.id && ctx.s.currentItem.password_history_count > 0);
  ctx.byId("password-history-panel").querySelector("summary").textContent = `Password history (${ctx.s.currentItem.password_history_count || 0})`;
  ctx.f.scrubDynamicFieldInputs(ctx.byId("password-history-list"));
  ctx.f.clearChildren(ctx.byId("password-history-list"));
  ctx.byId("password-history-panel").open = false;
  ctx.s.historyLoaded = false;
  ctx.f.renderTypeFields();
  ctx.f.resetAllPasswordVisibility();
  if (options.preserveRevealed && ctx.s.totpRevealed && ctx.s.currentItem.has_totp && ctx.s.sessionState === "unlocked") {
    ctx.byId("live-totp").hidden = false;
    ctx.f.syncTotpEyeIcon(true);
    if (ctx.s.totpSnapshot) ctx.f.renderTotpSnapshot();
  } else {
    ctx.f.startTotp();
  }
}

/**
 * Determines whether the active vault scope is a single item category (excluding `"files"`),
 * allowing `#new-item` to open that category's composer directly instead of `#item-type-picker`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {string|null} Scoped item type identifier (e.g. `"login"` or `"ssh_key"`), or `null` in multi-type views.
 */
export function contextualNewItemType(ctx) {
  if (ctx.s.currentView === "vault" && ctx.s.activeScope.kind === "category" && ctx.s.activeScope.id && ctx.s.activeScope.id !== "files") {
    return ctx.s.activeScope.id;
  }
  return null;
}

/**
 * Updates `#new-item-label` and `#new-item` tooltip text to reflect context-aware creation
 * (`New Login`, `New SSH Key`, etc. in category views, or `New Item` otherwise).
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#new-item-label` text and `#new-item` title attribute.
 */
export function updateNewItemSplitButton(ctx) {
  const labelEl = ctx.byId("new-item-label");
  const buttonEl = ctx.byId("new-item");
  if (!labelEl || !buttonEl) return;
  const scopedType = ctx.f.contextualNewItemType();
  const label = scopedType ? `New ${ctx.f.itemTypeFullLabel(scopedType)}` : "New Item";
  labelEl.textContent = label;
  buttonEl.title = `${label} (${ctx.f.newItemShortcutLabel()})`;
}

/**
 * Hides the `#new-item-menu` split-button dropdown and resets `aria-expanded="false"` on
 * `#new-item-menu-toggle`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Closes `#new-item-menu`.
 */
export function closeNewItemMenu(ctx) {
  const menu = ctx.byId("new-item-menu");
  const toggle = ctx.byId("new-item-menu-toggle");
  if (menu) menu.hidden = true;
  if (toggle) toggle.setAttribute("aria-expanded", "false");
}

/**
 * Toggles the `#new-item-menu` category dropdown on `#new-item-split` while unlocked, closing any
 * competing popovers and focusing the first menu option when opened.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Opens or closes `#new-item-menu` and updates `aria-expanded`.
 */
export function toggleNewItemMenu(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  const menu = ctx.byId("new-item-menu");
  const toggle = ctx.byId("new-item-menu-toggle");
  if (!menu || !toggle) return;
  const opening = menu.hidden;
  ctx.f.closeInspectorMenu();
  ctx.f.closeFolderContextMenu();
  ctx.f.closeVaultSwitcherMenu();
  menu.hidden = !opening;
  toggle.setAttribute("aria-expanded", String(opening));
  if (opening) {
    menu.querySelector("button")?.focus();
  }
}

/**
 * Starts new-item creation when unlocked: guards any dirty `#item-form` draft, then opens
 * `openItemComposer` directly in single-category views or opens `#item-type-picker` otherwise.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Launches the item composer or `#item-type-picker` modal.
 */
export function newItem(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.f.closeNewItemMenu();
  ctx.f.guardUnsavedItemDraft(() => {
    const scopedType = ctx.f.contextualNewItemType();
    if (scopedType) {
      ctx.f.openItemComposer(scopedType);
      return;
    }
    ctx.s.typePickerIndex = 0;
    ctx.f.openModal("item-type-picker");
    ctx.f.highlightTypePicker();
  });
}

/**
 * Fallback WebView QR decoder that scans an image `data:` URL using `BarcodeDetector` to extract
 * an `otpauth://totp` URI when native Rust image decoding did not match.
 * @param {string} dataUrl - Base64 `data:` URL of the selected QR image file.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<string>} Resolves to the decoded `otpauth://totp...` URI string.
 */
export async function detectTotpDataUrl(ctx, dataUrl) {
  if (!ctx.win.BarcodeDetector) throw new Error("QR detection is unavailable in this WebView.");
  const detector = new BarcodeDetector({ formats: ["qr_code"] });
  const image = new Image();
  try {
    image.src = dataUrl;
    await image.decode();
    const codes = await detector.detect(image);
    const value = codes.map((code) => code.rawValue).find((entry) => entry.toLocaleLowerCase().startsWith("otpauth://totp"));
    if (!value) throw new Error("No TOTP authenticator QR code was found.");
    return value;
  } finally {
    image.src = "";
  }
}

/**
 * Draws an unbiased uniform random integer in `[0, size)` using rejection sampling over
 * `window.crypto.getRandomValues` (`Uint32Array`) for password, passphrase, and PIN generation.
 * @param {number} size - Positive safe integer upper bound (alphabet or wordlist length).
 * @param {object} ctx - Per-window controller context.
 * @returns {number} Cryptographically random integer index in `0..size - 1`.
 */
export function randomIndex(ctx, size) {
  if (!Number.isSafeInteger(size) || size < 1) throw new Error("Random selection needs a non-empty alphabet.");
  const limit = Math.floor(4294967296 / size) * size;
  for (;;) {
    const values = new Uint32Array(1);
    ctx.win.crypto.getRandomValues(values);
    const value = values[0];
    if (value < limit) return value % size;
  }
}

/**
 * Fetches item `id` without secret reveal (`get_item`, `reveal: false`) and copies its OpenSSH
 * public key to the public clipboard via `copyPublicText`.
 * @param {string} id - Vault item UUID of the `ssh_key` item.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the public key is copied or an error toast is shown.
 */
export async function copySshPublicKey(ctx, id) {
  const epoch = ctx.s.workspaceEpoch;
  try {
    const response = await ctx.invoke("get_item", { id, reveal: false });
    if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
    await ctx.f.copyPublicText(response.item.details?.public_key || "", "Public key copied.");
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
}

/**
 * Parses the `#api-expires-date` (`YYYY-MM-DD`) input as end-of-day UTC (`23:59:59Z`) and returns
 * its UNIX timestamp in seconds for `api_credential` details.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {number|null} UTC expiration UNIX timestamp in seconds, or `null` when unset.
 */
export function apiExpiryInput(ctx) {
  const value = ctx.byId("api-expires-date").value;
  if (!value) return null;
  const timestamp = Date.parse(`${value}T23:59:59Z`);
  if (!Number.isFinite(timestamp)) throw new Error("Choose a valid expiration date.");
  return Math.floor(timestamp / 1000);
}

/**
 * Formats a UNIX expiration timestamp (in seconds) as a UTC `YYYY-MM-DD` date string inside
 * `#api-expires-date`.
 * @param {number|null|undefined} timestamp - Expiration UNIX timestamp in seconds.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#api-expires-date` input value.
 */
export function setApiExpiry(ctx, timestamp) {
  const date = Number.isFinite(timestamp) ? new Date(timestamp * 1000) : null;
  ctx.byId("api-expires-date").value = date ? `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, "0")}-${String(date.getUTCDate()).padStart(2, "0")}` : "";
}

/**
 * Commits any pending text inside `#item-tag-entry` via `commitTagInput()` and returns a shallow
 * copy of `currentTags` for item save payloads.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Array<string>} Array of deduplicated tag strings attached to the draft item.
 */
export function tagsInput(ctx) {
  ctx.f.commitTagInput();
  return ctx.s.currentTags.slice();
}

/**
 * Maps a secret `#item-form` control (`#item-password`, `#card-number`, `#card-cvv`, `#card-pin`,
 * `#identity-id`, `#ssh-private-key`, `#item-notes`, or an existing `.custom-field-row`) to the
 * daemon `SecretFieldSelector` variant used by `reveal_item_secret` and `copy_item_secret`.
 * @param {HTMLElement} input - Secret `<input>` or `<textarea>` inside `#item-form`.
 * @param {object} ctx - Per-window controller context.
 * @returns {string|Object|null} Daemon field selector (`"primary_secret"`, `"card_cvv"`, `"card_pin"`, `{custom_field: {index}}`), or `null` for unsaved custom fields.
 */
export function copyFieldNameForInput(ctx, input) {
  const direct = ({ "item-password": "primary_secret", "card-number": "primary_secret", "identity-id": "primary_secret", "ssh-private-key": "primary_secret", "card-cvv": "card_cvv", "card-pin": "card_pin", "item-notes": "primary_secret" })[input.id];
  if (direct) return direct;
  const row = input.closest(".custom-field-row");
  return row?.dataset.existingIndex === undefined ? null : { custom_field: { index: Number(row.dataset.existingIndex) } };
}

/**
 * Enforces mutual exclusion between Shared Folders and Personal Folders in `#item-form` and locks
 * `#item-folder` when editing an item already residing inside a Shared Folder.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `disabled` and `title` attributes on `#item-folder` and `#item-personal-folder`.
 */
export function renderOrganizationControls(ctx) {
  const lockedToShared = Boolean(ctx.s.currentItem?.folder_id);
  const shared = lockedToShared || Boolean(ctx.byId("item-folder").value);
  ctx.byId("item-personal-folder").disabled = shared;
  ctx.byId("item-personal-folder").title = shared ? "Items in a Shared Folder cannot also belong to a Personal Folder." : "";
  ctx.byId("item-folder").disabled = lockedToShared;
  ctx.byId("item-folder").title = lockedToShared ? "Shared-folder items stay in their folder; delete and re-add to move out." : "";
}

/**
 * Scrubs prior detail state and opens `#item-form` initialized for creating a new item of
 * category `type`, pre-selecting any active Personal or Shared Folder scope and focusing
 * `#item-title`.
 * @param {string} [type="login"] - Initial vault item category (`login`, `payment_card`, `secure_note`, `identity`, `ssh_key`, `api_credential`).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Reveals `#item-form` in clean new-item mode (`itemFormDirty = false`).
 */
export function openItemComposer(ctx, type = "login") {
  const personalFolderId = ctx.s.activeScope.kind === "personal" ? ctx.s.activeScope.id : "";
  const sharedFolderId = ctx.s.activeScope.kind === "shared" ? ctx.s.activeScope.id : "";
  ctx.f.scrubDetail();
  ctx.s.itemFormHydrated = true;
  ctx.byId("vault-empty").hidden = true;
  ctx.byId("vault-content").hidden = false;
  ctx.byId("item-type").value = type;
  ctx.byId("item-personal-folder").value = personalFolderId;
  ctx.byId("item-folder").value = sharedFolderId;
  ctx.byId("item-url").value = type === "login" ? ctx.c.HTTPS_PREFIX : "";
  ctx.byId("item-password").placeholder = "Enter or generate a password";
  ctx.byId("item-form").hidden = false;
  ctx.byId("empty-detail").hidden = true;
  ctx.byId("inspector-content").hidden = true;
  ctx.byId("composer-title").textContent = `New ${ctx.f.itemTypeFullLabel(type)}`;
  ctx.f.renderTypeFields();
  ctx.f.renderTagChips();
  ctx.s.itemFormDirty = false;
  ctx.byId("item-title").focus();
}

/**
 * Updates `.keyboard-active` styling and DOM focus on the `#item-type-grid` card at
 * `typePickerIndex` during arrow-key navigation in `#item-type-picker`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Highlights and focuses the active item-type picker button.
 */
export function highlightTypePicker(ctx) {
  const buttons = [...ctx.doc.querySelectorAll("#item-type-grid [data-new-type]")];
  buttons.forEach((button, index) => button.classList.toggle("keyboard-active", index === ctx.s.typePickerIndex));
  buttons[ctx.s.typePickerIndex]?.focus();
}

/**
 * Lazily hydrates `#item-form` from `currentItem` via `fillCurrentItemForm()` when the user clicks
 * `Edit` (or presses `Cmd+E` / `Ctrl+E`), switching the right pane from read-only Inspector to
 * the composer for non-trashed unlocked items.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Reveals `#item-form` populated with `currentItem` and focuses `#item-title`.
 */
export function editCurrentItem(ctx) {
  if (!ctx.s.currentItem || ctx.s.currentItem.trashed_at_unix != null || ctx.s.sessionState !== "unlocked") return;
  ctx.f.fillCurrentItemForm();
  ctx.byId("inspector-content").hidden = true;
  ctx.byId("item-form").hidden = false;
  ctx.byId("empty-detail").hidden = true;
  ctx.byId("composer-title").textContent = `Edit ${ctx.s.currentItem.title}`;
  ctx.f.renderTypeFields();
  ctx.f.renderTagChips();
  ctx.s.itemFormDirty = false;
  ctx.byId("item-title").focus();
}

/**
 * Generates a cryptographically random password (with per-group character guarantees, ambiguous
 * and custom character exclusions, and Fisher-Yates shuffle), EFF wordlist passphrase, or numeric
 * PIN using `randomIndex()`, rendering color-coded character tokens and bit-entropy guidance.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `generatorValue`, `#generator-preview` tokens, and `#generator-entropy`.
 */
export function generateSecret(ctx) {
  ctx.s.generatorValue = "";
  ctx.byId("copy-generated-secret").disabled = true;
  ctx.byId("fill-generated-secret").disabled = true;
  if (ctx.s.generatorMode === "password") {
    let groups = [];
    if (ctx.byId("generator-upper").checked) groups.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    if (ctx.byId("generator-lower").checked) groups.push("abcdefghijklmnopqrstuvwxyz");
    if (ctx.byId("generator-digits").checked) groups.push("0123456789");
    if (ctx.byId("generator-symbols").checked) groups.push("!@#$%^&*()-_=+");
    if (ctx.byId("generator-ambiguous").checked) groups = groups.map((group) => [...group].filter((character) => !"O0Il1".includes(character)).join(""));
    const excluded = new Set([...ctx.byId("generator-exclude").value].slice(0, 5));
    groups = groups.map((group) => [...group].filter((character) => !excluded.has(character)).join("")).filter((group) => group.length > 0);
    const alphabet = [...new Set([...groups.join("")])].join("");
    const length = Number(ctx.byId("generator-password-length").value);
    if (!alphabet) {
      ctx.f.clearChildren(ctx.byId("generator-preview"));
      ctx.byId("generator-entropy").textContent = "No characters available";
      ctx.f.notify("Choose at least one character group.", true);
      return;
    }
    ctx.s.generatorAlphabetSize = alphabet.length;
    const characters = groups.map((group) => group[ctx.f.randomIndex(group.length)]);
    while (characters.length < length) characters.push(alphabet[ctx.f.randomIndex(alphabet.length)]);
    for (let index = characters.length - 1; index > 0; index -= 1) {
      const other = ctx.f.randomIndex(index + 1);
      [characters[index], characters[other]] = [characters[other], characters[index]];
    }
    ctx.s.generatorValue = characters.join("");
  } else if (ctx.s.generatorMode === "passphrase") {
    const separator = ctx.byId("generator-separator").value;
    const capitalize = ctx.byId("generator-capitalize").checked;
    const count = Number(ctx.byId("generator-word-count").value);
    const words = Array.from({ length: count }, () => PASSPHRASE_WORDS[ctx.f.randomIndex(PASSPHRASE_WORDS.length)]);
    ctx.s.generatorValue = words.map((word) => capitalize ? `${word.charAt(0).toUpperCase()}${word.slice(1)}` : word).join(separator);
    if (ctx.byId("generator-number").checked) ctx.s.generatorValue += `${separator}${ctx.f.randomIndex(100)}`;
  } else {
    ctx.s.generatorValue = Array.from({ length: Number(ctx.byId("generator-pin-length").value) }, () => String(ctx.f.randomIndex(10))).join("");
  }
  const preview = ctx.byId("generator-preview");
  ctx.f.clearChildren(preview);
  const separator = ctx.byId("generator-separator").value;
  const parts = ctx.s.generatorMode === "passphrase" ? ctx.s.generatorValue.split(separator).map((word, index, words) => `${word}${index + 1 < words.length ? separator : ""}`) : [...ctx.s.generatorValue];
  for (const part of parts) {
    const group = ctx.doc.createElement("span");
    group.className = "token-word";
    for (const character of part) {
      const token = ctx.doc.createElement("span");
      token.className = /[0-9]/.test(character) ? "digit" : /[a-zA-Z]/.test(character) ? "letter" : "symbol";
      token.textContent = character;
      group.append(token);
    }
    preview.append(group);
  }
  const entropy = ctx.s.generatorMode === "password"
    ? Math.round(ctx.s.generatorValue.length * Math.log2(ctx.s.generatorAlphabetSize))
    : ctx.s.generatorMode === "passphrase"
      ? Math.round(Number(ctx.byId("generator-word-count").value) * Math.log2(PASSPHRASE_WORDS.length) + (ctx.byId("generator-number").checked ? Math.log2(100) : 0))
      : Math.round(ctx.s.generatorValue.length * Math.log2(10));
  ctx.byId("generator-entropy").textContent = `${entropy} bits · ${entropy >= 128 ? "Quantum-safe margin" : entropy >= 70 ? "Strong" : "Use a longer secret"}`;
  ctx.byId("generator-strength-label").textContent = ctx.s.generatorMode === "passphrase" ? "EFF curated words · unbiased selection" : "Cryptographically random";
  ctx.byId("copy-generated-secret").disabled = !ctx.s.generatorValue;
  ctx.byId("fill-generated-secret").disabled = !ctx.s.generatorValue;
}

/**
 * Scrubs `generatorValue`, clears `generatorTargetId`, and empties `#generator-preview` DOM tokens
 * when closing `#generator-modal` or locking the vault.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Zeroes in-memory and DOM secret generator state.
 */
export function clearGenerator(ctx) {
  ctx.s.generatorValue = "";
  ctx.s.generatorTargetId = null;
  ctx.f.clearChildren(ctx.byId("generator-preview"));
}

/**
 * Opens `#generator-modal` optionally bound to a target secret input `targetId` (enabling the
 * `Fill & Copy` button when launched from `#item-form`) and generates a fresh secret immediately.
 * @param {string|null} [targetId=null] - Optional DOM ID of the secret field to populate on `Fill & Copy`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Opens `#generator-modal` and runs `generateSecret()`.
 */
export function openGenerator(ctx, targetId = null) {
  ctx.s.generatorTargetId = targetId;
  ctx.byId("fill-generated-secret").hidden = !targetId;
  ctx.f.openModal("generator-modal");
  ctx.f.generateSecret();
}

/**
 * Writes `generatorValue` into the bound `#item-form` secret input (`generatorTargetId`), marks
 * the input and item draft dirty, closes `#generator-modal`, and copies the generated secret into
 * the concealed native clipboard via `copy_secret`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after filling the target input and copying to the OS clipboard.
 */
export async function applyGeneratedSecret(ctx) {
  const secret = ctx.s.generatorValue;
  const targetId = ctx.s.generatorTargetId;
  if (!secret || !targetId) return;
  const target = ctx.byId(targetId);
  target.value = secret;
  target.dataset.dirty = "true";
  target.dataset.present = "true";
  if (!ctx.byId("item-form").hidden && target.closest("#item-form")) ctx.s.itemFormDirty = true;
  ctx.f.closeModal();
  await ctx.f.copy_secret(secret, `Generated secret filled and copied. Save the item to protect it. Clipboard clears in ${ctx.s.desktopPreferences.clipboard_clear_seconds} seconds.`);
}

/**
 * Validates a pasted OpenSSH public key via `inspect_ssh_key` and normalizes `#ssh-key-type`,
 * `#ssh-public-key`, `#ssh-fingerprint`, and `#ssh-algorithm` inside `#item-form`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once key metadata is populated or a validation error is shown.
 */
export async function inspectSshPublicKey(ctx) {
  const generation = ctx.s.detailGeneration;
  const publicKey = ctx.byId("ssh-public-key").value;
  if (!publicKey.trim()) { ctx.f.notify("Paste an OpenSSH public key first.", true); return; }
  try {
    const inspected = await ctx.invoke("inspect_ssh_key", { publicKey, privateKey: null });
    if (generation !== ctx.s.detailGeneration || ctx.s.sessionState !== "unlocked" || ctx.byId("item-form").hidden) return;
    ctx.byId("ssh-key-type").value = inspected.key_type;
    ctx.byId("ssh-public-key").value = inspected.public_key;
    ctx.byId("ssh-fingerprint").value = inspected.fingerprint;
    if (ctx.byId("ssh-algorithm")) {
      ctx.byId("ssh-algorithm").value = sshAlgorithmFromKeyType(inspected.key_type);
      ctx.f.syncSshAlgorithmLabel();
    }
    ctx.f.notify("OpenSSH public key verified.");
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
}

/**
 * Generates a new local OpenSSH keypair (`ed25519`, `ecdsa_p256`, or `ecdsa_p384`) in `coyoted`
 * via `generate_ssh_key`, populating `#ssh-key-type`, `#ssh-public-key`, `#ssh-fingerprint`, and
 * `#ssh-private-key` and marking `#item-form` dirty.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the generated keypair fields are populated in `#item-form`.
 */
export async function generateSshKey(ctx) {
  const generation = ctx.s.detailGeneration;
  const algorithm = ctx.byId("ssh-algorithm")?.value || "ed25519";
  try {
    const generated = await ctx.invoke("generate_ssh_key", {
      algorithm,
      comment: ctx.f.optional(ctx.byId("item-title").value)
    });
    if (generation !== ctx.s.detailGeneration || ctx.s.sessionState !== "unlocked" || ctx.byId("item-form").hidden) return;
    ctx.byId("ssh-key-type").value = generated.key_type;
    ctx.byId("ssh-public-key").value = generated.public_key;
    ctx.byId("ssh-fingerprint").value = generated.fingerprint;
    if (ctx.byId("ssh-algorithm")) {
      ctx.byId("ssh-algorithm").value = sshAlgorithmFromKeyType(generated.key_type);
      ctx.f.syncSshAlgorithmLabel();
    }
    const privateKey = ctx.byId("ssh-private-key");
    privateKey.value = generated.private_key;
    privateKey.dataset.dirty = "true";
    privateKey.dataset.present = "true";
    ctx.s.itemFormDirty = true;
    ctx.f.notify(`${sshAlgorithmLabel(algorithm)} keypair generated locally. Save the item to protect the private key.`);
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
}

/**
 * Removes a leading URL scheme prefix and trailing slashes from an endpoint URL for clean host
 * display inside `#pref-sl-base-url`.
 * @param {string|null|undefined} url - Raw SimpleLogin base URL string.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Scheme-stripped host/path string, or `""` when empty.
 */
export function stripUrlSchemeForDisplay(ctx, url) {
  if (!url) return "";
  return String(url).replace(/^[a-z]+:\/\//i, "").replace(/\/+$/, "");
}

/**
 * Closes the `#alias-popover` Alias Studio card, invalidates in-flight alias option requests
 * (`aliasRequestGeneration`), resets quota/recommendation/preview/advanced controls, and optionally
 * restores focus to `#open-alias-popover`.
 * @param {boolean} [restoreFocus=false] - Whether to return focus to `#open-alias-popover` in `#item-form`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Hides and resets `#alias-popover`.
 */
export function closeAliasPopover(ctx, restoreFocus = false) {
  const popover = ctx.byId("alias-popover");
  if (!popover || popover.hidden) return;
  ctx.s.aliasRequestGeneration += 1;
  ctx.s.currentAliasOptions = null;
  ctx.s.aliasDomainFilter = "all";
  popover.hidden = true;
  if (ctx.byId("open-alias-popover")) {
    ctx.byId("open-alias-popover").setAttribute("aria-expanded", "false");
    if (restoreFocus && !ctx.byId("item-form").hidden) ctx.byId("open-alias-popover").focus();
  }
  if (ctx.byId("alias-quota-banner")) {
    ctx.byId("alias-quota-banner").hidden = true;
    ctx.byId("alias-quota-banner").textContent = "";
  }
  if (ctx.byId("alias-recommendation-box")) ctx.byId("alias-recommendation-box").hidden = true;
  if (ctx.byId("alias-popover-status")) {
    ctx.byId("alias-popover-status").hidden = true;
    ctx.byId("alias-popover-status").textContent = "";
  }
  if (ctx.byId("alias-custom-preview")) {
    ctx.byId("alias-custom-preview").hidden = true;
    ctx.byId("alias-custom-preview").textContent = "";
  }
  if (ctx.byId("alias-prefix-error")) {
    ctx.byId("alias-prefix-error").hidden = true;
  }
  if (ctx.byId("alias-advanced-options")) {
    ctx.byId("alias-advanced-options").open = false;
  }
  if (ctx.byId("alias-sender-name")) {
    ctx.byId("alias-sender-name").value = "";
  }
  if (ctx.byId("alias-custom-note")) {
    ctx.byId("alias-custom-note").value = "";
    delete ctx.byId("alias-custom-note").dataset.userEdited;
  }
  if (ctx.byId("alias-mailbox-checklist")) {
    ctx.f.clearChildren(ctx.byId("alias-mailbox-checklist"));
  }
  if (ctx.byId("alias-multi-mailbox-section")) {
    ctx.byId("alias-multi-mailbox-section").hidden = true;
  }
  if (ctx.byId("alias-domain-filter-row")) {
    ctx.byId("alias-domain-filter-row").hidden = true;
  }
  if (ctx.byId("alias-advanced-meta")) {
    ctx.byId("alias-advanced-meta").textContent = "Sender name, multi-mailbox & note";
  }
}

/**
 * Synthesizes a clean lowercase custom-alias prefix (up to 32 characters) from the current item's
 * registrable website brand token or `#item-title` when the alias provider returns no suggestion.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Sanitized lowercase alias prefix suggestion.
 */
export function deriveFallbackAliasPrefix(ctx) {
  const host = ctx.f.extractUrlHost(ctx.byId("item-url")?.value || "");
  const hostBrand = host ? registrableBrandToken(host) : "";
  const rawSource = hostBrand || (ctx.byId("item-title")?.value || "");
  return String(rawSource)
    .toLocaleLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[-._]+|[-._]+$/g, "")
    .slice(0, 32);
}

/**
 * Updates `#alias-custom-preview` (e.g. `prefix@domain.tld`) and `#alias-prefix-error` live as
 * the user edits `#alias-custom-prefix` or changes `#alias-custom-suffix` in Alias Studio.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes `#alias-custom-preview` text and visibility.
 */
export function updateCustomAliasPreview(ctx) {
  const preview = ctx.byId("alias-custom-preview");
  const suffixSelect = ctx.byId("alias-custom-suffix");
  if (!preview || !suffixSelect) return;
  const prefix = (ctx.byId("alias-custom-prefix")?.value || "").replace(/[\t\r\n]/g, "").trim();
  if (ctx.byId("alias-prefix-error")) {
    ctx.byId("alias-prefix-error").hidden = Boolean(prefix) || !ctx.s.currentAliasOptions;
  }
  const selectedOpt = suffixSelect.selectedOptions?.[0]
    || [...(suffixSelect.options || [])].find((opt) => opt.value === suffixSelect.value)
    || suffixSelect.options?.[0];
  const suffixText = selectedOpt?.textContent || "";
  if (!suffixText) {
    preview.hidden = true;
    preview.textContent = "";
    return;
  }
  preview.textContent = `${prefix || "prefix"}${suffixText}`;
  preview.hidden = false;
}

/**
 * Writes a newly created or recommended email alias into `#item-username`, marks `#item-form`
 * dirty, closes `#alias-popover`, focuses `#item-username`, and shows a confirmation toast.
 * @param {string} aliasText - Generated or selected email alias address.
 * @param {string} [toastLabel] - Optional custom notification toast text.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates `#item-username` and dismisses Alias Studio.
 */
export function applyAliasToUsername(ctx, aliasText, toastLabel) {
  const cleaned = String(aliasText || "").replace(/[\t\r\n]/g, "").trim();
  if (!cleaned) return;
  const input = ctx.byId("item-username");
  input.value = cleaned;
  ctx.s.itemFormDirty = true;
  ctx.f.closeAliasPopover(false);
  input.focus();
  ctx.f.notify(toastLabel || `Filled alias ${cleaned}.`);
}

/**
 * Navigates from an open `#item-form` login draft into Preferences (`tab`) while preserving the
 * unsaved draft in memory/DOM (`pendingDraftReturnToVault = true`), pre-selecting SimpleLogin BYOK
 * and focusing `#pref-sl-api-key` when opening `"integrations"`.
 * @param {string} tab - Target Preferences tab identifier (such as `"integrations"`).
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Opens `#security-view` with `#preferences-draft-return-bar` active.
 */
export function openPreferencesFromDraft(ctx, tab) {
  ctx.s.pendingDraftReturnToVault = !ctx.byId("item-form").hidden;
  ctx.f.openPreferences(tab, ctx.s.pendingDraftReturnToVault);
  if (tab === "integrations" && ctx.byId("pref-sl-mode")) {
    if (ctx.byId("pref-sl-mode").value === "Disabled" && [...ctx.byId("pref-sl-mode").options].some((o) => o.value === "Byok")) {
      ctx.byId("pref-sl-mode").value = "Byok";
      ctx.f.syncIntegrationsFormVisibility();
    }
    if (ctx.byId("pref-sl-api-key") && !ctx.byId("pref-sl-byok-fields").hidden) {
      ctx.byId("pref-sl-api-key").focus();
    }
  }
}

/**
 * Returns from Preferences (`#security-view`) back to the preserved `#item-form` draft in
 * `#vault-view` without scrubbing unsaved fields and focuses `#item-username`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Hides `#preferences-draft-return-bar` and restores `#vault-view`.
 */
export function returnToPreservedDraft(ctx) {
  if (!ctx.s.pendingDraftReturnToVault || ctx.s.sessionState !== "unlocked") return;
  ctx.s.pendingDraftReturnToVault = false;
  if (ctx.byId("preferences-draft-return-bar")) ctx.byId("preferences-draft-return-bar").hidden = true;
  ctx.f.showView("vault", true, true);
  if (!ctx.byId("item-form").hidden && ctx.byId("item-username")) {
    ctx.byId("item-username").focus();
  }
}

/**
 * Updates the `#alias-advanced-meta` `<details>` summary subtitle in Alias Studio to reflect
 * active multi-mailbox count, domain filter (`custom` / `public`), and custom `From:` sender name.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Updates `#alias-advanced-meta` text content.
 */
export function syncAliasAdvancedSummaryMeta(ctx) {
  const metaEl = ctx.byId("alias-advanced-meta");
  if (!metaEl) return;
  const parts = [];
  const checkedBoxes = [...(ctx.byId("alias-mailbox-checklist")?.querySelectorAll("input[type=checkbox]:checked") || [])];
  if (checkedBoxes.length > 1) parts.push(`${checkedBoxes.length} mailboxes`);
  if (ctx.s.aliasDomainFilter !== "all") parts.push(`${ctx.s.aliasDomainFilter} domains`);
  if ((ctx.byId("alias-sender-name")?.value || "").trim()) parts.push("custom From:");
  metaEl.textContent = parts.length > 0 ? parts.join(" · ") : "Sender name, multi-mailbox & note";
}

/**
 * Filters `currentAliasOptions.suffixes` by `aliasDomainFilter` (`all`, `custom`, or `public`),
 * repopulates `#alias-custom-suffix`, updates domain-filter toggle buttons, and refreshes the
 * live custom alias preview.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#alias-custom-suffix` `<option>` elements and updates preview metadata.
 */
export function syncAliasSuffixChoices(ctx) {
  const suffixSelect = ctx.byId("alias-custom-suffix");
  if (!suffixSelect) return;
  const previous = suffixSelect.value;
  const allSuffixes = Array.isArray(ctx.s.currentAliasOptions?.suffixes) ? ctx.s.currentAliasOptions.suffixes : [];
  const hasCustom = allSuffixes.some((entry) => Boolean(entry.is_custom));
  const hasPublic = allSuffixes.some((entry) => !entry.is_custom);
  if (ctx.byId("alias-domain-filter-row")) {
    ctx.byId("alias-domain-filter-row").hidden = !(hasCustom && hasPublic);
  }
  ctx.doc.querySelectorAll("[data-alias-domain-filter]").forEach((btn) => {
    const active = btn.dataset.aliasDomainFilter === ctx.s.aliasDomainFilter;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", String(active));
  });
  const filtered = allSuffixes.filter((entry) => {
    if (ctx.s.aliasDomainFilter === "custom") return Boolean(entry.is_custom);
    if (ctx.s.aliasDomainFilter === "public") return !entry.is_custom;
    return true;
  });
  const effective = filtered.length > 0 ? filtered : allSuffixes;
  ctx.f.clearChildren(suffixSelect);
  for (const entry of effective) {
    const opt = ctx.doc.createElement("option");
    opt.value = entry.signed_suffix;
    opt.textContent = entry.suffix;
    opt.dataset.isCustom = String(Boolean(entry.is_custom));
    suffixSelect.append(opt);
  }
  if (previous && [...suffixSelect.options].some((opt) => opt.value === previous)) {
    suffixSelect.value = previous;
  }
  const canCreate = Boolean(ctx.s.currentAliasOptions?.can_create);
  ctx.byId("create-custom-alias-btn").disabled = !canCreate || effective.length === 0;
  ctx.f.updateCustomAliasPreview();
  ctx.f.syncAliasAdvancedSummaryMeta();
}

/**
 * Collects the selected SimpleLogin forwarding mailbox IDs from `#alias-mailbox-checklist` (when
 * multiple mailboxes exist) or falls back to `#alias-custom-mailbox`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Array<number>} Non-empty array of positive integer mailbox IDs when configured, or `[]`.
 */
export function selectedAliasMailboxIds(ctx) {
  const checklist = ctx.byId("alias-mailbox-checklist");
  if (checklist && !ctx.byId("alias-multi-mailbox-section")?.hidden) {
    const ids = [...checklist.querySelectorAll("input[type=checkbox]:checked")]
      .map((box) => Number(box.dataset.aliasMailboxId))
      .filter((id) => Number.isInteger(id) && id > 0);
    if (ids.length > 0) return ids;
  }
  const primary = Number(ctx.byId("alias-custom-mailbox")?.value);
  return Number.isInteger(primary) && primary > 0 ? [primary] : [];
}

/**
 * Determines the descriptive note to attach to a new SimpleLogin alias, honoring explicit user
 * edits in `#alias-custom-note` (including clearing to empty) or defaulting to `#item-title`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {string|null} Optional note string for `create_random_alias` / `create_custom_alias`.
 */
export function resolvedAliasNote(ctx) {
  const noteInput = ctx.byId("alias-custom-note");
  if (noteInput && noteInput.dataset.userEdited === "true") {
    return ctx.f.optional(noteInput.value);
  }
  const customVal = noteInput ? ctx.f.optional(noteInput.value) : null;
  return customVal ?? ctx.f.optional(ctx.byId("item-title").value);
}

/**
 * Hydrates `#alias-popover` from `fetch_alias_options` results: quota banner, domain-matched
 * existing alias recommendation, suggested prefix, filtered domain suffixes, default mailbox
 * `<select>`, and multi-mailbox forwarding checkboxes.
 * @param {Object} options - `AliasOptions` payload returned by `fetch_alias_options`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates Alias Studio controls and stores `currentAliasOptions`.
 */
export function populateAliasPopoverOptions(ctx, options) {
  ctx.s.currentAliasOptions = options;
  ctx.s.aliasDomainFilter = "all";
  const canCreate = Boolean(options?.can_create);
  const quotaBanner = ctx.byId("alias-quota-banner");
  if (!canCreate) {
    quotaBanner.textContent = "Alias creation limit reached on your provider account. Reuse an existing alias or upgrade your alias plan.";
    quotaBanner.hidden = false;
  } else {
    quotaBanner.hidden = true;
    quotaBanner.textContent = "";
  }
  ctx.byId("create-random-word-alias").disabled = !canCreate;
  ctx.byId("create-random-uuid-alias").disabled = !canCreate;
  ctx.byId("create-custom-alias-btn").disabled = !canCreate;

  const recAlias = options?.recommendation?.alias;
  if (recAlias) {
    ctx.byId("alias-recommendation-value").textContent = recAlias;
    ctx.byId("alias-recommendation-box").hidden = false;
  } else {
    ctx.byId("alias-recommendation-value").textContent = "";
    ctx.byId("alias-recommendation-box").hidden = true;
  }

  const suggestedPrefix = String(options?.prefix_suggestion || "").replace(/[\t\r\n]/g, "").trim()
    || ctx.f.deriveFallbackAliasPrefix();
  ctx.byId("alias-custom-prefix").value = suggestedPrefix;
  if (ctx.byId("alias-sender-name")) {
    ctx.byId("alias-sender-name").value = "";
  }
  if (ctx.byId("alias-custom-note")) {
    ctx.byId("alias-custom-note").value = (ctx.byId("item-title")?.value || "").trim();
    delete ctx.byId("alias-custom-note").dataset.userEdited;
  }
  ctx.f.syncAliasSuffixChoices();

  const mailboxSelect = ctx.byId("alias-custom-mailbox");
  const checklist = ctx.byId("alias-mailbox-checklist");
  ctx.f.clearChildren(mailboxSelect);
  if (checklist) ctx.f.clearChildren(checklist);
  const mailboxes = Array.isArray(options?.mailboxes) ? options.mailboxes : [];
  const defaultIds = Array.isArray(ctx.s.integrationCapabilities?.simplelogin_default_mailbox_ids)
    ? ctx.s.integrationCapabilities.simplelogin_default_mailbox_ids
    : [];
  const initialSelectedIds = new Set();
  for (const mb of mailboxes) {
    if (defaultIds.includes(mb.id) || (defaultIds.length === 0 && mb.is_default)) {
      initialSelectedIds.add(mb.id);
    }
  }
  if (initialSelectedIds.size === 0 && mailboxes[0]) {
    initialSelectedIds.add(mailboxes[0].id);
  }
  let primaryAssigned = false;
  for (const mb of mailboxes) {
    const opt = ctx.doc.createElement("option");
    opt.value = String(mb.id);
    opt.textContent = mb.email;
    if (!primaryAssigned && initialSelectedIds.has(mb.id)) {
      opt.selected = true;
      primaryAssigned = true;
    }
    mailboxSelect.append(opt);

    if (checklist && mailboxes.length > 1) {
      const label = ctx.doc.createElement("label");
      label.className = "mailbox-check-item";
      const box = ctx.doc.createElement("input");
      box.type = "checkbox";
      box.dataset.aliasMailboxId = String(mb.id);
      box.checked = initialSelectedIds.has(mb.id);
      box.addEventListener("change", () => {
        const checked = [...checklist.querySelectorAll("input[type=checkbox]:checked")];
        if (checked.length === 0) {
          box.checked = true;
          return;
        }
        mailboxSelect.value = checked[0].dataset.aliasMailboxId;
        ctx.f.syncAliasAdvancedSummaryMeta();
      });
      const text = ctx.doc.createElement("span");
      text.textContent = mb.is_default ? `${mb.email} (Default)` : mb.email;
      label.append(box, text);
      checklist.append(label);
    }
  }
  ctx.byId("alias-mailbox-row").hidden = mailboxes.length === 0;
  if (ctx.byId("alias-multi-mailbox-section")) {
    ctx.byId("alias-multi-mailbox-section").hidden = mailboxes.length <= 1;
  }
  ctx.f.syncAliasAdvancedSummaryMeta();
}

/**
 * Toggles the `#alias-popover` Alias Studio inside `#item-form`: redirects to Integrations
 * Preferences (preserving the open draft) if no alias provider is configured, or fetches live
 * suffixes, recommendations, and mailboxes via `fetch_alias_options`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once Alias Studio is closed, redirected, or hydrated.
 */
export async function toggleAliasPopover(ctx) {
  if (ctx.s.sessionState !== "unlocked" || ctx.byId("item-form").hidden) return;
  const popover = ctx.byId("alias-popover");
  if (!popover.hidden) {
    ctx.f.closeAliasPopover(true);
    return;
  }
  if (!ctx.s.integrationCapabilities) {
    await ctx.f.refreshIntegrationCapabilities();
  }
  if (!ctx.s.integrationCapabilities?.can_generate_aliases) {
    ctx.f.openPreferencesFromDraft("integrations");
    ctx.f.notify("Configure an email alias provider in Integrations; your login draft is preserved.");
    return;
  }

  popover.hidden = false;
  ctx.byId("open-alias-popover").setAttribute("aria-expanded", "true");
  const statusEl = ctx.byId("alias-popover-status");
  statusEl.textContent = "Loading alias options…";
  statusEl.hidden = false;
  ctx.byId("create-random-word-alias").disabled = true;
  ctx.byId("create-random-uuid-alias").disabled = true;
  ctx.byId("create-custom-alias-btn").disabled = true;
  const reqGen = ++ctx.s.aliasRequestGeneration;
  try {
    const response = await ctx.invoke("fetch_alias_options", {
      urlOrHost: ctx.f.optional(ctx.byId("item-url").value),
      title: ctx.f.optional(ctx.byId("item-title").value)
    });
    if (reqGen !== ctx.s.aliasRequestGeneration || popover.hidden || ctx.s.sessionState !== "unlocked") return;
    statusEl.hidden = true;
    statusEl.textContent = "";
    ctx.f.populateAliasPopoverOptions(response.options);
    const firstAction = !ctx.byId("alias-recommendation-box").hidden
      ? ctx.byId("use-recommended-alias")
      : !ctx.byId("create-random-word-alias").disabled
        ? ctx.byId("create-random-word-alias")
        : ctx.byId("close-alias-popover");
    firstAction.focus();
  } catch (error) {
    if (reqGen !== ctx.s.aliasRequestGeneration || popover.hidden) return;
    statusEl.textContent = ctx.f.friendlyError(error);
    statusEl.hidden = false;
  }
}

/**
 * Creates a random word-based or UUID-based email alias via `create_random_alias` guarded by
 * `aliasRequestGeneration` and fills the resulting address into `#item-username`.
 * @param {string} kind - Random alias mode (`"word"` or `"uuid"`).
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves after creating and applying the alias or displaying an error.
 */
export async function createAndFillRandomAlias(ctx, kind) {
  if (ctx.s.sessionState !== "unlocked" || ctx.byId("alias-popover").hidden) return;
  const statusEl = ctx.byId("alias-popover-status");
  statusEl.textContent = "Creating alias…";
  statusEl.hidden = false;
  const reqGen = ++ctx.s.aliasRequestGeneration;
  try {
    const response = await ctx.invoke("create_random_alias", {
      kind,
      note: ctx.f.resolvedAliasNote()
    });
    if (reqGen !== ctx.s.aliasRequestGeneration || ctx.s.sessionState !== "unlocked") return;
    ctx.f.applyAliasToUsername(response.created?.alias, `Created alias ${response.created?.alias}.`);
  } catch (error) {
    if (reqGen !== ctx.s.aliasRequestGeneration) return;
    statusEl.textContent = ctx.f.friendlyError(error);
    statusEl.hidden = false;
  }
}

/**
 * Validates `#alias-custom-prefix` and `#alias-custom-suffix`, invokes `create_custom_alias` with
 * selected mailbox IDs, note, and optional sender display name, and fills `#item-username`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the custom alias is created and applied.
 */
export async function createAndFillCustomAlias(ctx) {
  if (ctx.s.sessionState !== "unlocked" || ctx.byId("alias-popover").hidden) return;
  const aliasPrefix = ctx.byId("alias-custom-prefix").value.replace(/[\t\r\n]/g, "").trim();
  const signedSuffix = ctx.byId("alias-custom-suffix").value;
  if (!aliasPrefix) {
    ctx.f.notify("Enter a custom alias prefix first.", true);
    ctx.byId("alias-custom-prefix").focus();
    return;
  }
  if (!signedSuffix) {
    ctx.f.notify("Choose an alias domain suffix.", true);
    return;
  }
  const mailboxIds = ctx.f.selectedAliasMailboxIds();
  const senderName = ctx.f.optional(ctx.byId("alias-sender-name")?.value || "");
  const statusEl = ctx.byId("alias-popover-status");
  statusEl.textContent = "Creating custom alias…";
  statusEl.hidden = false;
  const reqGen = ++ctx.s.aliasRequestGeneration;
  try {
    const response = await ctx.invoke("create_custom_alias", {
      aliasPrefix,
      signedSuffix,
      mailboxIds,
      note: ctx.f.resolvedAliasNote(),
      name: senderName
    });
    if (reqGen !== ctx.s.aliasRequestGeneration || ctx.s.sessionState !== "unlocked") return;
    ctx.f.applyAliasToUsername(response.created?.alias, `Created custom alias ${response.created?.alias}.`);
  } catch (error) {
    if (reqGen !== ctx.s.aliasRequestGeneration) return;
    statusEl.textContent = ctx.f.friendlyError(error);
    statusEl.hidden = false;
  }
}

/**
 * Renders removable `#tag` chip pills inside `#tag-chip-list` for `currentTags`, optionally marks
 * `#item-form` dirty, and refreshes the `#known-tags-list` autocomplete `<datalist>`.
 * @param {boolean} [markDirty=false] - Whether to set `itemFormDirty = true` after tag mutation.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `#tag-chip-list` and `#known-tags-list`.
 */
export function renderTagChips(ctx, markDirty = false) {
  if (markDirty) ctx.s.itemFormDirty = true;
  const list = ctx.byId("tag-chip-list");
  ctx.f.clearChildren(list);
  for (const tag of ctx.s.currentTags) {
    const chip = ctx.doc.createElement("span");
    chip.className = "tag-chip";
    const text = ctx.doc.createElement("span");
    text.textContent = ctx.f.formatTag(tag);
    chip.append(text, ctx.f.makeButton("×", () => {
      ctx.s.currentTags = ctx.s.currentTags.filter((entry) => entry !== tag);
      ctx.f.renderTagChips(true);
    }, "tag-chip-remove"));
    chip.querySelector("button").setAttribute("aria-label", `Remove ${tag}`);
    list.append(chip);
  }
  if (ctx.byId("item-form")?.hidden) return;
  const known = ctx.byId("known-tags-list");
  ctx.f.clearChildren(known);
  for (const [tag] of ctx.s.sidebarMetrics.sortedTags) {
    const option = ctx.doc.createElement("option");
    option.value = tag;
    known.append(option);
  }
}

/**
 * Deduplicates `tags`, assigns them to `currentTags`, and renders composer tag chips without
 * marking the form dirty.
 * @param {Array<string>} tags - Initial tag strings for the item composer.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Replaces `currentTags` and updates `#tag-chip-list`.
 */
export function setTagChips(ctx, tags) {
  ctx.s.currentTags = [...new Set(tags)];
  ctx.f.renderTagChips(false);
}

/**
 * Tokenizes whitespace- or comma-delimited tags in `#item-tag-entry`, enforcing the 64-character
 * length limit, rejecting control/directional formatting characters, deduplicating case-insensitively
 * up to 16 tags per item, clearing `#item-tag-entry`, and re-rendering tag chips.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Appends valid tags to `currentTags` and updates `#tag-chip-list`.
 */
export function commitTagInput(ctx) {
  const input = ctx.byId("item-tag-entry");
  const raw = input.value;
  if (!raw.trim()) return;
  let added = false;
  for (const part of raw.split(/[\s,]+/)) {
    const tag = part.trim().replace(/^#+/, "");
    if (!tag) continue;
    if ([...tag].length > 64) {
      ctx.f.notify("Tags are limited to 64 characters.", true);
      continue;
    }
    if (/[\p{Cc}\p{Cf}]/u.test(tag)) {
      ctx.f.notify("Tags cannot contain control or directional formatting characters.", true);
      continue;
    }
    if (ctx.s.currentTags.some((existing) => existing.toLocaleLowerCase() === tag.toLocaleLowerCase())) continue;
    if (ctx.s.currentTags.length >= 16) {
      ctx.f.notify("An item can have at most 16 tags.", true);
      break;
    }
    ctx.s.currentTags.push(tag);
    added = true;
  }
  input.value = "";
  ctx.f.renderTagChips(added);
}

/**
 * Queries `coyoted` via `query_items` (capped at `MAX_SELECT_ITEM_OPTIONS = 200` options) to
 * populate a custom-field `item_link` `<select>` in `pagedVaultMode`, excluding `currentItem.id`
 * and preserving any previously linked target item via `get_item_summary`.
 * @param {HTMLSelectElement} select - Target linked-item `<select>` element.
 * @param {string} selected - Currently linked target item UUID, or `""`.
 * @param {string} filterQuery - Optional search filter entered in `.item-link-filter-input`.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once `select` options are populated for the active epoch.
 */
export async function populateItemLinkSelectPaged(ctx, select, selected, filterQuery) {
  if (!select || ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const seq = ++ctx.s.pagedItemLinkSeq;
  try {
    const response = await ctx.invoke("query_items", {
      query: {
        scope: { kind: "all" },
        search_query: String(filterQuery || "").trim(),
        sort_by: ctx.s.desktopPreferences.sort_by || "title_asc",
        require_favorites: false,
        require_totp: false,
        require_files: false,
        exclude_expired: false,
        now_unix: Math.floor(Date.now() / 1000),
        offset: 0,
        limit: ctx.c.MAX_SELECT_ITEM_OPTIONS + 1,
        selected_id: null,
        include_sidebar_metrics: false
      }
    });
    if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.pagedItemLinkSeq || ctx.s.sessionState !== "unlocked" || select.isConnected === false) return;
    ctx.f.clearChildren(select);
    const placeholder = ctx.doc.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "Select an item";
    select.append(placeholder);
    const page = response?.page;
    const pageItems = Array.isArray(page?.items) ? page.items : [];
    let totalMatches = Number(page?.total_matched || pageItems.length);
    let matched = 0;
    let includedSelected = !selected;
    for (const item of pageItems) {
      if (item.id === ctx.s.currentItem?.id) {
        totalMatches = Math.max(0, totalMatches - 1);
        continue;
      }
      ctx.c.itemsById.set(item.id, item);
      if (matched < ctx.c.MAX_SELECT_ITEM_OPTIONS) {
        const option = ctx.doc.createElement("option");
        option.value = item.id;
        option.textContent = `${item.title}${item.subtitle ? ` (${item.subtitle})` : ""}`;
        select.append(option);
        matched += 1;
        if (item.id === selected) includedSelected = true;
      }
    }
    if (!includedSelected && selected) {
      let selectedItem = ctx.c.itemsById.get(selected) || null;
      if (!selectedItem) {
        const sumResp = await ctx.invoke("get_item_summary", { id: selected }).catch(() => null);
        if (epoch !== ctx.s.workspaceEpoch || seq !== ctx.s.pagedItemLinkSeq || ctx.s.sessionState !== "unlocked") return;
        selectedItem = sumResp?.item || null;
        if (selectedItem) ctx.c.itemsById.set(selectedItem.id, selectedItem);
      }
      const option = ctx.doc.createElement("option");
      option.value = selected;
      option.textContent = selectedItem
        ? `${selectedItem.title}${selectedItem.subtitle ? ` (${selectedItem.subtitle})` : ""}`
        : "Previously linked item (unavailable)";
      select.append(option);
    }
    if (totalMatches > ctx.c.MAX_SELECT_ITEM_OPTIONS) {
      const hint = ctx.doc.createElement("option");
      hint.value = "";
      hint.disabled = true;
      hint.textContent = `Showing ${ctx.c.MAX_SELECT_ITEM_OPTIONS} of ${totalMatches} items — type to filter`;
      select.append(hint);
    }
    select.value = selected;
  } catch (_error) {
    // Keep current options on transient error.
  }
}

/**
 * Populates a custom-field `item_link` `<select>` with up to 200 filterable active items
 * (excluding `currentItem.id`), delegating to `populateItemLinkSelectPaged` in `pagedVaultMode`
 * or scanning `ensureCachedSortOrder()` locally.
 * @param {HTMLSelectElement} select - Target `<select>` control in `.custom-field-row`.
 * @param {string} [selected=""] - Currently selected target item UUID.
 * @param {string} [filterQuery=""] - Substring filter from `.item-link-filter-input`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Rebuilds `<option>` nodes on `select` (and starts paged query if applicable).
 */
export function populateItemLinkSelect(ctx, select, selected = "", filterQuery = "") {
  ctx.f.clearChildren(select);
  const placeholder = ctx.doc.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "Select an item";
  select.append(placeholder);
  if (ctx.s.pagedVaultMode) {
    if (selected) {
      const existing = ctx.c.itemsById.get(selected);
      const opt = ctx.doc.createElement("option");
      opt.value = selected;
      opt.textContent = existing ? `${existing.title}${existing.subtitle ? ` (${existing.subtitle})` : ""}` : "Loading linked item…";
      select.append(opt);
      select.value = selected;
    }
    ctx.f.populateItemLinkSelectPaged(select, selected, filterQuery);
    return;
  }
  const orderedIndices = ctx.f.ensureCachedSortOrder();
  const query = String(filterQuery || "").trim().toLocaleLowerCase();
  let matched = 0;
  let totalMatches = 0;
  let includedSelected = !selected;
  for (let pos = 0; pos < orderedIndices.length; pos += 1) {
    const idx = orderedIndices[pos];
    const item = ctx.s.allItems[idx];
    if (!item || item.id === ctx.s.currentItem?.id || item.trashed_at_unix != null) continue;
    if (query) {
      const entry = ctx.s.indexedEntries[idx];
      if (!entry || !entry.searchBlob.includes(query)) continue;
    }
    totalMatches += 1;
    if (matched < ctx.c.MAX_SELECT_ITEM_OPTIONS) {
      const option = ctx.doc.createElement("option");
      option.value = item.id;
      option.textContent = `${item.title}${item.subtitle ? ` (${item.subtitle})` : ""}`;
      select.append(option);
      matched += 1;
      if (item.id === selected) includedSelected = true;
    }
  }
  if (!includedSelected && selected) {
    const selectedItem = ctx.c.itemsById.get(selected);
    const option = ctx.doc.createElement("option");
    option.value = selected;
    option.textContent = selectedItem
      ? `${selectedItem.title}${selectedItem.subtitle ? ` (${selectedItem.subtitle})` : ""}`
      : "Previously linked item (unavailable)";
    select.append(option);
  }
  if (totalMatches > ctx.c.MAX_SELECT_ITEM_OPTIONS) {
    const hint = ctx.doc.createElement("option");
    hint.value = "";
    hint.disabled = true;
    hint.textContent = `Showing ${ctx.c.MAX_SELECT_ITEM_OPTIONS} of ${totalMatches} items — type to filter`;
    select.append(hint);
  }
  select.value = selected;
}

/**
 * Prompts for a local file via `choose_file`, encrypts and attaches it to `currentItem` via
 * `add_file` (inheriting `currentItem.folder_id`), refreshes file/item state, and re-renders
 * `#item-attachment-list`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the file is encrypted, attached, and displayed.
 */
export async function attachToCurrentItem(ctx) {
  if (!ctx.s.currentItem || ctx.s.currentItem.trashed_at_unix != null || ctx.s.sessionState !== "unlocked") return;
  const epoch = ctx.s.workspaceEpoch;
  const itemId = ctx.s.currentItem.id;
  const initialFolderId = ctx.s.currentItem.folder_id;
  const generation = ctx.s.detailGeneration;
  ctx.f.closeInspectorMenu();
  try {
    const inputPath = await ctx.invoke("choose_file", { prompt: "Attach an encrypted file to this item" });
    if (!inputPath || epoch !== ctx.s.workspaceEpoch || generation !== ctx.s.detailGeneration || ctx.s.sessionState !== "unlocked" || ctx.s.currentItem?.id !== itemId) return;
    await ctx.invoke("add_file", {
      inputPath,
      filename: ctx.f.filename(inputPath),
      mimeType: "application/octet-stream",
      notes: null,
      folderId: ctx.s.currentItem.folder_id ?? initialFolderId,
      parentId: itemId
    });
    await Promise.all([ctx.f.refreshFiles(), ctx.f.refreshSingleItemSummary(itemId), ctx.f.syncGenerationAfterLocalMutation()]);
    if (generation === ctx.s.detailGeneration && ctx.s.currentItem?.id === itemId && ctx.s.sessionState === "unlocked") ctx.f.renderInspectorAttachments();
    ctx.f.notify("File encrypted and attached to this item.");
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
}

/**
 * Soft-deletes `currentItem` (and its attached files) into encrypted Trash via `trash_item`,
 * switches `activeScope` to `"trash"`, refreshes point summaries and files, and re-selects the
 * trashed item in the Inspector.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the item is moved to Trash and inspected there.
 */
export async function trashCurrentItem(ctx) {
  const id = ctx.s.currentItem?.id;
  if (!id) return;
  ctx.f.closeInspectorMenu();
  try {
    await ctx.invoke("trash_item", { id });
    ctx.f.setActiveScope("trash", null, true);
    await Promise.all([ctx.f.refreshSingleItemSummary(id), ctx.f.refreshFiles(), ctx.f.syncGenerationAfterLocalMutation()]);
    await ctx.f.selectItem(id, true);
    ctx.f.notify("Item moved to Trash. Its attachments moved with it.");
  } catch (error) {
    if (ctx.f.isStepUpRequiredError(error)) {
      ctx.f.openItemStepUpPrompt(id, () => ctx.f.trashCurrentItem());
      return;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  }
}

/**
 * Restores a trashed `currentItem` (and its attachments) back to active items via `restore_item`,
 * switches `activeScope` to `"all"`, refreshes point summaries and files, and re-selects the item.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the item is restored to active vault scope.
 */
export async function restoreCurrentItem(ctx) {
  const id = ctx.s.currentItem?.id;
  if (!id) return;
  try {
    await ctx.invoke("restore_item", { id });
    ctx.f.setActiveScope("all", null, true);
    await Promise.all([ctx.f.refreshSingleItemSummary(id), ctx.f.refreshFiles(), ctx.f.syncGenerationAfterLocalMutation()]);
    await ctx.f.selectItem(id, true);
    ctx.f.notify("Item and its attachments restored.");
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
}

/**
 * Uses two-click inline confirmation (`requestDelete` on `#empty-trash`) to permanently purge all
 * trashed items and files via `empty_trash`, scrubbing the Inspector and refreshing the workspace.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Arms two-step confirmation or executes permanent Trash purge.
 */
export function emptyCurrentTrash(ctx) {
  ctx.f.requestDelete(ctx.byId("empty-trash"), async () => {
    const epoch = ctx.s.workspaceEpoch;
    try {
      const response = await ctx.invoke("empty_trash");
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      ctx.f.scrubDetail();
      await ctx.f.syncGenerationAfterLocalMutation();
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      await ctx.f.refreshAll();
      ctx.f.notify(`Permanently purged ${response.purged} trashed record(s).`);
    } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
  });
}
