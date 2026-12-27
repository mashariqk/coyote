// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

// Coyote Desktop WebView Controller.
//
// Security & UX invariants enforced by this module:
// 1. Strict DOM construction via `document.createElement` and `textContent` only (zero HTML-string
//    parsing APIs, zero remote scripts, zero native modal dialogs).
// 2. Secret fields stay masked (`••••••••••••`) until explicit eye-icon reveal; single-click field
//    copy routes directly from `coyoted` into the native OS clipboard via `copy_item_secret`.
// 3. `#vault-switcher` is hidden and inert whenever `sessionState !== "unlocked"`.
// 4. Unlock failures scrub active clipboards and never re-inspect profile slot badges so Emergency
//    Distress PIN execution leaves zero visual side-channel on the lock screen.

import { PASSPHRASE_WORDS } from "./wordlist.js";
import { COYOTE_ICON_DATA } from "./coyote-icon.js";

const invoke = window.__TAURI__.core.invoke;
const byId = (id) => document.getElementById(id);
byId("coyote-logo-image").setAttribute("href", COYOTE_ICON_DATA);
document.querySelectorAll("[data-coyote-artwork]").forEach((image) => { image.src = COYOTE_ICON_DATA; });

const views = ["auth", "vault", "lookout", "files", "folders", "security"];
const HTTPS_PREFIX = ["https", "://"].join("");
const HTTP_PREFIX = ["http", "://"].join("");
const TITLE_COLLATOR = new Intl.Collator(undefined, { sensitivity: "base", numeric: true });
const MAX_SELECT_ITEM_OPTIONS = 200;
const PAGED_VAULT_THRESHOLD = 2000;
const PAGED_QUERY_WINDOW_SIZE = 200;
const VIRTUAL_LIST_THRESHOLD = 1000;
const VIRTUAL_ROW_PITCH_PX = 60;
const VIRTUAL_OVERSCAN_ROWS = 24;
const titles = {
  auth: "Welcome to Coyote",
  vault: "Your vault",
  lookout: "Lookout",
  files: "Encrypted files",
  folders: "Shared folders",
  security: "Preferences"
};

const urlParams = new URLSearchParams(window.location?.search || "");
const windowRole = ["quick-access", "mini-item"].includes(urlParams.get("window"))
  ? urlParams.get("window")
  : "main";
let miniItemTargetId = urlParams.get("item") || null;
if (windowRole !== "main") {
  document.body.classList.add("auxiliary-window", `window-${windowRole}`);
  if (document.documentElement) {
    document.documentElement.dataset.windowRole = windowRole;
    document.documentElement.dataset.auxReady = "false";
  }
  if (byId("auth-view")) {
    byId("auth-view").hidden = true;
  }
}

let bootstrap = { platform: "other", profiles: [] };
let activePreferencesTab = "all";
let quickDetailItem = null;
let quickDetailTotpSnapshot = null;
let quickDetailTotpRevealed = false;
let quickDetailTotpTimer = null;
let quickDetailTotpExpiresAtMs = 0;
let quickDetailGeneration = 0;
const revealedQuickFields = new Map();
let registeredProfiles = [];
let inspection = null;
let sessionState = null;
let currentStatus = null;
let currentView = "auth";
let currentItem = null;
let currentSlots = [];
let allItems = [];
let allFolders = [];
let allFiles = [];
let allVaultFiles = [];
let activeRefresh = null;
let refreshQueued = false;
let noticeTimer = null;
let activeModal = null;
let removeTarget = null;
let showMasterPassword = false;
let copyGeneration = 0;
let authMode = "unlock";
let userSwitchedVault = false;
let manualCurrentKeyfileOverride = false;
let totpTimer = null;
let totpSnapshot = null;
let totpExpiresAtMs = 0;
let totpRefreshing = false;
let totpRevealed = false;
let activeIncidentId = null;
let harvestLockedProfileId = null;
let stepUpAuthMode = "password";
let stepUpInFlight = false;
let historyLoaded = false;
let detailGeneration = 0;
let startupComplete = false;
let lastVaultGeneration = null;
let largeTypeState = null;
let currentTags = [];
let recoveryValidationGeneration = 0;
let onboardingRecoveryQr = null;
let promptDistressAfterOnboarding = false;
let windowBackgrounded = false;
let pendingSharedStepUp = null;
let workspaceEpoch = 0;
let itemsRefreshSeq = 0;
let filesRefreshSeq = 0;
let foldersRefreshSeq = 0;
let personalFoldersRefreshSeq = 0;
let slotsRefreshSeq = 0;
let integrationsRefreshSeq = 0;
let integrationCapabilities = null;
let verifiedSimpleLoginMailboxes = [];
let simpleLoginVerifySeq = 0;
let pendingClearSimpleLoginKey = false;
let pendingClearHibpKey = false;
let pendingClearRawDumpPath = false;
let pendingDraftReturnToVault = false;
let currentAliasOptions = null;
let aliasRequestGeneration = 0;
let breachAuditStatus = null;
let breachPollTimer = null;
let pendingBreachCheckAfterLookout = false;
let importPreviewGeneration = 0;
let kdbxPreviewGeneration = 0;
let pendingCadenceAfterReverify = null;
let lockTransitionEpoch = 0;
let consecutiveStatusFailures = 0;
let daemonDegraded = false;
let degradedRetryTimer = null;
let itemFormDirty = false;
let itemFormHydrated = true;
let lastVelocityWarningCount = 0;
let pendingRotatedKitNeedsFinalize = false;
let retrievingPendingRotatedKit = false;
let renderedItemCount = 0;
let virtualStartIndex = 0;
let virtualEndIndex = 0;
let pendingUnsavedDiscardAction = null;
let aliasDomainFilter = "all";
let activeFolderMenuTrigger = null;
let activeFolderMenuRow = null;
let activeFolderMenuTarget = null;
let lastAutoSavedSimpleLoginSignature = "";
let pagedVaultMode = false;
let pagedTotalMatched = 0;
let pagedScopeTotal = 0;
let pagedTotalItems = 0;
let pagedSelectedIndex = null;
let pagedPrevItemId = null;
let pagedNextItemId = null;
let pagedFirstActiveItemId = null;
let pagedQuerySeq = 0;
let pagedScrollInFlightCount = 0;
let pagedScrollPendingCheck = false;
let activeRustClipboardGeneration = 0;
let suppressAuthInspectOnUnexpectedLock = false;
let pagedFileParentSeq = 0;
let pagedItemLinkSeq = 0;
let pagedQuickAccessSeq = 0;
let pagedLookoutHydrateSeq = 0;
const pagedWindowItems = new Map();
const missingSummaryIds = new Set();
const ITEM_RENDER_BATCH_SIZE = 200;
const itemsById = new Map();
const itemArrayIndexById = new Map();
const incomingLinksById = new Map();
let indexedEntries = [];
let cachedSortOrder = { sortBy: "", indices: [] };
let sidebarMetrics = {
  activeCount: 0,
  favoriteCount: 0,
  trashCount: 0,
  byCategory: new Map(),
  byPersonalFolder: new Map(),
  tagCounts: new Map(),
  sortedTags: []
};

async function markAuxiliaryWindowReady() {
  if (windowRole === "main") return;
  if (document.documentElement) {
    document.documentElement.dataset.auxReady = "true";
  }
  await invoke("reveal_auxiliary_window").catch(() => {});
}

// --- Notifications & Input Helpers ---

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

function sanitizeWebsiteInputWhileTyping(raw) {
  let value = String(raw || "");
  const lower = value.toLocaleLowerCase();
  for (const [dup, trimLen] of [
    [HTTPS_PREFIX + HTTPS_PREFIX, HTTPS_PREFIX.length],
    [HTTPS_PREFIX + HTTP_PREFIX, HTTPS_PREFIX.length],
    [HTTP_PREFIX + HTTPS_PREFIX, HTTP_PREFIX.length],
    [HTTP_PREFIX + HTTP_PREFIX, HTTP_PREFIX.length]
  ]) {
    if (lower.startsWith(dup)) {
      value = value.slice(trimLen);
      break;
    }
  }
  return value;
}

function isBareUrlSchemeOnly(raw) {
  const lower = String(raw || "").trim().toLocaleLowerCase();
  return !lower || lower === HTTPS_PREFIX || lower === HTTP_PREFIX || lower === "https:" || lower === "http:" || lower === "://";
}

function normalizeWebsiteUrlForSave(raw, itemType) {
  const deduped = sanitizeWebsiteInputWhileTyping(String(raw || "").trim()).trim();
  if (isBareUrlSchemeOnly(deduped)) return null;
  if (itemType === "login" && !/^[a-z][a-z0-9+.-]*:\/\//i.test(deduped)) {
    return `${HTTPS_PREFIX}${deduped}`;
  }
  return deduped;
}

function hasDirtyOpenItemForm() {
  return Boolean(sessionState === "unlocked" && byId("item-form") && !byId("item-form").hidden && itemFormDirty);
}

function guardUnsavedItemDraft(action) {
  if (!hasDirtyOpenItemForm()) {
    return action();
  }
  pendingUnsavedDiscardAction = action;
  openModal("unsaved-changes-modal");
  return undefined;
}

async function confirmDiscardUnsavedItemDraft() {
  const continuation = pendingUnsavedDiscardAction;
  pendingUnsavedDiscardAction = null;
  itemFormDirty = false;
  closeModal();
  if (typeof continuation === "function") {
    await continuation();
  }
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
  if (!input) return;
  input.dataset.path = value || "";
  input.value = value ? formatFriendlyPath(value) : "";
  input.title = value || "";
}

function pathValue(id) {
  const input = byId(id);
  if (!input) return "";
  return input.dataset.path || input.value;
}

function filename(value) {
  return value.split(/[\\/]/).pop() || value;
}

function selectedProfileId() {
  return byId("unlock-profile-id").value || currentStatus?.active_profile_id || registeredProfiles[0]?.profile_id || null;
}

function findProfile(profileId) {
  if (!profileId) return null;
  return registeredProfiles.find((entry) => entry.profile_id === profileId) || null;
}

function activeProfileTitle() {
  if (currentStatus?.active_profile_name) return currentStatus.active_profile_name;
  const selected = findProfile(selectedProfileId());
  if (selected?.display_name) return selected.display_name;
  if (inspection?.display_name) return inspection.display_name;
  return "Personal Vault";
}

function keychainName() {
  if (bootstrap.platform === "macos") return "macOS Keychain";
  if (bootstrap.platform === "windows") return "Windows Credential Store (DPAPI)";
  if (bootstrap.platform === "linux") return "Linux Secret Service";
  return "your system credential store";
}

function emergencyKeychainBadge() {
  if (bootstrap.platform === "macos") return "VAULT READY · DEVICE KEY SEALED IN MACOS KEYCHAIN";
  if (bootstrap.platform === "windows") return "VAULT READY · DEVICE KEY SEALED IN WINDOWS CREDENTIAL STORE";
  if (bootstrap.platform === "linux") return "VAULT READY · DEVICE KEY SEALED IN LINUX SECRET SERVICE";
  return "VAULT READY · DEVICE KEY SEALED IN SYSTEM CREDENTIAL STORE";
}

function preferencesShortcutLabel() {
  return bootstrap.platform === "macos" ? "⌘," : "Ctrl+,";
}

function newItemShortcutLabel() {
  return bootstrap.platform === "macos" ? "⌘N" : "Ctrl+N";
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
  if (bootstrap.platform === "windows") return "Show in File Explorer";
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

// --- Secret Field & Composer Helpers ---

let secretInputSequence = 0;

function itemTypeLabel(itemType) {
  return ({ login: "Login", secure_note: "Note", payment_card: "Card", identity: "Identity", ssh_key: "SSH", api_credential: "API" })[itemType] || "Item";
}

function itemTypeFullLabel(itemType) {
  return ({
    login: "Login",
    secure_note: "Secure Note",
    payment_card: "Payment Card",
    identity: "Identity",
    ssh_key: "SSH Key",
    api_credential: "API Credential"
  })[itemType] || "Item";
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

function sshAlgorithmLabel(algorithm) {
  if (algorithm === "ecdsa_p256") return "ECDSA P-256";
  if (algorithm === "ecdsa_p384") return "ECDSA P-384";
  return "Ed25519";
}

function sshAlgorithmFromKeyType(keyType) {
  const normalized = String(keyType || "").trim().toLocaleLowerCase();
  if (normalized.startsWith("ecdsa-sha2-nistp256")) return "ecdsa_p256";
  if (normalized.startsWith("ecdsa-sha2-nistp384")) return "ecdsa_p384";
  return "ed25519";
}

function syncSshAlgorithmLabel() {
  const select = byId("ssh-algorithm");
  const algorithm = select?.value || "ed25519";
  if (byId("generate-ssh-key-label")) {
    byId("generate-ssh-key-label").textContent = `Generate ${sshAlgorithmLabel(algorithm)} Keypair`;
  }
  const keyPrefix = algorithm === "ecdsa_p256"
    ? "ecdsa-sha2-nistp256"
    : algorithm === "ecdsa_p384"
      ? "ecdsa-sha2-nistp384"
      : "ssh-ed25519";
  if (byId("ssh-key-type")) byId("ssh-key-type").placeholder = keyPrefix;
  if (byId("ssh-public-key")) byId("ssh-public-key").placeholder = `${keyPrefix} AAAA…`;
}

function updateComposerAvatar() {
  const avatarTarget = byId("item-type-avatar");
  if (!avatarTarget) return;
  const type = byId("item-type")?.value || "login";
  const rawUrl = ["login", "api_credential"].includes(type) ? byId("item-url")?.value || "" : "";
  const urlCandidate = isBareUrlSchemeOnly(rawUrl) ? "" : rawUrl;
  const titleCandidate = byId("item-title")?.value || "";
  const idCandidate = byId("item-id")?.value || "";
  applyAvatarToElement(avatarTarget, type, false, {
    id: idCandidate,
    url: urlCandidate,
    title: titleCandidate
  });
}

function renderTypeFields() {
  const type = byId("item-type").value;
  if (type !== "login") closeAliasPopover(false);
  if (byId("item-url") && !byId("item-form").hidden) {
    const currentUrl = byId("item-url").value;
    if (type === "login" && !byId("item-id").value && !currentUrl.trim()) {
      byId("item-url").value = HTTPS_PREFIX;
    } else if (type !== "login" && currentUrl.trim().toLocaleLowerCase() === HTTPS_PREFIX) {
      byId("item-url").value = "";
    }
  }
  updateComposerAvatar();
  document.querySelectorAll("[data-item-group]").forEach((group) => {
    group.hidden = group.dataset.itemGroup !== type;
    group.querySelectorAll("input, select, textarea").forEach((control) => { control.disabled = group.hidden; });
  });
  const showLoginUsername = type === "login";
  const showPassword = ["login", "ssh_key", "api_credential"].includes(type);
  const showTotp = ["login", "api_credential"].includes(type) || Boolean(currentItem?.has_totp) || Boolean(byId("item-totp").value);
  byId("item-password-row").hidden = !showPassword;
  byId("generate-password").hidden = type === "ssh_key";
  byId("totp-setup").hidden = !showTotp;
  if (byId("composer-credentials-card")) {
    byId("composer-credentials-card").hidden = !(showLoginUsername || showPassword || showTotp);
  }
  if (byId("item-password-label")) {
    byId("item-password-label").textContent = type === "ssh_key"
      ? "Key passphrase (optional)"
      : type === "api_credential"
        ? "API Secret / Token"
        : "Password";
  }
  const pwInput = byId("item-password");
  if (pwInput && !(currentItem && pwInput.dataset.present === "true" && !pwInput.value)) {
    pwInput.placeholder = type === "ssh_key"
      ? "Optional OpenSSH passphrase"
      : type === "api_credential"
        ? "Enter API secret or bearer token"
        : "Enter or generate password";
  }
  byId("item-url-row").hidden = !["login", "api_credential"].includes(type);
  byId("item-url-label").textContent = type === "api_credential" ? "Endpoint / Host" : "Website";
  byId("item-url").placeholder = type === "api_credential" ? "api.example.com" : "example.com";
  const isSecureNote = type === "secure_note";
  byId("item-notes").rows = isSecureNote ? 10 : 4;
  byId("copy-note").hidden = !isSecureNote;
  byId("toggle-item-notes").hidden = !isSecureNote;
  if (!isSecureNote) {
    byId("item-notes").classList.remove("concealed");
    if (!byId("item-notes").placeholder || byId("item-notes").placeholder.includes("••••••••••••")) {
      byId("item-notes").placeholder = "Add any notes about this item here.";
    }
  } else if (currentItem?.item_type === "secure_note" && byId("item-notes").dataset.present === "true" && !byId("item-notes").value) {
    byId("item-notes").classList.add("concealed");
    byId("item-notes").placeholder = "•••••••••••• (stored — click the eye icon or type to replace)";
  }
  if (type === "ssh_key") syncSshAlgorithmLabel();
  if (byId("save-item-label")) {
    byId("save-item-label").textContent = byId("item-id").value
      ? "Save Changes"
      : `Create ${itemTypeFullLabel(type)}`;
  }
  renderOrganizationControls();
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

function setTechnicalFieldAttributes(input) {
  input.autocomplete = "off";
  input.autocorrect = false;
  input.autocapitalize = "off";
  input.spellcheck = false;
  input.setAttribute("autocorrect", "off");
  input.setAttribute("autocapitalize", "off");
  input.setAttribute("spellcheck", "false");
}

function addCustomField(field = null, existingIndex = null) {
  const list = byId("custom-field-list");
  if (list.children.length >= 32) {
    notify("A maximum of 32 custom fields is supported.", true);
    return null;
  }
  const row = document.createElement("div");
  row.className = "custom-field-row";
  if (existingIndex !== null) row.dataset.existingIndex = String(existingIndex);

  const top = document.createElement("div");
  top.className = "custom-field-top";

  const label = document.createElement("input");
  label.dataset.customLabel = "true";
  label.setAttribute("aria-label", "Custom field label");
  label.maxLength = 128;
  label.value = field?.label || "";

  const kind = document.createElement("select");
  kind.dataset.customKind = "true";
  kind.setAttribute("aria-label", "Custom field type");
  for (const [optValue, text] of [
    ["text", "Text"],
    ["hidden", "Hidden Secret"],
    ["url", "Website"],
    ["item_link", "Linked Item"]
  ]) {
    const option = document.createElement("option");
    option.value = optValue;
    option.textContent = text;
    kind.append(option);
  }
  kind.value = field?.kind || "text";

  const bottom = document.createElement("div");
  bottom.className = "custom-field-bottom";

  const valueWrap = document.createElement("div");
  valueWrap.className = "password-field borderless-password-field";
  let value = document.createElement("input");
  value.dataset.customValue = "true";
  setTechnicalFieldAttributes(value);
  value.setAttribute("aria-label", "Custom field value");
  value.type = kind.value === "hidden" ? "password" : "text";
  value.value = field?.value || "";
  value.dataset.present = String(Boolean(field?.has_secret || field?.kind === "item_link"));

  const genSecretBtn = makeButton("", () => {
    if (value.id) openGenerator(value.id);
  }, "circle-icon-btn accent-soft-btn");
  genSecretBtn.append(svgIcon("wand-symbol"));
  genSecretBtn.title = "Generate secret";
  genSecretBtn.setAttribute("aria-label", "Generate custom field secret");

  const syncKind = () => {
    if (kind.value !== "hidden" && value.dataset.itemSecret === "true" && value.dataset.present === "true" && !value.value) {
      kind.value = "hidden";
      notify("Click the eye icon to reveal a hidden field before changing its type, or click Remove.", true);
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
      value = document.createElement("select");
      value.className = "borderless-select";
      value.setAttribute("aria-label", "Linked vault item");
      populateItemLinkSelect(value, previousValue, "");
      if ((pagedVaultMode ? sidebarMetrics.activeCount : allItems.length) > MAX_SELECT_ITEM_OPTIONS) {
        linkFilterInput = document.createElement("input");
        linkFilterInput.type = "search";
        linkFilterInput.className = "item-link-filter-input";
        linkFilterInput.placeholder = "Filter linked item…";
        linkFilterInput.setAttribute("aria-label", "Filter linked vault items");
        setTechnicalFieldAttributes(linkFilterInput);
        const selectTarget = value;
        linkFilterInput.addEventListener("input", () => {
          populateItemLinkSelect(selectTarget, selectTarget.value, linkFilterInput.value);
        });
      }
    } else {
      value = document.createElement("input");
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
    setTechnicalFieldAttributes(value);
    value.dataset.present = String(kind.value === "item_link" || previous.dataset.present === "true");
    value.dataset.dirty = "true";
    if (previous.id) value.id = previous.id;
    if (previous.dataset.dirty !== "true") delete value.dataset.dirty;
    clearChildren(valueWrap);
    if (kind.value === "hidden") {
      value.dataset.secret = "true";
      value.dataset.itemSecret = "true";
      valueWrap.append(value, makeEyeToggle(value));
      genSecretBtn.hidden = false;
    } else {
      if (linkFilterInput) valueWrap.append(linkFilterInput);
      valueWrap.append(value);
      genSecretBtn.hidden = true;
    }
  };
  syncKind();

  const copy = makeButton("", async () => {
    if (kind.value === "hidden") await copyFieldSecret(value.id, `Hidden field copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`);
    else await copyPublicText(value.value, "Custom field copied.");
  }, "circle-icon-btn");
  copy.append(svgIcon("copy-symbol"));
  copy.setAttribute("aria-label", "Copy custom field");
  copy.title = "Copy custom field";

  const remove = makeButton("", () => {
    value.value = "";
    row.remove();
    itemFormDirty = true;
  }, "circle-icon-btn");
  remove.append(svgIcon("minus-circle-symbol"));
  remove.setAttribute("aria-label", "Remove custom field");
  remove.title = "Remove custom field";

  kind.addEventListener("change", syncKind);
  top.append(label, kind, copy, remove);
  bottom.append(valueWrap, genSecretBtn);
  row.append(top, bottom);
  list.append(row);
  return row;
}

function detailsInput() {
  switch (byId("item-type").value) {
    case "payment_card": return { kind: "payment_card", cardholder_name: byId("card-holder").value, brand: optional(byId("card-brand").value), card_number: secretArgument("card-number"), expiry_month: parseOptionalInt("card-exp-month", "Expiry month", 1, 12), expiry_year: parseOptionalInt("card-exp-year", "Expiry year", 2000, 2200), cvv: secretArgument("card-cvv"), pin: secretArgument("card-pin"), billing_zip: optional(byId("card-billing-zip").value) };
    case "identity": return { kind: "identity", full_name: byId("identity-full-name").value, email: optional(byId("identity-email").value), phone: optional(byId("identity-phone").value), company: optional(byId("identity-company").value), address_line1: optional(byId("identity-address1").value), address_line2: optional(byId("identity-address2").value), city: optional(byId("identity-city").value), state_or_region: optional(byId("identity-region").value), postal_code: optional(byId("identity-postal").value), country: optional(byId("identity-country").value), id_number: secretArgument("identity-id") };
    case "ssh_key": return { kind: "ssh_key", public_key: byId("ssh-public-key").value, private_key: secretArgument("ssh-private-key"), fingerprint: optional(byId("ssh-fingerprint").value), key_type: optional(byId("ssh-key-type").value) };
    case "api_credential": return { kind: "api_credential", access_key_id: byId("api-access-key-id").value, scope: optional(byId("api-scope").value), expires_at_unix: apiExpiryInput() };
    default: return null;
  }
}

// --- Memory & DOM Scrubbing ---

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
  const formEl = byId("item-form");
  const needFormScrub = itemFormHydrated || Boolean(formEl && !formEl.hidden);
  if (needFormScrub) {
    byId("item-folder").disabled = false;
    byId("item-folder").title = "";
    for (const id of ["item-id", "item-title", "item-username", "item-password", "item-totp", "item-url", "item-notes", "card-holder", "card-brand", "card-exp-month", "card-exp-year", "card-number", "card-cvv", "card-pin", "card-billing-zip", "identity-full-name", "identity-email", "identity-phone", "identity-company", "identity-address1", "identity-address2", "identity-city", "identity-region", "identity-postal", "identity-country", "identity-id", "ssh-public-key", "ssh-private-key", "ssh-fingerprint", "ssh-key-type", "api-access-key-id", "api-scope", "api-expires-date", "item-tag-entry"]) {
      const input = byId(id);
      input.value = "";
      input.dataset.present = "false";
      input.placeholder = "";
      delete input.dataset.dirty;
    }
    if (formEl) {
      formEl.querySelectorAll("[data-custom-brand] [data-custom-option]").forEach((option) => option.remove());
    }
    byId("item-folder").value = "";
    byId("item-type").value = "login";
    if (byId("ssh-algorithm")) {
      byId("ssh-algorithm").value = "ed25519";
      syncSshAlgorithmLabel();
    }
    scrubDynamicFieldInputs(byId("custom-field-list"));
    clearChildren(byId("custom-field-list"));
    byId("item-favorite").checked = false;
    byId("item-personal-folder").value = "";
    if (formEl) formEl.hidden = true;
    setTagChips([]);
    closeAliasPopover(false);
    renderTypeFields();
    resetAllPasswordVisibility();
    itemFormHydrated = false;
  } else {
    byId("item-id").value = "";
  }
  if (historyLoaded || byId("password-history-panel").open) {
    scrubDynamicFieldInputs(byId("password-history-list"));
    clearChildren(byId("password-history-list"));
    byId("password-history-panel").open = false;
    historyLoaded = false;
  }
  byId("password-history-panel").hidden = true;
  revealedInspectorFields.clear();
  byId("inspector-title").textContent = "";
  byId("inspector-subtitle").textContent = "";
  clearChildren(byId("inspector-badges"));
  clearChildren(byId("inspector-metadata"));
  clearChildren(byId("linked-items-list"));
  byId("linked-items-section").hidden = true;
  clearChildren(byId("inspector-fields"));
  clearChildren(byId("item-attachment-list"));
  byId("inspector-content").hidden = true;
  if (byId("inspector-trash-banner")) byId("inspector-trash-banner").hidden = true;
  if (byId("inspector-trash-date")) byId("inspector-trash-date").textContent = "";
  byId("item-tech-details").hidden = false;
  byId("inspector-export-public").hidden = true;
  itemFormDirty = false;
  syncSelectedItemRowHighlight(null);
  byId("empty-detail").hidden = false;
}

function scrubActiveClipboardState() {
  copyGeneration += 1;
  invoke("clear_clipboard").catch(() => {});
  hideClipboardCountdown();
}

function scrubLookoutDom() {
  stopBreachAuditPolling();
  breachAuditStatus = null;
  pendingBreachCheckAfterLookout = false;
  lookoutReport = null;
  lookoutFilter = "all";
  clearChildren(byId("lookout-metrics"));
  clearChildren(byId("lookout-results"));
  if (byId("breach-audit-pill")) byId("breach-audit-pill").hidden = true;
  byId("health-score").textContent = "—";
  byId("health-ring").style.borderColor = "#36506d";
  byId("health-caption").textContent = "Run an audit to see your security posture.";
  byId("lookout-count").hidden = true;
  byId("lookout-count").textContent = "0";
  if (byId("run-lookout-label")) byId("run-lookout-label").textContent = "Run Full Scan…";
}

function scrubHarvestIncidentModal() {
  activeIncidentId = null;
  clearChildren(byId("harvest-incident-switcher"));
  byId("harvest-incident-switcher").hidden = true;
  byId("harvest-incident-summary").textContent = "";
  byId("harvest-incident-blocked").textContent = "";
  byId("harvest-incident-blocked").hidden = true;
  clearChildren(byId("harvest-incident-list"));
}

function exitCompactWindowIfNeeded() {
  if (!compactWindow) return;
  compactWindow = false;
  document.body.classList.remove("compact-quick-access");
  invoke("set_quick_access_window", { compact: false, alwaysOnTop: false }).catch(() => {});
}

function clearDegradedRetryTimer() {
  if (degradedRetryTimer) {
    clearTimeout(degradedRetryTimer);
    degradedRetryTimer = null;
  }
}

function resetDegradedWorkspaceState() {
  clearDegradedRetryTimer();
  consecutiveStatusFailures = 0;
  daemonDegraded = false;
  if (byId("workspace-degraded-banner")) byId("workspace-degraded-banner").hidden = true;
  if (byId("degraded-discard-draft")) byId("degraded-discard-draft").hidden = true;
}

function hasOpenItemDraft() {
  const form = byId("item-form");
  return Boolean(form && !form.hidden);
}

function hideRevealedReadOnlySecretsForOutage() {
  stopTotp();
  hideClipboardCountdown();
  if (activeModal === "large-type-modal") {
    closeModal();
  } else {
    clearLargeType();
  }
  if (revealedInspectorFields.size > 0) {
    revealedInspectorFields.clear();
    if (hasOpenItemDraft() || !currentItem || byId("inspector-content").hidden) return;
    renderInspector();
  }
}

function scheduleDegradedStatusRetry() {
  clearDegradedRetryTimer();
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const lockEpoch = lockTransitionEpoch;
  const delayMs = Math.min(8000, 1000 * (2 ** Math.max(0, Math.min(3, consecutiveStatusFailures - 1))));
  degradedRetryTimer = setTimeout(() => {
    degradedRetryTimer = null;
    if (epoch !== workspaceEpoch || lockEpoch !== lockTransitionEpoch || sessionState !== "unlocked") return;
    refreshStatus();
  }, delayMs);
}

function handleTransientWorkspaceFailure(error) {
  const text = String(error || "");
  if (
    text.includes("rapid bulk secret access") ||
    text.includes("unusual rapid access") ||
    text.includes("Rapid automated secret access was blocked") ||
    text.includes("rapid automated secret access blocked")
  ) {
    handleHarvestLockTransition();
    return;
  }
  consecutiveStatusFailures += 1;
  daemonDegraded = true;
  byId("state-label").textContent = "Reconnecting…";
  byId("state-dot").style.background = "#edb163";
  const banner = byId("workspace-degraded-banner");
  const title = byId("workspace-degraded-title");
  const detail = byId("workspace-degraded-detail");
  const discardBtn = byId("degraded-discard-draft");
  if (consecutiveStatusFailures >= 3) {
    hideRevealedReadOnlySecretsForOutage();
    if (title) title.textContent = "Background service connection is still unavailable.";
    if (detail) {
      detail.textContent = hasOpenItemDraft()
        ? `Revealed secrets were hidden for safety. Your ${itemFormDirty ? "unsaved draft" : "open editor"} stays preserved until reconnection or explicit discard.`
        : "Revealed secrets were hidden for safety while Coyote keeps retrying automatically.";
    }
    if (discardBtn) {
      discardBtn.textContent = hasOpenItemDraft() ? "Discard Unsaved Draft & Reset" : "Reset Workspace View";
      discardBtn.hidden = false;
    }
  } else {
    if (title) title.textContent = "Reconnecting to Coyote background service…";
    if (detail) detail.textContent = "Your open view and unsaved changes are preserved while Coyote reconnects.";
    if (discardBtn) discardBtn.hidden = true;
  }
  if (banner) banner.hidden = false;
  scheduleDegradedStatusRetry();
}

function discardDraftAndExitDegradedWorkspace() {
  resetDegradedWorkspaceState();
  exitCompactWindowIfNeeded();
  scrubAllSecrets();
  closeAllModals(true);
  sessionState = null;
  currentStatus = null;
  byId("vault-switcher").hidden = true;
  closeVaultSwitcherMenu();
  byId("state-label").textContent = "Service unavailable";
  byId("state-dot").style.background = "#f0879b";
  byId("navigation").hidden = true;
  byId("lock-button").hidden = true;
  if (byId("header-workspace-tools")) byId("header-workspace-tools").hidden = true;
  if (byId("header-lock-group")) byId("header-lock-group").hidden = true;
  if (byId("require-password-lock-button")) byId("require-password-lock-button").hidden = true;
  showView("auth");
  byId("auth-tabs").hidden = true;
  byId("unlock-panel").hidden = true;
  byId("init-panel").hidden = true;
  byId("daemon-error").hidden = false;
  byId("daemon-error-detail").textContent = "Make sure Coyote can start its local background service, then try again.";
}

function updateVelocitySlowdownBanner(status) {
  const banner = byId("velocity-warning-banner");
  const textEl = byId("velocity-warning-text");
  const count = sessionState === "unlocked" ? Number(status?.recent_secret_targets_in_window || 0) : 0;
  if (count >= 7 && count < 10) {
    const message = `Rapid secret access (${count} of 10 in 10s) — pause briefly to avoid automatic security lock.`;
    if (textEl) textEl.textContent = message;
    if (banner) banner.hidden = false;
    if (count > lastVelocityWarningCount) {
      notify(message);
    }
    lastVelocityWarningCount = count;
  } else {
    lastVelocityWarningCount = 0;
    if (banner) banner.hidden = true;
  }
}

function checkVelocityAfterSecretAccess() {
  if (sessionState === "unlocked") {
    refreshStatus();
  }
}

function breachPrivacyDisclosureText(passwordSource, accountMode) {
  if (passwordSource === "raw_dump") {
    if (accountMode === "Disabled") {
      return "Zero-network mode active: password hashes are searched strictly against your local HIBP dump on this device and zero site or email network requests are sent.";
    }
    if (accountMode === "Byok") {
      return "Passwords are searched strictly against your local HIBP dump (never sent over the network). BYOK account checks send full email addresses to HIBP with rate-limit spacing.";
    }
    return "Passwords are searched strictly against your local HIBP dump (zero password prefixes sent). Check Data Breaches fetches only the public HIBP site catalog; set Site & account breach checks to Off for zero network requests.";
  }
  if (accountMode === "Byok") {
    return "Passwords are never sent: Online k-Anonymity sends 5-hex SHA-1 prefixes (padded request count and timing are visible to HIBP), and BYOK account checks send full email addresses to HIBP.";
  }
  if (accountMode === "Disabled") {
    return "Passwords are never sent: Online k-Anonymity sends only 5-hex SHA-1 prefixes (padded request count and timing are visible to HIBP; site and email checks are disabled).";
  }
  return "Passwords are never sent: Online k-Anonymity sends only 5-hex SHA-1 prefixes (padded request count and timing are visible to HIBP; no email addresses are sent). Choose Offline Local Raw Dump + Off for zero network requests.";
}

function updateLookoutPrivacyDisclosure() {
  const note = byId("lookout-breach-privacy-note");
  if (!note) return;
  const passwordSource = integrationCapabilities?.local_raw_dump_configured ? "raw_dump" : "online";
  const accountMode = integrationCapabilities?.account_breach_mode || "PublicDefault";
  note.textContent = `Local Lookout scans make zero network requests. ${breachPrivacyDisclosureText(passwordSource, accountMode)}`;
}

async function finalizeRotatedRecoveryKitIfNeeded() {
  if (!pendingRotatedKitNeedsFinalize) return;
  pendingRotatedKitNeedsFinalize = false;
  try {
    await invoke("finalize_recovery_kit_rotation");
    await refreshStatus();
  } catch (_error) {
    await refreshStatus();
    notify("Your new CYQ1 Recovery Kit is active; cleanup of the superseded sync folder will retry automatically.");
  }
}

function openPendingRotatedRecoveryKitModal() {
  retrievingPendingRotatedKit = true;
  byId("recovery-view-title").textContent = "Confirm Rotated CYQ1 Recovery Kit";
  openModal("recovery-view-modal", "recovery-view-form");
}

function scrubAllSecrets() {
  lockTransitionEpoch += 1;
  workspaceEpoch += 1;
  resetDegradedWorkspaceState();
  lastVelocityWarningCount = 0;
  if (byId("velocity-warning-banner")) byId("velocity-warning-banner").hidden = true;
  onboardingRecoveryQr = null;
  pendingRotatedKitNeedsFinalize = false;
  retrievingPendingRotatedKit = false;
  pendingDraftReturnToVault = false;
  integrationCapabilities = null;
  verifiedSimpleLoginMailboxes = [];
  simpleLoginVerifySeq += 1;
  pendingClearSimpleLoginKey = false;
  pendingClearHibpKey = false;
  pendingClearRawDumpPath = false;
  lastAutoSavedSimpleLoginSignature = "";
  pendingUnsavedDiscardAction = null;
  if (byId("preferences-draft-return-bar")) byId("preferences-draft-return-bar").hidden = true;
  closeFolderContextMenu();
  closeAliasPopover(false);
  document.querySelectorAll("[data-secret]").forEach((element) => { element.value = ""; });
  byId("current-yubikey-serial").value = "";
  setPathInput("current-keyfile", "");
  resetAllPasswordVisibility();
  stopRecoveryCamera();
  scrubRecoveryQr();
  byId("connect-recovery-key").value = "";
  byId("connect-master-password").value = "";
  itemFormHydrated = true;
  scrubQuickAccessDetail();
  scrubDetail();
  scrubActiveClipboardState();
  clearGenerator();
  clearLargeType();
  scrubLookoutDom();
  scrubHarvestIncidentModal();
  revealedInspectorFields.clear();
  allItems = [];
  allFiles = [];
  allVaultFiles = [];
  allFolders = [];
  allPersonalFolders = [];
  filteredItems = [];
  currentTags = [];
  quickAccessResults = [];
  itemsById.clear();
  itemArrayIndexById.clear();
  incomingLinksById.clear();
  pagedVaultMode = false;
  pagedTotalMatched = 0;
  pagedScopeTotal = 0;
  pagedTotalItems = 0;
  pagedSelectedIndex = null;
  pagedPrevItemId = null;
  pagedNextItemId = null;
  pagedFirstActiveItemId = null;
  pagedQuerySeq += 1;
  pagedScrollInFlightCount = 0;
  pagedScrollPendingCheck = false;
  pagedFileParentSeq += 1;
  pagedItemLinkSeq += 1;
  pagedQuickAccessSeq += 1;
  pagedLookoutHydrateSeq += 1;
  pagedWindowItems.clear();
  missingSummaryIds.clear();
  indexedEntries = [];
  cachedSortOrder = { sortBy: "", indices: [] };
  sidebarMetrics = {
    activeCount: 0,
    favoriteCount: 0,
    trashCount: 0,
    byCategory: new Map(),
    byPersonalFolder: new Map(),
    tagCounts: new Map(),
    sortedTags: []
  };
  byId("item-search").value = "";
  byId("clear-search").hidden = true;
  clearChildren(byId("item-list"));
  clearChildren(byId("file-list"));
  clearChildren(byId("folder-list"));
  clearChildren(byId("slot-list"));
  clearChildren(byId("import-preview"));
  byId("import-preview").hidden = true;
  if (byId("import-kdbx-preview")) {
    clearChildren(byId("import-kdbx-preview"));
    byId("import-kdbx-preview").hidden = true;
  }
  setPathInput("import-kdbx-path", "");
  setPathInput("import-kdbx-keyfile", "");
  clearChildren(byId("home-advisories"));
  byId("home-advisories").hidden = true;
}

// --- Navigation, Profiles & Session State ---

function syncQuickTotpEyeIcon(revealed) {
  const button = byId("quick-reveal-totp");
  if (!button) return;
  button.setAttribute("aria-pressed", String(revealed));
  button.setAttribute("aria-label", revealed ? "Hide 2FA code" : "Show 2FA code");
  button.title = revealed ? "Hide 2FA code" : "Show 2FA code";
  const openIcon = button.querySelector(".eye-open");
  const offIcon = button.querySelector(".eye-off");
  if (openIcon) openIcon.hidden = revealed;
  if (offIcon) offIcon.hidden = !revealed;
}

function scrubQuickAccessDetail() {
  quickDetailGeneration += 1;
  if (quickDetailTotpTimer) {
    clearInterval(quickDetailTotpTimer);
    quickDetailTotpTimer = null;
  }
  quickDetailTotpExpiresAtMs = 0;
  quickDetailItem = null;
  quickDetailTotpSnapshot = null;
  quickDetailTotpRevealed = false;
  revealedQuickFields.clear();
  if (byId("quick-detail-title")) byId("quick-detail-title").textContent = "";
  if (byId("quick-detail-subtitle")) byId("quick-detail-subtitle").textContent = "";
  if (byId("quick-detail-badges")) clearChildren(byId("quick-detail-badges"));
  if (byId("quick-detail-fields")) clearChildren(byId("quick-detail-fields"));
  if (byId("quick-detail-totp")) byId("quick-detail-totp").hidden = true;
  if (byId("quick-totp-code")) byId("quick-totp-code").textContent = "••• •••";
  syncQuickTotpEyeIcon(false);
  if (byId("quick-access-detail")) byId("quick-access-detail").hidden = true;
  if (byId("quick-access-browse")) byId("quick-access-browse").hidden = false;
}

function syncPreferencesView() {
  const unlocked = sessionState === "unlocked";
  byId("preferences-locked-bar").hidden = unlocked;
  if (byId("preferences-draft-return-bar")) {
    byId("preferences-draft-return-bar").hidden = !(unlocked && pendingDraftReturnToVault);
  }
  byId("preferences-tabs").hidden = !unlocked;
  document.querySelectorAll("[data-pref-tab]").forEach((button) => {
    const selected = button.dataset.prefTab === activePreferencesTab;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-selected", String(selected));
  });
  document.querySelectorAll("#security-view [data-pref-section]").forEach((card) => {
    if (!unlocked) {
      card.hidden = card.hasAttribute("data-vault-only");
    } else {
      card.hidden = activePreferencesTab !== "all" && card.dataset.prefSection !== activePreferencesTab;
    }
  });
}

function selectPreferencesTab(tab) {
  activePreferencesTab = tab || "all";
  syncPreferencesView();
}

function openPreferences(tab = null, preserveItemDraft = false) {
  if (!byId("emergency-keyfile-modal").hidden || recoveryReturnEmergency) return;
  const proceed = () => {
    if (activeModal) closeModal();
    if (!preserveItemDraft) pendingDraftReturnToVault = false;
    if (tab) activePreferencesTab = tab;
    else if (sessionState !== "unlocked") activePreferencesTab = "general";
    showView("security", false, preserveItemDraft);
    syncPreferencesView();
    if (sessionState === "unlocked" && integrationCapabilities?.can_generate_aliases && verifiedSimpleLoginMailboxes.length === 0) {
      loadSimpleLoginMailboxes(true);
    }
  };
  if (!preserveItemDraft && currentView !== "security") {
    guardUnsavedItemDraft(proceed);
    return;
  }
  proceed();
}

function showView(name, preserveNotices = false, preserveItemDraft = false) {
  if (!views.includes(name)) return;
  if (sessionState !== "unlocked" && !["auth", "security"].includes(name)) return;
  const changed = name !== currentView;
  if (changed && !preserveNotices) clearNotices();
  if (changed) {
    closeVaultSwitcherMenu();
    closeFolderContextMenu();
    clearLargeType();
    closeInspectorMenu();
    closeNewItemMenu();
    closeAliasPopover(false);
    if (!preserveItemDraft) {
      pendingDraftReturnToVault = false;
      scrubDetail();
    }
  }
  currentView = name;
  document.body.classList.toggle("auth-active", name === "auth");
  for (const view of views) byId(`${view}-view`).hidden = view !== name;
  byId("view-title").textContent = name === "auth" ? (authMode === "unlock" ? "Unlock your vault" : "Create your vault") : titles[name];
  if (name === "security") syncPreferencesView();
  if (name === "files" && sessionState === "unlocked") populateFileParentSelect();
  renderSidebar();
  if (name === "lookout" && sessionState === "unlocked") {
    pollBreachAuditOnce();
    renderLookout();
  }
}

function selectAuthMode(mode) {
  clearNotices();
  authMode = mode;
  const canUnlock = registeredProfiles.length > 0 || Boolean(inspection?.vault_exists);
  const unlock = mode === "unlock" && canUnlock;
  if (mode === "unlock" && !canUnlock) authMode = "init";
  byId("unlock-panel").hidden = !unlock;
  byId("init-panel").hidden = unlock;
  byId("show-unlock").disabled = !canUnlock;
  byId("show-unlock").classList.toggle("active", unlock);
  byId("show-init").classList.toggle("active", !unlock);
  byId("show-unlock").setAttribute("aria-selected", String(unlock));
  byId("show-init").setAttribute("aria-selected", String(!unlock));
  byId("view-title").textContent = unlock ? "Unlock your vault" : "Create your vault";
}

async function refreshProfiles() {
  const response = await invoke("list_profiles");
  registeredProfiles = Array.isArray(response?.profiles) ? response.profiles : [];
  if (!byId("unlock-profile-id").value && registeredProfiles.length > 0) {
    const active = registeredProfiles.find((entry) => entry.active) || registeredProfiles[0];
    byId("unlock-profile-id").value = active.profile_id;
  }
  renderVaultQuickSwitch();
  return registeredProfiles;
}

async function inspectSelectedProfile() {
  const response = await invoke("inspect_profile", { profileId: selectedProfileId() });
  inspection = response.inspection;
  if (inspection.profile_id) {
    byId("unlock-profile-id").value = inspection.profile_id;
  }
  if (pathValue("unlock-keyfile") && (inspection.keychain_key_enrolled || !(await invoke("path_is_regular_file", { targetPath: pathValue("unlock-keyfile") })))) {
    setPathInput("unlock-keyfile", "");
    setPathInput("current-keyfile", "");
  }
  if (inspection.detected_keyfile_path && !inspection.keychain_key_enrolled && !pathValue("unlock-keyfile")) {
    setPathInput("unlock-keyfile", inspection.detected_keyfile_path);
  }
  byId("unlock-yubikey").checked = Boolean(inspection.password_only_yubikey);
  renderAuth();
  return inspection;
}

function syncLockControlTooltips() {
  const lockBtn = byId("lock-button");
  const deepBtn = byId("require-password-lock-button");
  const quickShortcut = bootstrap.platform === "macos" ? "⌘L" : "Ctrl+L";
  const deepShortcut = bootstrap.platform === "macos" ? "⌥⌘L" : "Alt+Ctrl+L";
  const canQuickResume = Boolean(
    inspection?.biometric_available &&
    inspection?.biometric_enrolled &&
    !desktopPreferences.lock_requires_password
  );
  if (lockBtn) {
    const label = canQuickResume
      ? `Quick Lock — Unlock with ${biometricName()} (${quickShortcut})`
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

function renderAuth() {
  if (!inspection) return;
  const activeProfileId = inspection.profile_id || selectedProfileId();
  const harvestLocked = currentStatus?.last_lock_reason?.kind === "harvest_guard" && (!harvestLockedProfileId || activeProfileId === harvestLockedProfileId);
  byId("unlock-harvest-banner").hidden = !harvestLocked;
  const passwordRequired = !harvestLocked && (
    Boolean(inspection.master_password_required) ||
    ["master_password_required", "master_password_periodic"].includes(currentStatus?.last_lock_reason?.kind)
  );
  if (byId("unlock-password-required-banner")) {
    byId("unlock-password-required-banner").hidden = !passwordRequired;
    const periodic = currentStatus?.last_lock_reason?.kind === "master_password_periodic";
    byId("unlock-password-required-title").textContent = periodic
      ? "Periodic Master Password check"
      : "Master Password required";
    byId("unlock-password-required-copy").textContent = periodic
      ? "Your periodic Master Password check interval was reached. Unlock with your Master Password to reset the timer and re-enable biometric quick unlock."
      : "Enter your Master Password for this unlock. Biometric quick unlock resumes afterward.";
  }
  const profile = findProfile(activeProfileId);
  byId("unlock-vault-name").textContent = profile?.display_name || inspection.display_name || "Personal Vault";
  const dataDir = profile?.data_dir || inspection.data_dir || "";
  byId("unlock-data-dir").textContent = dataDir ? formatFriendlyPath(dataDir) : "";
  const bioName = biometricName();
  const hero = !harvestLocked && !passwordRequired && inspection.biometric_available && inspection.biometric_enrolled && !desktopPreferences.lock_requires_password;
  byId("biometric-hero").hidden = !hero;
  byId("unlock-form").hidden = hero && !showMasterPassword;
  byId("biometric-title").textContent = `Unlock with ${bioName}`;
  byId("biometric-unlock").textContent = `Unlock with ${bioName}`;
  byId("biometric-subtitle").textContent = inspection.biometric_requires_yubikey ? `Plug in your YubiKey, then use ${bioName}` : "A quick, secure way back into your vault.";
  byId("biometric-fido-row").hidden = !inspection.biometric_requires_fido2;
  byId("biometric-tip").textContent = `${bioName} is available — unlock once with your Master Password to enable it in Preferences.`;
  byId("biometric-tip").hidden = !(inspection.biometric_available && !inspection.biometric_enrolled && sessionState === "cold_locked");
  const selected = pathValue("unlock-keyfile");
  const keychainReady = Boolean(inspection.keychain_key_enrolled && !selected);
  byId("keychain-ready").hidden = !keychainReady;
  byId("keychain-ready-name").textContent = `Device Key ready in ${keychainName()}`;
  byId("keyfile-ready").hidden = !selected;
  byId("clear-unlock-keyfile").textContent = inspection.keychain_key_enrolled ? `Use ${keychainName()}` : "Clear";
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
  const prefShortcut = preferencesShortcutLabel();
  byId("prefs-shortcut-hint").textContent = prefShortcut;
  if (byId("new-item-shortcut")) byId("new-item-shortcut").textContent = newItemShortcutLabel();
  updateNewItemSplitButton();
  byId("sidebar-preferences").title = `Preferences (${prefShortcut})`;
  byId("header-preferences").title = `Preferences (${prefShortcut})`;
  byId("init-protection-title").textContent = "Protected by Two Keys: Master Password + 512-Bit Device Key";
  byId("init-protection-copy").textContent = bootstrap.keychain_available !== false
    ? "Coyote generates a random 512-bit device key and seals it directly inside your system credential store—never inside your synced Vault Data Folder."
    : "No active system credential store was detected. Coyote will create a separate 0600 512-bit .key file; store it outside your Vault Data Folder.";
  byId("init-advanced").open = !bootstrap.keychain_available || byId("init-advanced").open;
  if (!bootstrap.keychain_available) {
    byId("init-manual-keyfile").checked = true;
    byId("init-manual-keyfile").disabled = true;
  } else {
    byId("init-manual-keyfile").disabled = false;
  }
  byId("init-keyfile-row").hidden = !byId("init-manual-keyfile").checked;
  byId("init-no-keychain").hidden = Boolean(bootstrap.keychain_available);
  syncLockControlTooltips();
  renderVaultQuickSwitch();
}

function renderDataFolderStatus() {
  const updateRequired = Boolean(currentStatus?.update_required_bytes);
  byId("sync-update-required").hidden = !updateRequired;
  const dataDir = currentStatus?.data_dir || findProfile(selectedProfileId())?.data_dir || "";
  byId("data-folder-path").textContent = dataDir ? formatFriendlyPath(dataDir) : "Vault Data Folder ready when unlocked.";
  byId("data-folder-status-pill").textContent = updateRequired
    ? "Outbound Sync Paused · Newer Format Detected"
    : "Watching Vault Data Folder · Uniform 512 KiB Blind Pool (Quantum: 8)";
  const lastSynced = currentStatus?.last_synced_unix;
  let summary = updateRequired
    ? "This vault folder uses a newer Coyote storage format. Update Coyote to continue syncing."
    : lastSynced
      ? `Automatic background watcher active · Last synced ${new Date(lastSynced * 1000).toLocaleString()}`
      : "Automatic background watcher active whenever unlocked.";
  if (!updateRequired && currentStatus?.last_sync_error) summary += ` · ${currentStatus.last_sync_error}`;
  if (currentStatus?.sync_capsule_rekey_pending) summary += " · Setup capsule rotation is queued while the folder is offline";
  byId("data-folder-sync-status").textContent = summary;
}

async function refreshStatusOnce() {
  const capturedLockEpoch = lockTransitionEpoch;
  try {
    const prevState = sessionState;
    const response = await invoke("daemon_status");
    if (capturedLockEpoch !== lockTransitionEpoch && response?.status?.state === "unlocked") {
      return;
    }
    resetDegradedWorkspaceState();
    currentStatus = response.status;
    const generation = currentStatus.vault_generation || 0;
    const generationChanged = lastVaultGeneration !== null && generation !== lastVaultGeneration;
    lastVaultGeneration = generation;
    byId("daemon-error").hidden = true;
    const nextState = stateName(currentStatus);
    const stateChanged = prevState !== nextState;
    sessionState = nextState;
    updateVelocitySlowdownBanner(currentStatus);
    byId("vault-switcher").hidden = nextState !== "unlocked";
    if (nextState !== "unlocked") closeVaultSwitcherMenu();
    if (currentStatus.active_profile_id && (nextState === "unlocked" || (!userSwitchedVault && stateChanged))) {
      byId("unlock-profile-id").value = currentStatus.active_profile_id;
    }
    byId("state-label").textContent = nextState === "unlocked" ? "Unlocked" : "Locked";
    byId("state-dot").style.background = nextState === "unlocked" ? "#63d6ad" : "#edb163";
    byId("lock-button").hidden = nextState !== "unlocked";
    if (byId("header-workspace-tools")) byId("header-workspace-tools").hidden = nextState !== "unlocked";
    if (byId("header-lock-group")) byId("header-lock-group").hidden = nextState !== "unlocked";
    if (byId("require-password-lock-button")) byId("require-password-lock-button").hidden = nextState !== "unlocked";
    byId("sidebar-lock").hidden = nextState !== "unlocked";
    byId("sidebar-preferences").hidden = nextState !== "unlocked";
    syncLockControlTooltips();
    if (nextState === "unlocked" && currentStatus.master_password_cadence_secs && byId("pref-master-password-cadence")) {
      byId("pref-master-password-cadence").value = String(currentStatus.master_password_cadence_secs);
    }
    renderDataFolderStatus();
    renderHomeAdvisories();
    if (nextState !== "unlocked") {
      exitCompactWindowIfNeeded();
      if (currentStatus?.last_lock_reason?.kind !== "harvest_guard") harvestLockedProfileId = null;
      const harvestLocked = currentStatus?.last_lock_reason?.kind === "harvest_guard" && (!harvestLockedProfileId || selectedProfileId() === harvestLockedProfileId);
      byId("unlock-harvest-banner").hidden = !harvestLocked;
      if (prevState === "unlocked") {
        const skipInspect = suppressAuthInspectOnUnexpectedLock;
        suppressAuthInspectOnUnexpectedLock = false;
        scrubAllSecrets();
        showMasterPassword = harvestLocked || Boolean(inspection?.master_password_required) || ["master_password_required", "master_password_periodic"].includes(currentStatus?.last_lock_reason?.kind);
        closeAllModals(true);
        if (!skipInspect) {
          await inspectSelectedProfile();
        }
      }
      byId("navigation").hidden = true;
      if (prevState !== "unlocked" && currentView === "security" && windowRole === "main") {
        syncPreferencesView();
      } else {
        const enteringAuth = currentView !== "auth";
        showView("auth", true);
        byId("auth-tabs").hidden = windowRole !== "main";
        if (stateChanged || enteringAuth) renderAuth();
      }
      if (windowRole !== "main" && startupComplete) {
        await markAuxiliaryWindowReady();
      }
    } else {
      suppressAuthInspectOnUnexpectedLock = false;
      harvestLockedProfileId = null;
      byId("unlock-harvest-banner").hidden = true;
      byId("navigation").hidden = false;
      if (prevState !== "unlocked") {
        for (const id of ["unlock-password", "unlock-fido-pin", "unlock-bio-fido-pin"]) byId(id).value = "";
        selectAuthMode("unlock");
        if (windowRole === "main") {
          showView("vault");
          await refreshAll();
        } else {
          await refreshAll();
          await syncAuxiliaryWindowSurface();
        }
      } else if (generationChanged) {
        await refreshWorkspaceFromBackground();
        if (windowRole !== "main") await syncAuxiliaryWindowSurface();
      }
      if (currentView === "security") syncPreferencesView();
      renderHomeAdvisories();
      renderLookout();
    }
    byId("public-fingerprint").textContent = currentStatus.public_key_fingerprint || "Unlock to view your fingerprint.";
    const distressConfigured = nextState === "unlocked" && Boolean(currentStatus.distress_pin_configured);
    byId("set-distress-pin-open").textContent = distressConfigured ? "Update Distress PIN…" : "Set Distress PIN…";
    byId("verify-distress-pin-open").hidden = !distressConfigured;
    byId("clear-distress-pin-open").hidden = !distressConfigured;
    byId("distress-pin-status").textContent = distressConfigured
      ? "Distress PIN is configured. Entering it instead of your Master Password wipes local device keys, biometric secrets, relay tokens, and local SQLite cache unlock headers while leaving your Vault Data Folder untouched."
      : "If entered instead of your Master Password, this PIN destroys local unlock secrets, shreds local SQLite cache unlock headers, and locks the vault. Your Vault Data Folder remains untouched for recovery on a clean device.";
  } catch (error) {
    if (sessionState === "unlocked") {
      handleTransientWorkspaceFailure(error);
      return;
    }
    resetDegradedWorkspaceState();
    exitCompactWindowIfNeeded();
    scrubAllSecrets();
    closeAllModals(true);
    sessionState = null;
    currentStatus = null;
    byId("vault-switcher").hidden = true;
    closeVaultSwitcherMenu();
    byId("state-label").textContent = "Service unavailable";
    byId("state-dot").style.background = "#f0879b";
    byId("navigation").hidden = true;
    byId("lock-button").hidden = true;
    if (byId("header-workspace-tools")) byId("header-workspace-tools").hidden = true;
    if (byId("header-lock-group")) byId("header-lock-group").hidden = true;
    if (byId("require-password-lock-button")) byId("require-password-lock-button").hidden = true;
    showView("auth");
    byId("auth-tabs").hidden = true;
    byId("unlock-panel").hidden = true;
    byId("init-panel").hidden = true;
    byId("daemon-error").hidden = false;
    byId("daemon-error-detail").textContent = "Make sure Coyote can start its local background service, then try again.";
    if (windowRole !== "main") {
      await markAuxiliaryWindowReady();
    }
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

// --- Items, Files, Folders & Unlock Slots ---

function folderName(id) {
  return sharedFolderNameById.get(id)
    || allFolders.find((folder) => folder.folder_id === id)?.name
    || "Personal";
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
  const parent = parentId ? itemsById.get(parentId) : null;
  if (parent) byId("file-folder").value = parent.folder_id || "";
  byId("file-folder").disabled = parentId !== "";
}

async function populateFileParentSelectPaged(query, currentSelected) {
  const select = byId("file-parent");
  if (!select || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const seq = ++pagedFileParentSeq;
  try {
    const response = await invoke("query_items", {
      query: {
        scope: { kind: "all" },
        search_query: query,
        sort_by: desktopPreferences.sort_by || "title_asc",
        require_favorites: false,
        require_totp: false,
        require_files: false,
        exclude_expired: false,
        now_unix: Math.floor(Date.now() / 1000),
        offset: 0,
        limit: MAX_SELECT_ITEM_OPTIONS,
        selected_id: null,
        include_sidebar_metrics: false
      }
    });
    if (epoch !== workspaceEpoch || seq !== pagedFileParentSeq || sessionState !== "unlocked") return;
    const page = response?.page;
    const pageItems = Array.isArray(page?.items) ? page.items : [];
    const totalMatches = Number(page?.total_matched || pageItems.length);
    const entries = [{ value: "", label: "Standalone file (not attached)" }];
    let includedSelected = !currentSelected;
    for (const item of pageItems) {
      itemsById.set(item.id, item);
      entries.push({
        value: item.id,
        label: `${item.title}${item.subtitle ? ` (${item.subtitle})` : ""}`
      });
      if (item.id === currentSelected) includedSelected = true;
    }
    if (!includedSelected && currentSelected) {
      let selItem = itemsById.get(currentSelected) || null;
      if (!selItem) {
        const sumResp = await invoke("get_item_summary", { id: currentSelected }).catch(() => null);
        if (epoch !== workspaceEpoch || seq !== pagedFileParentSeq || sessionState !== "unlocked") return;
        selItem = sumResp?.item || null;
        if (selItem) itemsById.set(selItem.id, selItem);
      }
      if (selItem && selItem.trashed_at_unix == null) {
        entries.splice(1, 0, {
          value: selItem.id,
          label: `${selItem.title}${selItem.subtitle ? ` (${selItem.subtitle})` : ""}`
        });
      }
    }
    fillSelect("file-parent", entries, currentSelected);
    if (totalMatches > MAX_SELECT_ITEM_OPTIONS) {
      const hint = document.createElement("option");
      hint.value = "";
      hint.disabled = true;
      hint.textContent = `Showing ${MAX_SELECT_ITEM_OPTIONS} of ${totalMatches} items — type above to filter`;
      select.append(hint);
    }
    syncFileFolderLock();
  } catch (_error) {
    // Keep existing options on transient error.
  }
}

function populateFileParentSelect() {
  const select = byId("file-parent");
  if (!select) return;
  const filterEl = byId("file-parent-filter");
  if (filterEl) {
    filterEl.hidden = sidebarMetrics.activeCount <= 30;
  }
  const query = (filterEl?.value || "").trim().toLocaleLowerCase();
  const currentSelected = select.value;
  if (pagedVaultMode) {
    populateFileParentSelectPaged(query, currentSelected);
    return;
  }
  const entries = [{ value: "", label: "Standalone file (not attached)" }];
  ensureCachedSortOrder();
  let matched = 0;
  let totalMatches = 0;
  let includedSelected = !currentSelected;
  for (const idx of cachedSortOrder.indices) {
    const item = allItems[idx];
    if (!item || item.trashed_at_unix != null) continue;
    if (query) {
      const entry = indexedEntries[idx];
      if (!entry || !entry.searchBlob.includes(query)) continue;
    }
    totalMatches += 1;
    if (matched < MAX_SELECT_ITEM_OPTIONS) {
      entries.push({
        value: item.id,
        label: `${item.title}${item.subtitle ? ` (${item.subtitle})` : ""}`
      });
      matched += 1;
      if (item.id === currentSelected) includedSelected = true;
    }
  }
  if (!includedSelected && currentSelected && itemsById.has(currentSelected)) {
    const selItem = itemsById.get(currentSelected);
    if (selItem && selItem.trashed_at_unix == null) {
      entries.splice(1, 0, {
        value: selItem.id,
        label: `${selItem.title}${selItem.subtitle ? ` (${selItem.subtitle})` : ""}`
      });
    }
  }
  fillSelect("file-parent", entries, currentSelected);
  if (totalMatches > MAX_SELECT_ITEM_OPTIONS) {
    const hint = document.createElement("option");
    hint.value = "";
    hint.disabled = true;
    hint.textContent = `Showing ${MAX_SELECT_ITEM_OPTIONS} of ${totalMatches} items — type above to filter`;
    select.append(hint);
  }
  syncFileFolderLock();
}

function populateLocationSelects() {
  const folders = allFolders.map((folder) => ({ value: folder.folder_id, label: folder.name }));
  for (const id of ["item-folder", "file-folder"]) fillSelect(id, [{ value: "", label: "Personal · Not shared" }, ...folders]);
  for (const id of ["invite-folder", "folder-sync-id", "revoke-member-folder"]) fillSelect(id, folders);
  fillSelect("item-personal-folder", [{ value: "", label: "All Items · Unfiled" }, ...allPersonalFolders.map((folder) => ({ value: folder.folder_id, label: folder.name }))]);
  if (currentView === "files" || (!pagedVaultMode && allItems.length <= MAX_SELECT_ITEM_OPTIONS)) {
    populateFileParentSelect();
  }
}

async function syncGenerationAfterLocalMutation() {
  const epoch = workspaceEpoch;
  try {
    const resp = await invoke("daemon_status");
    if (epoch !== workspaceEpoch || !resp?.status) return;
    currentStatus = resp.status;
    if (typeof currentStatus.vault_generation === "number") {
      lastVaultGeneration = currentStatus.vault_generation;
    }
    updateVelocitySlowdownBanner(currentStatus);
    renderDataFolderStatus();
    renderHomeAdvisories();
  } catch (_error) {
    // Next foreground status poll reconciles on transient error.
  }
}

function buildDaemonItemScope() {
  switch (activeScope.kind) {
    case "favorites":
      return { kind: "favorites" };
    case "trash":
      return { kind: "trash" };
    case "category":
      return { kind: "category", item_type: activeScope.id || "login" };
    case "personal":
      return activeScope.id ? { kind: "personal", folder_id: activeScope.id } : { kind: "all" };
    case "shared":
      return activeScope.id ? { kind: "shared", folder_id: activeScope.id } : { kind: "all" };
    case "tag":
      return activeScope.id ? { kind: "tag", tag: String(activeScope.id) } : { kind: "all" };
    default:
      return { kind: "all" };
  }
}

function applyDaemonSidebarMetrics(metrics) {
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
  sidebarMetrics = {
    activeCount: Number(metrics.active_count || 0),
    favoriteCount: Number(metrics.favorite_count || 0),
    trashCount: Number(metrics.trash_count || 0),
    byCategory,
    byPersonalFolder,
    tagCounts,
    sortedTags
  };
}

function applyPagedQueryPage(page, replaceWindow = true) {
  if (!page) return;
  if (page.sidebar_metrics) {
    applyDaemonSidebarMetrics(page.sidebar_metrics);
  }
  if (replaceWindow || pagedWindowItems.size > PAGED_QUERY_WINDOW_SIZE * 4) {
    pagedWindowItems.clear();
  }
  const offset = Number(page.offset || 0);
  const items = Array.isArray(page.items) ? page.items : [];
  for (let idx = 0; idx < items.length; idx += 1) {
    const summary = items[idx];
    pagedWindowItems.set(offset + idx, summary);
    itemsById.set(summary.id, summary);
  }
  if (itemsById.size > PAGED_QUERY_WINDOW_SIZE * 5) {
    const keepSelected = currentItem?.id ? itemsById.get(currentItem.id) : null;
    itemsById.clear();
    if (keepSelected) itemsById.set(keepSelected.id, keepSelected);
    for (const summary of pagedWindowItems.values()) {
      itemsById.set(summary.id, summary);
    }
  }
  pagedTotalMatched = Number(page.total_matched || 0);
  pagedScopeTotal = Number(page.scope_total || 0);
  pagedTotalItems = Number(page.total_items || 0);
  pagedSelectedIndex = typeof page.selected_index === "number" ? page.selected_index : null;
  pagedPrevItemId = page.prev_item_id || null;
  pagedNextItemId = page.next_item_id || null;
  pagedFirstActiveItemId = page.first_active_item_id || null;
}

function updatePagedSelectionNeighborsFromCache(selectedId) {
  if (!pagedVaultMode || !selectedId) return;
  for (const [idx, summary] of pagedWindowItems.entries()) {
    if (summary.id === selectedId) {
      pagedSelectedIndex = idx;
      pagedPrevItemId = pagedWindowItems.get(idx - 1)?.id || null;
      pagedNextItemId = pagedWindowItems.get(idx + 1)?.id || null;
      return;
    }
  }
}

function renderPagedVaultDom(forceVirtual = false) {
  const searchValue = byId("item-search").value;
  byId("clear-search").hidden = searchValue.length === 0;
  const list = byId("item-list");
  if (forceVirtual) {
    renderedItemCount = 0;
    virtualStartIndex = 0;
    virtualEndIndex = 0;
  }
  const useVirtual = pagedTotalMatched > 0;
  list.classList.toggle("virtualized-list", useVirtual);
  if (useVirtual) {
    renderVirtualItemWindow(true);
  } else {
    clearChildren(list);
    list.style.paddingTop = "";
    list.style.paddingBottom = "";
  }
  const showEmpty = pagedTotalItems === 0 && activeScope.kind === "all" && byId("item-form").hidden;
  byId("vault-empty").hidden = !showEmpty;
  byId("vault-content").hidden = showEmpty;
  byId("filtered-empty").hidden = !(pagedTotalItems > 0 && pagedTotalMatched === 0);
  byId("item-list").hidden = pagedTotalMatched === 0;
  const filtering = Boolean(searchValue.trim()) || quickFilters.size > 0 || !["all", "trash"].includes(activeScope.kind);
  byId("item-count").textContent = filtering && pagedTotalMatched !== pagedScopeTotal
    ? `${pagedTotalMatched} of ${pagedScopeTotal} items`
    : `${pagedTotalMatched} item${pagedTotalMatched === 1 ? "" : "s"}`;
  byId("active-scope-label").textContent = scopeLabel();
  byId("reset-filters").hidden = !searchValue && activeScope.kind === "all" && quickFilters.size === 0;
  byId("empty-trash").hidden = activeScope.kind !== "trash" || pagedTotalMatched === 0;
  document.querySelectorAll("[data-quick-filter]").forEach((button) => {
    button.classList.toggle("active", quickFilters.has(button.dataset.quickFilter));
  });
}

async function queryPagedVaultViewport(options = {}) {
  if (sessionState !== "unlocked") return false;
  const epoch = workspaceEpoch;
  const seq = ++pagedQuerySeq;
  const list = byId("item-list");
  if (options.resetScroll && list) {
    list.scrollTop = 0;
  }
  const scrollTop = Math.max(0, Number(list?.scrollTop) || 0);
  const approxFirstVisible = Math.floor(scrollTop / VIRTUAL_ROW_PITCH_PX);
  const requestedOffset = typeof options.offset === "number"
    ? Math.max(0, options.offset)
    : Math.max(0, approxFirstVisible - 48);
  const response = await invoke("query_items", {
    query: {
      scope: buildDaemonItemScope(),
      search_query: byId("item-search")?.value || "",
      sort_by: desktopPreferences.sort_by || "title_asc",
      require_favorites: quickFilters.has("favorites"),
      require_totp: quickFilters.has("totp"),
      require_files: quickFilters.has("files"),
      exclude_expired: quickFilters.has("active_only"),
      now_unix: Math.floor(Date.now() / 1000),
      offset: requestedOffset,
      limit: PAGED_QUERY_WINDOW_SIZE,
      selected_id: currentItem?.id || null,
      include_sidebar_metrics: Boolean(options.includeSidebarMetrics)
    }
  });
  if (epoch !== workspaceEpoch || seq !== pagedQuerySeq || sessionState !== "unlocked") {
    return false;
  }
  applyPagedQueryPage(response?.page, options.replaceWindow !== false);
  if (!options.deferDom) {
    if (options.includeSidebarMetrics) {
      renderSidebar();
    }
    renderPagedVaultDom(true);
  }
  return true;
}

function fetchPagedScrollWindow(targetOffset) {
  if (!pagedVaultMode || sessionState !== "unlocked") return;
  if (pagedScrollInFlightCount > 0) {
    pagedScrollPendingCheck = true;
    return;
  }
  pagedScrollInFlightCount += 1;
  queryPagedVaultViewport({
    offset: Math.max(0, targetOffset),
    replaceWindow: false,
    includeSidebarMetrics: false
  })
    .catch(() => {})
    .finally(() => {
      pagedScrollInFlightCount = Math.max(0, pagedScrollInFlightCount - 1);
      if (pagedScrollPendingCheck && pagedVaultMode && sessionState === "unlocked") {
        pagedScrollPendingCheck = false;
        renderVirtualItemWindow(false);
      }
    });
}

async function ensureSummariesCachedForIds(ids) {
  if (!pagedVaultMode || sessionState !== "unlocked" || !Array.isArray(ids) || ids.length === 0) return;
  const missing = [];
  const seen = new Set();
  for (const id of ids) {
    if (id && !itemsById.has(id) && !missingSummaryIds.has(id) && !seen.has(id)) {
      seen.add(id);
      missing.push(id);
    }
  }
  if (missing.length === 0) return;
  const epoch = workspaceEpoch;
  for (let offset = 0; offset < missing.length; offset += 512) {
    const chunk = missing.slice(offset, offset + 512);
    try {
      const response = await invoke("get_item_summaries", { ids: chunk });
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      const returned = new Set();
      for (const item of response?.items || []) {
        itemsById.set(item.id, item);
        missingSummaryIds.delete(item.id);
        returned.add(item.id);
      }
      for (const requestedId of chunk) {
        if (!returned.has(requestedId)) {
          missingSummaryIds.add(requestedId);
        }
      }
    } catch (_error) {
      return;
    }
  }
}

async function refreshSingleItemSummary(id) {
  if (!id || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  if (pagedVaultMode) {
    try {
      const sumResp = await invoke("get_item_summary", { id }).catch(() => null);
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      if (sumResp?.item) {
        itemsById.set(sumResp.item.id, sumResp.item);
        missingSummaryIds.delete(sumResp.item.id);
      }
      await queryPagedVaultViewport({ includeSidebarMetrics: true, resetScroll: false });
      if (currentView === "files") populateFileParentSelect();
      return;
    } catch (_pagedErr) {
      // Fall back to full refreshItems below.
    }
  }
  try {
    const response = await invoke("get_item_summary", { id });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    if (response?.item) {
      upsertLocalItemSummary(response.item);
      if (currentView === "files") populateFileParentSelect();
      renderSidebar();
      renderItems();
      return;
    }
  } catch (_fallbackError) {
    // Fall back to full refresh if summary lookup failed or item vanished.
  }
  await refreshItems();
}

async function refreshItems(options = {}) {
  const epoch = workspaceEpoch;
  const seq = ++itemsRefreshSeq;
  const usePaged = Number(currentStatus?.item_count || 0) > PAGED_VAULT_THRESHOLD;
  if (usePaged) {
    if (!pagedVaultMode) {
      pagedVaultMode = true;
      allItems = [];
      indexedEntries = [];
      itemArrayIndexById.clear();
      incomingLinksById.clear();
      cachedSortOrder = { sortBy: "", indices: [] };
    }
    const ok = await queryPagedVaultViewport({
      includeSidebarMetrics: true,
      resetScroll: false,
      deferDom: Boolean(options.deferRender)
    });
    if (!ok || epoch !== workspaceEpoch || seq !== itemsRefreshSeq || sessionState !== "unlocked") return;
    if (!options.deferRender) {
      populateLocationSelects();
    }
    return;
  }
  if (pagedVaultMode) {
    pagedVaultMode = false;
    pagedWindowItems.clear();
    pagedTotalMatched = 0;
    pagedScopeTotal = 0;
    pagedTotalItems = 0;
  }
  const response = await invoke("list_items", { folderId: null });
  if (epoch !== workspaceEpoch || seq !== itemsRefreshSeq || sessionState !== "unlocked") return;
  allItems = Array.isArray(response.items) ? response.items : [];
  if (!options.deferRender) {
    rebuildSearchIndex();
    populateLocationSelects();
    renderItems();
  }
}

function syncSelectedItemRowHighlight(selectedId) {
  const list = byId("item-list");
  if (!list) return;
  for (const row of list.children) {
    if (!row.dataset?.itemId) continue;
    const isSelected = Boolean(selectedId && row.dataset.itemId === selectedId);
    row.classList.toggle("selected", isSelected);
    row.setAttribute("aria-selected", String(isSelected));
  }
}

function buildItemRowElement(item, nowUnix, sortBySize) {
  const row = document.createElement("div");
  row.className = "item-row";
  row.setAttribute("role", "option");
  row.tabIndex = 0;
  row.dataset.itemId = item.id;
  row.setAttribute("aria-selected", String(currentItem?.id === item.id));
  row.classList.toggle("selected", currentItem?.id === item.id);
  row.append(itemAvatar(item.item_type, false, item));
  const main = document.createElement("div");
  main.className = "item-row-main";
  const title = document.createElement("div");
  title.className = "item-row-title";
  const name = document.createElement("span");
  name.textContent = item.title;
  title.append(name);
  if (item.favorite) {
    const star = document.createElement("span");
    star.className = "favorite-mark";
    star.textContent = "★";
    star.title = "Favorite";
    title.append(star);
  }
  const subtitle = document.createElement("div");
  subtitle.className = "item-row-subtitle";
  subtitle.textContent = item.subtitle || item.username || item.url || itemTypeLabel(item.item_type);
  main.append(title, subtitle);
  const badges = document.createElement("div");
  badges.className = "item-row-badges";
  if (isItemExpired(item, nowUnix)) {
    const expiredBadge = makeBadge("Expired");
    expiredBadge.classList.add("expired-badge");
    badges.append(expiredBadge);
  }
  if (item.has_totp) badges.append(makeBadge("2FA"));
  if (item.attachment_count) {
    const sizeSuffix = item.attachment_bytes ? ` · ${formatBytes(item.attachment_bytes)}` : "";
    badges.append(makeBadge(`${item.attachment_count} file${item.attachment_count === 1 ? "" : "s"}${sizeSuffix}`));
  } else if (sortBySize) {
    const sizeBadge = makeBadge(formatBytes(itemTotalBytes(item)));
    sizeBadge.classList.add("size-badge");
    badges.append(sizeBadge);
  }
  if (item.personal_folder_id) badges.append(makeBadge(personalFolderName(item.personal_folder_id)));
  if (item.folder_id) badges.append(makeBadge(folderName(item.folder_id)));
  main.append(badges);
  row.append(main);
  row.addEventListener("click", () => {
    selectItem(item.id);
  });
  row.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      selectItem(item.id);
    }
  });
  return row;
}

function renderVirtualItemWindow(force = false) {
  const list = byId("item-list");
  if (!list) return;
  if (pagedVaultMode) {
    if (pagedTotalMatched <= 0) return;
    const scrollTop = Math.max(0, Number(list.scrollTop) || 0);
    const viewportPx = Math.max(360, Number(list.clientHeight) || 720);
    const firstVisible = Math.floor(scrollTop / VIRTUAL_ROW_PITCH_PX);
    const visibleCount = Math.ceil(viewportPx / VIRTUAL_ROW_PITCH_PX);
    const nextStart = Math.max(0, firstVisible - VIRTUAL_OVERSCAN_ROWS);
    const nextEnd = Math.min(pagedTotalMatched, firstVisible + visibleCount + VIRTUAL_OVERSCAN_ROWS);
    let missingAny = false;
    for (let idx = nextStart; idx < nextEnd; idx += 1) {
      if (!pagedWindowItems.has(idx)) {
        missingAny = true;
        break;
      }
    }
    if (missingAny) {
      fetchPagedScrollWindow(Math.max(0, firstVisible - 60));
    }
    if (!force && !missingAny && Math.abs(nextStart - virtualStartIndex) < 8 && nextEnd <= virtualEndIndex && nextStart >= virtualStartIndex) {
      return;
    }
    const nowUnix = Math.floor(Date.now() / 1000);
    const sortBySize = desktopPreferences.sort_by === "size_desc" || desktopPreferences.sort_by === "size_asc";
    const nodes = [];
    let firstPresent = -1;
    let lastPresent = -1;
    for (let idx = nextStart; idx < nextEnd; idx += 1) {
      const item = pagedWindowItems.get(idx);
      if (!item) {
        if (firstPresent >= 0) break;
        continue;
      }
      if (firstPresent < 0) firstPresent = idx;
      lastPresent = idx;
      nodes.push(buildItemRowElement(item, nowUnix, sortBySize));
    }
    if (firstPresent >= 0) {
      virtualStartIndex = firstPresent;
      virtualEndIndex = lastPresent + 1;
      renderedItemCount = virtualEndIndex;
      list.style.paddingTop = `${4 + firstPresent * VIRTUAL_ROW_PITCH_PX}px`;
      list.style.paddingBottom = `${18 + (pagedTotalMatched - (lastPresent + 1)) * VIRTUAL_ROW_PITCH_PX}px`;
      list.replaceChildren(...nodes);
    } else {
      virtualStartIndex = nextStart;
      virtualEndIndex = nextStart;
      list.style.paddingTop = `${4 + nextStart * VIRTUAL_ROW_PITCH_PX}px`;
      list.style.paddingBottom = `${18 + Math.max(0, pagedTotalMatched - nextStart) * VIRTUAL_ROW_PITCH_PX}px`;
      clearChildren(list);
    }
    return;
  }
  if (filteredItems.length <= VIRTUAL_LIST_THRESHOLD) return;
  const scrollTop = Math.max(0, Number(list.scrollTop) || 0);
  const viewportPx = Math.max(360, Number(list.clientHeight) || 720);
  const firstVisible = Math.floor(scrollTop / VIRTUAL_ROW_PITCH_PX);
  const visibleCount = Math.ceil(viewportPx / VIRTUAL_ROW_PITCH_PX);
  const nextStart = Math.max(0, firstVisible - VIRTUAL_OVERSCAN_ROWS);
  const nextEnd = Math.min(filteredItems.length, firstVisible + visibleCount + VIRTUAL_OVERSCAN_ROWS);
  if (!force && Math.abs(nextStart - virtualStartIndex) < 8 && nextEnd <= virtualEndIndex && nextStart >= virtualStartIndex) {
    return;
  }
  virtualStartIndex = nextStart;
  virtualEndIndex = nextEnd;
  renderedItemCount = nextEnd;
  const nowUnix = Math.floor(Date.now() / 1000);
  const sortBySize = desktopPreferences.sort_by === "size_desc" || desktopPreferences.sort_by === "size_asc";
  const nodes = [];
  for (let idx = virtualStartIndex; idx < virtualEndIndex; idx += 1) {
    nodes.push(buildItemRowElement(filteredItems[idx], nowUnix, sortBySize));
  }
  list.style.paddingTop = `${4 + virtualStartIndex * VIRTUAL_ROW_PITCH_PX}px`;
  list.style.paddingBottom = `${18 + (filteredItems.length - virtualEndIndex) * VIRTUAL_ROW_PITCH_PX}px`;
  list.replaceChildren(...nodes);
}

function appendNextItemBatch(minTargetCount = null) {
  const list = byId("item-list");
  if (!list || filteredItems.length > VIRTUAL_LIST_THRESHOLD || renderedItemCount >= filteredItems.length) return;
  const nowUnix = Math.floor(Date.now() / 1000);
  const sortBySize = desktopPreferences.sort_by === "size_desc" || desktopPreferences.sort_by === "size_asc";
  const target = Math.min(
    filteredItems.length,
    Math.max(renderedItemCount + ITEM_RENDER_BATCH_SIZE, minTargetCount || 0)
  );
  const batch = [];
  for (let idx = renderedItemCount; idx < target; idx += 1) {
    batch.push(buildItemRowElement(filteredItems[idx], nowUnix, sortBySize));
  }
  if (batch.length > 0) list.append(...batch);
  renderedItemCount = target;
}

function renderItems() {
  const searchValue = byId("item-search").value;
  byId("clear-search").hidden = searchValue.length === 0;
  if (pagedVaultMode) {
    byId("active-scope-label").textContent = scopeLabel();
    byId("reset-filters").hidden = !searchValue && activeScope.kind === "all" && quickFilters.size === 0;
    document.querySelectorAll("[data-quick-filter]").forEach((button) => {
      button.classList.toggle("active", quickFilters.has(button.dataset.quickFilter));
    });
    queryPagedVaultViewport({
      resetScroll: true,
      includeSidebarMetrics: false
    }).catch((error) => notify(friendlyError(error), true));
    return;
  }
  filteredItems = filteredVaultItems();
  const list = byId("item-list");
  clearChildren(list);
  renderedItemCount = 0;
  virtualStartIndex = 0;
  virtualEndIndex = 0;
  const useVirtual = filteredItems.length > VIRTUAL_LIST_THRESHOLD;
  list.classList.toggle("virtualized-list", useVirtual);
  if (useVirtual) {
    renderVirtualItemWindow(true);
  } else {
    list.style.paddingTop = "";
    list.style.paddingBottom = "";
    const selectedIdx = currentItem ? filteredItems.findIndex((entry) => entry.id === currentItem.id) : -1;
    const initialTarget = selectedIdx >= ITEM_RENDER_BATCH_SIZE ? selectedIdx + 40 : ITEM_RENDER_BATCH_SIZE;
    appendNextItemBatch(initialTarget);
  }
  const showEmpty = allItems.length === 0 && activeScope.kind === "all" && byId("item-form").hidden;
  byId("vault-empty").hidden = !showEmpty;
  byId("vault-content").hidden = showEmpty;
  byId("filtered-empty").hidden = !(allItems.length > 0 && filteredItems.length === 0);
  byId("item-list").hidden = filteredItems.length === 0;
  const scopeTotal = activeScope.kind === "trash" ? sidebarMetrics.trashCount : sidebarMetrics.activeCount;
  const filtering = Boolean(searchValue.trim()) || quickFilters.size > 0 || !["all", "trash"].includes(activeScope.kind);
  byId("item-count").textContent = filtering && filteredItems.length !== scopeTotal
    ? `${filteredItems.length} of ${scopeTotal} items`
    : `${filteredItems.length} item${filteredItems.length === 1 ? "" : "s"}`;
  byId("active-scope-label").textContent = scopeLabel();
  byId("reset-filters").hidden = !searchValue && activeScope.kind === "all" && quickFilters.size === 0;
  byId("empty-trash").hidden = activeScope.kind !== "trash" || filteredItems.length === 0;
  document.querySelectorAll("[data-quick-filter]").forEach((button) => button.classList.toggle("active", quickFilters.has(button.dataset.quickFilter)));
  if (!byId("vault-empty").hidden) byId("vault-content").hidden = true;
  else byId("vault-content").hidden = false;
}

function fillCurrentItemForm(options = {}) {
  if (!currentItem) return;
  itemFormHydrated = true;
  byId("item-id").value = currentItem.id;
  byId("item-title").value = currentItem.title;
  byId("item-type").value = currentItem.item_type;
  byId("item-username").value = currentItem.username;
  byId("item-url").value = currentItem.url || "";
  if (currentItem.item_type === "secure_note") {
    setSecretField("item-notes", currentItem.notes, currentItem.has_password || Boolean(currentItem.notes));
    if (!currentItem.notes && currentItem.has_password) {
      byId("item-notes").placeholder = "•••••••••••• (stored — click the eye icon or type to replace)";
    }
  } else {
    byId("item-notes").value = currentItem.notes || "";
    byId("item-notes").dataset.present = "false";
    delete byId("item-notes").dataset.dirty;
    byId("item-notes").placeholder = "Optional";
  }
  byId("item-folder").value = currentItem.folder_id || "";
  byId("item-favorite").checked = Boolean(currentItem.favorite);
  byId("item-personal-folder").value = currentItem.personal_folder_id || "";
  setTagChips(currentItem.tags || []);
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
  if (byId("ssh-algorithm")) {
    byId("ssh-algorithm").value = sshAlgorithmFromKeyType(details?.key_type);
    syncSshAlgorithmLabel();
  }
  setSecretField("ssh-private-key", details?.private_key, details?.has_private_key);
  byId("api-access-key-id").value = details?.access_key_id || "";
  byId("api-scope").value = details?.scope || "";
  setApiExpiry(details?.expires_at_unix);
  byId("password-history-panel").hidden = !(currentItem.id && currentItem.password_history_count > 0);
  byId("password-history-panel").querySelector("summary").textContent = `Password history (${currentItem.password_history_count || 0})`;
  scrubDynamicFieldInputs(byId("password-history-list"));
  clearChildren(byId("password-history-list"));
  byId("password-history-panel").open = false;
  historyLoaded = false;
  renderTypeFields();
  resetAllPasswordVisibility();
  if (options.preserveRevealed && totpRevealed && currentItem.has_totp && sessionState === "unlocked") {
    byId("live-totp").hidden = false;
    syncTotpEyeIcon(true);
    if (totpSnapshot) renderTotpSnapshot();
  } else {
    startTotp();
  }
}

async function selectItem(id, skipUnsavedGuard = false) {
  if (!skipUnsavedGuard && hasDirtyOpenItemForm()) {
    guardUnsavedItemDraft(() => selectItem(id, true));
    return;
  }
  scrubDetail();
  const generation = detailGeneration;
  clearNotices();
  try {
    const response = await invoke("get_item", { id, reveal: false });
    if (generation !== detailGeneration || sessionState !== "unlocked" || currentView !== "vault") return;
    const itemTrashed = response.item?.trashed_at_unix != null;
    if ((activeScope.kind === "trash") !== itemTrashed) {
      return;
    }
    currentItem = response.item;
    updatePagedSelectionNeighborsFromCache(currentItem.id);
    startTotp();
    renderInspector();
    syncSelectedItemRowHighlight(currentItem.id);
  } catch (error) { notify(friendlyError(error), true); }
}

function revealCleanInput(id, value) {
  const input = byId(id);
  if (input.dataset.dirty !== "true" && input.value === "" && value !== null && value !== undefined) {
    input.value = value;
    input.dataset.present = "true";
  }
}

async function revealSelected(inputId) {
  if (!currentItem) return false;
  const input = byId(inputId);
  const field = copyFieldNameForInput(input);
  if (!field) return false;
  const targetId = currentItem.id;
  const generation = detailGeneration;
  try {
    const value = await invoke("reveal_item_secret", { id: targetId, field });
    checkVelocityAfterSecretAccess();
    if (generation !== detailGeneration || currentItem?.id !== targetId || sessionState !== "unlocked") return false;
    revealCleanInput(inputId, value);
    return true;
  } catch (error) {
    notify(friendlyError(error), true);
    return false;
  }
}

// --- Live TOTP & Password History ---

function syncTotpEyeIcon(revealed) {
  const button = byId("reveal-totp");
  if (!button) return;
  button.setAttribute("aria-pressed", String(revealed));
  button.setAttribute("aria-label", revealed ? "Hide 2FA code" : "Show 2FA code");
  button.title = revealed ? "Hide 2FA code" : "Show 2FA code";
  const openIcon = button.querySelector(".eye-open");
  const offIcon = button.querySelector(".eye-off");
  if (openIcon) openIcon.hidden = revealed;
  if (offIcon) offIcon.hidden = !revealed;
}

function stopTotp() {
  if (totpTimer) clearInterval(totpTimer);
  totpTimer = null;
  totpSnapshot = null;
  totpExpiresAtMs = 0;
  totpRefreshing = false;
  totpRevealed = false;
  syncTotpEyeIcon(false);
  if (byId("live-totp")) byId("live-totp").hidden = true;
  if (byId("totp-code")) byId("totp-code").textContent = "••• •••";
  if (byId("totp-issuer")) byId("totp-issuer").textContent = "Authenticator · Click eye to show or copy";
  if (byId("totp-countdown")) byId("totp-countdown").textContent = "2FA";
  if (byId("totp-progress-bar")) byId("totp-progress-bar").style.width = "0%";
}

function renderTotpSnapshot() {
  if (!totpSnapshot || !totpRevealed) return;
  const code = totpSnapshot.code || "";
  byId("totp-code").textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;
  byId("totp-issuer").textContent = totpSnapshot.issuer || currentItem?.title || "Authenticator";
  byId("totp-countdown").textContent = `${totpSnapshot.seconds_remaining}s`;
  byId("totp-progress-bar").style.width = `${Math.max(0, Math.min(100, totpSnapshot.seconds_remaining / totpSnapshot.period * 100))}%`;
}

async function refreshTotpCode() {
  if (!currentItem?.has_totp || sessionState !== "unlocked" || totpRefreshing) return false;
  totpRefreshing = true;
  const id = currentItem.id;
  const generation = detailGeneration;
  try {
    const snapshot = await invoke("generate_totp", { id });
    checkVelocityAfterSecretAccess();
    if (generation !== detailGeneration || !currentItem || currentItem.id !== id || sessionState !== "unlocked") return false;
    totpSnapshot = snapshot;
    totpExpiresAtMs = Date.now() + snapshot.seconds_remaining * 1000;
    if (totpRevealed) renderTotpSnapshot();
    return true;
  } catch (error) {
    notify(friendlyError(error), true);
    if (!totpRevealed || sessionState !== "unlocked" || !currentItem?.has_totp) {
      stopTotp();
    }
    return false;
  } finally {
    totpRefreshing = false;
  }
}

function startTotp() {
  stopTotp();
  if (!currentItem?.has_totp || sessionState !== "unlocked") return;
  byId("live-totp").hidden = false;
  byId("totp-issuer").textContent = `${currentItem.title || "Authenticator"} · Click eye to show or copy`;
}

async function toggleTotpReveal() {
  if (!currentItem?.has_totp || sessionState !== "unlocked") return;
  if (totpRevealed) {
    if (totpTimer) clearInterval(totpTimer);
    totpTimer = null;
    totpSnapshot = null;
    totpExpiresAtMs = 0;
    totpRevealed = false;
    syncTotpEyeIcon(false);
    byId("totp-code").textContent = "••• •••";
    byId("totp-issuer").textContent = `${currentItem.title || "Authenticator"} · Click eye to show or copy`;
    byId("totp-countdown").textContent = "2FA";
    byId("totp-progress-bar").style.width = "0%";
    return;
  }
  totpRevealed = true;
  syncTotpEyeIcon(true);
  const ok = await refreshTotpCode();
  if (!ok || !totpRevealed) return;
  if (totpTimer) clearInterval(totpTimer);
  totpTimer = setInterval(() => {
    if (!totpRevealed || !totpSnapshot || !currentItem?.has_totp || sessionState !== "unlocked") return;
    const remaining = Math.ceil((totpExpiresAtMs - Date.now()) / 1000);
    if (remaining <= 0) refreshTotpCode();
    else {
      totpSnapshot.seconds_remaining = remaining;
      renderTotpSnapshot();
    }
  }, 1000);
}

byId("reveal-totp").addEventListener("click", (event) => {
  event.stopPropagation();
  toggleTotpReveal();
});

byId("copy-totp").addEventListener("click", async (event) => {
  event.stopPropagation();
  if (!totpSnapshot) {
    const ok = await refreshTotpCode();
    if (!ok) return;
  }
  if (totpSnapshot?.code) await copy_secret(totpSnapshot.code, `2FA code copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`);
  else notify("No 2FA code is available.", true);
});

async function loadPasswordHistory() {
  if (!currentItem || historyLoaded || !byId("password-history-panel").open) return;
  const targetId = currentItem.id;
  const generation = detailGeneration;
  try {
    const response = await invoke("get_password_history", { id: targetId });
    checkVelocityAfterSecretAccess();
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
        makeButton("Copy", () => copy_secret(entry.password, `Previous password copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`), "icon")
      );
      if (currentItem.trashed_at_unix == null && ["login", "ssh_key", "api_credential"].includes(currentItem.item_type)) actions.append(
        makeButton("Restore", () => {
          editCurrentItem();
          const password = byId("item-password");
          password.value = entry.password;
          password.dataset.dirty = "true";
          itemFormDirty = true;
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

function sortedActiveFiles() {
  const mode = byId("sort-files")?.value || "name_asc";
  return [...allFiles].sort((a, b) => {
    switch (mode) {
      case "size_desc": return (b.byte_len || 0) - (a.byte_len || 0) || a.filename.localeCompare(b.filename);
      case "size_asc": return (a.byte_len || 0) - (b.byte_len || 0) || a.filename.localeCompare(b.filename);
      case "updated_desc": return (b.updated_at_unix || 0) - (a.updated_at_unix || 0) || a.filename.localeCompare(b.filename);
      default: return a.filename.localeCompare(b.filename, undefined, { sensitivity: "base" }) || a.id.localeCompare(b.id);
    }
  });
}

function renderFilesTable() {
  document.querySelectorAll("[data-delete-confirming]").forEach(resetDeleteButton);
  const totalBytes = allFiles.reduce((sum, file) => sum + Number(file.byte_len || 0), 0);
  if (byId("files-summary-count")) {
    byId("files-summary-count").textContent = allFiles.length > 0
      ? `${allFiles.length} encrypted file${allFiles.length === 1 ? "" : "s"} · ${formatBytes(totalBytes)} total`
      : "0 encrypted files";
  }
  const list = byId("file-list");
  clearChildren(list);
  for (const file of sortedActiveFiles()) {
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
            renderFilesTable();
          }
        });
        buttons.append(input, makeButton("Save name", save, "primary"), makeButton("Cancel", renderFilesTable));
        input.focus();
        input.select();
      }),
      makeButton("Delete", (event) => {
        requestDelete(event.currentTarget, async () => {
          try { await invoke("delete_file", { fileId: file.id }); await Promise.all([refreshFiles(), refreshItems(), refreshStatus()]); } catch (error) { notify(friendlyError(error), true); }
        });
      }, "danger")
    );
    actions.append(buttons);
    row.append(makeCell(file.filename), makeCell(file.folder_id ? folderName(file.folder_id) : "Personal"), makeCell(formatBytes(file.byte_len)), actions);
    list.append(row);
  }
}

async function refreshFiles() {
  const epoch = workspaceEpoch;
  const seq = ++filesRefreshSeq;
  const response = await invoke("list_files", { folderId: null, attachedTo: null });
  if (epoch !== workspaceEpoch || seq !== filesRefreshSeq || sessionState !== "unlocked") return;
  allVaultFiles = Array.isArray(response.files) ? response.files : [];
  allFiles = allVaultFiles.filter((file) => file.trashed_at_unix == null);
  renderFilesTable();
}

async function refreshFolders(options = {}) {
  const epoch = workspaceEpoch;
  const seq = ++foldersRefreshSeq;
  const response = await invoke("list_folders");
  if (epoch !== workspaceEpoch || seq !== foldersRefreshSeq || sessionState !== "unlocked") return;
  allFolders = Array.isArray(response.folders) ? response.folders : [];
  syncFolderNameCaches();
  if (!options.deferRender && !pagedVaultMode) {
    rebuildSearchIndex();
  }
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
  if (!options.deferRender) {
    populateLocationSelects();
  }
}

function slotDisplayName(slot) {
  if (slot.label === "primary" || slot.label === "Primary") return "Primary Master Password";
  if (slot.label.startsWith("biometric:")) return `${biometricName()} — ${slot.label.slice("biometric:".length)}`;
  return slot.label;
}

function slotBadges(slot) {
  const badges = [];
  if (slot.active) badges.push({ text: "Current Session", current: true });
  if (slot.label.startsWith("biometric:")) {
    badges.push({ text: `${biometricName()} + ${slot.has_yubikey ? "YubiKey" : "Device Key"}`, current: false });
  } else {
    const factors = ["Master Password", slot.keychain_backed ? `${keychainName()} .key` : "Disk .key"];
    if (slot.has_yubikey) factors.push("YubiKey");
    badges.push({ text: factors.join(" + "), current: false });
  }
  return badges;
}

async function refreshSlots() {
  const epoch = workspaceEpoch;
  const seq = ++slotsRefreshSeq;
  const response = await invoke("list_slots");
  if (epoch !== workspaceEpoch || seq !== slotsRefreshSeq || sessionState !== "unlocked") return;
  currentSlots = Array.isArray(response.slots) ? response.slots : [];
  const humanSlots = currentSlots.filter((slot) => !slot.label.startsWith("biometric:"));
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
    const isOnlyLocalKeychainHuman = !isBiometric && slot.keychain_backed && keychainHumanSlots.length <= 1;
    if (isLastHuman) badges.append(makeBadge("Protected"));
    const remove = makeButton("Remove", () => {
      removeTarget = slot;
      byId("remove-slot-label").textContent = `${slotDisplayName(slot)} will be removed from this vault.`;
      openModal("remove-slot-modal", "remove-slot-form");
    }, "danger");
    remove.disabled = currentSlots.length <= 1 || isLastHuman || isActiveHuman || isOnlyLocalKeychainHuman;
    remove.title = isLastHuman
      ? `Required — ${biometricName()} cannot replace your last Master Password + Device Key method`
      : isActiveHuman
        ? "Unlock with another Master Password method first before removing this active method"
        : isOnlyLocalKeychainHuman
          ? `This slot holds your ${keychainName()} 512-bit Device Key on this computer`
          : currentSlots.length <= 1 ? "You must keep at least one unlock method" : "";
    card.append(content, remove);
    list.append(card);
  }
}

async function refreshAll() {
  const epoch = workspaceEpoch;
  missingSummaryIds.clear();
  await Promise.all([
    refreshProfiles(),
    refreshItems({ deferRender: true }),
    refreshFiles(),
    refreshFolders({ deferRender: true }),
    refreshPersonalFolders({ deferRender: true }),
    refreshSlots(),
    refreshIntegrationCapabilities(),
    pollBreachAuditOnce()
  ]);
  if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
  const querySeqAtItemsEnd = pagedQuerySeq;
  syncFolderNameCaches();
  if (!pagedVaultMode) {
    rebuildSearchIndex();
  }
  populateLocationSelects();
  renderSidebar();
  if (pagedVaultMode) {
    if (pagedQuerySeq === querySeqAtItemsEnd) {
      renderPagedVaultDom(true);
    }
  } else {
    renderItems();
  }
  byId("active-vault-name").textContent = activeProfileTitle();
  renderDataFolderStatus();
  renderHomeAdvisories();
  renderLookout();
}

function handleHarvestLockTransition() {
  harvestLockedProfileId = currentStatus?.active_profile_id || selectedProfileId();
  exitCompactWindowIfNeeded();
  scrubAllSecrets();
  closeAllModals(true);
  sessionState = "cold_locked";
  showMasterPassword = true;
  if (currentStatus) currentStatus.last_lock_reason = { kind: "harvest_guard", detected_at_unix: Math.floor(Date.now() / 1000) };
  byId("vault-switcher").hidden = true;
  closeVaultSwitcherMenu();
  byId("navigation").hidden = true;
  byId("lock-button").hidden = true;
  if (byId("header-workspace-tools")) byId("header-workspace-tools").hidden = true;
  if (byId("header-lock-group")) byId("header-lock-group").hidden = true;
  if (byId("require-password-lock-button")) byId("require-password-lock-button").hidden = true;
  byId("sidebar-lock").hidden = true;
  byId("state-label").textContent = "Locked";
  byId("state-dot").style.background = "#edb163";
  byId("unlock-harvest-banner").hidden = false;
  selectAuthMode("unlock");
  showView("auth", true);
  byId("auth-tabs").hidden = windowRole !== "main";
  renderAuth();
  byId("unlock-password").focus();
  refreshStatus();
}

function friendlyError(error) {
  const text = String(error);
  if (
    text.includes("rapid bulk secret access") ||
    text.includes("unusual rapid access") ||
    text.includes("Rapid automated secret access was blocked") ||
    text.includes("rapid automated secret access blocked")
  ) {
    handleHarvestLockTransition();
    return "Locked automatically due to rapid bulk secret access. Unlock with your Master Password to review what was accessed.";
  }
  if (text.includes("newer Coyote storage format")) return "This vault folder uses a newer Coyote storage format. Update Coyote to continue syncing.";
  if (text.includes("refusing to overwrite an existing")) {
    return "A file already exists at that save location. Choose a new file name so Coyote never overwrites existing files.";
  }
  if (text.includes("authentication failed") || text.includes("vault data tampered")) {
    if (sessionState === "unlocked") {
      suppressAuthInspectOnUnexpectedLock = true;
      refreshStatus();
      return "Verification did not match. Double-check your Master Password and required unlock factors.";
    }
    return "Couldn't unlock this vault. Double-check your Master Password and make sure the selected Keyfile matches this vault.";
  }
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
  const needsKeyfile = Boolean(slot?.requires_keyfile ?? true);
  const needsPicker = Boolean(needsKeyfile && !keychainBacked && !known);
  byId("current-keyfield-required").hidden = !needsPicker;
  byId("current-keyfile-note").hidden = !needsKeyfile || needsPicker;
  byId("current-keyfile-note-text").textContent = keychainBacked ? `Using 512-bit Device Key from ${keychainName()}.` : `Using keyfile: ${filename(known)}.`;
  byId("change-current-keyfile").hidden = !needsKeyfile;
  byId("current-yubikey-fields").hidden = !slot?.has_yubikey;
}

function currentAuthArgs() {
  const slot = preferredHumanSlot();
  const keychainBacked = Boolean(slot?.keychain_backed && !manualCurrentKeyfileOverride);
  const known = manualCurrentKeyfileOverride ? pathValue("current-keyfile") : (pathValue("current-keyfile") || pathValue("unlock-keyfile"));
  if ((slot?.requires_keyfile ?? true) && !keychainBacked && !known) {
    throw new Error("Select your current Keyfile (.key) to confirm this change.");
  }
  return {
    currentPassword: byId("current-password").value,
    keyfilePaths: !keychainBacked && known ? [known] : [],
    useYubikey: Boolean(slot?.has_yubikey),
    yubikeySerial: slot?.has_yubikey ? serialArgument("current-yubikey-serial") : null,
    fido2Pin: slot?.has_yubikey ? (byId("current-fido-pin").value || null) : null
  };
}

// --- Modal Controller ---

function parkCurrentAuthFields() {
  const fields = byId("current-auth-fields");
  fields.hidden = true;
  byId("auth-fields-parking").append(fields);
  byId("current-password").required = true;
  byId("current-password").value = "";
  byId("current-fido-pin").value = "";
  byId("current-yubikey-serial").value = "";
  manualCurrentKeyfileOverride = false;
}

function mountCurrentAuthFields(formId) {
  const form = byId(formId);
  const firstMount = form.querySelector("[data-auth-mount-first]");
  const submit = form.querySelector("button[type=submit]");
  if (firstMount) firstMount.append(byId("current-auth-fields"));
  else if (submit) submit.before(byId("current-auth-fields"));
  else form.append(byId("current-auth-fields"));
  byId("current-auth-fields").hidden = false;
  byId("current-password").required = true;
  configureCurrentAuth();
}

function focusFirstModalControl(modal) {
  const candidates = modal.querySelectorAll("input:not([readonly]):not([type=checkbox]):not([type=radio]):not([type=hidden]), select, button.primary, button:not(.modal-close)");
  for (const el of candidates) {
    if (!el.disabled && !el.closest("[hidden]")) {
      el.focus();
      return;
    }
  }
}

function openModal(id, formId) {
  closeNewItemMenu();
  closeFolderContextMenu();
  if (activeModal && activeModal !== id) {
    closeModal(true);
  }
  clearNotices();
  if (id.startsWith("recovery-qr-") && recoveryReturnEmergency) byId("emergency-keyfile-modal").hidden = true;
  activeModal = id;
  byId("modal-backdrop").hidden = false;
  document.querySelectorAll("#modal-backdrop > .modal").forEach((modal) => { modal.hidden = modal.id !== id; });
  if (formId) mountCurrentAuthFields(formId);
  focusFirstModalControl(byId(id));
}

function closeModal(transitioningToAnotherModal = false, preserveNotices = false) {
  if (activeModal === "generator-modal") clearGenerator();
  if (activeModal === "quick-access-modal") {
    scrubQuickAccessDetail();
    byId("quick-access-search").value = "";
    clearChildren(byId("quick-access-results"));
    quickAccessResults = [];
  }
  if (activeModal === "large-type-modal") clearLargeType();
  if (activeModal === "import-1pux-modal") importPreviewGeneration += 1;
  if (activeModal === "import-kdbx-modal") kdbxPreviewGeneration += 1;
  if (activeModal === "harvest-incident-modal") scrubHarvestIncidentModal();
  if (!preserveNotices) clearNotices();
  stopRecoveryCamera();
  if (!activeModal) return;
  const closing = activeModal;
  const modal = byId(closing);
  modal.querySelectorAll("[data-secret]").forEach((input) => { input.value = ""; });
  parkCurrentAuthFields();
  resetAllPasswordVisibility();
  modal.hidden = true;
  if (!transitioningToAnotherModal) byId("modal-backdrop").hidden = true;
  activeModal = null;
  if (closing === "recovery-qr-preview-modal") {
    scrubRecoveryQr();
    if (pendingRotatedKitNeedsFinalize && sessionState === "unlocked") {
      finalizeRotatedRecoveryKitIfNeeded();
    }
  }
  if (closing === "recovery-view-modal") {
    retrievingPendingRotatedKit = false;
    byId("recovery-view-title").textContent = "View / Print CYQ1 Recovery Kit";
  }
  if (closing === "shared-step-up-modal") pendingSharedStepUp = null;
  if (closing === "unsaved-changes-modal") {
    pendingUnsavedDiscardAction = null;
    if (!byId("item-form").hidden) {
      byId("item-title")?.focus();
    }
  }
  if (closing === "reverify-password-modal") {
    if (pendingCadenceAfterReverify !== null && byId("pref-master-password-cadence")) {
      const activeCadence = currentStatus?.master_password_cadence_secs || desktopPreferences.master_password_cadence_seconds || 2592000;
      byId("pref-master-password-cadence").value = String(activeCadence);
    }
    pendingCadenceAfterReverify = null;
  }
  if (closing === "verify-distress-pin-modal") {
    byId("verify-distress-pin-result").hidden = true;
    byId("verify-distress-pin-result").textContent = "";
    byId("verify-distress-pin-result").classList.remove("warning-callout");
  }
  if (closing === "connect-vault-modal") {
    byId("connect-recovery-key").value = "";
    byId("connect-master-password").value = "";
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

function closeAllModals(preserveNotices = false) {
  recoveryReturnEmergency = false;
  onboardingRecoveryQr = null;
  promptDistressAfterOnboarding = false;
  if (activeModal) closeModal(false, preserveNotices);
  byId("emergency-keyfile-modal").hidden = true;
  byId("modal-backdrop").hidden = true;
}

function openDistressPinModal(isOnboarding = false) {
  byId("distress-pin-input").value = "";
  byId("distress-pin-confirm").value = "";
  byId("distress-pin-onboarding-eyebrow").hidden = !isOnboarding;
  byId("distress-pin-onboarding-lead").hidden = !isOnboarding;
  byId("skip-distress-pin-onboarding").hidden = !isOnboarding;
  byId("distress-pin-warning").textContent = `Entering this PIN irreversibly deletes ${keychainName()} device keys, biometric secrets, local .key files, relay tokens, and local SQLite cache unlock headers on this machine while leaving your Vault Data Folder untouched.`;
  byId("distress-pin-title").textContent = isOnboarding
    ? "Optional: Set an Emergency Distress PIN"
    : (currentStatus?.distress_pin_configured ? "Update Emergency Distress PIN" : "Set Emergency Distress PIN");
  openModal("distress-pin-modal", "distress-pin-form");
}

function showEmergency(created) {
  clearNotices();
  const keychain = Boolean(created.stored_in_keychain);
  onboardingRecoveryQr = created.recovery_qr || null;
  promptDistressAfterOnboarding = true;
  setPathInput("emergency-keyfile-path", created.keyfile_path || "");
  byId("emergency-badge").textContent = keychain ? emergencyKeychainBadge() : "VAULT READY · 512-BIT .KEY FILE CREATED ON DISK";
  byId("emergency-title").textContent = "Save Your Immutable CYQ1 Recovery Kit";
  byId("emergency-callout-title").textContent = keychain ? `Your 512-bit device key is sealed in ${keychainName()}.` : "You permanently need BOTH your Master Password and this .key file.";
  byId("emergency-callout-copy").textContent = keychain
    ? `There is zero .key file on disk on ${defaultDeviceLabel().toLocaleLowerCase()}. If this computer is lost, wiped, or replaced, point Coyote at your Vault Data Folder with your CYQ1 Recovery Kit and current Master Password.`
    : "Keep this 0600 .key file outside your Vault Data Folder (for example on a separate local drive or USB key). You also have an immutable CYQ1 Recovery Kit for disaster recovery and pairing new devices.";
  byId("emergency-reveal").textContent = revealLabel();
  byId("emergency-keychain-recovery").hidden = !keychain;
  byId("emergency-manual-file").hidden = keychain;
  byId("emergency-ack").checked = false;
  byId("emergency-continue").disabled = true;
  byId("emergency-backup-status").hidden = true;
  byId("emergency-qr-complete").hidden = true;
  byId("emergency-keyfile-modal").hidden = false;
  byId(keychain ? "emergency-qr-open" : "emergency-backup").focus();
}

function closeEmergency() {
  if (!byId("emergency-ack").checked) return;
  const shouldPromptDistress = promptDistressAfterOnboarding && !currentStatus?.distress_pin_configured;
  promptDistressAfterOnboarding = false;
  onboardingRecoveryQr = null;
  byId("emergency-keyfile-modal").hidden = true;
  clearNotices();
  showView("vault");
  if (shouldPromptDistress) {
    openDistressPinModal(true);
  }
}

function openSharedStepUpModal(title, copy, submitLabel, busyLabel, operation) {
  if (sessionState !== "unlocked") return;
  byId("shared-step-up-title").textContent = title;
  byId("shared-step-up-copy").textContent = copy;
  byId("shared-step-up-submit").textContent = submitLabel;
  pendingSharedStepUp = { busyLabel, operation };
  openModal("shared-step-up-modal", "shared-step-up-form");
}

async function handleSecurityActionError(error) {
  const wasUnlocked = sessionState === "unlocked";
  const message = friendlyError(error);
  if (wasUnlocked) {
    await refreshStatus();
    if (sessionState !== "unlocked") {
      parkCurrentAuthFields();
      closeAllModals(true);
      scrubAllSecrets();
      scrubDetail();
      document.querySelectorAll('input[type="password"], [data-secret]').forEach((input) => {
        input.value = "";
      });
      selectAuthMode("unlock");
      showView("auth", true);
      renderAuth();
    }
  }
  notify(message, true);
}

async function runForm(form, busyLabel, action) {
  const submit = form.querySelector("button[type=submit]");
  const labelNode = (submit?.id === "save-item-submit" && byId("save-item-label"))
    ? byId("save-item-label")
    : submit;
  const previous = labelNode?.textContent;
  if (submit) {
    submit.disabled = true;
  }
  if (labelNode) {
    labelNode.textContent = busyLabel;
  }
  try { await action(); } catch (error) { await handleSecurityActionError(error); }
  finally {
    resetAllPasswordVisibility();
    if (submit) {
      submit.disabled = false;
    }
    if (labelNode && labelNode.textContent === busyLabel) {
      labelNode.textContent = previous;
    }
  }
}

// --- Auth Screen Actions ---

byId("notice-close").addEventListener("click", clearNotices);
byId("show-unlock").addEventListener("click", () => selectAuthMode("unlock"));
byId("show-init").addEventListener("click", () => selectAuthMode("init"));
byId("retry-daemon").addEventListener("click", refreshStatus);
byId("degraded-retry-daemon").addEventListener("click", refreshStatus);
byId("degraded-discard-draft").addEventListener("click", discardDraftAndExitDegradedWorkspace);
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
    formError("unlock-error", "Please select your .key Keyfile, or reconnect your Vault Data Folder with CYQ1.");
    return;
  }
  const submit = byId("unlock-submit");
  submit.disabled = true;
  submit.textContent = "Unlocking vault…";
  try {
    const response = await invoke("unlock_vault", {
      profileId: selectedProfileId(),
      masterPassword: byId("unlock-password").value,
      keyfilePaths: pathValue("unlock-keyfile") ? [pathValue("unlock-keyfile")] : [],
      useYubikey: byId("unlock-yubikey").checked,
      yubikeySerial: byId("unlock-yubikey").checked ? serialArgument("unlock-serial") : null,
      fido2Pin: byId("unlock-yubikey").checked ? byId("unlock-fido-pin").value || null : null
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
    // Scrub active clipboard and NEVER re-run inspectSelectedProfile() on unlock failure so
    // Emergency Distress PIN execution never mutates lock-screen Device Key / Biometric badges.
    scrubActiveClipboardState();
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
    await invoke("unlock_biometric", {
      profileId: selectedProfileId(),
      slotId: null,
      yubikeySerial: null,
      fido2Pin: byId("unlock-bio-fido-pin").value || null
    });
    await refreshStatus();
  } catch (_error) {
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

byId("choose-init-data-dir").addEventListener("click", async () => {
  try {
    const selected = await invoke("choose_folder", { prompt: "Choose a Vault Data Folder" });
    if (selected) {
      setPathInput("init-data-dir", selected);
      if (pathValue("init-keyfile")) {
        const warning = await invoke("check_risky_keyfile_path", { dataDir: selected, keyfilePath: pathValue("init-keyfile") });
        byId("init-keyfile-warning").hidden = !warning;
        byId("init-keyfile-warning").textContent = warning || "";
      }
    }
  } catch (error) { notify(friendlyError(error), true); }
});

byId("init-password").addEventListener("input", updatePasswordHint);
byId("init-confirm").addEventListener("input", updatePasswordHint);
byId("init-manual-keyfile").addEventListener("change", () => {
  byId("init-keyfile-row").hidden = !byId("init-manual-keyfile").checked;
});

byId("init-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearNotices();
  const dataDir = pathValue("init-data-dir");
  if (!dataDir) {
    formError("init-error", "Choose a Vault Data Folder first.");
    return;
  }
  const password = byId("init-password").value;
  if (password !== byId("init-confirm").value) {
    formError("init-error", "Master passwords do not match. Please enter the same password twice.");
    return;
  }
  const manualKeyfile = byId("init-manual-keyfile").checked || !bootstrap.keychain_available;
  if (manualKeyfile && !pathValue("init-keyfile")) {
    formError("init-error", "Choose where to save your 512-bit Device Key (.key) outside your Vault Data Folder.");
    return;
  }
  const biometricRequested = Boolean(byId("init-enable-biometric").checked && inspection?.biometric_available);
  const submit = byId("init-submit");
  submit.disabled = true;
  submit.textContent = "Creating encrypted vault…";
  try {
    const created = await invoke("create_vault", {
      displayName: optional(byId("init-display-name").value),
      dataDir,
      masterPassword: password,
      label: "Primary",
      keyfilePath: manualKeyfile ? pathValue("init-keyfile") : null,
      rememberInKeychain: !manualKeyfile,
      enrollBiometric: biometricRequested
    });
    if (created.keyfile_path) rememberKeyfile(created.keyfile_path);
    else {
      setPathInput("unlock-keyfile", "");
      setPathInput("current-keyfile", "");
    }
    byId("unlock-profile-id").value = created.profile.profile_id;
    userSwitchedVault = false;
    setPathInput("init-data-dir", "");
    await Promise.all([refreshProfiles(), refreshStatus(), inspectSelectedProfile(), refreshSlots()]);
    showEmergency(created);
    if (biometricRequested && !created.biometric_enrolled) {
      notify("Vault ready. Biometric unlock was skipped and can be enabled anytime in Security.");
    }
  } catch (error) {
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

async function lockWorkspace(requireMasterPassword = false) {
  closeVaultSwitcherMenu();
  exitCompactWindowIfNeeded();
  try {
    const hard = requireMasterPassword || !inspection?.biometric_enrolled || Boolean(desktopPreferences.lock_requires_password);
    await invoke("lock_vault", {
      hard,
      requireMasterPassword
    });
    sessionState = hard ? "cold_locked" : "soft_locked";
    scrubAllSecrets();
    closeAllModals(true);
    byId("vault-switcher").hidden = true;
    byId("sidebar-preferences").hidden = true;
    byId("navigation").hidden = true;
    byId("state-label").textContent = "Locked";
    byId("state-dot").style.background = "#edb163";
    byId("lock-button").hidden = true;
    if (byId("header-workspace-tools")) byId("header-workspace-tools").hidden = true;
    if (byId("header-lock-group")) byId("header-lock-group").hidden = true;
    if (byId("require-password-lock-button")) byId("require-password-lock-button").hidden = true;
    byId("sidebar-lock").hidden = true;
    showMasterPassword = requireMasterPassword;
    selectAuthMode("unlock");
    showView("auth", true);
    byId("auth-tabs").hidden = windowRole !== "main";
    await inspectSelectedProfile();
    renderAuth();
    refreshStatus();
  } catch (error) { notify(friendlyError(error), true); }
}

byId("lock-button").addEventListener("click", () => lockWorkspace(false));
byId("require-password-lock-button").addEventListener("click", () => lockWorkspace(true));

document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => {
  if (sessionState !== "unlocked" && button.dataset.view !== "security") return;
  if (button.dataset.view === "vault") setActiveScope(button.dataset.scope || "all");
  else if (button.dataset.view === "security") openPreferences();
  else guardUnsavedItemDraft(() => showView(button.dataset.view));
}));

function setPasswordVisibility(input, visible) {
  if (input instanceof HTMLTextAreaElement) input.classList.toggle("concealed", !visible);
  else input.type = visible ? "text" : "password";
  const button = input.parentElement?.querySelector(`[data-toggle-password="${input.id}"]`)
    || document.querySelector(`[data-toggle-password="${input.id}"]`);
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
  document.querySelectorAll("[data-secret]").forEach((input) => {
    if (input.id === "item-notes" && byId("item-type").value !== "secure_note") {
      setPasswordVisibility(input, true);
    } else {
      setPasswordVisibility(input, false);
    }
  });
}

function bindEyeToggle(button) {
  button.addEventListener("mousedown", (event) => event.preventDefault());
  button.addEventListener("click", async () => {
    const generation = detailGeneration;
    const input = byId(button.dataset.togglePassword);
    const visible = input instanceof HTMLTextAreaElement ? input.classList.contains("concealed") : input.type === "password";
    if (visible && currentItem && input.dataset.present === "true" && input.dataset.dirty !== "true" && !input.value) {
      const ok = await revealSelected(input.id);
      if (!ok || generation !== detailGeneration || sessionState !== "unlocked" || currentView !== "vault") return;
    }
    if (!visible && currentItem && input.dataset.dirty !== "true") input.value = "";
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
          const warning = await invoke("check_risky_keyfile_path", { dataDir: pathValue("init-data-dir") || null, keyfilePath: selected });
          byId("init-keyfile-warning").hidden = !warning;
          byId("init-keyfile-warning").textContent = warning || "";
        }
        if (button.dataset.target === "backup-keyfile-path") {
          const warning = await invoke("check_risky_keyfile_path", { dataDir: currentStatus?.data_dir || null, keyfilePath: selected });
          byId("backup-keyfile-warning").hidden = !warning;
          byId("backup-keyfile-warning").textContent = warning || "";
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
  const destPath = await invoke("choose_save_file", { defaultName: "coyote-backup.key", prompt: "Save a backup copy of your 512-bit Device Key (.key) outside your Vault Data Folder", enforceDefaultExtension: true });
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

// --- Item CRUD & Clipboard Actions ---

function contextualNewItemType() {
  if (currentView === "vault" && activeScope.kind === "category" && activeScope.id && activeScope.id !== "files") {
    return activeScope.id;
  }
  return null;
}

function updateNewItemSplitButton() {
  const labelEl = byId("new-item-label");
  const buttonEl = byId("new-item");
  if (!labelEl || !buttonEl) return;
  const scopedType = contextualNewItemType();
  const label = scopedType ? `New ${itemTypeFullLabel(scopedType)}` : "New Item";
  labelEl.textContent = label;
  buttonEl.title = `${label} (${newItemShortcutLabel()})`;
}

function closeNewItemMenu() {
  const menu = byId("new-item-menu");
  const toggle = byId("new-item-menu-toggle");
  if (menu) menu.hidden = true;
  if (toggle) toggle.setAttribute("aria-expanded", "false");
}

function toggleNewItemMenu() {
  if (sessionState !== "unlocked") return;
  const menu = byId("new-item-menu");
  const toggle = byId("new-item-menu-toggle");
  if (!menu || !toggle) return;
  const opening = menu.hidden;
  closeInspectorMenu();
  closeFolderContextMenu();
  closeVaultSwitcherMenu();
  menu.hidden = !opening;
  toggle.setAttribute("aria-expanded", String(opening));
  if (opening) {
    menu.querySelector("button")?.focus();
  }
}

function newItem() {
  if (sessionState !== "unlocked") return;
  closeNewItemMenu();
  guardUnsavedItemDraft(() => {
    const scopedType = contextualNewItemType();
    if (scopedType) {
      openItemComposer(scopedType);
      return;
    }
    typePickerIndex = 0;
    openModal("item-type-picker");
    highlightTypePicker();
  });
}
byId("new-item").addEventListener("click", newItem);
byId("new-item-menu-toggle").addEventListener("click", toggleNewItemMenu);
document.querySelectorAll("[data-new-menu-type]").forEach((button) => {
  button.addEventListener("click", () => {
    closeNewItemMenu();
    if (sessionState !== "unlocked") return;
    guardUnsavedItemDraft(() => {
      if (button.dataset.newMenuType === "file") {
        showView("files");
        byId("file-name").focus();
      } else {
        openItemComposer(button.dataset.newMenuType);
      }
    });
  });
});
byId("first-item").addEventListener("click", newItem);
byId("cancel-item").addEventListener("click", () => guardUnsavedItemDraft(() => { scrubDetail(); renderItems(); }));
byId("composer-close-btn").addEventListener("click", () => guardUnsavedItemDraft(() => { scrubDetail(); renderItems(); }));
byId("unsaved-discard-confirm").addEventListener("click", confirmDiscardUnsavedItemDraft);
byId("item-title").addEventListener("input", updateComposerAvatar);
byId("item-url").addEventListener("input", () => {
  const cleaned = sanitizeWebsiteInputWhileTyping(byId("item-url").value);
  if (cleaned !== byId("item-url").value) byId("item-url").value = cleaned;
  updateComposerAvatar();
});
byId("item-url").addEventListener("blur", () => {
  if (byId("item-type").value !== "login") return;
  const raw = sanitizeWebsiteInputWhileTyping(byId("item-url").value).trim();
  if (raw && !isBareUrlSchemeOnly(raw) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    byId("item-url").value = `${HTTPS_PREFIX}${raw}`;
    updateComposerAvatar();
  }
});
byId("ssh-algorithm").addEventListener("change", syncSshAlgorithmLabel);
byId("item-search").addEventListener("input", renderItems);
byId("copy-item-id").addEventListener("click", async () => {
  const id = byId("item-id").value;
  if (id) await copyPublicText(id, "Credential UUID copied.");
});

async function copy_secret(value, label) {
  if (!value) { notify("There is no secret to copy."); return false; }
  try {
    const countdown = await invoke("copy_secret", { secret: value });
    startClipboardCountdown(countdown);
    notify(label);
    return true;
  } catch (error) { notify(friendlyError(error), true); return false; }
}

async function copyFieldSecret(inputId, label) {
  try {
    const input = byId(inputId);
    const field = copyFieldNameForInput(input);
    if (currentItem && field && input.dataset.dirty !== "true" && input.dataset.present === "true") {
      await copyItemSecret(currentItem.id, field, label.replace(/; clipboard clears in \d+ seconds\./, ""));
      return;
    }
    await copy_secret(input.value, label);
  } catch (error) { notify(friendlyError(error), true); }
}

byId("copy-password").addEventListener("click", async () => {
  try {
    await copyFieldSecret("item-password", `Password copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`);
  } catch (error) { notify(friendlyError(error), true); }
});

byId("item-type").addEventListener("change", renderTypeFields);
byId("add-custom-field").addEventListener("click", () => {
  const created = addCustomField();
  created?.querySelector("[data-custom-label]")?.focus();
});
document.querySelectorAll("[data-add-custom-kind]").forEach((button) => {
  button.addEventListener("click", () => {
    const created = addCustomField({ label: "", kind: button.dataset.addCustomKind, value: "" });
    created?.querySelector("[data-custom-label]")?.focus();
  });
});

for (const [inputId, label] of [["card-number", "Card number"], ["card-cvv", "CVV"], ["card-pin", "PIN"], ["identity-id", "Identity document number"]]) {
  byId(`copy-${inputId}`).addEventListener("click", () => copyFieldSecret(inputId, `${label} copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`));
}
byId("copy-ssh-private").addEventListener("click", () => copyFieldSecret("ssh-private-key", `Private key copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`));
byId("copy-ssh-public").addEventListener("click", () => copyPublicText(byId("ssh-public-key").value, "Public key copied."));
byId("copy-api-key").addEventListener("click", () => copyPublicText(byId("api-access-key-id").value, "Key ID copied."));
byId("copy-note").addEventListener("click", async () => {
  await copyFieldSecret("item-notes", `Note copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`);
});
byId("clear-totp").addEventListener("click", () => {
  const input = byId("item-totp");
  input.value = "";
  input.dataset.dirty = "true";
  input.dataset.present = "false";
  itemFormDirty = true;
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
    const value = codes.map((code) => code.rawValue).find((entry) => entry.toLocaleLowerCase().startsWith("otpauth://totp"));
    if (!value) throw new Error("No TOTP authenticator QR code was found.");
    return value;
  } finally {
    image.src = "";
  }
}

byId("scan-totp-qr").addEventListener("click", async () => {
  const generation = detailGeneration;
  try {
    const imagePath = await invoke("choose_file", { prompt: "Select a TOTP QR image" });
    if (!imagePath || generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
    let value;
    try {
      value = await invoke("decode_totp_qr_image_file", { imagePath });
    } catch (_nativeError) {
      const dataUrl = await invoke("read_qr_image_data_url", { imagePath });
      value = await detectTotpDataUrl(dataUrl);
    }
    if (generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
    const input = byId("item-totp");
    input.value = value;
    input.dataset.dirty = "true";
    input.dataset.present = "true";
    itemFormDirty = true;
    setPasswordVisibility(input, true);
    notify("TOTP authenticator scanned. Save the item to protect it.");
  } catch (error) { notify(friendlyError(error), true); }
});

byId("import-private-key").addEventListener("click", async () => {
  const generation = detailGeneration;
  try {
    const keyPath = await invoke("choose_file", { prompt: "Import an SSH private key" });
    if (!keyPath || generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
    const value = await invoke("read_private_key_file", { keyPath });
    const inspected = await invoke("inspect_ssh_key", { publicKey: null, privateKey: value });
    if (generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
    byId("ssh-key-type").value = inspected.key_type;
    byId("ssh-public-key").value = inspected.public_key;
    byId("ssh-fingerprint").value = inspected.fingerprint;
    if (byId("ssh-algorithm")) {
      byId("ssh-algorithm").value = sshAlgorithmFromKeyType(inspected.key_type);
      syncSshAlgorithmLabel();
    }
    const input = byId("ssh-private-key");
    input.value = value;
    input.dataset.dirty = "true";
    input.dataset.present = "true";
    itemFormDirty = true;
    notify("Private key imported into the form. Save the item to protect it.");
  } catch (error) { notify(friendlyError(error), true); }
});

async function copyPublicText(value, label) {
  if (!value) {
    notify("Nothing to copy.");
    return false;
  }
  try {
    const preCopyRustGeneration = activeRustClipboardGeneration;
    let usedNativePublicCopy = false;
    try {
      await invoke("copy_public_text", { text: value });
      usedNativePublicCopy = true;
    } catch (_nativeError) {
      if (!navigator.clipboard?.writeText) throw _nativeError;
      await navigator.clipboard.writeText(value);
    }
    if (!usedNativePublicCopy) {
      await invoke("disarm_clipboard_timer", { expectedGeneration: preCopyRustGeneration }).catch(() => {});
    }
    copyGeneration += 1;
    hideClipboardCountdown();
    notify(label);
    return true;
  } catch (error) { notify(friendlyError(error), true); return false; }
}

function randomIndex(size) {
  if (!Number.isSafeInteger(size) || size < 1) throw new Error("Random selection needs a non-empty alphabet.");
  const limit = Math.floor(4294967296 / size) * size;
  for (;;) {
    const values = new Uint32Array(1);
    window.crypto.getRandomValues(values);
    const value = values[0];
    if (value < limit) return value % size;
  }
}

byId("generate-password").addEventListener("click", () => openGenerator("item-password"));

byId("item-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Saving item…", async () => {
    for (const id of ["item-notes", "ssh-public-key", "ssh-private-key", "api-scope"]) {
      byId(id).value = byId(id).value.replace(/\r\n?/g, "\n");
    }
    const id = byId("item-id").value;
    const type = byId("item-type").value;
    const stripHiddenTypeFields = !currentItem || currentItem.item_type !== type;
    const keepExistingNotes = Boolean(
      id &&
      currentItem?.item_type === "secure_note" &&
      type === "secure_note" &&
      byId("item-notes").dataset.dirty !== "true"
    );
    const args = {
      title: byId("item-title").value,
      username: stripHiddenTypeFields && type !== "login" ? "" : byId("item-username").value,
      password: stripHiddenTypeFields && !["login", "ssh_key", "api_credential"].includes(type) ? "" : id ? secretArgument("item-password") : byId("item-password").value,
      itemType: type,
      totp: id ? secretArgument("item-totp") : byId("item-totp").value,
      details: detailsInput(),
      customFields: customFieldsInput(),
      url: stripHiddenTypeFields && !["login", "api_credential"].includes(type)
        ? null
        : normalizeWebsiteUrlForSave(byId("item-url").value, type),
      notes: keepExistingNotes ? null : optional(byId("item-notes").value),
      keepExistingNotes,
      folderId: (byId("item-folder").disabled ? currentItem?.folder_id : byId("item-folder").value) || null,
      favorite: byId("item-favorite").checked,
      personalFolderId: byId("item-personal-folder").value || null,
      tags: tagsInput()
    };
    if (id && currentItem && !currentItem.folder_id && args.folderId) {
      openSharedStepUpModal(
        "Move Item to Shared Vault",
        "Moving a personal item into a Shared Vault re-encrypts it and any attached files for every folder member. Confirm your Master Password to continue.",
        "Verify Master Password & Move",
        "Moving to Shared Vault…",
        async (authArgs) => {
          await invoke("update_item", { id, ...args, ...authArgs });
          itemFormDirty = false;
          closeModal();
          await Promise.all([refreshSingleItemSummary(id), refreshFiles(), syncGenerationAfterLocalMutation()]);
          await selectItem(id, true);
          resetAllPasswordVisibility();
          notify("Item moved to Shared Vault with fresh encryption.");
        }
      );
      return;
    }
    let savedId = id;
    if (id) await invoke("update_item", { id, ...args });
    else {
      const response = await invoke("add_item", args);
      savedId = response.id;
    }
    itemFormDirty = false;
    await Promise.all([refreshSingleItemSummary(savedId), syncGenerationAfterLocalMutation()]);
    await selectItem(savedId, true);
    resetAllPasswordVisibility();
    notify("Item saved with fresh encryption.");
  });
});

byId("delete-item").addEventListener("click", () => {
  requestDelete(byId("delete-item"), async () => {
    if (!currentItem) return;
    const deletedId = currentItem.id;
    try {
      await invoke("delete_item", { id: deletedId });
      scrubDetail();
      if (pagedVaultMode) {
        itemsById.delete(deletedId);
        await queryPagedVaultViewport({ includeSidebarMetrics: true, resetScroll: false });
      } else {
        removeLocalItemSummary(deletedId);
        renderSidebar();
        renderItems();
      }
      await syncGenerationAfterLocalMutation();
    } catch (error) { notify(friendlyError(error), true); }
  });
});

byId("file-parent-filter").addEventListener("input", populateFileParentSelect);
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

byId("invite-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const folderId = byId("invite-folder").value;
  if (!folderId) {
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
  const outPath = pathValue("invite-output");
  if (!outPath) {
    notify("Choose where to save the encrypted invite file.", true);
    return;
  }
  const memberLabel = byId("invite-label").value;
  openSharedStepUpModal(
    "Invite Member to Shared Vault",
    `Confirm your Master Password to seal an encrypted Shared Vault invite for ${memberLabel}.`,
    "Verify Master Password & Create Invite",
    "Creating invite…",
    async (authArgs) => {
      await invoke("invite_folder_member", { folderId, memberLabel, recipient, outPath, ...authArgs });
      closeModal();
      await refreshFolders();
      notify("Encrypted invite written.");
    }
  );
});

byId("revoke-member-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const folderId = byId("revoke-member-folder").value;
  if (!folderId) {
    notify("Create a shared folder first.", true);
    return;
  }
  const memberFingerprint = byId("revoke-member-fingerprint").value.trim();
  if (!memberFingerprint) {
    notify("Enter the member public-key fingerprint to revoke.", true);
    return;
  }
  const outPath = pathValue("revoke-member-output");
  if (!outPath) {
    notify("Choose where to save the rotated shared-folder bundle.", true);
    return;
  }
  openSharedStepUpModal(
    "Revoke Member & Rotate Folder Key",
    "Revoking a member rotates the Shared Vault key epoch and re-wraps access for remaining members. Confirm your Master Password to continue.",
    "Verify Master Password & Revoke",
    "Rotating folder key…",
    async (authArgs) => {
      await invoke("revoke_folder_member", { folderId, memberFingerprint, outPath, ...authArgs });
      closeModal();
      byId("revoke-member-fingerprint").value = "";
      setPathInput("revoke-member-output", "");
      await refreshFolders();
      notify("Member revoked and rotated folder bundle written.");
    }
  );
});

byId("shared-step-up-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!pendingSharedStepUp) return;
  const { busyLabel, operation } = pendingSharedStepUp;
  await runForm(event.target, busyLabel, async () => {
    await operation(currentAuthArgs());
  });
});

byId("accept-invite-action").addEventListener("click", async () => {
  const inputPath = await invoke("choose_file", { prompt: "Choose a Coyote folder invite" });
  if (!inputPath) return;
  try { await invoke("accept_folder_invite", { inputPath }); await refreshFolders(); notify("Folder invite accepted."); } catch (error) { notify(friendlyError(error), true); }
});

document.querySelectorAll("[data-close-modal]").forEach((button) => button.addEventListener("click", () => closeModal()));
byId("modal-backdrop").addEventListener("click", (event) => {
  if (event.target === byId("modal-backdrop")) closeModal();
});

// --- Security Modals: Biometrics, YubiKey, .key Backup, Password Rotation & Slot Removal ---

byId("enable-biometric-open").addEventListener("click", () => {
  byId("bio-device-label").value = defaultDeviceLabel();
  byId("bio-advanced-yubikey").checked = false;
  byId("bio-yubikey-fields").hidden = true;
  byId("bio-new-hw-mode").value = "otp2";
  byId("bio-new-serial").value = "";
  byId("enable-biometric-title").textContent = `Enable ${biometricName()}`;
  byId("enable-biometric-form").querySelector("button[type=submit]").textContent = `Verify & Enable ${biometricName()}`;
  openModal("enable-biometric-modal", "enable-biometric-form");
});
byId("bio-advanced-yubikey").addEventListener("change", () => {
  byId("bio-yubikey-fields").hidden = !byId("bio-advanced-yubikey").checked;
});
byId("enable-biometric-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, `Enabling ${biometricName()}…`, async () => {
    const mode = byId("bio-new-hw-mode").value;
    const advanced = byId("bio-advanced-yubikey").checked;
    await invoke("enroll_biometric", {
      deviceLabel: byId("bio-device-label").value,
      ...currentAuthArgs(),
      yubikeySlot: advanced && mode !== "fido2" ? Number(mode.slice(-1)) : null,
      yubikeyFido2: advanced && mode === "fido2",
      newYubikeySerial: advanced ? serialArgument("bio-new-serial") : null,
      newFido2Pin: advanced ? byId("bio-new-fido-pin").value || null : null
    });
    closeModal();
    await Promise.all([inspectSelectedProfile(), refreshSlots()]);
    notify(`${biometricName()} enabled.`);
  });
});

byId("add-yubikey-open").addEventListener("click", () => {
  byId("new-yubikey-label").value = "My YubiKey";
  byId("new-yubikey-mode").value = "otp2";
  byId("new-yubikey-pin-row").hidden = true;
  byId("new-yubikey-serial").value = "";
  openModal("add-yubikey-modal", "add-yubikey-form");
});
byId("new-yubikey-mode").addEventListener("change", () => {
  byId("new-yubikey-pin-row").hidden = byId("new-yubikey-mode").value !== "fido2";
});
byId("add-yubikey-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Adding YubiKey…", async () => {
    const mode = byId("new-yubikey-mode").value;
    await invoke("add_unlock_slot", {
      label: byId("new-yubikey-label").value,
      ...currentAuthArgs(),
      newKeyfilePath: null,
      generateKeyfile: false,
      reuseCurrentKeyfiles: true,
      yubikeySlot: mode === "fido2" ? null : Number(mode.slice(-1)),
      yubikeyFido2: mode === "fido2",
      newYubikeySerial: serialArgument("new-yubikey-serial"),
      newFido2Pin: byId("new-yubikey-fido-pin").value || null
    });
    closeModal();
    await Promise.all([refreshSlots(), inspectSelectedProfile()]);
    notify("YubiKey unlock method added.");
  });
});

byId("backup-slot-open").addEventListener("click", () => {
  setPathInput("backup-keyfile-path", "");
  byId("backup-keyfile-warning").hidden = true;
  openModal("backup-keyfile-modal", "backup-keyfile-form");
});
byId("backup-keyfile-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const path = pathValue("backup-keyfile-path");
  if (!path) {
    notify("Choose where to save the Backup Keyfile (.key) outside your Vault Data Folder.", true);
    return;
  }
  await runForm(event.target, "Exporting .key Backup…", async () => {
    await invoke("export_device_key_backup", {
      ...currentAuthArgs(),
      outPath: path
    });
    closeModal();
    notify("Verified 512-bit .key backup saved. Store it separately from this computer and your Vault Data Folder.");
  });
});

byId("rotate-password-open").addEventListener("click", () => openModal("rotate-password-modal", "rotate-password-form"));
byId("rotate-password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = byId("rotate-new-password").value;
  if (password !== byId("rotate-confirm-password").value) {
    notify("The new Master Password entries do not match.", true);
    return;
  }
  await runForm(event.target, "Changing Master Password…", async () => {
    await invoke("rotate_master_password", { ...currentAuthArgs(), newPassword: password });
    closeModal();
    await Promise.all([refreshStatus(), refreshSlots()]);
    notify("Master Password changed. Your printed CYQ1 Recovery Kit stays valid with zero reprint needed.");
  });
});

byId("remove-slot-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!removeTarget) return;
  await runForm(event.target, "Removing unlock method…", async () => {
    await invoke("revoke_slot", {
      slotId: removeTarget.slot_id,
      allowActive: Boolean(removeTarget.active),
      biometric: removeTarget.label.startsWith("biometric:"),
      ...currentAuthArgs()
    });
    removeTarget = null;
    closeModal();
    await Promise.all([refreshStatus(), inspectSelectedProfile(), refreshSlots()]);
    notify("Unlock method removed.");
  });
});

byId("change-current-keyfile").addEventListener("click", () => {
  manualCurrentKeyfileOverride = true;
  setPathInput("current-keyfile", "");
  configureCurrentAuth();
});

async function syncSharedFolder(folderId) {
  const sharedDir = await invoke("choose_folder", { prompt: "Choose the shared sync folder on iCloud, Dropbox, OneDrive, Syncthing, or a NAS" });
  if (!sharedDir) return;
  try {
    const response = await invoke("sync_data_directory", { folderId, sharedDir });
    await refreshAll();
    const skipped = response.report.skipped_invalid > 0 ? ` Skipped ${response.report.skipped_invalid} invalid or stale peer shard(s).` : "";
    notify(`Shared folder sync complete: ${response.report.inserted} new, ${response.report.merged} merged, ${response.report.unchanged} unchanged.${skipped}`);
  } catch (error) { notify(friendlyError(error), true); }
}
byId("folder-sync-dir-action").addEventListener("click", () => {
  if (!byId("folder-sync-id").value) { notify("Create a shared folder first.", true); return; }
  syncSharedFolder(byId("folder-sync-id").value);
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
    event.preventDefault();
    handleEscape();
    return;
  }
  if (event.key !== "Tab" || event.metaKey || event.ctrlKey || event.altKey) return;
  if (event.target === byId("item-tag-entry") && event.target.value.trim()) commitTagInput();
  event.preventDefault();
  event.stopPropagation();
  const visibleModals = document.querySelectorAll(".modal-backdrop:not([hidden]) .modal:not([hidden])");
  const aliasPopoverOpen = byId("alias-popover") && !byId("alias-popover").hidden;
  const container = visibleModals.length
    ? visibleModals.item(visibleModals.length - 1)
    : aliasPopoverOpen
      ? byId("alias-popover")
      : byId("app");
  const candidates = container.querySelectorAll("input:not([disabled]):not([type=hidden]):not([readonly]), button:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex=\"0\"]:not([disabled])");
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

// --- Immutable 37-Byte CYQ1 Preview, Camera Scanner & Connect Vault Data Folder ---

let currentRecoveryQr = null;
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
  byId("recovery-vault-name").textContent = activeProfileTitle();
  byId("recovery-created").textContent = `Viewed ${new Date().toLocaleDateString()}`;
  byId("recovery-mode-badge").textContent = "Immutable 37-Byte CYQ1 · Zero Password Material";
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
  if (fromEmergency) {
    byId("emergency-keyfile-modal").hidden = true;
    if (onboardingRecoveryQr) {
      openModal("recovery-qr-preview-modal");
      renderRecoveryQr(onboardingRecoveryQr);
      return;
    }
  }
  byId("recovery-tradeoff-ack").checked = false;
  byId("recovery-generate-submit").disabled = true;
  openModal("recovery-qr-generate-modal", "recovery-qr-generate-form");
}

byId("recovery-qr-open").addEventListener("click", () => openRecoveryGenerator(false));
byId("emergency-qr-open").addEventListener("click", () => openRecoveryGenerator(true));
byId("recovery-tradeoff-ack").addEventListener("change", () => { byId("recovery-generate-submit").disabled = !byId("recovery-tradeoff-ack").checked; });

byId("recovery-qr-generate-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!byId("recovery-tradeoff-ack").checked) return;
  await runForm(event.target, "Preparing CYQ1 Kit…", async () => {
    const response = await invoke("generate_recovery_qr", currentAuthArgs());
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
  if (currentRecoveryQr) await copy_secret(currentRecoveryQr.grouped_code, "CYQ1 Recovery Kit code copied; clipboard clears automatically.");
});
byId("save-recovery-png").addEventListener("click", async () => {
  if (!currentRecoveryQr) return;
  const button = byId("save-recovery-png");
  button.disabled = true;
  const sheet = document.createElement("canvas");
  sheet.width = 800;
  sheet.height = 1040;
  const context = sheet.getContext("2d");
  try {
    if (!context) throw new Error("Canvas rendering is unavailable.");
    context.fillStyle = "#ffffff";
    context.fillRect(0, 0, sheet.width, sheet.height);
    context.fillStyle = "#111111";
    context.textAlign = "center";
    context.font = "bold 28px sans-serif";
    context.fillText("Coyote Immutable CYQ1 Recovery Kit", 400, 52);
    context.font = "18px sans-serif";
    context.fillText(activeProfileTitle(), 400, 88);
    context.font = "14px sans-serif";
    context.fillText(`Printed ${new Date().toLocaleDateString()} · 37-Byte CYQ1`, 400, 116);
    context.font = "bold 16px sans-serif";
    context.fillText("Zero Password Material · Use With Vault Data Folder + Master Password", 400, 146);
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
    context.fillText("Store separately from this computer and your Vault Data Folder. Valid across Master Password changes.", 400, 1000);
    const outPath = await invoke("choose_save_file", { defaultName: "coyote-recovery-qr.png", prompt: "Save Recovery QR Sheet (.png) — outside your Vault Data Folder", enforceDefaultExtension: true });
    if (outPath) {
      const pngBase64 = sheet.toDataURL("image/png").split(",").pop() || "";
      await invoke("save_recovery_png", { outPath, pngBase64 });
      notify("Recovery QR image saved. Store it off this computer and outside your Vault Data Folder.");
    }
  } catch (error) {
    notify(friendlyError(error), true);
  } finally {
    if (context) context.clearRect(0, 0, sheet.width, sheet.height);
    sheet.width = 1;
    sheet.height = 1;
    button.disabled = false;
  }
});
byId("finish-recovery-preview").addEventListener("click", async () => {
  const needsFinalize = pendingRotatedKitNeedsFinalize;
  closeModal();
  if (needsFinalize && sessionState === "unlocked") {
    await finalizeRotatedRecoveryKitIfNeeded();
  }
});

function normalizedRecoveryCode(value) {
  let upper = value.trim().toUpperCase();
  if (upper.length > 60 && upper.startsWith("CYQ1")) upper = upper.slice(4);
  return upper.replace(/[\s\-:]/g, "");
}

byId("unlock-use-file").addEventListener("click", () => {
  document.querySelector('#keyfile-ready [data-target="unlock-keyfile"][data-picker="open"]')?.click();
});
byId("clear-unlock-keyfile").addEventListener("click", () => {
  setPathInput("unlock-keyfile", "");
  setPathInput("current-keyfile", "");
  renderAuth();
});

async function decodeWithBarcodeDetector(dataUrl) {
  if (!window.BarcodeDetector) throw new Error("BarcodeDetector is unavailable; enter the printed 12-group code instead.");
  const image = new Image();
  try {
    image.src = dataUrl;
    await image.decode();
    const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
    const results = await detector.detect(image);
    const values = results.map((result) => result.rawValue).filter((value) => typeof value === "string");
    const value = values.find((entry) => normalizedRecoveryCode(entry).length === 60 || entry.toUpperCase().includes("CYQ1")) || values[0];
    if (!value) throw new Error("No QR code was found in this image.");
    return value;
  } finally {
    image.src = "";
  }
}

async function acceptScannedConnectCode(code) {
  byId("connect-recovery-key").value = code;
  const valid = await validateConnectRecoveryKey();
  if (valid) {
    stopRecoveryCamera();
    notify("CYQ1 Recovery QR scanned and CRC-verified.");
  } else {
    byId("connect-recovery-key").value = "";
    notify("The image did not contain a valid CYQ1 Recovery Code.", true);
  }
}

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
        byId("recovery-camera-status").textContent = "Live camera QR decoding is unavailable in this WebView. Use Scan QR Image or type the printed code.";
        byId("recovery-camera-status").hidden = false;
        return;
      }
      if (decoded) {
        await acceptScannedConnectCode(decoded);
        return;
      }
    }
  } catch (_error) {
    byId("recovery-camera-status").textContent = "Camera scan is still looking. Scan QR Image or typed code also works.";
    byId("recovery-camera-status").hidden = false;
  } finally {
    recoveryScanBusy = false;
  }
  if (recoveryStream) recoveryScanTimer = setTimeout(scanRecoveryFrame, 400);
}

// --- Workspace Views, Sidebar & Inspector ---

const CATEGORY_VIEWS = [
  ["login", "Logins", "login-symbol"], ["payment_card", "Payment Cards", "card-symbol"],
  ["secure_note", "Secure Notes", "note-symbol"], ["identity", "Identities", "identity-symbol"],
  ["ssh_key", "SSH Keys", "key-symbol"], ["api_credential", "API Credentials", "api-symbol"],
  ["files", "Encrypted Files", "file-symbol"]
];
let allPersonalFolders = [];
let activeScope = { kind: "all", id: null };
const quickFilters = new Set();
let filteredItems = [];
let lookoutReport = null;
let lookoutFilter = "all";
let desktopPreferences = {
  last_profile_id: null,
  clipboard_clear_seconds: 30,
  sidebar_collapsed: false,
  sort_by: "title_asc",
  lock_requires_password: false,
  theme_mode: "system",
  keep_in_background: true,
  auto_lock_seconds: 1200,
  fixed_lock_seconds: 0,
  lock_on_window_close: false,
  lock_on_screen_lock: true,
  master_password_cadence_seconds: 2592000,
  secret_access_amber_cue: true,
  secret_access_sound_cue: true,
  secret_access_chime: "system_beep",
  item_icon_seeds: {}
};
let availableSystemChimes = [{ id: "system_beep", label: "System Beep" }];

function syncActivityCueControls() {
  const soundToggle = byId("pref-sound-activity-cue");
  const chimeSelect = byId("pref-activity-chime");
  const previewBtn = byId("preview-activity-chime");
  const soundEnabled = soundToggle ? soundToggle.checked : desktopPreferences.secret_access_sound_cue !== false;
  if (chimeSelect) chimeSelect.disabled = !soundEnabled;
  if (previewBtn) previewBtn.disabled = !soundEnabled;
}

function populateSystemChimeSelect(chimes) {
  const select = byId("pref-activity-chime");
  if (!select) return;
  const list = Array.isArray(chimes) && chimes.length > 0
    ? chimes.filter((entry) => entry && typeof entry.id === "string" && entry.id.length > 0)
    : [{ id: "system_beep", label: "System Beep" }];
  availableSystemChimes = list.length > 0 ? list : [{ id: "system_beep", label: "System Beep" }];
  clearChildren(select);
  for (const entry of availableSystemChimes) {
    const opt = document.createElement("option");
    opt.value = entry.id;
    opt.textContent = entry.label || entry.id;
    select.append(opt);
  }
  const desired = desktopPreferences.secret_access_chime;
  if (desired && availableSystemChimes.some((entry) => entry.id === desired)) {
    select.value = desired;
  } else if (availableSystemChimes[0]) {
    select.value = availableSystemChimes[0].id;
    desktopPreferences.secret_access_chime = availableSystemChimes[0].id;
  }
  syncActivityCueControls();
}

function resolvedTheme(mode) {
  if (mode === "light" || mode === "dark") return mode;
  return window.matchMedia?.("(prefers-color-scheme: light)")?.matches ? "light" : "dark";
}

function applyThemeMode(mode) {
  const normalized = ["system", "dark", "light"].includes(mode) ? mode : "system";
  const effective = resolvedTheme(normalized);
  if (document.documentElement) {
    document.documentElement.dataset.theme = effective;
    document.documentElement.dataset.themeMode = normalized;
  }
  document.querySelectorAll("#theme-switcher [data-theme-mode]").forEach((button) => {
    const selected = button.dataset.themeMode === normalized;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-pressed", String(selected));
  });
  if (byId("pref-theme")) byId("pref-theme").value = normalized;
}

function itemTotalBytes(item) {
  if (!item) return 0;
  if (typeof item.total_size_bytes === "number" && Number.isFinite(item.total_size_bytes)) {
    return item.total_size_bytes;
  }
  const attached = allFiles
    .filter((file) => file.parent_id === item.id && file.trashed_at_unix == null)
    .reduce((sum, file) => sum + Number(file.byte_len || 0), 0);
  const logical = (item.title?.length || 0) + (item.username?.length || 0) + (item.url?.length || 0) + (item.notes?.length || 0);
  return attached + logical;
}

function itemExpiresAtUnix(item) {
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

function isItemExpired(item, nowUnix = Math.floor(Date.now() / 1000)) {
  const expiresAt = itemExpiresAtUnix(item);
  return expiresAt !== null && expiresAt <= nowUnix;
}

function extractUrlHost(rawUrl) {
  if (!rawUrl) return "";
  const trimmed = String(rawUrl).trim().toLocaleLowerCase();
  if (!trimmed || isBareUrlSchemeOnly(trimmed)) return "";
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

function itemTypeSearchAliases(itemType) {
  return ({
    login: "login password account website site",
    payment_card: "card payment credit debit visa mastercard amex",
    secure_note: "note secure memo",
    identity: "identity passport ssn address person profile",
    ssh_key: "ssh key ed25519 ecdsa nistp256 nistp384 pubkey keypair",
    api_credential: "api token key credential secret access"
  })[itemType] || "item";
}

function tokenizeWords(text) {
  if (!text) return [];
  return String(text)
    .toLocaleLowerCase()
    .split(/[^\p{L}\p{N}._-]+/u)
    .filter(Boolean);
}

const personalFolderNameById = new Map();
const sharedFolderNameById = new Map();

function syncFolderNameCaches() {
  personalFolderNameById.clear();
  for (const folder of allPersonalFolders) {
    personalFolderNameById.set(folder.folder_id, folder.name);
  }
  sharedFolderNameById.clear();
  for (const folder of allFolders) {
    sharedFolderNameById.set(folder.folder_id, folder.name);
  }
}

function buildIndexedEntryForItem(item) {
  const titleLower = (item.title || "").toLocaleLowerCase();
  const titleWords = tokenizeWords(titleLower);
  const urlLower = (item.url || "").toLocaleLowerCase();
  const hostLower = extractUrlHost(item.url);
  const hostParts = hostLower.split(".").filter(Boolean);
  const usernameLower = (item.username || "").toLocaleLowerCase();
  const subtitleLower = (item.subtitle || "").toLocaleLowerCase();
  const tagsLower = (item.tags || []).map((tag) => String(tag).toLocaleLowerCase());
  const personalLower = item.personal_folder_id
    ? (personalFolderNameById.get(item.personal_folder_id) || personalFolderName(item.personal_folder_id)).toLocaleLowerCase()
    : "";
  const sharedLower = item.folder_id
    ? (sharedFolderNameById.get(item.folder_id) || folderName(item.folder_id)).toLocaleLowerCase()
    : "";
  const folderLower = `${personalLower} ${sharedLower}`.trim();
  const customLabels = Array.isArray(item.custom_field_labels)
    ? item.custom_field_labels
    : (item.custom_fields || []).map((field) => field.label || "");
  const customLabelsLower = customLabels.join(" ").toLocaleLowerCase();
  const typeAliases = `${itemTypeLabel(item.item_type).toLocaleLowerCase()} ${itemTypeSearchAliases(item.item_type)}`;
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

function adjustSidebarMetricsForItem(item, delta) {
  if (!item) return;
  if (item.trashed_at_unix != null) {
    sidebarMetrics.trashCount = Math.max(0, sidebarMetrics.trashCount + delta);
    return;
  }
  sidebarMetrics.activeCount = Math.max(0, sidebarMetrics.activeCount + delta);
  if (item.favorite) {
    sidebarMetrics.favoriteCount = Math.max(0, sidebarMetrics.favoriteCount + delta);
  }
  const prevCat = sidebarMetrics.byCategory.get(item.item_type) || 0;
  sidebarMetrics.byCategory.set(item.item_type, Math.max(0, prevCat + delta));
  if (item.personal_folder_id) {
    const prevPf = sidebarMetrics.byPersonalFolder.get(item.personal_folder_id) || 0;
    sidebarMetrics.byPersonalFolder.set(item.personal_folder_id, Math.max(0, prevPf + delta));
  }
  for (const tag of item.tags || []) {
    const nextCount = (sidebarMetrics.tagCounts.get(tag) || 0) + delta;
    if (nextCount <= 0) sidebarMetrics.tagCounts.delete(tag);
    else sidebarMetrics.tagCounts.set(tag, nextCount);
  }
}

function finalizeSortedSidebarTags() {
  sidebarMetrics.sortedTags = [...sidebarMetrics.tagCounts.entries()]
    .sort(([left], [right]) => TITLE_COLLATOR.compare(left, right));
}

function registerIncomingLinksForItem(item) {
  for (const targetId of item.linked_item_ids || []) {
    let sources = incomingLinksById.get(targetId);
    if (!sources) {
      sources = [];
      incomingLinksById.set(targetId, sources);
    }
    if (!sources.includes(item.id)) sources.push(item.id);
  }
}

function unregisterIncomingLinksForItem(item) {
  for (const targetId of item?.linked_item_ids || []) {
    const sources = incomingLinksById.get(targetId);
    if (!sources) continue;
    const filtered = sources.filter((sourceId) => sourceId !== item.id);
    if (filtered.length === 0) incomingLinksById.delete(targetId);
    else incomingLinksById.set(targetId, filtered);
  }
}

function rebuildSearchIndex() {
  syncFolderNameCaches();
  itemsById.clear();
  itemArrayIndexById.clear();
  incomingLinksById.clear();
  indexedEntries = new Array(allItems.length);
  sidebarMetrics = {
    activeCount: 0,
    favoriteCount: 0,
    trashCount: 0,
    byCategory: new Map(),
    byPersonalFolder: new Map(),
    tagCounts: new Map(),
    sortedTags: []
  };
  for (let idx = 0; idx < allItems.length; idx += 1) {
    const item = allItems[idx];
    itemsById.set(item.id, item);
    itemArrayIndexById.set(item.id, idx);
    indexedEntries[idx] = buildIndexedEntryForItem(item);
    adjustSidebarMetricsForItem(item, 1);
    registerIncomingLinksForItem(item);
  }
  finalizeSortedSidebarTags();
  cachedSortOrder = { sortBy: "", indices: [] };
}

function upsertLocalItemSummary(summary) {
  if (!summary?.id) return;
  if (itemsById.size !== allItems.length || indexedEntries.length !== allItems.length) {
    rebuildSearchIndex();
  }
  const existingIdx = itemArrayIndexById.get(summary.id);
  const nextEntry = buildIndexedEntryForItem(summary);
  if (existingIdx !== undefined) {
    const previous = allItems[existingIdx];
    adjustSidebarMetricsForItem(previous, -1);
    unregisterIncomingLinksForItem(previous);
    allItems[existingIdx] = summary;
    indexedEntries[existingIdx] = nextEntry;
  } else {
    const newIdx = allItems.length;
    allItems.push(summary);
    indexedEntries.push(nextEntry);
    itemArrayIndexById.set(summary.id, newIdx);
  }
  itemsById.set(summary.id, summary);
  adjustSidebarMetricsForItem(summary, 1);
  registerIncomingLinksForItem(summary);
  finalizeSortedSidebarTags();
  cachedSortOrder = { sortBy: "", indices: [] };
}

function removeLocalItemSummary(id) {
  if (!id) return;
  if (itemsById.size !== allItems.length || indexedEntries.length !== allItems.length) {
    rebuildSearchIndex();
  }
  const existingIdx = itemArrayIndexById.get(id);
  if (existingIdx === undefined) return;
  const previous = allItems[existingIdx];
  adjustSidebarMetricsForItem(previous, -1);
  unregisterIncomingLinksForItem(previous);
  allItems.splice(existingIdx, 1);
  indexedEntries.splice(existingIdx, 1);
  itemsById.delete(id);
  itemArrayIndexById.delete(id);
  for (let idx = existingIdx; idx < allItems.length; idx += 1) {
    itemArrayIndexById.set(allItems[idx].id, idx);
  }
  finalizeSortedSidebarTags();
  cachedSortOrder = { sortBy: "", indices: [] };
}

function parseSearchQuery(rawQuery) {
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

function scoreIndexedEntry(item, entry, parsed, nowUnix, excludeExpiredByDefault = false) {
  if (!entry) return -1;
  const expired = isItemExpired(item, nowUnix);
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
let clipboardGeneration = 0;
let clipboardExpiresAt = 0;
let clipboardUiTimer = null;
let compactWindow = false;
let miniAlwaysOnTop = true;
const revealedInspectorFields = new Map();
let typePickerIndex = 0;
let generatorMode = "password";
let generatorValue = "";
let generatorAlphabetSize = 1;
let generatorTargetId = null;
let quickAccessIndex = 0;
let quickAccessResults = [];

function svgIcon(symbol) {
  const template = byId("collapse-sidebar").querySelector("svg");
  const svg = template.cloneNode(false);
  svg.setAttribute("aria-hidden", "true");
  const use = template.querySelector("use").cloneNode(false);
  use.setAttribute("href", `#${symbol}`);
  svg.append(use);
  return svg;
}

function personalFolderName(id) {
  return personalFolderNameById.get(id)
    || allPersonalFolders.find((folder) => folder.folder_id === id)?.name
    || "Unfiled";
}

const KNOWN_WEBSITE_BRANDS = [
  [["github.com", "githubusercontent.com"], { symbol: "brand-github-symbol", monogram: "GH", keywords: ["github"], bg: "rgba(36, 41, 47, 0.92)", fg: "#f0f6fc", border: "rgba(240, 246, 252, 0.24)" }],
  [["youtube.com", "youtu.be"], { symbol: "brand-youtube-symbol", monogram: "YT", keywords: ["youtube"], bg: "rgba(239, 68, 68, 0.2)", fg: "#f87171", border: "rgba(248, 113, 113, 0.34)" }],
  [["google.com", "gmail.com", "googleapis.com"], { symbol: "brand-google-symbol", monogram: "G", keywords: ["google", "gmail"], bg: "rgba(66, 133, 244, 0.18)", fg: "#8ab4f8", border: "rgba(138, 180, 248, 0.32)" }],
  [["apple.com", "icloud.com", "me.com"], { symbol: "brand-apple-symbol", monogram: "AP", keywords: ["apple", "icloud"], bg: "rgba(31, 35, 43, 0.94)", fg: "#f5f5f7", border: "rgba(245, 245, 247, 0.24)" }],
  [["microsoft.com", "live.com", "outlook.com", "office.com", "azure.com", "hotmail.com"], { symbol: "brand-microsoft-symbol", monogram: "MS", keywords: ["microsoft", "outlook", "azure"], bg: "rgba(0, 164, 239, 0.18)", fg: "#63c7ff", border: "rgba(99, 199, 255, 0.32)" }],
  [["cloudflare.com", "workers.dev", "pages.dev"], { symbol: "brand-cloudflare-symbol", monogram: "CF", keywords: ["cloudflare"], bg: "rgba(246, 130, 31, 0.18)", fg: "#fb923c", border: "rgba(251, 146, 60, 0.32)" }],
  [["gitlab.com"], { symbol: "brand-gitlab-symbol", monogram: "GL", keywords: ["gitlab"], bg: "rgba(252, 109, 38, 0.18)", fg: "#fb923c", border: "rgba(251, 146, 60, 0.32)" }],
  [["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "aws.amazon.com"], { symbol: "brand-amazon-symbol", monogram: "AW", keywords: ["amazon", "aws"], bg: "rgba(255, 153, 0, 0.18)", fg: "#fbbf24", border: "rgba(251, 191, 36, 0.32)" }],
  [["stripe.com"], { symbol: "brand-stripe-symbol", monogram: "S", keywords: ["stripe"], bg: "rgba(99, 91, 255, 0.2)", fg: "#a5b4fc", border: "rgba(165, 180, 252, 0.34)" }],
  [["proton.me", "protonmail.com", "protonvpn.com"], { symbol: "brand-proton-symbol", monogram: "P", keywords: ["proton", "protonmail"], bg: "rgba(109, 74, 255, 0.2)", fg: "#c4b5fd", border: "rgba(196, 181, 253, 0.34)" }],
  [["simplelogin.io", "8shield.net", "slmail.me"], { monogram: "SL", keywords: ["simplelogin"], bg: "rgba(236, 72, 153, 0.18)", fg: "#f472b6", border: "rgba(244, 114, 182, 0.32)" }],
  [["discord.com", "discordapp.com"], { symbol: "brand-discord-symbol", monogram: "DC", keywords: ["discord"], bg: "rgba(88, 101, 242, 0.2)", fg: "#93c5fd", border: "rgba(147, 197, 253, 0.32)" }],
  [["slack.com"], { symbol: "brand-slack-symbol", monogram: "SL", keywords: ["slack"], bg: "rgba(224, 30, 90, 0.18)", fg: "#f472b6", border: "rgba(244, 114, 182, 0.3)" }],
  [["openai.com", "chatgpt.com"], { symbol: "brand-openai-symbol", monogram: "AI", keywords: ["openai", "chatgpt"], bg: "rgba(16, 163, 127, 0.18)", fg: "#34d399", border: "rgba(52, 211, 153, 0.32)" }],
  [["anthropic.com", "claude.ai"], { monogram: "CL", keywords: ["anthropic", "claude"], bg: "rgba(217, 119, 87, 0.2)", fg: "#fdba74", border: "rgba(253, 186, 116, 0.32)" }],
  [["netflix.com"], { monogram: "N", keywords: ["netflix"], bg: "rgba(229, 9, 20, 0.2)", fg: "#f87171", border: "rgba(248, 113, 113, 0.34)" }],
  [["spotify.com"], { symbol: "brand-spotify-symbol", monogram: "SP", keywords: ["spotify"], bg: "rgba(29, 185, 84, 0.18)", fg: "#4ade80", border: "rgba(74, 222, 128, 0.32)" }],
  [["linear.app"], { monogram: "LN", keywords: ["linear"], bg: "rgba(94, 106, 210, 0.2)", fg: "#a5b4fc", border: "rgba(165, 180, 252, 0.32)" }],
  [["figma.com"], { monogram: "FG", keywords: ["figma"], bg: "rgba(162, 89, 255, 0.18)", fg: "#c4b5fd", border: "rgba(196, 181, 253, 0.32)" }],
  [["notion.so"], { monogram: "N", keywords: ["notion"], bg: "rgba(148, 163, 184, 0.18)", fg: "#e2e8f0", border: "rgba(226, 232, 240, 0.28)" }],
  [["dropbox.com"], { monogram: "DB", keywords: ["dropbox"], bg: "rgba(0, 97, 255, 0.19)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["vercel.com"], { monogram: "▲", keywords: ["vercel"], bg: "rgba(23, 25, 34, 0.94)", fg: "#f8fafc", border: "rgba(248, 250, 252, 0.22)" }],
  [["tailscale.com"], { monogram: "TS", keywords: ["tailscale"], bg: "rgba(56, 189, 248, 0.18)", fg: "#7dd3fc", border: "rgba(125, 211, 252, 0.3)" }],
  [["docker.com"], { monogram: "DK", keywords: ["docker"], bg: "rgba(13, 183, 237, 0.18)", fg: "#38bdf8", border: "rgba(56, 189, 248, 0.32)" }],
  [["paypal.com"], { monogram: "PP", keywords: ["paypal"], bg: "rgba(0, 112, 186, 0.2)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["reddit.com"], { symbol: "brand-reddit-symbol", monogram: "RD", keywords: ["reddit"], bg: "rgba(255, 69, 0, 0.19)", fg: "#fb923c", border: "rgba(251, 146, 60, 0.32)" }],
  [["linkedin.com"], { monogram: "in", keywords: ["linkedin"], bg: "rgba(10, 102, 194, 0.22)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["x.com", "twitter.com"], { symbol: "brand-x-symbol", monogram: "X", keywords: ["twitter"], bg: "rgba(24, 27, 34, 0.94)", fg: "#f1f5f9", border: "rgba(241, 245, 249, 0.22)" }],
  [["fastmail.com"], { monogram: "FM", keywords: ["fastmail"], bg: "rgba(59, 130, 246, 0.2)", fg: "#93c5fd", border: "rgba(147, 197, 253, 0.32)" }],
  [["bitbucket.org"], { monogram: "BB", keywords: ["bitbucket"], bg: "rgba(38, 132, 255, 0.19)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["digitalocean.com"], { monogram: "DO", keywords: ["digitalocean"], bg: "rgba(0, 128, 255, 0.19)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["instagram.com"], { monogram: "IG", keywords: ["instagram"], bg: "rgba(225, 48, 108, 0.2)", fg: "#f472b6", border: "rgba(244, 114, 182, 0.34)" }],
  [["facebook.com", "meta.com"], { monogram: "FB", keywords: ["facebook", "meta"], bg: "rgba(24, 119, 242, 0.2)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["twitch.tv"], { monogram: "TW", keywords: ["twitch"], bg: "rgba(145, 70, 255, 0.2)", fg: "#c084fc", border: "rgba(192, 132, 252, 0.34)" }],
  [["steampowered.com", "steamcommunity.com"], { monogram: "ST", keywords: ["steam"], bg: "rgba(30, 58, 95, 0.85)", fg: "#93c5fd", border: "rgba(147, 197, 253, 0.3)" }],
  [["chase.com"], { monogram: "CH", keywords: ["chase"], bg: "rgba(17, 122, 202, 0.22)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["coinbase.com"], { monogram: "CB", keywords: ["coinbase"], bg: "rgba(0, 82, 255, 0.22)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["supabase.com"], { monogram: "SB", keywords: ["supabase"], bg: "rgba(62, 207, 142, 0.18)", fg: "#34d399", border: "rgba(52, 211, 153, 0.32)" }],
  [["crates.io", "rust-lang.org"], { monogram: "RS", keywords: ["crates", "rust"], bg: "rgba(217, 119, 6, 0.2)", fg: "#fbbf24", border: "rgba(251, 191, 36, 0.32)" }],
  [["npmjs.com"], { monogram: "NP", keywords: ["npm"], bg: "rgba(203, 56, 55, 0.2)", fg: "#f87171", border: "rgba(248, 113, 113, 0.32)" }],
  [["atlassian.com", "jira.com"], { monogram: "AT", keywords: ["atlassian", "jira"], bg: "rgba(0, 82, 204, 0.22)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["zoom.us"], { monogram: "ZM", keywords: ["zoom"], bg: "rgba(45, 140, 255, 0.2)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["adobe.com"], { monogram: "Ad", keywords: ["adobe"], bg: "rgba(250, 15, 0, 0.2)", fg: "#f87171", border: "rgba(248, 113, 113, 0.32)" }]
];

const DOMAIN_MONOGRAM_PALETTES = [
  { bg: "rgba(99, 102, 241, 0.2)", fg: "#a5b4fc", border: "rgba(165, 180, 252, 0.32)" },
  { bg: "rgba(16, 185, 129, 0.18)", fg: "#34d399", border: "rgba(52, 211, 153, 0.3)" },
  { bg: "rgba(245, 158, 11, 0.18)", fg: "#fbbf24", border: "rgba(251, 191, 36, 0.3)" },
  { bg: "rgba(139, 92, 246, 0.2)", fg: "#c4b5fd", border: "rgba(196, 181, 253, 0.32)" },
  { bg: "rgba(14, 165, 233, 0.18)", fg: "#38bdf8", border: "rgba(56, 189, 248, 0.3)" },
  { bg: "rgba(244, 63, 94, 0.18)", fg: "#fb7185", border: "rgba(251, 113, 133, 0.3)" },
  { bg: "rgba(59, 130, 246, 0.2)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" },
  { bg: "rgba(20, 184, 166, 0.18)", fg: "#2dd4bf", border: "rgba(45, 212, 191, 0.3)" },
  { bg: "rgba(236, 72, 153, 0.19)", fg: "#f472b6", border: "rgba(244, 114, 182, 0.32)" },
  { bg: "rgba(249, 115, 22, 0.19)", fg: "#fb923c", border: "rgba(251, 146, 60, 0.32)" },
  { bg: "rgba(6, 182, 212, 0.19)", fg: "#22d3ee", border: "rgba(34, 211, 238, 0.32)" },
  { bg: "rgba(132, 204, 22, 0.18)", fg: "#a3e635", border: "rgba(163, 230, 53, 0.3)" },
  { bg: "rgba(168, 85, 247, 0.2)", fg: "#d8b4fe", border: "rgba(216, 180, 254, 0.32)" },
  { bg: "rgba(234, 179, 8, 0.18)", fg: "#fde047", border: "rgba(253, 224, 71, 0.3)" },
  { bg: "rgba(56, 189, 248, 0.22)", fg: "#bae6fd", border: "rgba(186, 230, 253, 0.34)" },
  { bg: "rgba(244, 114, 182, 0.2)", fg: "#fbcfe8", border: "rgba(251, 207, 232, 0.34)" }
];

const GENERIC_SUBDOMAINS = new Set([
  "www", "accounts", "account", "login", "signin", "sso", "id", "auth",
  "app", "my", "portal", "mail", "webmail", "api", "console", "dashboard", "admin"
]);

function fnv1aHash(text) {
  let hash = 2166136261;
  const str = String(text || "");
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  return hash >>> 0;
}

function deriveMonogramFromLabel(rawLabel) {
  const words = String(rawLabel || "")
    .trim()
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean);
  if (words.length >= 2) {
    const first = [...words[0]][0] || "";
    const second = [...words[1]][0] || "";
    const pair = `${first}${second}`.toUpperCase();
    if (pair) return pair;
  }
  if (words.length === 1) {
    const chars = [...words[0]];
    if (chars.length >= 2) return `${chars[0]}${chars[1]}`.toUpperCase();
    if (chars.length === 1) return chars[0].toUpperCase();
  }
  return "";
}

function registrableBrandToken(host) {
  const labels = String(host || "")
    .split(".")
    .map((part) => part.trim())
    .filter(Boolean);
  while (labels.length > 2 && GENERIC_SUBDOMAINS.has(labels[0])) {
    labels.shift();
  }
  if (labels.length === 0) return "";
  if (labels.length >= 3 && labels[labels.length - 1].length === 2 && labels[labels.length - 2].length <= 3) {
    return labels[labels.length - 3];
  }
  return labels.length >= 2 ? labels[labels.length - 2] : labels[0];
}

function itemIconVariantSeed(itemId) {
  if (!itemId) return 0;
  const raw = desktopPreferences?.item_icon_seeds?.[itemId];
  return Number.isInteger(raw) && raw > 0 ? raw : 0;
}

function applySeedVariantToDescriptor(base, seed, fallbackTitle = "", fallbackSymbol = "globe-symbol") {
  if (!seed || seed <= 0) return base;
  const paletteIdx = (fnv1aHash(base.host || fallbackTitle || base.monogram || "coyote") + seed * 5) % DOMAIN_MONOGRAM_PALETTES.length;
  const palette = DOMAIN_MONOGRAM_PALETTES[paletteIdx];
  const baseTwo = base.monogram || deriveMonogramFromLabel(fallbackTitle || base.host) || "★";
  const singleInitial = [...baseTwo][0] || "★";
  const titleCasePair = baseTwo.length >= 2 ? `${baseTwo[0]}${baseTwo.slice(1).toLowerCase()}` : baseTwo;
  const stylePhase = seed % 4;
  if (stylePhase === 1) {
    return {
      host: base.host,
      ...(base.symbol ? { symbol: base.symbol } : { monogram: baseTwo }),
      ...palette
    };
  }
  if (stylePhase === 2) {
    return { host: base.host, monogram: baseTwo, ...palette };
  }
  if (stylePhase === 3) {
    return { host: base.host, monogram: singleInitial, ...palette };
  }
  return {
    host: base.host,
    ...(base.symbol ? { monogram: titleCasePair } : { symbol: fallbackSymbol }),
    ...palette
  };
}

function resolveWebsiteBrand(rawUrl, allowGenericDomainMonogram = true, itemTitle = "", variantSeed = 0) {
  const host = extractUrlHost(rawUrl);
  const titleLower = String(itemTitle || "").trim().toLocaleLowerCase();
  const titleTokens = tokenizeWords(titleLower);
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

function defaultTypeSymbol(type) {
  return ({
    login: "login-symbol",
    payment_card: "card-symbol",
    secure_note: "note-symbol",
    identity: "identity-symbol",
    ssh_key: "key-symbol",
    api_credential: "api-symbol"
  })[type] || "file-symbol";
}

function applyAvatarToElement(avatar, type, large = false, itemOrUrl = null) {
  const rawUrl = typeof itemOrUrl === "string" ? itemOrUrl : (itemOrUrl?.url || "");
  const itemTitle = typeof itemOrUrl === "object" && itemOrUrl ? (itemOrUrl.title || "") : "";
  const itemId = typeof itemOrUrl === "object" && itemOrUrl ? (itemOrUrl.id || "") : "";
  const variantSeed = itemIconVariantSeed(itemId);
  const typeSymbol = defaultTypeSymbol(type);

  let brand = ["login", "api_credential"].includes(type)
    ? resolveWebsiteBrand(
        rawUrl,
        type === "login" || Boolean(extractUrlHost(rawUrl)),
        itemTitle,
        variantSeed
      )
    : null;

  if (!brand && variantSeed > 0) {
    const fallbackMonogram = deriveMonogramFromLabel(itemTitle) || itemTypeLabel(type).slice(0, 2).toUpperCase();
    const basePalette = DOMAIN_MONOGRAM_PALETTES[fnv1aHash(itemId || itemTitle || type) % DOMAIN_MONOGRAM_PALETTES.length];
    brand = applySeedVariantToDescriptor(
      { host: type, symbol: typeSymbol, monogram: fallbackMonogram, ...basePalette },
      variantSeed,
      itemTitle,
      typeSymbol
    );
  }

  clearChildren(avatar);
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
      avatar.append(svgIcon(brand.symbol));
    } else {
      const span = document.createElement("span");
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
    avatar.append(svgIcon(typeSymbol));
  }
  if (large) avatar.setAttribute("aria-label", itemTypeLabel(type));
  return avatar;
}

async function regenerateCurrentItemIcon() {
  if (!currentItem || currentItem.trashed_at_unix != null || sessionState !== "unlocked") return;
  closeInspectorMenu();
  const itemId = currentItem.id;
  const nextSeed = (itemIconVariantSeed(itemId) % 16) + 1;
  const nextSeeds = {
    ...(desktopPreferences.item_icon_seeds || {}),
    [itemId]: nextSeed
  };
  await savePreferences({ item_icon_seeds: nextSeeds });
  if (currentItem?.id === itemId && sessionState === "unlocked") {
    applyAvatarToElement(byId("inspector-icon"), currentItem.item_type, false, currentItem);
    const activeRowAvatar = byId("item-list")?.querySelector(`[data-item-id="${itemId}"] .item-avatar`);
    if (activeRowAvatar) {
      applyAvatarToElement(activeRowAvatar, currentItem.item_type, false, currentItem);
    }
    notify("Icon style regenerated.");
  }
}

function itemAvatar(type, large = false, itemOrUrl = null) {
  const avatar = document.createElement("div");
  return applyAvatarToElement(avatar, type, large, itemOrUrl);
}

function formatTag(tag) {
  return `#${String(tag).replace(/^#+/, "")}`;
}

function scopeLabel() {
  if (activeScope.kind === "trash") return "Trash";
  if (activeScope.kind === "favorites") return "Favorites";
  if (activeScope.kind === "category") return CATEGORY_VIEWS.find(([type]) => type === activeScope.id)?.[1] || "Items";
  if (activeScope.kind === "personal") return `Folder: ${personalFolderName(activeScope.id)}`;
  if (activeScope.kind === "shared") return `Shared: ${folderName(activeScope.id)}`;
  if (activeScope.kind === "tag") return `Tag: ${formatTag(activeScope.id)}`;
  return "All Items";
}

function closeFolderContextMenu() {
  const menu = byId("folder-context-menu");
  if (menu) {
    menu.hidden = true;
    clearChildren(menu);
  }
  if (activeFolderMenuTrigger) {
    activeFolderMenuTrigger.setAttribute("aria-expanded", "false");
    activeFolderMenuTrigger = null;
  }
  if (activeFolderMenuRow) {
    activeFolderMenuRow.classList.remove("menu-open");
    activeFolderMenuRow = null;
  }
  activeFolderMenuTarget = null;
}

function openDeletePersonalFolderModal(folder) {
  if (!folder || sessionState !== "unlocked") return;
  byId("delete-personal-folder-id").value = folder.folder_id;
  byId("delete-personal-folder-title").textContent = `Delete "${folder.name}"?`;
  byId("delete-personal-folder-copy").textContent = `"${folder.name}" will be removed. Any items inside it are never deleted—they stay safely encrypted in All Items.`;
  openModal("delete-personal-folder-modal");
}

function openFolderContextMenu(folder, anchorPoint = null, triggerBtn = null, rowEl = null) {
  if (sessionState !== "unlocked" || !folder) return;
  const menu = byId("folder-context-menu");
  if (!menu) return;
  if (!menu.hidden && activeFolderMenuTarget?.folder_id === folder.folder_id && !anchorPoint && activeFolderMenuTrigger === triggerBtn) {
    closeFolderContextMenu();
    return;
  }
  closeFolderContextMenu();
  closeInspectorMenu();
  closeNewItemMenu();
  closeVaultSwitcherMenu();
  activeFolderMenuTarget = folder;
  activeFolderMenuTrigger = triggerBtn || null;
  activeFolderMenuRow = rowEl || null;
  if (activeFolderMenuTrigger) activeFolderMenuTrigger.setAttribute("aria-expanded", "true");
  if (activeFolderMenuRow) activeFolderMenuRow.classList.add("menu-open");

  const addMenuAction = (label, symbol, handler, danger = false) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.setAttribute("role", "menuitem");
    if (danger) btn.className = "menu-danger";
    btn.append(svgIcon(symbol));
    const span = document.createElement("span");
    span.textContent = label;
    btn.append(span);
    btn.addEventListener("click", (event) => {
      event.stopPropagation();
      closeFolderContextMenu();
      handler();
    });
    menu.append(btn);
  };

  addMenuAction("Rename Folder…", "edit-pencil-symbol", () => openPersonalFolder(folder));
  const divider = document.createElement("div");
  divider.className = "menu-divider";
  divider.setAttribute("role", "separator");
  menu.append(divider);
  addMenuAction("Delete Folder…", "trash-symbol", () => openDeletePersonalFolderModal(folder), true);

  const rect = triggerBtn?.getBoundingClientRect?.() || rowEl?.getBoundingClientRect?.() || { left: 180, bottom: 200, right: 210, top: 172 };
  const viewportWidth = Number(window.innerWidth) || 1100;
  const viewportHeight = Number(window.innerHeight) || 760;
  const rawX = anchorPoint ? anchorPoint.x : Math.max(12, rect.right - 8);
  const rawY = anchorPoint ? anchorPoint.y : rect.bottom + 4;
  menu.style.left = `${Math.max(10, Math.min(rawX, viewportWidth - 210))}px`;
  menu.style.top = `${Math.max(10, Math.min(rawY, viewportHeight - 140))}px`;
  menu.hidden = false;
  menu.querySelector('button[role="menuitem"]')?.focus();
}

function renderSidebar() {
  if (!pagedVaultMode && itemsById.size !== allItems.length) {
    rebuildSearchIndex();
  } else {
    syncFolderNameCaches();
  }
  closeFolderContextMenu();
  byId("all-count").textContent = String(sidebarMetrics.activeCount);
  byId("favorite-count").textContent = String(sidebarMetrics.favoriteCount);
  byId("trash-count").textContent = String(sidebarMetrics.trashCount);
  const categoryNav = byId("category-nav");
  clearChildren(categoryNav);
  for (const [type, label, symbol] of CATEGORY_VIEWS) {
    const button = makeButton("", () => {
      if (type === "files") guardUnsavedItemDraft(() => showView("files"));
      else setActiveScope("category", type);
    });
    button.title = label;
    button.dataset.category = type;
    button.classList.add(`category-${type}`);
    button.classList.toggle("active", type !== "files" && activeScope.kind === "category" && activeScope.id === type && currentView === "vault");
    button.append(svgIcon(symbol));
    const text = document.createElement("span");
    text.textContent = label;
    const count = document.createElement("span");
    count.className = "count-pill";
    count.textContent = String(type === "files" ? allFiles.length : (sidebarMetrics.byCategory.get(type) || 0));
    button.append(text, count);
    categoryNav.append(button);
  }
  const personalNav = byId("personal-folder-nav");
  clearChildren(personalNav);
  for (const folder of allPersonalFolders) {
    const selected = activeScope.kind === "personal" && activeScope.id === folder.folder_id && currentView === "vault";
    const row = document.createElement("div");
    row.className = `nav-folder-row${selected ? " active" : ""}`;
    row.dataset.personalFolderId = folder.folder_id;

    const button = makeButton("", () => setActiveScope("personal", folder.folder_id), "nav-folder-select");
    button.classList.toggle("active", selected);
    button.title = folder.name;
    button.append(svgIcon("folder-symbol"));
    const text = document.createElement("span");
    text.textContent = folder.name;
    const count = document.createElement("span");
    count.className = "count-pill";
    count.textContent = String(sidebarMetrics.byPersonalFolder.get(folder.folder_id) || 0);
    button.append(text, count);

    const moreBtn = document.createElement("button");
    moreBtn.type = "button";
    moreBtn.className = "folder-more-btn";
    moreBtn.title = `Folder options for ${folder.name}`;
    moreBtn.setAttribute("aria-label", `Folder options for ${folder.name}`);
    moreBtn.setAttribute("aria-haspopup", "menu");
    moreBtn.setAttribute("aria-expanded", "false");
    moreBtn.append(svgIcon("more-dots-symbol"));
    moreBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      openFolderContextMenu(folder, null, moreBtn, row);
    });
    button.addEventListener("contextmenu", (event) => {
      event.preventDefault();
      openFolderContextMenu(folder, { x: event.clientX, y: event.clientY }, moreBtn, row);
    });

    row.append(button, moreBtn);
    personalNav.append(row);
  }
  const sharedNav = byId("shared-folder-nav");
  clearChildren(sharedNav);
  for (const folder of allFolders) {
    const selected = activeScope.kind === "shared" && activeScope.id === folder.folder_id && currentView === "vault";
    const button = makeButton("", () => setActiveScope("shared", folder.folder_id));
    button.title = `${folder.name} · ${folder.member_count} members`;
    button.classList.toggle("active", selected);
    button.append(svgIcon("shield-symbol"));
    const text = document.createElement("span");
    text.textContent = folder.name;
    const count = document.createElement("span");
    count.className = "count-pill";
    count.textContent = String(folder.member_count);
    button.append(text, count);
    sharedNav.append(button);
  }
  byId("manage-sharing").hidden = activeScope.kind !== "shared";
  const tagNav = byId("tag-nav");
  clearChildren(tagNav);
  for (const [tag, countValue] of sidebarMetrics.sortedTags) {
    const button = makeButton("", () => setActiveScope("tag", tag));
    button.title = formatTag(tag);
    button.classList.toggle("active", activeScope.kind === "tag" && activeScope.id === tag && currentView === "vault");
    button.append(svgIcon("tag-symbol"));
    const text = document.createElement("span");
    text.textContent = formatTag(tag);
    const count = document.createElement("span");
    count.className = "count-pill";
    count.textContent = String(countValue);
    button.append(text, count);
    tagNav.append(button);
  }
  document.querySelectorAll("#navigation [data-view]").forEach((button) => {
    const selected = button.dataset.view === currentView && (currentView !== "vault" || (button.dataset.scope || "all") === (activeScope.kind === "favorites" ? "favorites" : ["all", "trash"].includes(activeScope.kind) ? activeScope.kind : "none"));
    button.classList.toggle("active", selected);
  });
  document.querySelectorAll("[data-view=security]").forEach((button) => button.classList.toggle("active", currentView === "security"));
}

function setActiveScope(kind, id = null, skipUnsavedGuard = false) {
  if (!skipUnsavedGuard && hasDirtyOpenItemForm()) {
    guardUnsavedItemDraft(() => setActiveScope(kind, id, true));
    return;
  }
  const crossingTrashBoundary = (activeScope.kind === "trash") !== (kind === "trash");
  activeScope = { kind, id };
  if (crossingTrashBoundary && byId("item-form")?.hidden) {
    scrubDetail();
  }
  if (pagedVaultMode) {
    pagedWindowItems.clear();
    clearChildren(byId("item-list"));
    if (byId("empty-trash")) byId("empty-trash").hidden = kind !== "trash";
  }
  quickFilters.clear();
  byId("item-search").value = "";
  closeNewItemMenu();
  closeFolderContextMenu();
  showView("vault");
  updateNewItemSplitButton();
  renderSidebar();
  renderItems();
}

function compareIdsAscii(leftId, rightId) {
  return leftId < rightId ? -1 : leftId > rightId ? 1 : 0;
}

function compareItemsBySortOrder(a, b) {
  const titleOrder = () => TITLE_COLLATOR.compare(a.title || "", b.title || "") || compareIdsAscii(a.id, b.id);
  if (activeScope.kind === "trash") {
    return (b.trashed_at_unix || 0) - (a.trashed_at_unix || 0) || titleOrder();
  }
  switch (desktopPreferences.sort_by) {
    case "title_desc":
      return TITLE_COLLATOR.compare(b.title || "", a.title || "") || compareIdsAscii(a.id, b.id);
    case "updated_desc":
      return b.updated_at_unix - a.updated_at_unix || titleOrder();
    case "updated_asc":
      return a.updated_at_unix - b.updated_at_unix || titleOrder();
    case "type_asc":
      return TITLE_COLLATOR.compare(itemTypeLabel(a.item_type), itemTypeLabel(b.item_type)) || titleOrder();
    case "size_desc":
      return itemTotalBytes(b) - itemTotalBytes(a) || titleOrder();
    case "size_asc":
      return itemTotalBytes(a) - itemTotalBytes(b) || titleOrder();
    default:
      return titleOrder();
  }
}

function ensureCachedSortOrder() {
  if (indexedEntries.length !== allItems.length || itemsById.size !== allItems.length) {
    rebuildSearchIndex();
  }
  const sortModeKey = activeScope.kind === "trash"
    ? "trash_desc"
    : (desktopPreferences.sort_by || "title_asc");
  if (cachedSortOrder.sortBy === sortModeKey && cachedSortOrder.indices.length === allItems.length) {
    return cachedSortOrder.indices;
  }
  const indices = Array.from({ length: allItems.length }, (_, idx) => idx);
  indices.sort((leftIdx, rightIdx) => compareItemsBySortOrder(allItems[leftIdx], allItems[rightIdx]));
  cachedSortOrder = { sortBy: sortModeKey, indices };
  return indices;
}

function filteredVaultItems() {
  const orderedIndices = ensureCachedSortOrder();
  const parsed = parseSearchQuery(byId("item-search").value);
  const nowUnix = Math.floor(Date.now() / 1000);
  const hideExpired = quickFilters.has("active_only");
  const wantTrash = activeScope.kind === "trash";
  const reqFav = quickFilters.has("favorites");
  const reqTotp = quickFilters.has("totp");
  const reqFiles = quickFilters.has("files");

  if (!parsed.hasQuery) {
    const matched = [];
    for (let pos = 0; pos < orderedIndices.length; pos += 1) {
      const item = allItems[orderedIndices[pos]];
      if (wantTrash !== (item.trashed_at_unix != null)) continue;
      const scopeMatch = activeScope.kind === "all" || wantTrash ||
        (activeScope.kind === "favorites" && item.favorite) ||
        (activeScope.kind === "category" && item.item_type === activeScope.id) ||
        (activeScope.kind === "personal" && item.personal_folder_id === activeScope.id) ||
        (activeScope.kind === "shared" && item.folder_id === activeScope.id) ||
        (activeScope.kind === "tag" && (item.tags || []).includes(activeScope.id));
      if (!scopeMatch) continue;
      if (reqFav && !item.favorite) continue;
      if (reqTotp && !item.has_totp) continue;
      if (reqFiles && !(item.attachment_count > 0)) continue;
      if (hideExpired && isItemExpired(item, nowUnix)) continue;
      matched.push(item);
    }
    return matched;
  }

  const scored = [];
  for (let pos = 0; pos < orderedIndices.length; pos += 1) {
    const idx = orderedIndices[pos];
    const item = allItems[idx];
    if (wantTrash !== (item.trashed_at_unix != null)) continue;
    const scopeMatch = activeScope.kind === "all" || wantTrash ||
      (activeScope.kind === "favorites" && item.favorite) ||
      (activeScope.kind === "category" && item.item_type === activeScope.id) ||
      (activeScope.kind === "personal" && item.personal_folder_id === activeScope.id) ||
      (activeScope.kind === "shared" && item.folder_id === activeScope.id) ||
      (activeScope.kind === "tag" && (item.tags || []).includes(activeScope.id));
    if (!scopeMatch) continue;
    if (reqFav && !item.favorite) continue;
    if (reqTotp && !item.has_totp) continue;
    if (reqFiles && !(item.attachment_count > 0)) continue;
    if (hideExpired && isItemExpired(item, nowUnix)) continue;
    const score = scoreIndexedEntry(item, indexedEntries[idx], parsed, nowUnix, hideExpired);
    if (score >= 0) scored.push({ item, score });
  }
  scored.sort((left, right) => right.score - left.score);
  return scored.map((entry) => entry.item);
}

async function copySshPublicKey(id) {
  try {
    const response = await invoke("get_item", { id, reveal: false });
    if (sessionState !== "unlocked") return;
    await copyPublicText(response.item.details?.public_key || "", "Public key copied.");
  } catch (error) { notify(friendlyError(error), true); }
}

function resetSearchAndFilters() {
  byId("item-search").value = "";
  quickFilters.clear();
  activeScope = { kind: "all", id: null };
  closeNewItemMenu();
  updateNewItemSplitButton();
  renderSidebar();
  renderItems();
}

async function refreshPersonalFolders(options = {}) {
  const epoch = workspaceEpoch;
  const seq = ++personalFoldersRefreshSeq;
  const response = await invoke("list_personal_folders");
  if (epoch !== workspaceEpoch || seq !== personalFoldersRefreshSeq || sessionState !== "unlocked") return;
  allPersonalFolders = Array.isArray(response.folders) ? response.folders : [];
  syncFolderNameCaches();
  if (!options.deferRender) {
    if (!pagedVaultMode) {
      rebuildSearchIndex();
    }
    renderSidebar();
  }
}

function apiExpiryInput() {
  const value = byId("api-expires-date").value;
  if (!value) return null;
  const timestamp = Date.parse(`${value}T23:59:59Z`);
  if (!Number.isFinite(timestamp)) throw new Error("Choose a valid expiration date.");
  return Math.floor(timestamp / 1000);
}

function setApiExpiry(timestamp) {
  const date = Number.isFinite(timestamp) ? new Date(timestamp * 1000) : null;
  byId("api-expires-date").value = date ? `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, "0")}-${String(date.getUTCDate()).padStart(2, "0")}` : "";
}

function tagsInput() {
  commitTagInput();
  return currentTags.slice();
}

function copyFieldNameForInput(input) {
  const direct = ({ "item-password": "primary_secret", "card-number": "primary_secret", "identity-id": "primary_secret", "ssh-private-key": "primary_secret", "card-cvv": "card_cvv", "card-pin": "card_pin", "item-notes": "primary_secret" })[input.id];
  if (direct) return direct;
  const row = input.closest(".custom-field-row");
  return row?.dataset.existingIndex === undefined ? null : { custom_field: { index: Number(row.dataset.existingIndex) } };
}

async function copyItemSecret(id, field, label) {
  try {
    const countdown = await invoke("copy_item_secret", { id, field });
    startClipboardCountdown(countdown);
    notify(`${label}. Clipboard clears in ${countdown.clear_after_secs} seconds.`);
    checkVelocityAfterSecretAccess();
    return true;
  } catch (error) { notify(friendlyError(error), true); return false; }
}

function startClipboardCountdown(view) {
  if (clipboardUiTimer) clearInterval(clipboardUiTimer);
  copyGeneration += 1;
  activeRustClipboardGeneration = Number(view.generation || 0);
  clipboardGeneration = Math.max(view.generation, copyGeneration);
  clipboardExpiresAt = Date.now() + view.clear_after_secs * 1000;
  const update = () => {
    const remaining = Math.max(0, Math.ceil((clipboardExpiresAt - Date.now()) / 1000));
    byId("clipboard-timer-pill").hidden = remaining <= 0 || sessionState !== "unlocked";
    byId("clipboard-timer-label").textContent = `Clipboard clears in ${remaining}s`;
    byId("clipboard-ring").style.strokeDashoffset = String(81.68 * (1 - remaining / view.clear_after_secs));
    if (remaining <= 0) {
      clearInterval(clipboardUiTimer);
      clipboardUiTimer = null;
    }
  };
  update();
  clipboardUiTimer = setInterval(update, 1000);
}

function hideClipboardCountdown() {
  if (clipboardUiTimer) clearInterval(clipboardUiTimer);
  clipboardUiTimer = null;
  activeRustClipboardGeneration = 0;
  clipboardGeneration += 1;
  byId("clipboard-timer-pill").hidden = true;
  byId("clipboard-timer-label").textContent = "";
}

async function copyTotpFor(id) {
  try {
    const snapshot = await invoke("generate_totp", { id });
    await copy_secret(snapshot.code, `2FA code copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`);
    checkVelocityAfterSecretAccess();
  } catch (error) { notify(friendlyError(error), true); }
}

function renderOrganizationControls() {
  const lockedToShared = Boolean(currentItem?.folder_id);
  const shared = lockedToShared || Boolean(byId("item-folder").value);
  byId("item-personal-folder").disabled = shared;
  byId("item-personal-folder").title = shared ? "Items in a Shared Folder cannot also belong to a Personal Folder." : "";
  byId("item-folder").disabled = lockedToShared;
  byId("item-folder").title = lockedToShared ? "Shared-folder items stay in their folder; delete and re-add to move out." : "";
}

function openItemComposer(type = "login") {
  const personalFolderId = activeScope.kind === "personal" ? activeScope.id : "";
  const sharedFolderId = activeScope.kind === "shared" ? activeScope.id : "";
  scrubDetail();
  itemFormHydrated = true;
  byId("vault-empty").hidden = true;
  byId("vault-content").hidden = false;
  byId("item-type").value = type;
  byId("item-personal-folder").value = personalFolderId;
  byId("item-folder").value = sharedFolderId;
  byId("item-url").value = type === "login" ? HTTPS_PREFIX : "";
  byId("item-password").placeholder = "Enter or generate a password";
  byId("item-form").hidden = false;
  byId("empty-detail").hidden = true;
  byId("inspector-content").hidden = true;
  byId("composer-title").textContent = `New ${itemTypeFullLabel(type)}`;
  renderTypeFields();
  renderTagChips();
  itemFormDirty = false;
  byId("item-title").focus();
}

function highlightTypePicker() {
  const buttons = [...document.querySelectorAll("#item-type-grid [data-new-type]")];
  buttons.forEach((button, index) => button.classList.toggle("keyboard-active", index === typePickerIndex));
  buttons[typePickerIndex]?.focus();
}

function editCurrentItem() {
  if (!currentItem || currentItem.trashed_at_unix != null || sessionState !== "unlocked") return;
  fillCurrentItemForm();
  byId("inspector-content").hidden = true;
  byId("item-form").hidden = false;
  byId("empty-detail").hidden = true;
  byId("composer-title").textContent = `Edit ${currentItem.title}`;
  renderTypeFields();
  renderTagChips();
  itemFormDirty = false;
  byId("item-title").focus();
}

function inspectorField(label, options = {}) {
  const row = document.createElement("div");
  row.className = "inspector-field";
  row.tabIndex = 0;
  row.setAttribute("role", "button");
  row.setAttribute("aria-label", `Copy ${label}`);
  const labelElement = document.createElement("span");
  labelElement.className = "inspector-field-label";
  labelElement.textContent = label;
  if (options.status) labelElement.append(makeBadge(options.status));
  const value = document.createElement("span");
  value.className = `inspector-field-value${options.secret ? " masked" : ""}${options.code ? " code" : ""}`;
  const itemId = currentItem.id;
  const revealed = options.secret ? revealedInspectorFields.get(options.fieldKey) : null;
  value.textContent = revealed || options.display || (options.secret ? "••••••••••••" : options.value || "");
  const indicator = document.createElement("span");
  indicator.className = "field-copy-indicator";
  indicator.textContent = "Copy";
  const actions = document.createElement("div");
  actions.className = "inspector-field-actions";
  actions.append(indicator);
  row.append(labelElement, value, actions);
  const copy = async () => {
    const generation = detailGeneration;
    let copied = false;
    if (options.secret && !revealedInspectorFields.has(options.fieldKey)) copied = await copyItemSecret(itemId, options.field, `${label} copied`);
    else if (options.secret) copied = await copy_secret(revealedInspectorFields.get(options.fieldKey), `${label} copied.`);
    else copied = await copyPublicText(options.value, `${label} copied.`);
    if (!copied || generation !== detailGeneration || currentItem?.id !== itemId || sessionState !== "unlocked") return;
    indicator.textContent = "✓ Copied";
    row.classList.add("copied");
    setTimeout(() => { indicator.textContent = "Copy"; row.classList.remove("copied"); }, 1500);
  };
  row.addEventListener("click", copy);
  row.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); copy(); } });
  const largeType = makeButton("Aa", (event) => { event.stopPropagation(); showLargeType(label, options); }, "field-large-type");
  largeType.title = "Show in Large Type";
  largeType.setAttribute("aria-label", `${label} in Large Type`);
  actions.append(largeType);
  if (options.secret) {
    const eye = makeButton("", async (event) => {
      event.stopPropagation();
      const use = eye.querySelector("use");
      if (revealedInspectorFields.has(options.fieldKey)) {
        revealedInspectorFields.delete(options.fieldKey);
        value.textContent = options.display || "••••••••••••";
        value.classList.add("masked");
        use?.setAttribute("href", "#eye-open-symbol");
        eye.setAttribute("aria-label", `Reveal ${label}`);
        eye.title = `Reveal ${label}`;
        return;
      }
      const generation = detailGeneration;
      try {
        const secret = await invoke("reveal_item_secret", { id: itemId, field: options.field });
        checkVelocityAfterSecretAccess();
        if (generation !== detailGeneration || currentItem?.id !== itemId || sessionState !== "unlocked") return;
        revealedInspectorFields.set(options.fieldKey, secret);
        value.textContent = secret;
        value.classList.remove("masked");
        use?.setAttribute("href", "#eye-off-symbol");
        eye.setAttribute("aria-label", `Hide ${label}`);
        eye.title = `Hide ${label}`;
      } catch (error) { notify(friendlyError(error), true); }
    }, "field-eye");
    eye.append(svgIcon(revealed ? "eye-off-symbol" : "eye-open-symbol"));
    eye.setAttribute("aria-label", revealed ? `Hide ${label}` : `Reveal ${label}`);
    eye.title = revealed ? `Hide ${label}` : `Reveal ${label}`;
    if (revealed) value.classList.remove("masked");
    actions.append(eye);
  }
  return row;
}

function expiryDescription(timestamp) {
  if (!Number.isFinite(timestamp)) return { text: "No expiration", expired: false };
  const remaining = timestamp * 1000 - Date.now();
  const date = new Date(timestamp * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  if (remaining <= 0) return { text: `Expired · ${date}`, expired: true };
  if (remaining <= 30 * 86400000) return { text: `Expiring in ${Math.ceil(remaining / 86400000)} days · ${date}`, expired: false, soon: true };
  return { text: `Valid until ${date}`, expired: false, soon: false };
}

function cardExpiryStatus(month, year) {
  const current = new Date();
  const currentMonth = current.getUTCFullYear() * 12 + current.getUTCMonth();
  const cardMonth = Number(year) * 12 + Number(month) - 1;
  const label = `${String(month || "").padStart(2, "0")} / ${year || ""}`;
  return {
    value: `${cardMonth < currentMonth ? "Expired" : cardMonth <= currentMonth + 2 ? "Expires soon" : "Valid through"} · ${label}`,
    status: cardMonth < currentMonth ? "Expired" : cardMonth <= currentMonth + 2 ? "Expiring soon" : null
  };
}

function renderInspectorFields() {
  const fields = byId("inspector-fields");
  clearChildren(fields);
  const item = currentItem;
  const details = item.details || {};
  const add = (label, options) => fields.append(inspectorField(label, options));
  if (item.item_type === "login") {
    if (item.username) add("Username", { value: item.username });
    if (item.has_password) add("Password", { secret: true, field: "primary_secret", fieldKey: "password" });
  } else if (item.item_type === "payment_card") {
    if (details.cardholder_name) add("Cardholder", { value: details.cardholder_name });
    if (details.has_card_number || details.card_last4) add("Card number", { secret: true, field: "primary_secret", fieldKey: "card_number", display: `${details.brand ? `${details.brand} ` : ""}•••• •••• •••• ${details.card_last4 || "••••"}`, code: true });
    if (details.has_cvv) add("CVV", { secret: true, field: "card_cvv", fieldKey: "cvv" });
    if (details.has_pin) add("PIN", { secret: true, field: "card_pin", fieldKey: "pin" });
    if (details.expiry_month || details.expiry_year) { const expiry = cardExpiryStatus(details.expiry_month, details.expiry_year); add("Expires", { value: expiry.value, status: expiry.status }); }
    if (details.billing_zip) add("Billing ZIP", { value: details.billing_zip });
  } else if (item.item_type === "identity") {
    for (const [key, label] of [["full_name", "Full name"], ["email", "Email"], ["phone", "Phone"], ["company", "Company"], ["address_line1", "Address"], ["address_line2", "Address line 2"], ["city", "City"], ["state_or_region", "State / Region"], ["postal_code", "Postal code"], ["country", "Country"]]) if (details[key]) add(label, { value: details[key] });
    if (details.has_id_number) add("Government ID / Passport", { secret: true, field: "primary_secret", fieldKey: "identity_id" });
  } else if (item.item_type === "ssh_key") {
    if (details.key_type) add("Key type", { value: details.key_type });
    if (details.fingerprint) add("Fingerprint", { value: details.fingerprint, code: true });
    if (details.public_key) add("Public key", { value: details.public_key, code: true });
    if (details.has_private_key) add("Private key", { secret: true, field: "primary_secret", fieldKey: "private_key" });
  } else if (item.item_type === "api_credential") {
    if (item.username || details.access_key_id) add("Key ID / Client ID", { value: details.access_key_id || item.username });
    if (item.has_password) add("API Secret", { secret: true, field: "primary_secret", fieldKey: "password" });
    if (details.scope) add("Scope", { value: details.scope });
    if (details.expires_at_unix) { const expiry = expiryDescription(details.expires_at_unix); add("Expiration", { value: expiry.text, status: expiry.expired ? "Expired" : expiry.soon ? "Expiring soon" : null }); }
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

function renderInspectorAttachments() {
  if (!currentItem) return;
  const itemId = currentItem.id;
  const generation = detailGeneration;
  const isTrashed = currentItem.trashed_at_unix != null;
  if (isTrashed) {
    byId("item-attachments").hidden = true;
    clearChildren(byId("item-attachment-list"));
    return;
  }
  const files = allFiles.filter((file) => file.parent_id === itemId && file.trashed_at_unix == null);
  byId("item-attachments").hidden = false;
  const list = byId("item-attachment-list");
  clearChildren(list);
  for (const file of files) {
    const row = document.createElement("div");
    row.className = "attachment-row";
    row.append(svgIcon("file-symbol"));
    const description = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = file.filename;
    const size = document.createElement("small");
    size.textContent = formatBytes(file.byte_len);
    description.append(title, size);
    row.append(description, makeButton("Save Copy…", async () => {
      const destPath = await invoke("choose_save_file", { defaultName: file.filename, prompt: "Save a verified copy", enforceDefaultExtension: false });
      if (!destPath || sessionState !== "unlocked") return;
      try { await invoke("save_file", { fileId: file.id, destPath }); notify("Verified file saved."); } catch (error) { notify(friendlyError(error), true); }
    }), makeButton("Remove", (event) => requestDelete(event.currentTarget, async () => {
      try {
        await invoke("delete_file", { fileId: file.id });
        await Promise.all([refreshFiles(), refreshSingleItemSummary(itemId), syncGenerationAfterLocalMutation()]);
        if (generation === detailGeneration && currentItem?.id === itemId && sessionState === "unlocked") renderInspectorAttachments();
      } catch (error) { notify(friendlyError(error), true); }
    }), "danger"));
    list.append(row);
  }
  if (!files.length) {
    const empty = document.createElement("p");
    empty.className = "subtle-tip";
    empty.textContent = "No files attached. Keep important documents with this item.";
    list.append(empty);
  }
}

function renderInspector() {
  if (!currentItem) return;
  byId("inspector-content").hidden = false;
  byId("item-form").hidden = true;
  byId("empty-detail").hidden = true;
  byId("item-id").value = currentItem.id;
  byId("password-history-panel").hidden = !(currentItem.id && currentItem.password_history_count > 0);
  byId("password-history-panel").querySelector("summary").textContent = `Password history (${currentItem.password_history_count || 0})`;
  const avatar = byId("inspector-icon");
  applyAvatarToElement(avatar, currentItem.item_type, false, currentItem);
  byId("inspector-title").textContent = currentItem.title;
  byId("inspector-subtitle").textContent = currentItem.subtitle || currentItem.username || itemTypeLabel(currentItem.item_type);
  const badges = byId("inspector-badges");
  clearChildren(badges);
  badges.append(makeBadge(itemTypeLabel(currentItem.item_type)));
  if (isItemExpired(currentItem)) {
    const expiredBadge = makeBadge("Expired");
    expiredBadge.classList.add("expired-badge");
    badges.append(expiredBadge);
  }
  if (currentItem.personal_folder_id) badges.append(makeBadge(personalFolderName(currentItem.personal_folder_id)));
  if (currentItem.folder_id) badges.append(makeBadge(folderName(currentItem.folder_id)));
  for (const tag of currentItem.tags || []) badges.append(makeButton(formatTag(tag), () => setActiveScope("tag", tag), "tag-pill-link"));
  const isTrashed = currentItem.trashed_at_unix != null;
  if (byId("inspector-regenerate-icon")) byId("inspector-regenerate-icon").hidden = isTrashed;
  if (byId("menu-regenerate-icon")) byId("menu-regenerate-icon").hidden = isTrashed;
  byId("inspector-favorite").hidden = isTrashed;
  byId("inspector-favorite").setAttribute("aria-pressed", String(Boolean(currentItem.favorite)));
  byId("inspector-favorite").title = currentItem.favorite ? "Remove from Favorites" : "Add to Favorites";
  byId("inspector-export-public").hidden = currentItem.item_type !== "ssh_key" || !currentItem.details?.public_key;
  byId("inspector-trash-banner").hidden = !isTrashed;
  const primaryLabel = !isTrashed && primarySecretFieldKeyForItem(currentItem) ? primarySecretMenuLabel(currentItem) : null;
  const secondaryInfo = !isTrashed ? secondaryPublicMenuInfo(currentItem) : null;
  const hasTotpCopy = !isTrashed && Boolean(currentItem.has_totp);
  if (byId("menu-copy-primary")) {
    byId("menu-copy-primary").hidden = !primaryLabel;
    if (primaryLabel) byId("menu-copy-primary").textContent = primaryLabel;
  }
  if (byId("menu-copy-secondary")) {
    byId("menu-copy-secondary").hidden = !secondaryInfo;
    if (secondaryInfo) byId("menu-copy-secondary").textContent = secondaryInfo.label;
  }
  if (byId("menu-copy-totp")) {
    byId("menu-copy-totp").hidden = !hasTotpCopy;
  }
  if (byId("menu-copy-divider")) {
    byId("menu-copy-divider").hidden = !(primaryLabel || secondaryInfo || hasTotpCopy);
  }
  byId("menu-move-trash").hidden = isTrashed;
  byId("edit-item").hidden = isTrashed;
  byId("menu-open-browser").hidden = isTrashed || !currentItem.url;
  byId("menu-open-mini").hidden = isTrashed;
  byId("menu-attach-file").hidden = isTrashed;
  byId("attach-current-file").hidden = isTrashed;
  byId("large-type-menu").hidden = !itemHasLargeTypeValue();
  byId("inspector-trash-date").textContent = isTrashed ? `Moved to Trash on ${new Date(currentItem.trashed_at_unix * 1000).toLocaleString()}` : "";
  closeInspectorMenu();
  clearChildren(byId("inspector-metadata"));
  const metadata = document.createElement("span");
  metadata.textContent = `Updated ${new Date(currentItem.updated_at_unix * 1000).toLocaleString()} · Revision ${currentItem.revision} · Size ${formatBytes(itemTotalBytes(currentItem))}`;
  byId("inspector-metadata").append(metadata);
  renderInspectorFields();
  renderInspectorAttachments();
  renderLinkedItems();
}

function openPersonalFolder(folder = null) {
  byId("personal-folder-id").value = folder?.folder_id || "";
  byId("personal-folder-name").value = folder?.name || "";
  byId("personal-folder-title").textContent = folder ? "Rename Personal Folder" : "New Personal Folder";
  byId("personal-folder-description").textContent = folder ? "Only the encrypted folder name changes. Items stay exactly where they are." : "Organize your items without sharing them. Folder names are encrypted.";
  byId("personal-folder-form").querySelector("[type=submit]").textContent = folder ? "Rename folder" : "Create folder";
  openModal("personal-folder-modal");
}

async function savePreferences(changes) {
  const previous = desktopPreferences;
  const candidate = {
    last_profile_id: desktopPreferences.last_profile_id ?? null,
    clipboard_clear_seconds: desktopPreferences.clipboard_clear_seconds,
    sidebar_collapsed: desktopPreferences.sidebar_collapsed,
    sort_by: desktopPreferences.sort_by,
    lock_requires_password: desktopPreferences.lock_requires_password,
    theme_mode: desktopPreferences.theme_mode || "system",
    keep_in_background: desktopPreferences.keep_in_background !== false,
    auto_lock_seconds: desktopPreferences.auto_lock_seconds ?? 1200,
    fixed_lock_seconds: desktopPreferences.fixed_lock_seconds ?? 0,
    lock_on_window_close: Boolean(desktopPreferences.lock_on_window_close),
    lock_on_screen_lock: desktopPreferences.lock_on_screen_lock !== false,
    master_password_cadence_seconds: desktopPreferences.master_password_cadence_seconds || 2592000,
    secret_access_amber_cue: desktopPreferences.secret_access_amber_cue !== false,
    secret_access_sound_cue: desktopPreferences.secret_access_sound_cue !== false,
    secret_access_chime: desktopPreferences.secret_access_chime || availableSystemChimes[0]?.id || "system_beep",
    item_icon_seeds: desktopPreferences.item_icon_seeds || {},
    ...changes
  };
  desktopPreferences = candidate;
  applyThemeMode(desktopPreferences.theme_mode);
  try {
    desktopPreferences = await invoke("save_desktop_preferences", { preferences: candidate });
    applyThemeMode(desktopPreferences.theme_mode);
    byId("pref-clipboard").value = String(desktopPreferences.clipboard_clear_seconds);
    byId("pref-auto-lock").value = String(desktopPreferences.auto_lock_seconds ?? 1200);
    byId("pref-fixed-lock").value = String(desktopPreferences.fixed_lock_seconds ?? 0);
    if (byId("pref-lock-on-screen-lock")) byId("pref-lock-on-screen-lock").checked = desktopPreferences.lock_on_screen_lock !== false;
    if (byId("pref-master-password-cadence") && sessionState !== "unlocked") {
      byId("pref-master-password-cadence").value = String(desktopPreferences.master_password_cadence_seconds || 2592000);
    }
    byId("pref-lock-requires-password").checked = Boolean(desktopPreferences.lock_requires_password);
    byId("pref-keep-in-background").checked = desktopPreferences.keep_in_background !== false;
    byId("pref-lock-on-close").checked = Boolean(desktopPreferences.lock_on_window_close);
    if (byId("pref-amber-activity-cue")) byId("pref-amber-activity-cue").checked = desktopPreferences.secret_access_amber_cue !== false;
    if (byId("pref-sound-activity-cue")) byId("pref-sound-activity-cue").checked = desktopPreferences.secret_access_sound_cue !== false;
    if (byId("pref-activity-chime") && desktopPreferences.secret_access_chime) {
      if (availableSystemChimes.some((entry) => entry.id === desktopPreferences.secret_access_chime)) {
        byId("pref-activity-chime").value = desktopPreferences.secret_access_chime;
      }
    }
    syncActivityCueControls();
    byId("pref-sort").value = desktopPreferences.sort_by;
    byId("sort-items").value = desktopPreferences.sort_by;
    byId("app").classList.toggle("sidebar-collapsed", desktopPreferences.sidebar_collapsed);
    byId("collapse-sidebar").setAttribute("aria-label", desktopPreferences.sidebar_collapsed ? "Expand sidebar" : "Collapse sidebar");
    byId("collapse-sidebar").title = desktopPreferences.sidebar_collapsed ? "Expand sidebar" : "Collapse sidebar";
    renderSidebar();
  } catch (error) {
    desktopPreferences = previous;
    applyThemeMode(desktopPreferences.theme_mode);
    notify(friendlyError(error), true);
  }
}

function formatMasterPasswordCountdown(dueAtUnix) {
  const remainingSecs = Math.max(0, Number(dueAtUnix) - Math.floor(Date.now() / 1000));
  const hoursTotal = Math.max(1, Math.ceil(remainingSecs / 3600));
  if (hoursTotal >= 24) {
    const days = Math.floor(hoursTotal / 24);
    const hours = hoursTotal % 24;
    return hours > 0
      ? `${days} day${days === 1 ? "" : "s"}, ${hours} hour${hours === 1 ? "" : "s"}`
      : `${days} day${days === 1 ? "" : "s"}`;
  }
  return `${hoursTotal} hour${hoursTotal === 1 ? "" : "s"}`;
}

function openReverifyMasterPasswordModal(pendingCadenceSecs = null) {
  if (sessionState !== "unlocked") return;
  pendingCadenceAfterReverify = pendingCadenceSecs;
  const copy = byId("reverify-password-copy");
  if (copy) {
    copy.textContent = pendingCadenceSecs
      ? `Confirm your Master Password to apply the ${pendingCadenceSecs === 604800 ? "7-day (weekly)" : "30-day (monthly)"} periodic security schedule.`
      : "Confirm your Master Password to reset your periodic security check timer without locking your workspace.";
  }
  openModal("reverify-password-modal", "reverify-password-form");
}

async function applyMasterPasswordCadenceSelection(cadenceSecs) {
  const normalized = Number(cadenceSecs) === 604800 ? 604800 : 2592000;
  if (sessionState !== "unlocked") {
    await savePreferences({ master_password_cadence_seconds: normalized });
    return;
  }
  try {
    await invoke("set_master_password_cadence", {
      cadenceSecs: normalized,
      currentPassword: null,
      keyfilePaths: null,
      useYubikey: null,
      yubikeySerial: null,
      fido2Pin: null
    });
    await savePreferences({ master_password_cadence_seconds: normalized });
    await refreshStatus();
    notify(`Master Password requirement updated to every ${normalized === 604800 ? "week (7 days)" : "month (30 days)"}.`);
  } catch (error) {
    const msg = String(error);
    if (
      msg.includes("Confirm your Master Password") ||
      msg.includes("Step-Up") ||
      msg.includes("step_up_required")
    ) {
      openReverifyMasterPasswordModal(normalized);
      return;
    }
    if (byId("pref-master-password-cadence") && currentStatus?.master_password_cadence_secs) {
      byId("pref-master-password-cadence").value = String(currentStatus.master_password_cadence_secs);
    }
    notify(friendlyError(error), true);
  }
}

// --- Lookout, Password Generator & Quick Access ---

function issueLabel(issue) {
  return ({
    reused_password: "Reused password",
    weak_password: "Weak password",
    missing_two_factor: "Missing 2FA",
    expired: "Expired",
    expiring_soon: "Expiring soon",
    compromised_password: "Compromised password",
    site_breach: "Site breach",
    account_breach: "Email breach"
  })[issue] || "Review";
}

function lookoutMatches(item) {
  return lookoutFilter === "all" || (lookoutFilter === "expiring_or_expired" ? ["expired", "expiring_soon"].some((issue) => item.issues.includes(issue)) : item.issues.includes(lookoutFilter));
}

function breachPhaseLabel(phase) {
  return ({
    checking_passwords: "Checking passwords via k-anonymity / local dump…",
    checking_site_catalog: "Checking login domains against site breach catalog…",
    checking_accounts: "Checking account email addresses (paced)…",
    completed: "Data breach check complete",
    cancelled: "Data breach check cancelled",
    failed: "Data breach check stopped"
  })[phase] || "Checking data breaches…";
}

function renderBreachProgressPill() {
  const pill = byId("breach-audit-pill");
  if (!pill) return;
  if (!breachAuditStatus || (!breachAuditStatus.running && !breachAuditStatus.error_message)) {
    pill.hidden = true;
    return;
  }
  pill.hidden = false;
  byId("breach-audit-phase").textContent = breachPhaseLabel(breachAuditStatus.phase);
  if (breachAuditStatus.running) {
    const done = Number(breachAuditStatus.completed_steps || 0);
    const total = Math.max(Number(breachAuditStatus.total_steps || 1), 1);
    byId("breach-audit-detail").textContent = `Step ${Math.min(done + 1, total)} of ${total} · Trashed items excluded`;
    byId("cancel-breach-audit").hidden = false;
  } else {
    byId("breach-audit-detail").textContent = breachAuditStatus.error_message || "";
    byId("cancel-breach-audit").hidden = true;
  }
}

function renderLookout() {
  renderBreachProgressPill();
  const cards = byId("lookout-metrics");
  const results = byId("lookout-results");
  if (byId("run-lookout-label")) {
    byId("run-lookout-label").textContent = lookoutReport ? "Run New Scan…" : "Run Full Scan…";
  }
  if (byId("check-data-breaches")) {
    byId("check-data-breaches").disabled = Boolean(breachAuditStatus?.running);
    byId("check-data-breaches").textContent = breachAuditStatus?.running ? "Checking Breaches…" : "Check Data Breaches";
  }
  if (!lookoutReport) {
    const persistedScore = currentStatus?.last_lookout_health_score;
    const persistedIssues = currentStatus?.last_lookout_issue_count;
    const lastScanUnix = currentStatus?.last_lookout_at_unix;
    byId("health-score").textContent = persistedScore != null ? String(persistedScore) : "—";
    byId("health-ring").style.borderColor = persistedScore == null ? "#36506d" : persistedScore >= 80 ? "#64d2ad" : persistedScore >= 50 ? "#e6b974" : "#f393a3";
    byId("lookout-count").hidden = !(persistedIssues > 0);
    byId("lookout-count").textContent = persistedIssues > 0 ? String(persistedIssues) : "0";
    byId("health-caption").textContent = lastScanUnix != null
      ? `Last full scan: ${new Date(lastScanUnix * 1000).toLocaleDateString()} · ${persistedIssues ?? 0} item(s) flagged. Confirm your identity to run a fresh scan.`
      : `Full-vault scans require quick ${inspection?.biometric_available ? `${biometricName()} or ` : ""}Master Password confirmation so background scripts can never sweep your vault unprompted.`;
    clearChildren(cards);
    clearChildren(results);
    const gate = document.createElement("div");
    gate.className = "callout lookout-gate-card";
    const heading = document.createElement("strong");
    heading.textContent = currentStatus?.lookout_scan_overdue ? "6-month checkup recommended" : "Ready when you are";
    const copy = document.createElement("p");
    copy.textContent = "Run an on-demand zero-knowledge scan across all logins, API credentials, and cards on this device.";
    const action = makeButton("Run Full Scan…", () => openLookoutStepUpModal(), "primary");
    gate.append(heading, copy, action);
    results.append(gate);
    return;
  }
  let hydratingLookoutSummaries = false;
  if (pagedVaultMode) {
    const neededIds = [
      ...(lookoutReport.items || []).map((entry) => entry.item_id),
      ...(Array.isArray(breachAuditStatus?.findings) ? breachAuditStatus.findings : []).map((f) => f.item_id)
    ].filter((id) => id && !itemsById.has(id) && !missingSummaryIds.has(id));
    if (neededIds.length > 0) {
      hydratingLookoutSummaries = true;
      const seq = ++pagedLookoutHydrateSeq;
      const epoch = workspaceEpoch;
      ensureSummariesCachedForIds(neededIds).then(() => {
        if (seq === pagedLookoutHydrateSeq && epoch === workspaceEpoch && sessionState === "unlocked" && currentView === "lookout") {
          renderLookout();
        }
      });
    }
  }
  const activeById = pagedVaultMode
    ? new Map(
        [...itemsById.values()]
          .filter((entry) => entry.trashed_at_unix == null)
          .map((entry) => [entry.id, entry])
      )
    : new Map(
        allItems
          .filter((entry) => entry.trashed_at_unix == null)
          .map((entry) => [entry.id, entry])
      );
  const isEligiblePagedItem = (id) => activeById.has(id) || (hydratingLookoutSummaries && !itemsById.has(id) && !missingSummaryIds.has(id));
  const findingsById = new Map(
    (Array.isArray(breachAuditStatus?.findings) ? breachAuditStatus.findings : [])
      .filter((finding) => pagedVaultMode ? isEligiblePagedItem(finding.item_id) : (allItems.length === 0 || activeById.has(finding.item_id)))
      .map((finding) => [finding.item_id, finding])
  );
  const mergedMap = new Map();
  const baseItems = pagedVaultMode
    ? lookoutReport.items.filter((item) => isEligiblePagedItem(item.item_id))
    : (allItems.length > 0
        ? lookoutReport.items.filter((item) => activeById.has(item.item_id))
        : lookoutReport.items);
  for (const item of baseItems) {
    const live = activeById.get(item.item_id);
    mergedMap.set(item.item_id, {
      item_id: item.item_id,
      title: live?.title || item.title,
      item_type: live?.item_type || item.item_type,
      issues: [...item.issues],
      breachDetail: []
    });
  }
  for (const [itemId, finding] of findingsById.entries()) {
    const live = activeById.get(itemId);
    if (!mergedMap.has(itemId)) {
      mergedMap.set(itemId, {
        item_id: itemId,
        title: live?.title || "Vault item",
        item_type: live?.item_type || "login",
        issues: [],
        breachDetail: []
      });
    }
    const row = mergedMap.get(itemId);
    if (finding.pwned_password_count > 0) {
      if (!row.issues.includes("compromised_password")) row.issues.push("compromised_password");
      row.breachDetail.push(`Password seen ${finding.pwned_password_count.toLocaleString()}× in breaches`);
    }
    if (Array.isArray(finding.site_breach_names) && finding.site_breach_names.length > 0) {
      if (!row.issues.includes("site_breach")) row.issues.push("site_breach");
      row.breachDetail.push(`Site breach: ${finding.site_breach_names.join(", ")}`);
    }
    if (Array.isArray(finding.account_breach_names) && finding.account_breach_names.length > 0) {
      if (!row.issues.includes("account_breach")) row.issues.push("account_breach");
      row.breachDetail.push(`Email breach: ${finding.account_breach_names.join(", ")}`);
    }
  }
  const visibleReportItems = [...mergedMap.values()];
  byId("health-score").textContent = String(lookoutReport.health_score);
  byId("health-caption").textContent = visibleReportItems.length ? "A few thoughtful changes can strengthen your vault." : "Excellent. No actionable issues were found in this audit.";
  byId("health-ring").style.borderColor = lookoutReport.health_score >= 80 ? "#64d2ad" : lookoutReport.health_score >= 50 ? "#e6b974" : "#f393a3";
  byId("lookout-count").hidden = visibleReportItems.length === 0;
  byId("lookout-count").textContent = String(visibleReportItems.length);
  const metrics = [
    ["reused_password", "Reused Passwords", lookoutReport.reused_passwords],
    ["weak_password", "Weak Passwords", lookoutReport.weak_passwords],
    ["missing_two_factor", "Missing 2FA", lookoutReport.missing_two_factor],
    ["expiring_or_expired", "Expiring / Expired", lookoutReport.expiring_or_expired]
  ];
  if (breachAuditStatus?.checked_at_unix != null || findingsById.size > 0) {
    metrics.push(["compromised_password", "Breached Passwords", Number(breachAuditStatus?.compromised_passwords || 0)]);
    metrics.push(["site_breach", "Site Breaches", Number(breachAuditStatus?.breached_sites || 0)]);
    if (Number(breachAuditStatus?.breached_accounts || 0) > 0 || ["Byok", "ManagedRelay"].includes(integrationCapabilities?.account_breach_mode)) {
      metrics.push(["account_breach", "Email Breaches", Number(breachAuditStatus?.breached_accounts || 0)]);
    }
  }
  clearChildren(cards);
  for (const [key, label, count] of metrics) {
    const card = makeButton("", () => { lookoutFilter = lookoutFilter === key ? "all" : key; renderLookout(); }, "lookout-metric");
    card.classList.toggle("active", lookoutFilter === key);
    const number = document.createElement("strong");
    number.textContent = String(count);
    const title = document.createElement("span");
    title.textContent = label;
    card.append(number, title);
    cards.append(card);
  }
  clearChildren(results);
  for (const item of visibleReportItems.filter(lookoutMatches)) {
    const liveItem = activeById.get(item.item_id) || null;
    const button = makeButton("", async () => {
      setActiveScope("all");
      await selectItem(item.item_id);
    }, "lookout-result");
    button.append(itemAvatar(item.item_type, false, liveItem));
    const text = document.createElement("span");
    const title = document.createElement("strong");
    title.textContent = item.title;
    const issue = document.createElement("small");
    const localLabels = item.issues
      .filter((code) => !["compromised_password", "site_breach", "account_breach"].includes(code))
      .map(issueLabel);
    issue.textContent = [...localLabels, ...(item.breachDetail || [])].join(" · ");
    text.append(title, issue);
    button.append(text, makeBadge("Review →"));
    results.append(button);
  }
  if (!visibleReportItems.some(lookoutMatches)) {
    const empty = document.createElement("p");
    empty.className = "subtle-tip";
    empty.textContent = "No items in this category need attention.";
    results.append(empty);
  }
}

function canUseBiometricStepUp() {
  return Boolean(inspection?.biometric_available && inspection?.biometric_enrolled);
}

function setStepUpAuthMode(kind, mode) {
  const bioAvailable = canUseBiometricStepUp();
  const useBio = bioAvailable && mode === "biometric";
  stepUpAuthMode = useBio ? "biometric" : "password";
  const isLookout = kind === "lookout";
  const boxId = isLookout ? "lookout-biometric-box" : "export-biometric-box";
  const fidoRowId = isLookout ? "lookout-bio-fido-row" : "export-bio-fido-row";
  const fidoInputId = isLookout ? "lookout-bio-fido-pin" : "export-bio-fido-pin";
  const bioButtonId = isLookout ? "lookout-biometric-submit" : "export-biometric-submit";
  const useBioButtonId = isLookout ? "lookout-use-biometric" : "export-use-biometric";
  const submitId = isLookout ? "step-up-lookout-submit" : "export-vault-submit";
  const actionVerb = isLookout ? "Scan" : "Export";
  const bioName = biometricName();

  byId(boxId).hidden = !useBio;
  byId(fidoRowId).hidden = !(useBio && inspection?.biometric_requires_fido2);
  byId(bioButtonId).textContent = `Confirm with ${bioName} & ${actionVerb}`;
  byId(useBioButtonId).textContent = `Use ${bioName} instead`;
  byId(useBioButtonId).hidden = !bioAvailable || useBio;

  byId("current-auth-fields").hidden = useBio;
  byId("current-password").required = !useBio;
  byId(submitId).hidden = useBio;

  if (useBio) {
    byId("current-password").value = "";
    byId("current-fido-pin").value = "";
    setPasswordVisibility(byId("current-password"), false);
    setPasswordVisibility(byId("current-fido-pin"), false);
  } else {
    byId(fidoInputId).value = "";
    setPasswordVisibility(byId(fidoInputId), false);
    configureCurrentAuth();
  }
}

function openLookoutStepUpModal() {
  if (sessionState !== "unlocked") return;
  openModal("step-up-lookout-modal", "step-up-lookout-form");
  setStepUpAuthMode("lookout", canUseBiometricStepUp() ? "biometric" : "password");
  focusFirstModalControl(byId("step-up-lookout-modal"));
}

async function runStepUpModalAction(kind, useBiometric, busyLabel, operation) {
  if (stepUpInFlight || sessionState !== "unlocked") return;
  stepUpInFlight = true;
  const isLookout = kind === "lookout";
  const bioBtn = byId(isLookout ? "lookout-biometric-submit" : "export-biometric-submit");
  const pwBtn = byId(isLookout ? "step-up-lookout-submit" : "export-vault-submit");
  const fidoInput = byId(isLookout ? "lookout-bio-fido-pin" : "export-bio-fido-pin");
  const prevBioText = bioBtn.textContent;
  const prevPwText = pwBtn.textContent;
  bioBtn.disabled = true;
  pwBtn.disabled = true;
  if (useBiometric) bioBtn.textContent = busyLabel;
  else pwBtn.textContent = busyLabel;
  try {
    await operation();
  } catch (error) {
    const raw = String(error);
    if (
      useBiometric &&
      sessionState === "unlocked" &&
      (raw.includes("authentication failed") || raw.includes("biometric") || raw.includes("cancelled") || raw.includes("canceled"))
    ) {
      fidoInput.value = "";
      setPasswordVisibility(fidoInput, false);
      setStepUpAuthMode(kind, "password");
      byId("current-password").focus();
      notify(`${biometricName()} confirmation was not completed. Confirm with your Master Password below, or try ${biometricName()} again.`, true);
      await refreshStatus();
    } else {
      await handleSecurityActionError(error);
    }
  } finally {
    resetAllPasswordVisibility();
    bioBtn.disabled = false;
    pwBtn.disabled = false;
    bioBtn.textContent = prevBioText;
    pwBtn.textContent = prevPwText;
    stepUpInFlight = false;
  }
}

async function executeLookoutScan(useBiometric) {
  if (sessionState !== "unlocked") return;
  const authPayload = useBiometric
    ? {
        useBiometric: true,
        currentPassword: null,
        keyfilePaths: [],
        useYubikey: Boolean(inspection?.biometric_requires_yubikey),
        yubikeySerial: null,
        fido2Pin: byId("lookout-bio-fido-pin").value || null
      }
    : {
        useBiometric: false,
        ...currentAuthArgs()
      };
  const response = await invoke("audit_lookout", authPayload);
  lookoutReport = response.report;
  closeModal();
  if (currentView !== "lookout") showView("lookout", true);
  renderLookout();
  await refreshStatus();
  if (pendingBreachCheckAfterLookout) {
    pendingBreachCheckAfterLookout = false;
    await triggerLookoutBreachCheck();
  } else {
    notify("Full Lookout security scan complete.");
  }
}

function accessKindLabel(kind) {
  return ({
    item_reveal: "Full item secrets",
    secret_copy: "Copied secret",
    secret_field_reveal: "Revealed secret field",
    totp_code: "2FA code",
    password_history: "Password history",
    file_read: "Encrypted file",
    metadata_scrape: "Item details (no password returned)"
  })[kind] || "Accessed";
}

function isSecretExposureKind(kind) {
  return kind !== "metadata_scrape";
}

function harvestReasonLabel(reason) {
  return ({
    secret_burst: "unusual rapid secret access",
    secret_sustained: "sustained automated secret access",
    metadata_burst: "rapid automated item browsing"
  })[reason] || "unusual automated access";
}

function renderHomeAdvisories() {
  const container = byId("home-advisories");
  if (!container) return;
  clearChildren(container);
  if (sessionState !== "unlocked" || !currentStatus) {
    container.hidden = true;
    return;
  }
  const incidents = Array.isArray(currentStatus.unacknowledged_harvest_incidents)
    ? currentStatus.unacknowledged_harvest_incidents
    : [];
  const cards = [];

  if (incidents.length > 0) {
    const latest = incidents[incidents.length - 1];
    const uniqueExposed = new Map();
    for (const incident of incidents) {
      for (const entry of incident.exposed_items || []) {
        const prev = uniqueExposed.get(entry.id);
        if (!prev) {
          uniqueExposed.set(entry.id, { ...entry });
        } else {
          prev.rotated_since_incident = Boolean(prev.rotated_since_incident && entry.rotated_since_incident);
          if (isSecretExposureKind(entry.access_kind)) prev.access_kind = entry.access_kind;
        }
      }
    }
    const exposedList = [...uniqueExposed.values()];
    const unrotatedSecrets = exposedList.filter(
      (entry) => isSecretExposureKind(entry.access_kind) && !entry.rotated_since_incident
    ).length;
    const metadataOnlyCount = exposedList.filter((entry) => !isSecretExposureKind(entry.access_kind)).length;
    const card = document.createElement("article");
    card.className = "advisory-card advisory-critical";
    const copy = document.createElement("div");
    const badge = document.createElement("span");
    badge.className = "advisory-pill danger-pill";
    badge.textContent = incidents.length > 1 ? `SECURITY INCIDENTS (${incidents.length})` : "SECURITY INCIDENT";
    const heading = document.createElement("strong");
    heading.textContent = incidents.length > 1
      ? `Coyote locked this vault after unusual access (${incidents.length} unreviewed events)`
      : "Coyote locked this vault after unusual access";
    const detail = document.createElement("p");
    if (exposedList.length === 0) {
      detail.textContent = `Coyote stopped ${harvestReasonLabel(latest.reason)} before any prior items were returned.`;
    } else if (unrotatedSecrets === 0 && metadataOnlyCount === exposedList.length) {
      detail.textContent = `${exposedList.length} item summary record(s) were viewed before Coyote locked the vault (no passwords were returned).`;
    } else {
      detail.textContent = `${exposedList.length} item(s) were accessed before Coyote locked the vault (${unrotatedSecrets} still awaiting secret rotation).`;
    }
    copy.append(badge, heading, detail);
    const actions = document.createElement("div");
    actions.className = "advisory-actions";
    const preferredIncident = [...incidents].reverse().find((entry) => (entry.exposed_items || []).length > 0) || latest;
    actions.append(
      makeButton("Review Affected Items…", () => openHarvestIncidentModal(preferredIncident), "danger")
    );
    card.append(copy, actions);
    cards.push(card);
  }

  if (currentStatus.pending_recovery_kit_rotation) {
    const card = document.createElement("article");
    card.className = "advisory-card advisory-warning";
    const copy = document.createElement("div");
    const badge = document.createElement("span");
    badge.className = "advisory-pill warn-pill";
    badge.textContent = "RECOVERY KIT CONFIRMATION";
    const heading = document.createElement("strong");
    heading.textContent = "Confirm and save your rotated CYQ1 Recovery Kit";
    const detail = document.createElement("p");
    detail.textContent = "Your vault rotated to a new blind sync channel. View and confirm your new CYQ1 Recovery Kit before Coyote removes the superseded sync folder.";
    copy.append(badge, heading, detail);
    const actions = document.createElement("div");
    actions.className = "advisory-actions";
    actions.append(
      makeButton("Verify & View New CYQ1 Kit…", () => openPendingRotatedRecoveryKitModal(), "primary")
    );
    card.append(copy, actions);
    cards.push(card);
  }

  if (currentStatus.master_password_warning_due && currentStatus.master_password_due_at_unix != null) {
    const remainingLabel = formatMasterPasswordCountdown(currentStatus.master_password_due_at_unix);
    const cadenceDays = currentStatus.master_password_cadence_secs === 604800 ? 7 : 30;
    const card = document.createElement("article");
    card.className = "advisory-card advisory-warning";
    const copy = document.createElement("div");
    const badge = document.createElement("span");
    badge.className = "advisory-pill warn-pill";
    badge.textContent = "MASTER PASSWORD CHECK";
    const heading = document.createElement("strong");
    heading.textContent = `Master Password required in ${remainingLabel}`;
    const detail = document.createElement("p");
    detail.textContent = `Less than 2 days remain on your ${cadenceDays}-day Master Password security interval. Verify now to reset the timer without interrupting your session.`;
    copy.append(badge, heading, detail);
    const actions = document.createElement("div");
    actions.className = "advisory-actions";
    actions.append(
      makeButton("Verify Master Password…", () => openReverifyMasterPasswordModal(null), "primary")
    );
    card.append(copy, actions);
    cards.push(card);
  }

  if (currentStatus.update_required_bytes) {
    const card = document.createElement("article");
    card.className = "advisory-card advisory-warning";
    const copy = document.createElement("div");
    const heading = document.createElement("strong");
    heading.textContent = "Vault Data Folder format update available";
    const detail = document.createElement("p");
    detail.textContent = "This vault folder uses a newer Coyote storage format. Update Coyote to continue syncing.";
    copy.append(heading, detail);
    card.append(copy);
    cards.push(card);
  } else if (currentStatus.lookout_scan_overdue) {
    const card = document.createElement("article");
    card.className = "advisory-card advisory-nudge";
    const copy = document.createElement("div");
    const badge = document.createElement("span");
    badge.className = "advisory-pill";
    badge.textContent = "6-MONTH CHECKUP";
    const heading = document.createElement("strong");
    heading.textContent = "Run a local Lookout password checkup";
    const detail = document.createElement("p");
    detail.textContent = currentStatus.last_lookout_at_unix != null
      ? "It has been over 6 months since your last full Lookout scan. Check for reused or expiring credentials in a few seconds."
      : "You have not run a full Lookout scan in the past 6 months. Everything stays encrypted and runs locally on this device.";
    copy.append(badge, heading, detail);
    const actions = document.createElement("div");
    actions.className = "advisory-actions";
    actions.append(
      makeButton("Run Full Scan…", () => openLookoutStepUpModal(), "primary"),
      makeButton("Remind me in 30 days", async () => {
        try {
          await invoke("snooze_lookout_nudge");
          await refreshStatus();
        } catch (error) { notify(friendlyError(error), true); }
      }, "secondary")
    );
    card.append(copy, actions);
    cards.push(card);
  }

  if (cards.length === 0) {
    container.hidden = true;
    return;
  }
  for (const card of cards) container.append(card);
  container.hidden = false;
}

function renderHarvestIncidentDetail(incident) {
  if (!incident) return;
  activeIncidentId = incident.incident_id;
  const incidents = Array.isArray(currentStatus?.unacknowledged_harvest_incidents)
    ? currentStatus.unacknowledged_harvest_incidents
    : [incident];
  const switcher = byId("harvest-incident-switcher");
  clearChildren(switcher);
  if (incidents.length > 1) {
    switcher.hidden = false;
    incidents.forEach((entry, index) => {
      const btn = makeButton(
        `Event ${index + 1} of ${incidents.length} (${(entry.exposed_items || []).length})`,
        () => renderHarvestIncidentDetail(entry),
        entry.incident_id === incident.incident_id ? "active" : "secondary"
      );
      switcher.append(btn);
    });
  } else {
    switcher.hidden = true;
  }

  const when = new Date(incident.detected_at_unix * 1000).toLocaleString();
  byId("harvest-incident-summary").textContent = `Detected on ${when} (${harvestReasonLabel(incident.reason)} within ${incident.window_seconds}s). Coyote locked your vault immediately and required your Master Password.`;
  const blocked = byId("harvest-incident-blocked");
  if (incident.blocked_target_title) {
    blocked.hidden = false;
    blocked.textContent = `Blocked before returning data: "${incident.blocked_target_title}"`;
  } else {
    blocked.hidden = true;
    blocked.textContent = "";
  }
  const list = byId("harvest-incident-list");
  clearChildren(list);
  if (!incident.exposed_items.length) {
    const empty = document.createElement("p");
    empty.className = "subtle-tip";
    empty.textContent = "No items were returned before Coyote locked the vault.";
    list.append(empty);
    return;
  }
  for (const item of incident.exposed_items) {
    const row = document.createElement("div");
    row.className = "incident-row";
    const info = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = item.title;
    const meta = document.createElement("small");
    meta.textContent = `${accessKindLabel(item.access_kind)} · ${new Date(item.accessed_at_unix * 1000).toLocaleTimeString()}`;
    info.append(title, meta);
    const right = document.createElement("div");
    right.className = "incident-row-actions";
    const secretExposed = isSecretExposureKind(item.access_kind);

    if (item.is_file) {
      const fileEntry = allVaultFiles.find((entry) => entry.id === item.id);
      if (!fileEntry) {
        right.append(makeBadge("Deleted"));
      } else {
        const badge = makeBadge(item.rotated_since_incident ? "Replaced ✓" : "Replace file");
        badge.classList.toggle("ready-badge", Boolean(item.rotated_since_incident));
        badge.classList.toggle("warning-badge", !item.rotated_since_incident);
        right.append(badge);
        if (fileEntry.trashed_at_unix != null) right.append(makeBadge("In Trash"));
        const parentItem = fileEntry.parent_id
          ? (itemsById.get(fileEntry.parent_id) || allItems.find((entry) => entry.id === fileEntry.parent_id))
          : null;
        if (parentItem) {
          right.append(makeButton("Open Item", async () => {
            closeModal();
            setActiveScope(parentItem.trashed_at_unix != null ? "trash" : "all");
            await selectItem(parentItem.id);
          }, "secondary"));
        } else if (fileEntry.trashed_at_unix == null) {
          right.append(makeButton("Open Files", () => {
            closeModal();
            showView("files");
          }, "secondary"));
        }
      }
    } else {
      const vaultItem = itemsById.get(item.id) || allItems.find((entry) => entry.id === item.id);
      if (!vaultItem) {
        right.append(makeBadge("Deleted"));
      } else {
        const label = !secretExposed
          ? "Details viewed"
          : item.rotated_since_incident
            ? "Rotated ✓"
            : "Rotate secret";
        const badge = makeBadge(label);
        badge.classList.toggle("ready-badge", Boolean(item.rotated_since_incident));
        badge.classList.toggle("warning-badge", secretExposed && !item.rotated_since_incident);
        right.append(badge);
        if (vaultItem.trashed_at_unix != null) right.append(makeBadge("In Trash"));
        right.append(makeButton("Open Item", async () => {
          closeModal();
          setActiveScope(vaultItem.trashed_at_unix != null ? "trash" : "all");
          await selectItem(vaultItem.id);
        }, "secondary"));
      }
    }
    row.append(info, right);
    list.append(row);
  }
}

function openHarvestIncidentModal(incident) {
  if (!incident) return;
  openModal("harvest-incident-modal", "harvest-incident-form");
  if (pagedVaultMode) {
    const ids = [];
    for (const entry of incident.exposed_items || []) {
      if (entry.is_file) {
        const f = allVaultFiles.find((candidate) => candidate.id === entry.id);
        if (f?.parent_id) ids.push(f.parent_id);
      } else {
        ids.push(entry.id);
      }
    }
    ensureSummariesCachedForIds(ids).then(() => {
      if (activeModal === "harvest-incident-modal" && activeIncidentId === incident.incident_id && sessionState === "unlocked") {
        renderHarvestIncidentDetail(incident);
      }
    });
  }
  renderHarvestIncidentDetail(incident);
}

function exportExtensionForFormat(format) {
  return format === "1pux" ? "1pux" : format === "csv" ? "csv" : "kdbx";
}

function exportApiFormat(format) {
  return format === "1pux" ? "one_pux" : format === "csv" ? "csv" : "kdbx";
}

function csvUnsupportedCounts(includeTrashed) {
  const files = allVaultFiles.filter((file) => includeTrashed || file.trashed_at_unix == null).length;
  return { files };
}

function syncExportCsvOmissionNotice() {
  const isCsv = byId("export-format").value === "csv";
  const box = byId("export-csv-omission-box");
  if (!isCsv) {
    box.hidden = true;
    byId("export-csv-omission-row").hidden = true;
    byId("export-csv-omission-ack").checked = false;
    return;
  }
  box.hidden = false;
  const includeTrashed = byId("export-include-trashed").checked;
  const { files } = csvUnsupportedCounts(includeTrashed);
  byId("export-csv-omission-note").textContent = files > 0
    ? `CSV is a limited credential table, not a full backup: ${files} encrypted file(s) in this vault and all password history entries will be omitted. Descriptive cells beginning with =, +, -, or @ are prefixed for spreadsheet safety while passwords and TOTP secrets stay byte-exact. Use KeePass (.kdbx) or 1Password (.1pux) for a full-fidelity export.`
    : "CSV is a limited credential table, not a full backup: encrypted files/attachments and password history entries are not included. Descriptive cells beginning with =, +, -, or @ are prefixed for spreadsheet safety while passwords and TOTP secrets stay byte-exact.";
  byId("export-csv-omission-row").hidden = false;
  byId("export-csv-omission-label").textContent = files > 0
    ? `I understand CSV is not a full backup and will omit ${files} encrypted file(s) and any password history.`
    : "I understand CSV is a limited credential table (omitting files and password history) and is not a full backup.";
}

function syncExportModalFormat() {
  const format = byId("export-format").value;
  const isKdbx = format === "kdbx";
  byId("export-kdbx-fields").hidden = !isKdbx;
  byId("export-plaintext-fields").hidden = isKdbx;
  if (!isKdbx) {
    byId("export-kdbx-password").value = "";
    byId("export-kdbx-confirm").value = "";
    setPasswordVisibility(byId("export-kdbx-password"), false);
    setPasswordVisibility(byId("export-kdbx-confirm"), false);
  }
  byId("export-plaintext-ack").checked = false;
  byId("export-csv-omission-ack").checked = false;
  syncExportCsvOmissionNotice();
  const currentPath = pathValue("export-out-path");
  if (currentPath) {
    const ext = exportExtensionForFormat(format);
    const updated = /\.(kdbx|1pux|csv)$/i.test(currentPath)
      ? currentPath.replace(/\.(kdbx|1pux|csv)$/i, `.${ext}`)
      : `${currentPath}.${ext}`;
    setPathInput("export-out-path", updated);
  }
}

function openExportVaultModal() {
  if (sessionState !== "unlocked") return;
  byId("export-format").value = "kdbx";
  byId("export-kdbx-password").value = "";
  byId("export-kdbx-confirm").value = "";
  byId("export-plaintext-ack").checked = false;
  byId("export-csv-omission-ack").checked = false;
  byId("export-include-trashed").checked = false;
  setPathInput("export-out-path", "");
  syncExportModalFormat();
  openModal("export-vault-modal", "export-vault-form");
  setStepUpAuthMode("export", canUseBiometricStepUp() ? "biometric" : "password");
  focusFirstModalControl(byId("export-vault-modal"));
}

async function executeVaultExport(useBiometric) {
  if (sessionState !== "unlocked") return;
  const uiFormat = byId("export-format").value;
  const outPath = pathValue("export-out-path");
  if (!outPath) {
    throw new Error("Choose where to save the vault export outside your Vault Data Folder.");
  }
  let kdbxPassword = null;
  if (uiFormat === "kdbx") {
    const first = byId("export-kdbx-password").value;
    const second = byId("export-kdbx-confirm").value;
    if ([...first].length < 12) {
      throw new Error("Use a KDBX archive password of at least 12 characters.");
    }
    if (first !== second) throw new Error("The KDBX archive password entries do not match.");
    kdbxPassword = first;
  } else {
    if (uiFormat === "csv" && !byId("export-csv-omission-ack").checked) {
      throw new Error("Confirm that you understand CSV is a limited credential table and omits files and password history.");
    }
    if (!byId("export-plaintext-ack").checked) {
      throw new Error("Confirm that you understand .1pux and .csv exports are unencrypted on disk.");
    }
  }
  const authPayload = useBiometric
    ? {
        useBiometric: true,
        currentPassword: null,
        keyfilePaths: [],
        useYubikey: Boolean(inspection?.biometric_requires_yubikey),
        yubikeySerial: null,
        fido2Pin: byId("export-bio-fido-pin").value || null
      }
    : {
        useBiometric: false,
        ...currentAuthArgs()
      };
  const response = await invoke("export_vault", {
    ...authPayload,
    format: exportApiFormat(uiFormat),
    outPath,
    kdbxPassword,
    includeTrashed: byId("export-include-trashed").checked
  });
  const report = response.report;
  closeModal();
  await refreshStatus();
  if (report.encrypted) {
    notify(`Encrypted KDBX 4.0 export saved (${report.exported_items} item(s), ${report.exported_files} file(s)).`);
  } else if (report.format === "csv") {
    const details = [];
    if (report.omitted_files > 0 || report.omitted_password_history_entries > 0) {
      details.push(`${report.omitted_files} file(s) and ${report.omitted_password_history_entries} history entry/entries omitted`);
    }
    if (report.formula_like_secret_cells > 0) {
      details.push("do not open in spreadsheet software (password/TOTP starts with formula character)");
    }
    const suffix = details.length ? ` (${details.join("; ")})` : "";
    notify(`CSV credential table saved (${report.exported_items} item(s))${suffix}. Delete this unencrypted file after migration.`);
  } else {
    notify(`1Password (.1pux) archive saved (${report.exported_items} item(s), ${report.exported_files} file(s)). Securely delete this unencrypted file after migration.`);
  }
}

function generateSecret() {
  generatorValue = "";
  byId("copy-generated-secret").disabled = true;
  byId("fill-generated-secret").disabled = true;
  if (generatorMode === "password") {
    let groups = [];
    if (byId("generator-upper").checked) groups.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    if (byId("generator-lower").checked) groups.push("abcdefghijklmnopqrstuvwxyz");
    if (byId("generator-digits").checked) groups.push("0123456789");
    if (byId("generator-symbols").checked) groups.push("!@#$%^&*()-_=+");
    if (byId("generator-ambiguous").checked) groups = groups.map((group) => [...group].filter((character) => !"O0Il1".includes(character)).join(""));
    const excluded = new Set([...byId("generator-exclude").value].slice(0, 5));
    groups = groups.map((group) => [...group].filter((character) => !excluded.has(character)).join("")).filter((group) => group.length > 0);
    const alphabet = [...new Set([...groups.join("")])].join("");
    const length = Number(byId("generator-password-length").value);
    if (!alphabet) {
      clearChildren(byId("generator-preview"));
      byId("generator-entropy").textContent = "No characters available";
      notify("Choose at least one character group.", true);
      return;
    }
    generatorAlphabetSize = alphabet.length;
    const characters = groups.map((group) => group[randomIndex(group.length)]);
    while (characters.length < length) characters.push(alphabet[randomIndex(alphabet.length)]);
    for (let index = characters.length - 1; index > 0; index -= 1) {
      const other = randomIndex(index + 1);
      [characters[index], characters[other]] = [characters[other], characters[index]];
    }
    generatorValue = characters.join("");
  } else if (generatorMode === "passphrase") {
    const separator = byId("generator-separator").value;
    const capitalize = byId("generator-capitalize").checked;
    const count = Number(byId("generator-word-count").value);
    const words = Array.from({ length: count }, () => PASSPHRASE_WORDS[randomIndex(PASSPHRASE_WORDS.length)]);
    generatorValue = words.map((word) => capitalize ? `${word.charAt(0).toUpperCase()}${word.slice(1)}` : word).join(separator);
    if (byId("generator-number").checked) generatorValue += `${separator}${randomIndex(100)}`;
  } else {
    generatorValue = Array.from({ length: Number(byId("generator-pin-length").value) }, () => String(randomIndex(10))).join("");
  }
  const preview = byId("generator-preview");
  clearChildren(preview);
  const separator = byId("generator-separator").value;
  const parts = generatorMode === "passphrase" ? generatorValue.split(separator).map((word, index, words) => `${word}${index + 1 < words.length ? separator : ""}`) : [...generatorValue];
  for (const part of parts) {
    const group = document.createElement("span");
    group.className = "token-word";
    for (const character of part) {
      const token = document.createElement("span");
      token.className = /[0-9]/.test(character) ? "digit" : /[a-zA-Z]/.test(character) ? "letter" : "symbol";
      token.textContent = character;
      group.append(token);
    }
    preview.append(group);
  }
  const entropy = generatorMode === "password"
    ? Math.round(generatorValue.length * Math.log2(generatorAlphabetSize))
    : generatorMode === "passphrase"
      ? Math.round(Number(byId("generator-word-count").value) * Math.log2(PASSPHRASE_WORDS.length) + (byId("generator-number").checked ? Math.log2(100) : 0))
      : Math.round(generatorValue.length * Math.log2(10));
  byId("generator-entropy").textContent = `${entropy} bits · ${entropy >= 128 ? "Quantum-safe margin" : entropy >= 70 ? "Strong" : "Use a longer secret"}`;
  byId("generator-strength-label").textContent = generatorMode === "passphrase" ? "EFF curated words · unbiased selection" : "Cryptographically random";
  byId("copy-generated-secret").disabled = !generatorValue;
  byId("fill-generated-secret").disabled = !generatorValue;
}

function clearGenerator() {
  generatorValue = "";
  generatorTargetId = null;
  clearChildren(byId("generator-preview"));
}

function openGenerator(targetId = null) {
  generatorTargetId = targetId;
  byId("fill-generated-secret").hidden = !targetId;
  openModal("generator-modal");
  generateSecret();
}

async function applyGeneratedSecret() {
  const secret = generatorValue;
  const targetId = generatorTargetId;
  if (!secret || !targetId) return;
  const target = byId(targetId);
  target.value = secret;
  target.dataset.dirty = "true";
  target.dataset.present = "true";
  if (!byId("item-form").hidden && target.closest("#item-form")) itemFormDirty = true;
  closeModal();
  await copy_secret(secret, `Generated secret filled and copied. Save the item to protect it. Clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`);
}

async function inspectSshPublicKey() {
  const generation = detailGeneration;
  const publicKey = byId("ssh-public-key").value;
  if (!publicKey.trim()) { notify("Paste an OpenSSH public key first.", true); return; }
  try {
    const inspected = await invoke("inspect_ssh_key", { publicKey, privateKey: null });
    if (generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
    byId("ssh-key-type").value = inspected.key_type;
    byId("ssh-public-key").value = inspected.public_key;
    byId("ssh-fingerprint").value = inspected.fingerprint;
    if (byId("ssh-algorithm")) {
      byId("ssh-algorithm").value = sshAlgorithmFromKeyType(inspected.key_type);
      syncSshAlgorithmLabel();
    }
    notify("OpenSSH public key verified.");
  } catch (error) { notify(friendlyError(error), true); }
}

async function generateSshKey() {
  const generation = detailGeneration;
  const algorithm = byId("ssh-algorithm")?.value || "ed25519";
  try {
    const generated = await invoke("generate_ssh_key", {
      algorithm,
      comment: optional(byId("item-title").value)
    });
    if (generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
    byId("ssh-key-type").value = generated.key_type;
    byId("ssh-public-key").value = generated.public_key;
    byId("ssh-fingerprint").value = generated.fingerprint;
    if (byId("ssh-algorithm")) {
      byId("ssh-algorithm").value = sshAlgorithmFromKeyType(generated.key_type);
      syncSshAlgorithmLabel();
    }
    const privateKey = byId("ssh-private-key");
    privateKey.value = generated.private_key;
    privateKey.dataset.dirty = "true";
    privateKey.dataset.present = "true";
    itemFormDirty = true;
    notify(`${sshAlgorithmLabel(algorithm)} keypair generated locally. Save the item to protect the private key.`);
  } catch (error) { notify(friendlyError(error), true); }
}

function quickAccessCommands(query) {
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

function renderQuickAccessResultsList() {
  quickAccessIndex = Math.min(quickAccessIndex, Math.max(0, quickAccessResults.length - 1));
  const list = byId("quick-access-results");
  clearChildren(list);
  quickAccessResults.forEach((result, index) => {
    const row = document.createElement("div");
    row.className = `quick-result${index === quickAccessIndex ? " active" : ""}${result.command ? " command" : ""}`;
    row.setAttribute("role", "option");
    row.setAttribute("aria-selected", String(index === quickAccessIndex));
    if (result.item) row.append(itemAvatar(result.item.item_type, false, result.item));
    else row.append(svgIcon(result.symbol));
    const text = document.createElement("div");
    text.className = "quick-result-main";
    const title = document.createElement("strong");
    title.textContent = result.title;
    const subtitle = document.createElement("small");
    subtitle.textContent = result.subtitle;
    text.append(title, subtitle);
    row.append(text);
    if (result.expired) {
      const expiredBadge = makeBadge("Expired");
      expiredBadge.classList.add("expired-badge");
      row.append(expiredBadge);
    }
    if (result.item?.personal_folder_id) row.append(makeBadge(personalFolderName(result.item.personal_folder_id)));
    if (result.item) {
      const quickBtns = document.createElement("div");
      quickBtns.className = "quick-result-actions";
      if (result.item.url) {
        quickBtns.append(makeButton("Open ↗", (event) => {
          event.stopPropagation();
          openItemWebsite(result.item.id, windowRole === "quick-access");
        }));
      }
      quickBtns.append(makeButton("Copy", (event) => {
        event.stopPropagation();
        quickAccessIndex = index;
        executeQuickAccess("copy_secret");
      }));
      row.append(quickBtns);
    }
    row.addEventListener("mouseenter", () => { quickAccessIndex = index; document.querySelectorAll(".quick-result").forEach((entry, position) => entry.classList.toggle("active", position === index)); });
    row.addEventListener("click", () => { quickAccessIndex = index; executeQuickAccess("inspect"); });
    list.append(row);
  });
}

async function renderQuickAccessPaged(query, nowUnix) {
  const epoch = workspaceEpoch;
  const seq = ++pagedQuickAccessSeq;
  const parsed = parseSearchQuery(query);
  try {
    const response = await invoke("query_items", {
      query: {
        scope: { kind: "all" },
        search_query: query,
        sort_by: desktopPreferences.sort_by || "title_asc",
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
    if (epoch !== workspaceEpoch || seq !== pagedQuickAccessSeq || sessionState !== "unlocked" || activeModal !== "quick-access-modal") return;
    const pageItems = Array.isArray(response?.page?.items) ? response.page.items : [];
    const items = pageItems.map((item) => {
      itemsById.set(item.id, item);
      return {
        item,
        expired: isItemExpired(item, nowUnix),
        title: item.title,
        subtitle: item.subtitle || item.username || item.url || itemTypeLabel(item.item_type),
        symbol: "item"
      };
    });
    const folders = windowRole === "main" ? allPersonalFolders.filter((folder) => !query || folder.name.toLocaleLowerCase().includes(query)).map((folder) => ({ folder, title: folder.name, subtitle: "Personal Folder", symbol: "folder-symbol" })) : [];
    const shared = windowRole === "main" ? allFolders.filter((folder) => !query || folder.name.toLocaleLowerCase().includes(query)).map((folder) => ({ shared: folder, title: folder.name, subtitle: "Shared Folder", symbol: "shield-symbol" })) : [];
    const tags = windowRole === "main" ? sidebarMetrics.sortedTags.map(([tag]) => tag).filter((tag) => !query || tag.toLocaleLowerCase().includes(query)).map((tag) => ({ tag, title: formatTag(tag), subtitle: "Tag", symbol: "tag-symbol" })) : [];
    quickAccessResults = [...items, ...folders, ...shared, ...tags].slice(0, 30);
    renderQuickAccessResultsList();
  } catch (_error) {
    // Preserve previous results on transient IPC failure.
  }
}

function renderQuickAccess() {
  const raw = byId("quick-access-search").value;
  const query = (raw.startsWith(">") ? raw.slice(1) : raw).trim().toLocaleLowerCase();
  const nowUnix = Math.floor(Date.now() / 1000);
  if (raw.startsWith(">")) {
    quickAccessResults = quickAccessCommands(query);
    renderQuickAccessResultsList();
    return;
  }
  if (pagedVaultMode) {
    renderQuickAccessPaged(query, nowUnix);
    return;
  }
  const orderedIndices = ensureCachedSortOrder();
  const parsed = parseSearchQuery(query);
  const items = [];
  for (let pos = 0; pos < orderedIndices.length; pos += 1) {
    const idx = orderedIndices[pos];
    const item = allItems[idx];
    if (item.trashed_at_unix != null) continue;
    const expired = isItemExpired(item, nowUnix);
    const score = parsed.hasQuery
      ? scoreIndexedEntry(item, indexedEntries[idx], parsed, nowUnix, true)
      : expired
        ? -1
        : (item.favorite ? 20 : 0);
    if (score < 0) continue;
    items.push({
      item,
      score,
      expired,
      title: item.title,
      subtitle: item.subtitle || item.username || item.url || itemTypeLabel(item.item_type),
      symbol: "item"
    });
    if (!parsed.hasQuery && items.length >= 60) break;
  }
  items.sort((left, right) => right.score - left.score);
  const folders = windowRole === "main" ? allPersonalFolders.filter((folder) => !query || folder.name.toLocaleLowerCase().includes(query)).map((folder) => ({ folder, title: folder.name, subtitle: "Personal Folder", symbol: "folder-symbol" })) : [];
  const shared = windowRole === "main" ? allFolders.filter((folder) => !query || folder.name.toLocaleLowerCase().includes(query)).map((folder) => ({ shared: folder, title: folder.name, subtitle: "Shared Folder", symbol: "shield-symbol" })) : [];
  const tags = windowRole === "main" ? sidebarMetrics.sortedTags.map(([tag]) => tag).filter((tag) => !query || tag.toLocaleLowerCase().includes(query)).map((tag) => ({ tag, title: formatTag(tag), subtitle: "Tag", symbol: "tag-symbol" })) : [];
  quickAccessResults = [...items.slice(0, 30), ...folders, ...shared, ...tags].slice(0, 30);
  renderQuickAccessResultsList();
}

function openQuickAccess() {
  if (sessionState !== "unlocked") return;
  scrubQuickAccessDetail();
  byId("quick-access-search").value = "";
  quickAccessIndex = 0;
  openModal("quick-access-modal");
  renderQuickAccess();
  byId("quick-access-search").focus();
}

function quickDetailFieldRow(itemId, label, options = {}) {
  const row = document.createElement("div");
  row.className = "inspector-field";
  row.tabIndex = 0;
  row.setAttribute("role", "button");
  row.setAttribute("aria-label", `Copy ${label}`);
  const labelElement = document.createElement("span");
  labelElement.className = "inspector-field-label";
  labelElement.textContent = label;
  const value = document.createElement("span");
  value.className = `inspector-field-value${options.secret ? " masked" : ""}${options.code ? " code" : ""}`;
  const revealed = options.secret ? revealedQuickFields.get(options.fieldKey) : null;
  value.textContent = revealed || options.display || (options.secret ? "••••••••••••" : options.value || "");
  const indicator = document.createElement("span");
  indicator.className = "field-copy-indicator";
  indicator.textContent = "Copy";
  const actions = document.createElement("div");
  actions.className = "inspector-field-actions";
  actions.append(indicator);
  row.append(labelElement, value, actions);
  const copy = async () => {
    const generation = quickDetailGeneration;
    let copied = false;
    if (options.secret && !revealedQuickFields.has(options.fieldKey)) copied = await copyItemSecret(itemId, options.field, `${label} copied`);
    else if (options.secret) copied = await copy_secret(revealedQuickFields.get(options.fieldKey), `${label} copied.`);
    else copied = await copyPublicText(options.value, `${label} copied.`);
    if (!copied || generation !== quickDetailGeneration || quickDetailItem?.id !== itemId || sessionState !== "unlocked") return;
    indicator.textContent = "✓ Copied";
    row.classList.add("copied");
    setTimeout(() => { indicator.textContent = "Copy"; row.classList.remove("copied"); }, 1500);
  };
  row.addEventListener("click", copy);
  row.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); copy(); } });
  if (options.secret) {
    const eye = makeButton("", async (event) => {
      event.stopPropagation();
      const use = eye.querySelector("use");
      if (revealedQuickFields.has(options.fieldKey)) {
        revealedQuickFields.delete(options.fieldKey);
        value.textContent = options.display || "••••••••••••";
        value.classList.add("masked");
        use?.setAttribute("href", "#eye-open-symbol");
        eye.setAttribute("aria-label", `Reveal ${label}`);
        return;
      }
      const generation = quickDetailGeneration;
      try {
        const secret = await invoke("reveal_item_secret", { id: itemId, field: options.field });
        checkVelocityAfterSecretAccess();
        if (generation !== quickDetailGeneration || quickDetailItem?.id !== itemId || sessionState !== "unlocked") return;
        revealedQuickFields.set(options.fieldKey, secret);
        value.textContent = secret;
        value.classList.remove("masked");
        use?.setAttribute("href", "#eye-off-symbol");
        eye.setAttribute("aria-label", `Hide ${label}`);
      } catch (error) { notify(friendlyError(error), true); }
    }, "field-eye");
    eye.append(svgIcon("eye-open-symbol"));
    eye.setAttribute("aria-label", `Reveal ${label}`);
    actions.append(eye);
  }
  return row;
}

function renderQuickAccessDetailCard(item) {
  quickDetailItem = item;
  byId("quick-access-browse").hidden = true;
  byId("quick-access-detail").hidden = false;
  byId("quick-detail-back").hidden = windowRole === "mini-item";
  byId("quick-detail-pin").hidden = windowRole !== "mini-item";
  byId("quick-detail-pin").textContent = miniAlwaysOnTop ? "Pinned on top" : "Pin on top";
  byId("quick-open-mini").hidden = windowRole === "mini-item";

  const avatar = byId("quick-detail-icon");
  applyAvatarToElement(avatar, item.item_type, false, item);
  byId("quick-detail-title").textContent = item.title;
  byId("quick-detail-subtitle").textContent = item.subtitle || item.username || item.url || itemTypeLabel(item.item_type);

  const badges = byId("quick-detail-badges");
  clearChildren(badges);
  badges.append(makeBadge(itemTypeLabel(item.item_type)));
  if (isItemExpired(item)) {
    const exp = makeBadge("Expired");
    exp.classList.add("expired-badge");
    badges.append(exp);
  }
  if (item.personal_folder_id) badges.append(makeBadge(personalFolderName(item.personal_folder_id)));
  if (item.folder_id) badges.append(makeBadge(folderName(item.folder_id)));

  const hasPrimarySecret = Boolean(primarySecretFieldKeyForItem(item));
  byId("quick-copy-secret").hidden = !hasPrimarySecret;
  byId("quick-copy-secret-label").textContent = item.item_type === "login"
    ? "Copy Password"
    : item.item_type === "payment_card"
      ? "Copy Card #"
      : item.item_type === "ssh_key"
        ? "Copy Private Key"
        : item.item_type === "secure_note"
          ? "Copy Note"
          : "Copy Secret";

  const hasSecondary = Boolean(item.username || (item.item_type === "ssh_key" && item.details?.public_key) || (item.item_type === "api_credential" && item.details?.access_key_id));
  byId("quick-copy-username").hidden = !hasSecondary;
  byId("quick-copy-username-label").textContent = item.item_type === "ssh_key"
    ? "Copy Public Key"
    : item.item_type === "api_credential"
      ? "Copy Key ID"
      : "Copy Username";

  byId("quick-open-browser").hidden = !item.url;
  byId("quick-detail-totp").hidden = !item.has_totp;
  byId("quick-totp-code").textContent = "••• •••";
  byId("quick-totp-issuer").textContent = `${item.title || "Authenticator"} · Click eye to show or copy`;
  syncQuickTotpEyeIcon(false);

  const fields = byId("quick-detail-fields");
  clearChildren(fields);
  const details = item.details || {};
  const add = (label, opts) => fields.append(quickDetailFieldRow(item.id, label, opts));
  if (item.item_type === "login") {
    if (item.username) add("Username", { value: item.username });
    if (item.has_password) add("Password", { secret: true, field: "primary_secret", fieldKey: "password" });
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

async function openQuickAccessItemDetail(id) {
  if (sessionState !== "unlocked" || !id) return;
  scrubQuickAccessDetail();
  const generation = quickDetailGeneration;
  if (activeModal !== "quick-access-modal") openModal("quick-access-modal");
  try {
    const response = await invoke("get_item", { id, reveal: false });
    if (generation !== quickDetailGeneration || sessionState !== "unlocked") return;
    if (response.item?.trashed_at_unix != null) {
      scrubQuickAccessDetail();
      notify("This item is in Trash.", true);
      return;
    }
    renderQuickAccessDetailCard(response.item);
    const primaryAction = !byId("quick-copy-secret").hidden ? byId("quick-copy-secret") : byId("quick-open-browser");
    if (!primaryAction.hidden) primaryAction.focus();
  } catch (error) {
    notify(friendlyError(error), true);
  }
}

function returnToQuickAccessSearch() {
  if (windowRole === "mini-item") {
    dismissQuickAccessSurface();
    return;
  }
  scrubQuickAccessDetail();
  renderQuickAccess();
  byId("quick-access-search").focus();
}

async function dismissQuickAccessSurface() {
  scrubQuickAccessDetail();
  if (windowRole !== "main") {
    await invoke("hide_auxiliary_window").catch(() => {});
  } else {
    closeModal();
  }
}

async function syncAuxiliaryWindowSurface() {
  if (windowRole === "main" || sessionState !== "unlocked") return;
  if (windowRole === "mini-item") {
    const targetId = miniItemTargetId
      || (pagedVaultMode ? pagedFirstActiveItemId : allItems.find((entry) => entry.trashed_at_unix == null)?.id)
      || null;
    if (targetId) await openQuickAccessItemDetail(targetId);
    else openQuickAccess();
  } else if (windowRole === "quick-access") {
    if (quickDetailItem?.id) await openQuickAccessItemDetail(quickDetailItem.id);
    else openQuickAccess();
  }
  await markAuxiliaryWindowReady();
}

async function openItemWebsite(id, hideAuxAfter = false) {
  try {
    await invoke("open_item_url", { id });
    if (hideAuxAfter && windowRole === "quick-access") {
      await dismissQuickAccessSurface();
    } else {
      notify("Opened website in your default browser.");
    }
  } catch (error) {
    notify(friendlyError(error), true);
  }
}

async function popOutMiniItem(id) {
  if (!id || sessionState !== "unlocked") return;
  try {
    await invoke("open_mini_item_window", { id });
    if (windowRole === "main" && activeModal === "quick-access-modal") closeModal();
  } catch (error) {
    notify(friendlyError(error), true);
  }
}

async function copyQuickDetailSecret() {
  if (!quickDetailItem) return;
  await copyItemSecret(quickDetailItem.id, "primary_secret", "Secret copied");
}

async function copyQuickDetailUsername() {
  if (!quickDetailItem) return;
  if (quickDetailItem.item_type === "ssh_key" && quickDetailItem.details?.public_key) {
    await copyPublicText(quickDetailItem.details.public_key, "Public key copied.");
  } else {
    const value = quickDetailItem.details?.access_key_id || quickDetailItem.username || "";
    await copyPublicText(value, "Username / Key ID copied.");
  }
}

async function openQuickDetailWebsite() {
  if (!quickDetailItem?.url) return;
  await openItemWebsite(quickDetailItem.id, windowRole === "quick-access");
}

async function openQuickDetailMiniWindow() {
  if (!quickDetailItem) return;
  await popOutMiniItem(quickDetailItem.id);
}

async function openQuickDetailInMainApp() {
  const id = quickDetailItem?.id || null;
  if (windowRole !== "main") {
    try {
      await invoke("open_item_in_main_window", { id });
    } catch (error) { notify(friendlyError(error), true); }
    return;
  }
  closeModal();
  if (id) {
    setActiveScope("all");
    await selectItem(id);
  }
}

function renderQuickDetailTotpSnapshot() {
  if (!quickDetailTotpSnapshot || !quickDetailTotpRevealed) return;
  const code = quickDetailTotpSnapshot.code || "";
  byId("quick-totp-code").textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;
  byId("quick-totp-issuer").textContent = `${quickDetailTotpSnapshot.issuer || quickDetailItem?.title || "Authenticator"} · ${quickDetailTotpSnapshot.seconds_remaining}s`;
}

async function refreshQuickDetailTotpCode() {
  if (!quickDetailItem?.has_totp || sessionState !== "unlocked") return false;
  const generation = quickDetailGeneration;
  const itemId = quickDetailItem.id;
  try {
    const snapshot = await invoke("generate_totp", { id: itemId });
    checkVelocityAfterSecretAccess();
    if (generation !== quickDetailGeneration || quickDetailItem?.id !== itemId || sessionState !== "unlocked") return false;
    quickDetailTotpSnapshot = snapshot;
    quickDetailTotpExpiresAtMs = Date.now() + snapshot.seconds_remaining * 1000;
    if (quickDetailTotpRevealed) renderQuickDetailTotpSnapshot();
    return true;
  } catch (error) {
    notify(friendlyError(error), true);
    return false;
  }
}

async function toggleQuickDetailTotpReveal() {
  if (!quickDetailItem?.has_totp || sessionState !== "unlocked") return;
  if (quickDetailTotpRevealed) {
    if (quickDetailTotpTimer) {
      clearInterval(quickDetailTotpTimer);
      quickDetailTotpTimer = null;
    }
    quickDetailTotpRevealed = false;
    quickDetailTotpSnapshot = null;
    quickDetailTotpExpiresAtMs = 0;
    byId("quick-totp-code").textContent = "••• •••";
    byId("quick-totp-issuer").textContent = `${quickDetailItem.title || "Authenticator"} · Click eye to show or copy`;
    syncQuickTotpEyeIcon(false);
    return;
  }
  quickDetailTotpRevealed = true;
  syncQuickTotpEyeIcon(true);
  const ok = await refreshQuickDetailTotpCode();
  if (!ok || !quickDetailTotpRevealed) return;
  if (quickDetailTotpTimer) clearInterval(quickDetailTotpTimer);
  quickDetailTotpTimer = setInterval(() => {
    if (!quickDetailTotpRevealed || !quickDetailTotpSnapshot || !quickDetailItem?.has_totp || sessionState !== "unlocked") return;
    const remaining = Math.ceil((quickDetailTotpExpiresAtMs - Date.now()) / 1000);
    if (remaining <= 0) refreshQuickDetailTotpCode();
    else {
      quickDetailTotpSnapshot.seconds_remaining = remaining;
      renderQuickDetailTotpSnapshot();
    }
  }, 1000);
}

async function copyQuickDetailTotp() {
  if (!quickDetailItem?.has_totp) return;
  await copyTotpFor(quickDetailItem.id);
}

async function toggleMiniItemAlwaysOnTop() {
  miniAlwaysOnTop = !miniAlwaysOnTop;
  try {
    await invoke("set_quick_access_window", { compact: true, alwaysOnTop: miniAlwaysOnTop });
    byId("quick-detail-pin").textContent = miniAlwaysOnTop ? "Pinned on top" : "Pin on top";
  } catch (error) {
    miniAlwaysOnTop = !miniAlwaysOnTop;
    notify(friendlyError(error), true);
  }
}

async function quickSecondaryCopy(item) {
  if (item.item_type === "ssh_key") await copySshPublicKey(item.id);
  else if (item.username) await copyPublicText(item.username, "Username / Key ID copied.");
  else notify("This item has no public username or key to copy.");
}

async function executeQuickAccess(action) {
  const result = quickAccessResults[quickAccessIndex];
  if (!result) return;
  if (result.folder) { closeModal(); setActiveScope("personal", result.folder.folder_id); return; }
  if (result.shared) { closeModal(); setActiveScope("shared", result.shared.folder_id); return; }
  if (result.tag) { closeModal(); setActiveScope("tag", result.tag); return; }
  if (result.command) {
    if (windowRole !== "main" && !["lock", "lock_password"].includes(result.command)) {
      await invoke("open_item_in_main_window", { id: null }).catch(() => {});
      return;
    }
    closeModal();
    if (result.command === "new") openItemComposer("login");
    if (result.command === "generator") openGenerator();
    if (result.command === "ssh") { openItemComposer("ssh_key"); await generateSshKey(); }
    if (result.command === "import") open1PuxImport();
    if (result.command === "lookout") { showView("lookout"); openLookoutStepUpModal(); }
    if (result.command === "mini") await toggleCompactWindow();
    if (result.command === "lock") await lockWorkspace(false);
    if (result.command === "lock_password") await lockWorkspace(true);
    return;
  }
  const item = pagedVaultMode
    ? ((itemsById.get(result.item?.id) || result.item)?.trashed_at_unix == null ? (itemsById.get(result.item?.id) || result.item) : null)
    : allItems.find((candidate) => candidate.id === result.item?.id && candidate.trashed_at_unix == null);
  if (!item) {
    renderQuickAccess();
    notify("That item is no longer active.", true);
    return;
  }
  if (action === "inspect") {
    await openQuickAccessItemDetail(item.id);
  } else if (action === "view") {
    if (windowRole !== "main") await invoke("open_item_in_main_window", { id: item.id }).catch(() => {});
    else { closeModal(); setActiveScope("all"); await selectItem(item.id); }
  } else if (action === "browser") {
    if (item.url) await openItemWebsite(item.id, windowRole === "quick-access");
    else notify("This item does not have a website URL.");
  } else if (action === "secondary") await quickSecondaryCopy(item);
  else if (action === "totp") await copyTotpFor(item.id);
  else if (item.has_password || ["payment_card", "secure_note", "identity", "ssh_key"].includes(item.item_type)) await copyItemSecret(item.id, "primary_secret", "Secret copied");
  else await quickSecondaryCopy(item);
}

async function toggleCompactWindow(force) {
  compactWindow = typeof force === "boolean" ? force : !compactWindow;
  try {
    await invoke("set_quick_access_window", { compact: compactWindow, alwaysOnTop: miniAlwaysOnTop });
    document.body.classList.toggle("compact-quick-access", compactWindow);
    if (compactWindow) {
      activeScope = { kind: "all", id: null };
      showView("vault");
      byId("item-search").value = "";
      renderItems();
    }
    byId("mini-pin-toggle").textContent = miniAlwaysOnTop ? "Pinned on top" : "Pin on top";
    byId("item-search").focus();
  } catch (error) { compactWindow = !compactWindow; notify(friendlyError(error), true); }
}

// --- Lock-Isolated `#vault-switcher` & Profile Popover ---

function closeVaultSwitcherMenu() {
  byId("vault-switcher-menu").hidden = true;
  byId("vault-switcher").setAttribute("aria-expanded", "false");
}

async function lockForProfileSwitch() {
  closeVaultSwitcherMenu();
  exitCompactWindowIfNeeded();
  if (sessionState === "unlocked" || sessionState === "soft_locked") {
    await invoke("lock_vault", { hard: true });
  }
  scrubAllSecrets();
  sessionState = "cold_locked";
  byId("vault-switcher").hidden = true;
  closeVaultSwitcherMenu();
}

async function switchToProfile(profileId, skipUnsavedGuard = false) {
  if (!skipUnsavedGuard && hasDirtyOpenItemForm()) {
    closeVaultSwitcherMenu();
    guardUnsavedItemDraft(() => switchToProfile(profileId, true));
    return;
  }
  await lockForProfileSwitch();
  userSwitchedVault = true;
  byId("unlock-profile-id").value = profileId;
  setPathInput("unlock-keyfile", "");
  setPathInput("current-keyfile", "");
  showMasterPassword = false;
  selectAuthMode("unlock");
  showView("auth");
  await inspectSelectedProfile();
  await refreshStatus();
}

async function openConnectFromSwitcher(skipUnsavedGuard = false) {
  if (skipUnsavedGuard !== true && hasDirtyOpenItemForm()) {
    closeVaultSwitcherMenu();
    guardUnsavedItemDraft(() => openConnectFromSwitcher(true));
    return;
  }
  await lockForProfileSwitch();
  userSwitchedVault = true;
  selectAuthMode("unlock");
  showView("auth");
  openConnectVault();
}

async function createNewVaultProfile(skipUnsavedGuard = false) {
  if (skipUnsavedGuard !== true && hasDirtyOpenItemForm()) {
    closeVaultSwitcherMenu();
    guardUnsavedItemDraft(() => createNewVaultProfile(true));
    return;
  }
  await lockForProfileSwitch();
  userSwitchedVault = true;
  selectAuthMode("init");
  showView("auth");
  byId("init-display-name").focus();
}

function renderVaultQuickSwitch() {
  const container = byId("unlock-vault-quick-switch");
  clearChildren(container);
  container.hidden = registeredProfiles.length <= 1;
  if (registeredProfiles.length <= 1) return;
  const activeId = selectedProfileId();
  for (const profile of registeredProfiles) {
    const active = profile.profile_id === activeId;
    const button = makeButton(`${profile.display_name}${active ? " · Current" : ""}`, async () => {
      if (!active) await switchToProfile(profile.profile_id);
    }, "vault-quick-pill");
    button.setAttribute("title", formatFriendlyPath(profile.data_dir));
    container.append(button);
  }
}

function renderVaultSwitcherMenu() {
  const menu = byId("vault-switcher-menu");
  clearChildren(menu);
  const activeId = currentStatus?.active_profile_id || selectedProfileId();
  for (const profile of registeredProfiles) {
    const active = profile.profile_id === activeId;
    const button = makeButton(`${profile.display_name} · ${formatFriendlyPath(profile.data_dir)}`, async () => {
      if (active) closeVaultSwitcherMenu();
      else await switchToProfile(profile.profile_id);
    }, "profile-menu-item");
    button.setAttribute("role", "menuitem");
    if (active) button.append(makeBadge("Current", true));
    menu.append(button);
  }
  const divider = document.createElement("div");
  divider.className = "menu-divider";
  divider.setAttribute("role", "separator");
  menu.append(divider);
  for (const [label, handler] of [["Connect Existing Vault Folder…", openConnectFromSwitcher], ["Create New Vault…", createNewVaultProfile]]) {
    const button = makeButton(label, handler, "profile-menu-item");
    button.setAttribute("role", "menuitem");
    menu.append(button);
  }
}

// --- Integrations, Email Alias Popover & Cancellable Breach Checks ---

function stripUrlSchemeForDisplay(url) {
  if (!url) return "";
  return String(url).replace(/^[a-z]+:\/\//i, "").replace(/\/+$/, "");
}

function closeAliasPopover(restoreFocus = false) {
  const popover = byId("alias-popover");
  if (!popover || popover.hidden) return;
  aliasRequestGeneration += 1;
  currentAliasOptions = null;
  aliasDomainFilter = "all";
  popover.hidden = true;
  if (byId("open-alias-popover")) {
    byId("open-alias-popover").setAttribute("aria-expanded", "false");
    if (restoreFocus && !byId("item-form").hidden) byId("open-alias-popover").focus();
  }
  if (byId("alias-quota-banner")) {
    byId("alias-quota-banner").hidden = true;
    byId("alias-quota-banner").textContent = "";
  }
  if (byId("alias-recommendation-box")) byId("alias-recommendation-box").hidden = true;
  if (byId("alias-popover-status")) {
    byId("alias-popover-status").hidden = true;
    byId("alias-popover-status").textContent = "";
  }
  if (byId("alias-custom-preview")) {
    byId("alias-custom-preview").hidden = true;
    byId("alias-custom-preview").textContent = "";
  }
  if (byId("alias-prefix-error")) {
    byId("alias-prefix-error").hidden = true;
  }
  if (byId("alias-advanced-options")) {
    byId("alias-advanced-options").open = false;
  }
  if (byId("alias-sender-name")) {
    byId("alias-sender-name").value = "";
  }
  if (byId("alias-custom-note")) {
    byId("alias-custom-note").value = "";
    delete byId("alias-custom-note").dataset.userEdited;
  }
  if (byId("alias-mailbox-checklist")) {
    clearChildren(byId("alias-mailbox-checklist"));
  }
  if (byId("alias-multi-mailbox-section")) {
    byId("alias-multi-mailbox-section").hidden = true;
  }
  if (byId("alias-domain-filter-row")) {
    byId("alias-domain-filter-row").hidden = true;
  }
  if (byId("alias-advanced-meta")) {
    byId("alias-advanced-meta").textContent = "Sender name, multi-mailbox & note";
  }
}

function deriveFallbackAliasPrefix() {
  const host = extractUrlHost(byId("item-url")?.value || "");
  const hostBrand = host ? registrableBrandToken(host) : "";
  const rawSource = hostBrand || (byId("item-title")?.value || "");
  return String(rawSource)
    .toLocaleLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[-._]+|[-._]+$/g, "")
    .slice(0, 32);
}

function updateCustomAliasPreview() {
  const preview = byId("alias-custom-preview");
  const suffixSelect = byId("alias-custom-suffix");
  if (!preview || !suffixSelect) return;
  const prefix = (byId("alias-custom-prefix")?.value || "").replace(/[\t\r\n]/g, "").trim();
  if (byId("alias-prefix-error")) {
    byId("alias-prefix-error").hidden = Boolean(prefix) || !currentAliasOptions;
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

function applyAliasToUsername(aliasText, toastLabel) {
  const cleaned = String(aliasText || "").replace(/[\t\r\n]/g, "").trim();
  if (!cleaned) return;
  const input = byId("item-username");
  input.value = cleaned;
  itemFormDirty = true;
  closeAliasPopover(false);
  input.focus();
  notify(toastLabel || `Filled alias ${cleaned}.`);
}

function openPreferencesFromDraft(tab) {
  pendingDraftReturnToVault = !byId("item-form").hidden;
  openPreferences(tab, pendingDraftReturnToVault);
  if (tab === "integrations" && byId("pref-sl-mode")) {
    if (byId("pref-sl-mode").value === "Disabled" && [...byId("pref-sl-mode").options].some((o) => o.value === "Byok")) {
      byId("pref-sl-mode").value = "Byok";
      syncIntegrationsFormVisibility();
    }
    if (byId("pref-sl-api-key") && !byId("pref-sl-byok-fields").hidden) {
      byId("pref-sl-api-key").focus();
    }
  }
}

function returnToPreservedDraft() {
  if (!pendingDraftReturnToVault || sessionState !== "unlocked") return;
  pendingDraftReturnToVault = false;
  if (byId("preferences-draft-return-bar")) byId("preferences-draft-return-bar").hidden = true;
  showView("vault", true, true);
  if (!byId("item-form").hidden && byId("item-username")) {
    byId("item-username").focus();
  }
}

function syncAliasAdvancedSummaryMeta() {
  const metaEl = byId("alias-advanced-meta");
  if (!metaEl) return;
  const parts = [];
  const checkedBoxes = [...(byId("alias-mailbox-checklist")?.querySelectorAll("input[type=checkbox]:checked") || [])];
  if (checkedBoxes.length > 1) parts.push(`${checkedBoxes.length} mailboxes`);
  if (aliasDomainFilter !== "all") parts.push(`${aliasDomainFilter} domains`);
  if ((byId("alias-sender-name")?.value || "").trim()) parts.push("custom From:");
  metaEl.textContent = parts.length > 0 ? parts.join(" · ") : "Sender name, multi-mailbox & note";
}

function syncAliasSuffixChoices() {
  const suffixSelect = byId("alias-custom-suffix");
  if (!suffixSelect) return;
  const previous = suffixSelect.value;
  const allSuffixes = Array.isArray(currentAliasOptions?.suffixes) ? currentAliasOptions.suffixes : [];
  const hasCustom = allSuffixes.some((entry) => Boolean(entry.is_custom));
  const hasPublic = allSuffixes.some((entry) => !entry.is_custom);
  if (byId("alias-domain-filter-row")) {
    byId("alias-domain-filter-row").hidden = !(hasCustom && hasPublic);
  }
  document.querySelectorAll("[data-alias-domain-filter]").forEach((btn) => {
    const active = btn.dataset.aliasDomainFilter === aliasDomainFilter;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", String(active));
  });
  const filtered = allSuffixes.filter((entry) => {
    if (aliasDomainFilter === "custom") return Boolean(entry.is_custom);
    if (aliasDomainFilter === "public") return !entry.is_custom;
    return true;
  });
  const effective = filtered.length > 0 ? filtered : allSuffixes;
  clearChildren(suffixSelect);
  for (const entry of effective) {
    const opt = document.createElement("option");
    opt.value = entry.signed_suffix;
    opt.textContent = entry.suffix;
    opt.dataset.isCustom = String(Boolean(entry.is_custom));
    suffixSelect.append(opt);
  }
  if (previous && [...suffixSelect.options].some((opt) => opt.value === previous)) {
    suffixSelect.value = previous;
  }
  const canCreate = Boolean(currentAliasOptions?.can_create);
  byId("create-custom-alias-btn").disabled = !canCreate || effective.length === 0;
  updateCustomAliasPreview();
  syncAliasAdvancedSummaryMeta();
}

function selectedAliasMailboxIds() {
  const checklist = byId("alias-mailbox-checklist");
  if (checklist && !byId("alias-multi-mailbox-section")?.hidden) {
    const ids = [...checklist.querySelectorAll("input[type=checkbox]:checked")]
      .map((box) => Number(box.dataset.aliasMailboxId))
      .filter((id) => Number.isInteger(id) && id > 0);
    if (ids.length > 0) return ids;
  }
  const primary = Number(byId("alias-custom-mailbox")?.value);
  return Number.isInteger(primary) && primary > 0 ? [primary] : [];
}

function resolvedAliasNote() {
  const noteInput = byId("alias-custom-note");
  if (noteInput && noteInput.dataset.userEdited === "true") {
    return optional(noteInput.value);
  }
  const customVal = noteInput ? optional(noteInput.value) : null;
  return customVal ?? optional(byId("item-title").value);
}

function populateAliasPopoverOptions(options) {
  currentAliasOptions = options;
  aliasDomainFilter = "all";
  const canCreate = Boolean(options?.can_create);
  const quotaBanner = byId("alias-quota-banner");
  if (!canCreate) {
    quotaBanner.textContent = "Alias creation limit reached on your provider account. Reuse an existing alias or upgrade your alias plan.";
    quotaBanner.hidden = false;
  } else {
    quotaBanner.hidden = true;
    quotaBanner.textContent = "";
  }
  byId("create-random-word-alias").disabled = !canCreate;
  byId("create-random-uuid-alias").disabled = !canCreate;
  byId("create-custom-alias-btn").disabled = !canCreate;

  const recAlias = options?.recommendation?.alias;
  if (recAlias) {
    byId("alias-recommendation-value").textContent = recAlias;
    byId("alias-recommendation-box").hidden = false;
  } else {
    byId("alias-recommendation-value").textContent = "";
    byId("alias-recommendation-box").hidden = true;
  }

  const suggestedPrefix = String(options?.prefix_suggestion || "").replace(/[\t\r\n]/g, "").trim()
    || deriveFallbackAliasPrefix();
  byId("alias-custom-prefix").value = suggestedPrefix;
  if (byId("alias-sender-name")) {
    byId("alias-sender-name").value = "";
  }
  if (byId("alias-custom-note")) {
    byId("alias-custom-note").value = (byId("item-title")?.value || "").trim();
    delete byId("alias-custom-note").dataset.userEdited;
  }
  syncAliasSuffixChoices();

  const mailboxSelect = byId("alias-custom-mailbox");
  const checklist = byId("alias-mailbox-checklist");
  clearChildren(mailboxSelect);
  if (checklist) clearChildren(checklist);
  const mailboxes = Array.isArray(options?.mailboxes) ? options.mailboxes : [];
  const defaultIds = Array.isArray(integrationCapabilities?.simplelogin_default_mailbox_ids)
    ? integrationCapabilities.simplelogin_default_mailbox_ids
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
    const opt = document.createElement("option");
    opt.value = String(mb.id);
    opt.textContent = mb.email;
    if (!primaryAssigned && initialSelectedIds.has(mb.id)) {
      opt.selected = true;
      primaryAssigned = true;
    }
    mailboxSelect.append(opt);

    if (checklist && mailboxes.length > 1) {
      const label = document.createElement("label");
      label.className = "mailbox-check-item";
      const box = document.createElement("input");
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
        syncAliasAdvancedSummaryMeta();
      });
      const text = document.createElement("span");
      text.textContent = mb.is_default ? `${mb.email} (Default)` : mb.email;
      label.append(box, text);
      checklist.append(label);
    }
  }
  byId("alias-mailbox-row").hidden = mailboxes.length === 0;
  if (byId("alias-multi-mailbox-section")) {
    byId("alias-multi-mailbox-section").hidden = mailboxes.length <= 1;
  }
  syncAliasAdvancedSummaryMeta();
}

async function toggleAliasPopover() {
  if (sessionState !== "unlocked" || byId("item-form").hidden) return;
  const popover = byId("alias-popover");
  if (!popover.hidden) {
    closeAliasPopover(true);
    return;
  }
  if (!integrationCapabilities) {
    await refreshIntegrationCapabilities();
  }
  if (!integrationCapabilities?.can_generate_aliases) {
    openPreferencesFromDraft("integrations");
    notify("Configure an email alias provider in Integrations; your login draft is preserved.");
    return;
  }

  popover.hidden = false;
  byId("open-alias-popover").setAttribute("aria-expanded", "true");
  const statusEl = byId("alias-popover-status");
  statusEl.textContent = "Loading alias options…";
  statusEl.hidden = false;
  byId("create-random-word-alias").disabled = true;
  byId("create-random-uuid-alias").disabled = true;
  byId("create-custom-alias-btn").disabled = true;
  const reqGen = ++aliasRequestGeneration;
  try {
    const response = await invoke("fetch_alias_options", {
      urlOrHost: optional(byId("item-url").value),
      title: optional(byId("item-title").value)
    });
    if (reqGen !== aliasRequestGeneration || popover.hidden || sessionState !== "unlocked") return;
    statusEl.hidden = true;
    statusEl.textContent = "";
    populateAliasPopoverOptions(response.options);
    const firstAction = !byId("alias-recommendation-box").hidden
      ? byId("use-recommended-alias")
      : !byId("create-random-word-alias").disabled
        ? byId("create-random-word-alias")
        : byId("close-alias-popover");
    firstAction.focus();
  } catch (error) {
    if (reqGen !== aliasRequestGeneration || popover.hidden) return;
    statusEl.textContent = friendlyError(error);
    statusEl.hidden = false;
  }
}

async function createAndFillRandomAlias(kind) {
  if (sessionState !== "unlocked" || byId("alias-popover").hidden) return;
  const statusEl = byId("alias-popover-status");
  statusEl.textContent = "Creating alias…";
  statusEl.hidden = false;
  const reqGen = ++aliasRequestGeneration;
  try {
    const response = await invoke("create_random_alias", {
      kind,
      note: resolvedAliasNote()
    });
    if (reqGen !== aliasRequestGeneration || sessionState !== "unlocked") return;
    applyAliasToUsername(response.created?.alias, `Created alias ${response.created?.alias}.`);
  } catch (error) {
    if (reqGen !== aliasRequestGeneration) return;
    statusEl.textContent = friendlyError(error);
    statusEl.hidden = false;
  }
}

async function createAndFillCustomAlias() {
  if (sessionState !== "unlocked" || byId("alias-popover").hidden) return;
  const aliasPrefix = byId("alias-custom-prefix").value.replace(/[\t\r\n]/g, "").trim();
  const signedSuffix = byId("alias-custom-suffix").value;
  if (!aliasPrefix) {
    notify("Enter a custom alias prefix first.", true);
    byId("alias-custom-prefix").focus();
    return;
  }
  if (!signedSuffix) {
    notify("Choose an alias domain suffix.", true);
    return;
  }
  const mailboxIds = selectedAliasMailboxIds();
  const senderName = optional(byId("alias-sender-name")?.value || "");
  const statusEl = byId("alias-popover-status");
  statusEl.textContent = "Creating custom alias…";
  statusEl.hidden = false;
  const reqGen = ++aliasRequestGeneration;
  try {
    const response = await invoke("create_custom_alias", {
      aliasPrefix,
      signedSuffix,
      mailboxIds,
      note: resolvedAliasNote(),
      name: senderName
    });
    if (reqGen !== aliasRequestGeneration || sessionState !== "unlocked") return;
    applyAliasToUsername(response.created?.alias, `Created custom alias ${response.created?.alias}.`);
  } catch (error) {
    if (reqGen !== aliasRequestGeneration) return;
    statusEl.textContent = friendlyError(error);
    statusEl.hidden = false;
  }
}

function aliasModeOptionLabel(mode) {
  return ({
    Disabled: "Off",
    Byok: "SimpleLogin API Key (BYOK)",
    ManagedRelay: "Coyote Managed Relay"
  })[mode] || mode;
}

function accountModeOptionLabel(mode) {
  return ({
    PublicDefault: "Public Site Breach Catalog (Free)",
    Byok: "Site Catalog + HIBP Email Breach Key (BYOK)",
    ManagedRelay: "Coyote Managed Relay",
    Disabled: "Off"
  })[mode] || mode;
}

function setRawDumpSelection(rawPath) {
  const input = byId("pref-hibp-raw-dump-display");
  if (!input) return;
  const clean = rawPath ? String(rawPath) : "";
  input.dataset.rawPath = clean;
  input.value = clean ? formatFriendlyPath(clean) : "";
  if (byId("clear-hibp-dump-path")) byId("clear-hibp-dump-path").hidden = !clean;
}

function syncSimpleLoginMailboxControls() {
  const slMode = byId("pref-sl-mode").value;
  const typedKey = byId("pref-sl-api-key").value.trim();
  const hasSavedKey = Boolean(integrationCapabilities?.has_simplelogin_key) && !pendingClearSimpleLoginKey;
  const canVerify = slMode === "Byok" && (Boolean(typedKey) || hasSavedKey);
  const refreshBtn = byId("refresh-sl-mailboxes");
  if (refreshBtn && !refreshBtn.classList.contains("is-spinning")) {
    refreshBtn.disabled = !canVerify;
  }

  const mailboxRow = byId("pref-sl-mailbox-row");
  const mbSelect = byId("pref-sl-default-mailbox");
  if (!mailboxRow || !mbSelect) return;

  if (slMode !== "Byok" || pendingClearSimpleLoginKey || verifiedSimpleLoginMailboxes.length === 0) {
    clearChildren(mbSelect);
    mailboxRow.hidden = true;
    return;
  }

  const previous = mbSelect.value;
  const savedMailboxId = Array.isArray(integrationCapabilities?.simplelogin_default_mailbox_ids)
    && integrationCapabilities.simplelogin_default_mailbox_ids.length > 0
    ? String(integrationCapabilities.simplelogin_default_mailbox_ids[0])
    : "";
  clearChildren(mbSelect);
  let defaultId = "";
  for (const mb of verifiedSimpleLoginMailboxes) {
    const opt = document.createElement("option");
    const idStr = String(mb.id);
    opt.value = idStr;
    opt.textContent = mb.is_default ? `${mb.email} (Default)` : mb.email;
    if (mb.is_default && !defaultId) defaultId = idStr;
    mbSelect.append(opt);
  }
  const preferred = [previous, savedMailboxId, defaultId]
    .find((candidate) => candidate && [...mbSelect.options].some((o) => o.value === candidate));
  if (preferred) {
    mbSelect.value = preferred;
  } else if (mbSelect.options.length > 0) {
    mbSelect.selectedIndex = 0;
  }
  mailboxRow.hidden = false;
}

function syncIntegrationsFormVisibility() {
  const slMode = byId("pref-sl-mode").value;
  const supportedAlias = Array.isArray(integrationCapabilities?.supported_alias_modes)
    ? integrationCapabilities.supported_alias_modes
    : ["Disabled", "Byok"];
  byId("pref-sl-byok-fields").hidden = !(slMode === "Byok" && supportedAlias.includes("Byok"));
  syncSimpleLoginMailboxControls();

  const pwdSource = byId("pref-hibp-password-source").value;
  byId("pref-raw-dump-row").hidden = pwdSource !== "raw_dump";

  const accMode = byId("pref-hibp-account-mode").value;
  const supportedAccount = Array.isArray(integrationCapabilities?.supported_account_modes)
    ? integrationCapabilities.supported_account_modes
    : ["Disabled", "PublicDefault", "Byok"];
  byId("pref-hibp-byok-fields").hidden = !(accMode === "Byok" && supportedAccount.includes("Byok"));
  if (byId("pref-hibp-privacy-disclosure")) {
    byId("pref-hibp-privacy-disclosure").textContent = breachPrivacyDisclosureText(pwdSource, accMode);
  }
  updateLookoutPrivacyDisclosure();
}

function renderIntegrationCapabilities(caps) {
  integrationCapabilities = caps;
  if (!caps) return;
  pendingClearSimpleLoginKey = false;
  pendingClearHibpKey = false;
  pendingClearRawDumpPath = false;
  if (!caps.has_simplelogin_key || caps.email_alias_mode === "Disabled") {
    verifiedSimpleLoginMailboxes = [];
  }

  const slModeSelect = byId("pref-sl-mode");
  const supportedAlias = Array.isArray(caps.supported_alias_modes) ? caps.supported_alias_modes : ["Disabled", "Byok"];
  clearChildren(slModeSelect);
  for (const mode of supportedAlias) {
    const opt = document.createElement("option");
    opt.value = mode;
    opt.textContent = aliasModeOptionLabel(mode);
    slModeSelect.append(opt);
  }
  const desiredSlMode = caps.email_alias_mode === "ManagedRelay"
    ? "ManagedRelay"
    : (caps.has_simplelogin_key || caps.email_alias_mode === "Byok")
      ? "Byok"
      : "Disabled";
  if ([...slModeSelect.options].some((o) => o.value === desiredSlMode)) {
    slModeSelect.value = desiredSlMode;
  }

  byId("pref-sl-status-badge").textContent = caps.email_alias_mode === "ManagedRelay"
    ? "Managed Relay Active"
    : caps.can_generate_aliases
      ? "SimpleLogin Active"
      : caps.has_simplelogin_key
        ? "Key Saved (Off)"
        : "Not configured";
  byId("pref-sl-api-key").value = "";
  byId("pref-sl-api-key").placeholder = caps.has_simplelogin_key
    ? "API key saved in encrypted vault (enter to replace)"
    : "Enter SimpleLogin API key";
  byId("clear-sl-api-key").hidden = !caps.has_simplelogin_key;
  byId("pref-sl-base-url").value = stripUrlSchemeForDisplay(caps.simplelogin_base_url || "");
  byId("pref-sl-share-hostname").checked = Boolean(caps.simplelogin_share_hostname);

  const accModeSelect = byId("pref-hibp-account-mode");
  const supportedAccount = Array.isArray(caps.supported_account_modes)
    ? caps.supported_account_modes
    : ["PublicDefault", "Byok", "Disabled"];
  clearChildren(accModeSelect);
  for (const mode of supportedAccount) {
    const opt = document.createElement("option");
    opt.value = mode;
    opt.textContent = accountModeOptionLabel(mode);
    accModeSelect.append(opt);
  }
  const desiredAccMode = caps.account_breach_mode === "ManagedRelay"
    ? "ManagedRelay"
    : (caps.account_breach_mode === "Byok" || caps.has_hibp_key && caps.account_breach_mode !== "Disabled")
      ? "Byok"
      : caps.account_breach_mode || "PublicDefault";
  if ([...accModeSelect.options].some((o) => o.value === desiredAccMode)) {
    accModeSelect.value = desiredAccMode;
  }

  byId("pref-hibp-password-source").value = caps.local_raw_dump_configured ? "raw_dump" : "online";
  setRawDumpSelection(caps.hibp_raw_dump_path || "");
  byId("pref-hibp-api-key").value = "";
  byId("pref-hibp-api-key").placeholder = caps.has_hibp_key
    ? "API key saved in encrypted vault (enter to replace)"
    : "Enter HIBP API key";
  byId("clear-hibp-api-key").hidden = !caps.has_hibp_key;
  byId("pref-hibp-rpm").value = String(caps.hibp_rpm_limit || 10);
  byId("pref-hibp-status-badge").textContent = caps.local_raw_dump_configured
    ? "Offline Raw Dump Active"
    : caps.account_breach_mode === "Byok"
      ? "k-Anonymity + Email Breaches"
      : "k-Anonymity Active";

  syncIntegrationsFormVisibility();
  if (currentView === "security" && caps.can_generate_aliases && verifiedSimpleLoginMailboxes.length === 0) {
    loadSimpleLoginMailboxes(true);
  }
}

async function refreshIntegrationCapabilities() {
  if (sessionState !== "unlocked") return null;
  const epoch = workspaceEpoch;
  const seq = ++integrationsRefreshSeq;
  try {
    const response = await invoke("get_integration_capabilities");
    if (epoch !== workspaceEpoch || seq !== integrationsRefreshSeq || sessionState !== "unlocked") return null;
    if (response?.capabilities) renderIntegrationCapabilities(response.capabilities);
    return integrationCapabilities;
  } catch (_error) {
    return null;
  }
}

function preservedHibpArgsForSimpleLoginAutoSave() {
  const preservedAccMode = integrationCapabilities?.account_breach_mode || "PublicDefault";
  const preservedRpm = Number(integrationCapabilities?.hibp_rpm_limit) || 10;
  const preservedRawDump = integrationCapabilities?.hibp_raw_dump_path || null;
  return {
    hibpAccountMode: preservedAccMode,
    hibpApiKey: null,
    clearHibpKey: false,
    hibpRpmLimit: preservedRpm,
    hibpRawDumpPath: preservedRawDump,
    clearHibpRawDumpPath: !preservedRawDump
  };
}

async function autoSaveSimpleLoginSettings(trigger = "blur") {
  if (sessionState !== "unlocked") return;
  const typedSlKey = byId("pref-sl-api-key").value.trim();
  if (typedSlKey && byId("pref-sl-mode").value === "Disabled") {
    byId("pref-sl-mode").value = "Byok";
    syncIntegrationsFormVisibility();
  }
  const slMode = byId("pref-sl-mode").value || "Disabled";
  const baseHostRaw = byId("pref-sl-base-url").value.trim();
  const shareHostname = byId("pref-sl-share-hostname").checked;
  const selectedMb = Number(byId("pref-sl-default-mailbox").value);
  const currentMailboxIds = Number.isInteger(selectedMb) && selectedMb > 0
    ? [selectedMb]
    : (Array.isArray(integrationCapabilities?.simplelogin_default_mailbox_ids)
        ? integrationCapabilities.simplelogin_default_mailbox_ids
        : []);

  const savedSlMode = integrationCapabilities?.email_alias_mode || "Disabled";
  const savedBaseHost = stripUrlSchemeForDisplay(integrationCapabilities?.simplelogin_base_url || "");
  const savedShareHost = Boolean(integrationCapabilities?.simplelogin_share_hostname);
  const savedMailboxIds = Array.isArray(integrationCapabilities?.simplelogin_default_mailbox_ids)
    ? integrationCapabilities.simplelogin_default_mailbox_ids
    : [];
  const hasSavedKey = Boolean(integrationCapabilities?.has_simplelogin_key) && !pendingClearSimpleLoginKey;

  if (slMode === "Byok" && !typedSlKey && !hasSavedKey) {
    return;
  }

  const mailboxChanged = JSON.stringify(currentMailboxIds) !== JSON.stringify(savedMailboxIds);
  const configChanged = Boolean(
    typedSlKey ||
    pendingClearSimpleLoginKey ||
    slMode !== savedSlMode ||
    baseHostRaw !== savedBaseHost ||
    shareHostname !== savedShareHost ||
    mailboxChanged
  );
  if (!configChanged) return;

  const signature = JSON.stringify({
    slMode,
    typedSlKey,
    clear: pendingClearSimpleLoginKey,
    baseHostRaw,
    shareHostname,
    currentMailboxIds
  });
  if (signature === lastAutoSavedSimpleLoginSignature && !typedSlKey) return;
  lastAutoSavedSimpleLoginSignature = signature;

  if (slMode === "Disabled" || (pendingClearSimpleLoginKey && !typedSlKey)) {
    const epoch = workspaceEpoch;
    try {
      const resp = await invoke("update_integration_settings", {
        simpleloginMode: slMode,
        simpleloginApiKey: null,
        clearSimpleloginKey: pendingClearSimpleLoginKey,
        simpleloginBaseUrl: baseHostRaw || null,
        simpleloginDefaultMailboxIds: currentMailboxIds,
        simpleloginShareHostname: shareHostname,
        ...preservedHibpArgsForSimpleLoginAutoSave()
      });
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      verifiedSimpleLoginMailboxes = [];
      if (resp?.capabilities) renderIntegrationCapabilities(resp.capabilities);
      notify(pendingClearSimpleLoginKey ? "SimpleLogin API key removed." : "SimpleLogin alias integration turned off.");
    } catch (error) {
      lastAutoSavedSimpleLoginSignature = "";
      notify(friendlyError(error), true);
    }
    return;
  }

  if (typedSlKey || baseHostRaw !== savedBaseHost || slMode !== savedSlMode || verifiedSimpleLoginMailboxes.length === 0) {
    await loadSimpleLoginMailboxes(false);
    return;
  }

  const epoch = workspaceEpoch;
  try {
    const resp = await invoke("update_integration_settings", {
      simpleloginMode: slMode,
      simpleloginApiKey: null,
      clearSimpleloginKey: false,
      simpleloginBaseUrl: baseHostRaw || null,
      simpleloginDefaultMailboxIds: currentMailboxIds,
      simpleloginShareHostname: shareHostname,
      ...preservedHibpArgsForSimpleLoginAutoSave()
    });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    if (resp?.capabilities) {
      integrationCapabilities = resp.capabilities;
      syncSimpleLoginMailboxControls();
    }
    if (trigger === "mailbox" || trigger === "share") {
      notify("SimpleLogin settings saved.");
    }
  } catch (error) {
    lastAutoSavedSimpleLoginSignature = "";
    notify(friendlyError(error), true);
  }
}

async function loadSimpleLoginMailboxes(silent = false) {
  if (sessionState !== "unlocked") return;
  const verifySeq = ++simpleLoginVerifySeq;
  const epoch = workspaceEpoch;
  const loadBtn = byId("refresh-sl-mailboxes");
  if (loadBtn) {
    loadBtn.disabled = true;
    loadBtn.classList.add("is-spinning");
  }
  try {
    const typedSlKey = byId("pref-sl-api-key").value.trim();
    if (typedSlKey && byId("pref-sl-mode").value === "Disabled") {
      byId("pref-sl-mode").value = "Byok";
      syncIntegrationsFormVisibility();
    }
    const slMode = byId("pref-sl-mode").value || "Disabled";
    const baseHostRaw = byId("pref-sl-base-url").value.trim();
    const savedBaseHost = stripUrlSchemeForDisplay(integrationCapabilities?.simplelogin_base_url || "");
    const savedSlMode = integrationCapabilities?.email_alias_mode || "Disabled";
    const savedShareHost = Boolean(integrationCapabilities?.simplelogin_share_hostname);
    const shareHostname = byId("pref-sl-share-hostname").checked;

    if (slMode === "Disabled") {
      if (!silent) {
        throw new Error("Select SimpleLogin API Key (BYOK) and enter your API key first.");
      }
      return;
    }
    if (slMode === "Byok" && !typedSlKey && (!integrationCapabilities?.has_simplelogin_key || pendingClearSimpleLoginKey)) {
      if (!silent) {
        throw new Error("Enter your SimpleLogin API key before verifying mailboxes.");
      }
      return;
    }

    if (!silent) {
      byId("pref-sl-status-badge").textContent = "Verifying…";
    }

    const needsAutoSave = !silent && Boolean(
      typedSlKey ||
      pendingClearSimpleLoginKey ||
      slMode !== savedSlMode ||
      baseHostRaw !== savedBaseHost ||
      shareHostname !== savedShareHost
    );
    if (needsAutoSave) {
      const defaultMbVal = Number(byId("pref-sl-default-mailbox").value);
      const mailboxIds = Number.isInteger(defaultMbVal) && defaultMbVal > 0
        ? [defaultMbVal]
        : (Array.isArray(integrationCapabilities?.simplelogin_default_mailbox_ids)
            ? integrationCapabilities.simplelogin_default_mailbox_ids
            : []);
      const saveResp = await invoke("update_integration_settings", {
        simpleloginMode: slMode,
        simpleloginApiKey: typedSlKey || null,
        clearSimpleloginKey: pendingClearSimpleLoginKey && !typedSlKey,
        simpleloginBaseUrl: baseHostRaw || null,
        simpleloginDefaultMailboxIds: mailboxIds,
        simpleloginShareHostname: shareHostname,
        ...preservedHibpArgsForSimpleLoginAutoSave()
      });
      if (epoch !== workspaceEpoch || verifySeq !== simpleLoginVerifySeq || sessionState !== "unlocked") return;
      if (saveResp?.capabilities) {
        integrationCapabilities = saveResp.capabilities;
        pendingClearSimpleLoginKey = false;
        resetAllPasswordVisibility();
        byId("pref-sl-api-key").value = "";
        byId("pref-sl-api-key").placeholder = saveResp.capabilities.has_simplelogin_key
          ? "API key saved in encrypted vault (enter to replace)"
          : "Enter SimpleLogin API key";
        byId("clear-sl-api-key").hidden = !saveResp.capabilities.has_simplelogin_key;
      }
    }

    const response = await invoke("fetch_alias_options", { urlOrHost: null, title: null });
    if (epoch !== workspaceEpoch || verifySeq !== simpleLoginVerifySeq || sessionState !== "unlocked") return;
    const mailboxes = Array.isArray(response?.options?.mailboxes) ? response.options.mailboxes : [];
    verifiedSimpleLoginMailboxes = mailboxes;
    syncSimpleLoginMailboxControls();

    const savedDefaultIds = Array.isArray(integrationCapabilities?.simplelogin_default_mailbox_ids)
      ? integrationCapabilities.simplelogin_default_mailbox_ids
      : [];
    const chosenDefaultMb = Number(byId("pref-sl-default-mailbox")?.value);
    if (mailboxes.length > 0 && savedDefaultIds.length === 0 && Number.isInteger(chosenDefaultMb) && chosenDefaultMb > 0) {
      const persistMbResp = await invoke("update_integration_settings", {
        simpleloginMode: slMode,
        simpleloginApiKey: null,
        clearSimpleloginKey: false,
        simpleloginBaseUrl: baseHostRaw || null,
        simpleloginDefaultMailboxIds: [chosenDefaultMb],
        simpleloginShareHostname: shareHostname,
        ...preservedHibpArgsForSimpleLoginAutoSave()
      });
      if (epoch !== workspaceEpoch || verifySeq !== simpleLoginVerifySeq || sessionState !== "unlocked") return;
      if (persistMbResp?.capabilities) {
        integrationCapabilities = persistMbResp.capabilities;
      }
    }

    if (mailboxes.length > 0) {
      byId("pref-sl-status-badge").textContent = "SimpleLogin Verified";
    } else if (integrationCapabilities?.can_generate_aliases) {
      byId("pref-sl-status-badge").textContent = "SimpleLogin Active";
    }
    if (!silent) {
      notify(mailboxes.length > 0
        ? `SimpleLogin API key saved & verified (${mailboxes.length} mailbox${mailboxes.length === 1 ? "" : "es"} ready).`
        : "SimpleLogin API key saved & verified.");
    }
  } catch (error) {
    if (epoch !== workspaceEpoch || verifySeq !== simpleLoginVerifySeq) return;
    lastAutoSavedSimpleLoginSignature = "";
    verifiedSimpleLoginMailboxes = [];
    syncSimpleLoginMailboxControls();
    if (!silent) {
      byId("pref-sl-status-badge").textContent = "Verification failed";
      notify(friendlyError(error), true);
    }
  } finally {
    if (loadBtn) {
      loadBtn.classList.remove("is-spinning");
      syncSimpleLoginMailboxControls();
    }
  }
}

async function saveIntegrationSettingsForm() {
  const slMode = byId("pref-sl-mode").value || "Disabled";
  const slKeyRaw = byId("pref-sl-api-key").value.trim();
  const baseHostRaw = byId("pref-sl-base-url").value.trim();
  const defaultMbVal = Number(byId("pref-sl-default-mailbox").value);
  const mailboxIds = Number.isInteger(defaultMbVal) && defaultMbVal > 0 ? [defaultMbVal] : [];
  const shareHostname = byId("pref-sl-share-hostname").checked;

  const pwdSource = byId("pref-hibp-password-source").value;
  const rawDumpPath = pwdSource === "raw_dump" ? (byId("pref-hibp-raw-dump-display").dataset.rawPath || "") : "";
  const clearRawDump = pwdSource !== "raw_dump" || pendingClearRawDumpPath || !rawDumpPath;
  if (pwdSource === "raw_dump" && !rawDumpPath) {
    throw new Error("Choose a local HIBP raw dump file or split range folder, or switch to Online k-Anonymity.");
  }

  const hibpMode = byId("pref-hibp-account-mode").value || "PublicDefault";
  const hibpKeyRaw = byId("pref-hibp-api-key").value.trim();
  const rpmParsed = Number(byId("pref-hibp-rpm").value);
  const hibpRpm = Number.isFinite(rpmParsed) ? Math.min(6000, Math.max(1, Math.round(rpmParsed))) : 10;

  if (slMode === "Byok" && !slKeyRaw && (!integrationCapabilities?.has_simplelogin_key || pendingClearSimpleLoginKey)) {
    throw new Error("Enter your SimpleLogin API key, or set Alias provider mode to Off.");
  }
  if (hibpMode === "Byok" && !hibpKeyRaw && (!integrationCapabilities?.has_hibp_key || pendingClearHibpKey)) {
    throw new Error("Enter your HIBP API key, or switch to Public Site Breach Catalog.");
  }

  const response = await invoke("update_integration_settings", {
    simpleloginMode: slMode,
    simpleloginApiKey: slKeyRaw || null,
    clearSimpleloginKey: pendingClearSimpleLoginKey && !slKeyRaw,
    simpleloginBaseUrl: baseHostRaw || null,
    simpleloginDefaultMailboxIds: mailboxIds,
    simpleloginShareHostname: shareHostname,
    hibpAccountMode: hibpMode,
    hibpApiKey: hibpKeyRaw || null,
    clearHibpKey: pendingClearHibpKey && !hibpKeyRaw,
    hibpRpmLimit: hibpRpm,
    hibpRawDumpPath: rawDumpPath || null,
    clearHibpRawDumpPath: clearRawDump
  });
  resetAllPasswordVisibility();
  if (slKeyRaw || pendingClearSimpleLoginKey || slMode === "Disabled") {
    verifiedSimpleLoginMailboxes = [];
  }
  if (response?.capabilities) renderIntegrationCapabilities(response.capabilities);
  if (pendingDraftReturnToVault) {
    returnToPreservedDraft();
    notify("Integration settings saved. Returned to your unsaved login draft.");
  } else {
    notify("Integration settings encrypted and saved.");
  }
}

function stopBreachAuditPolling() {
  if (breachPollTimer) {
    clearTimeout(breachPollTimer);
    breachPollTimer = null;
  }
}

async function pollBreachAuditOnce() {
  if (sessionState !== "unlocked") {
    stopBreachAuditPolling();
    return null;
  }
  const epoch = workspaceEpoch;
  try {
    const response = await invoke("get_breach_audit_status");
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return null;
    if (response?.status) {
      const wasRunning = Boolean(breachAuditStatus?.running);
      breachAuditStatus = response.status;
      if (currentView === "lookout") renderLookout();
      if (breachAuditStatus.running) {
        startBreachAuditPolling();
      } else {
        stopBreachAuditPolling();
        if (wasRunning && breachAuditStatus.phase === "completed") {
          notify(`Data breach check complete (${breachAuditStatus.compromised_passwords} breached password(s), ${breachAuditStatus.breached_sites} site breach(es)).`);
        }
      }
    }
    return breachAuditStatus;
  } catch (_error) {
    stopBreachAuditPolling();
    return null;
  }
}

function startBreachAuditPolling() {
  stopBreachAuditPolling();
  breachPollTimer = setTimeout(() => {
    pollBreachAuditOnce();
  }, 400);
}

async function triggerLookoutBreachCheck() {
  if (sessionState !== "unlocked") return;
  try {
    const response = await invoke("start_breach_audit", {
      requireStepUp: false,
      useBiometric: false,
      currentPassword: null,
      keyfilePaths: [],
      useYubikey: false,
      yubikeySerial: null,
      fido2Pin: null,
      forceRefresh: true
    });
    if (response?.status) {
      breachAuditStatus = response.status;
      renderLookout();
      if (breachAuditStatus.running) {
        startBreachAuditPolling();
      } else if (breachAuditStatus.phase === "completed") {
        notify(`Data breach check complete (${breachAuditStatus.compromised_passwords} breached password(s), ${breachAuditStatus.breached_sites} site breach(es)).`);
      }
    }
  } catch (error) {
    const text = String(error);
    if (text.includes("Step-Up authentication is required")) {
      pendingBreachCheckAfterLookout = true;
      openLookoutStepUpModal();
      return;
    }
    notify(friendlyError(error), true);
  }
}

async function cancelLookoutBreachCheck() {
  if (sessionState !== "unlocked") return;
  stopBreachAuditPolling();
  try {
    const response = await invoke("cancel_breach_audit");
    if (response?.status) {
      breachAuditStatus = response.status;
      renderLookout();
    }
    notify("Data breach check cancelled.");
  } catch (error) {
    notify(friendlyError(error), true);
  }
}

function handleEscape() {
  if (!byId("vault-switcher-menu").hidden) { closeVaultSwitcherMenu(); return; }
  if (byId("folder-context-menu") && !byId("folder-context-menu").hidden) {
    const trigger = activeFolderMenuTrigger;
    closeFolderContextMenu();
    trigger?.focus();
    return;
  }
  if (byId("new-item-menu") && !byId("new-item-menu").hidden) { closeNewItemMenu(); byId("new-item-menu-toggle")?.focus(); return; }
  if (!byId("inspector-more-menu").hidden) { closeInspectorMenu(); return; }
  if (byId("alias-popover") && !byId("alias-popover").hidden) { closeAliasPopover(true); return; }
  if (activeModal === "quick-access-modal") {
    if (!byId("quick-access-detail").hidden && windowRole !== "mini-item") {
      returnToQuickAccessSearch();
      return;
    }
    dismissQuickAccessSurface();
    return;
  }
  if (activeModal) { closeModal(); return; }
  if (windowRole !== "main") { dismissQuickAccessSurface(); return; }
  if (!byId("emergency-keyfile-modal").hidden) { closeEmergency(); return; }
  if (currentView === "security" && pendingDraftReturnToVault && sessionState === "unlocked") { returnToPreservedDraft(); return; }
  if (currentView === "security" && sessionState !== "unlocked") { showView("auth"); return; }
  if (!byId("item-form").hidden) {
    guardUnsavedItemDraft(() => {
      scrubDetail();
      renderItems();
    });
    return;
  }
  if (currentView === "vault" && (byId("item-search").value || quickFilters.size || activeScope.kind !== "all")) resetSearchAndFilters();
}

// --- Workspace Event Bindings ---

byId("header-preferences").addEventListener("click", () => openPreferences());
byId("preferences-back-auth").addEventListener("click", () => showView("auth"));
byId("preferences-return-draft").addEventListener("click", returnToPreservedDraft);
byId("open-alias-popover").addEventListener("click", toggleAliasPopover);
byId("close-alias-popover").addEventListener("click", () => closeAliasPopover(true));
byId("use-recommended-alias").addEventListener("click", () => {
  if (currentAliasOptions?.recommendation?.alias) {
    applyAliasToUsername(currentAliasOptions.recommendation.alias, `Reused alias ${currentAliasOptions.recommendation.alias}.`);
  }
});
byId("create-random-word-alias").addEventListener("click", () => createAndFillRandomAlias("word"));
byId("create-random-uuid-alias").addEventListener("click", () => createAndFillRandomAlias("uuid"));
byId("create-custom-alias-btn").addEventListener("click", createAndFillCustomAlias);
byId("alias-custom-prefix").addEventListener("input", updateCustomAliasPreview);
byId("alias-custom-suffix").addEventListener("change", updateCustomAliasPreview);
byId("alias-custom-mailbox").addEventListener("change", () => {
  const checklist = byId("alias-mailbox-checklist");
  const chosenId = byId("alias-custom-mailbox").value;
  if (checklist && chosenId && !byId("alias-multi-mailbox-section")?.hidden) {
    const boxes = [...checklist.querySelectorAll("input[type=checkbox]")];
    const checked = boxes.filter((box) => box.checked);
    if (checked.length <= 1) {
      boxes.forEach((box) => { box.checked = box.dataset.aliasMailboxId === chosenId; });
    } else {
      const match = boxes.find((box) => box.dataset.aliasMailboxId === chosenId);
      if (match) match.checked = true;
    }
    syncAliasAdvancedSummaryMeta();
  }
});
document.querySelectorAll("[data-alias-domain-filter]").forEach((button) => {
  button.addEventListener("click", () => {
    aliasDomainFilter = button.dataset.aliasDomainFilter || "all";
    syncAliasSuffixChoices();
  });
});
byId("alias-sender-name").addEventListener("input", syncAliasAdvancedSummaryMeta);
byId("alias-custom-note").addEventListener("input", () => {
  byId("alias-custom-note").dataset.userEdited = "true";
});
byId("item-list").addEventListener("scroll", () => {
  const list = byId("item-list");
  if (pagedVaultMode) {
    renderVirtualItemWindow(false);
  } else if (filteredItems.length > VIRTUAL_LIST_THRESHOLD) {
    renderVirtualItemWindow(false);
  } else if (renderedItemCount < filteredItems.length && list.scrollTop + list.clientHeight >= list.scrollHeight - 360) {
    appendNextItemBatch();
  }
});
byId("personal-folder-nav").addEventListener("scroll", closeFolderContextMenu);
byId("check-data-breaches").addEventListener("click", triggerLookoutBreachCheck);
byId("cancel-breach-audit").addEventListener("click", cancelLookoutBreachCheck);
byId("pref-sl-mode").addEventListener("change", () => {
  syncIntegrationsFormVisibility();
  autoSaveSimpleLoginSettings("mode");
});
byId("pref-sl-api-key").addEventListener("input", syncSimpleLoginMailboxControls);
byId("pref-sl-api-key").addEventListener("blur", () => autoSaveSimpleLoginSettings("blur"));
byId("pref-sl-api-key").addEventListener("change", () => autoSaveSimpleLoginSettings("change"));
byId("pref-sl-base-url").addEventListener("blur", () => autoSaveSimpleLoginSettings("base_url"));
byId("pref-sl-base-url").addEventListener("change", () => autoSaveSimpleLoginSettings("base_url"));
byId("pref-sl-default-mailbox").addEventListener("change", () => autoSaveSimpleLoginSettings("mailbox"));
byId("pref-sl-share-hostname").addEventListener("change", () => autoSaveSimpleLoginSettings("share"));
byId("pref-hibp-password-source").addEventListener("change", syncIntegrationsFormVisibility);
byId("pref-hibp-account-mode").addEventListener("change", syncIntegrationsFormVisibility);
byId("refresh-sl-mailboxes").addEventListener("click", () => loadSimpleLoginMailboxes(false));
byId("clear-sl-api-key").addEventListener("click", async () => {
  pendingClearSimpleLoginKey = true;
  verifiedSimpleLoginMailboxes = [];
  byId("pref-sl-api-key").value = "";
  byId("pref-sl-mode").value = "Disabled";
  byId("clear-sl-api-key").hidden = true;
  syncIntegrationsFormVisibility();
  await autoSaveSimpleLoginSettings("clear");
});
byId("clear-hibp-api-key").addEventListener("click", () => {
  pendingClearHibpKey = true;
  byId("pref-hibp-api-key").value = "";
  byId("pref-hibp-api-key").placeholder = "Key marked for removal on Save";
  byId("clear-hibp-api-key").hidden = true;
});
byId("choose-hibp-dump-file").addEventListener("click", async () => {
  try {
    const selected = await invoke("choose_file", { prompt: "Select local HIBP pwnedpasswords.txt raw dump" });
    if (selected) {
      pendingClearRawDumpPath = false;
      setRawDumpSelection(selected);
    }
  } catch (error) { notify(friendlyError(error), true); }
});
byId("choose-hibp-dump-folder").addEventListener("click", async () => {
  try {
    const selected = await invoke("choose_folder", { prompt: "Select split HIBP 00000.txt..FFFFF.txt dump folder" });
    if (selected) {
      pendingClearRawDumpPath = false;
      setRawDumpSelection(selected);
    }
  } catch (error) { notify(friendlyError(error), true); }
});
byId("clear-hibp-dump-path").addEventListener("click", () => {
  pendingClearRawDumpPath = true;
  setRawDumpSelection("");
});
byId("integrations-settings-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Saving integrations…", saveIntegrationSettingsForm);
});
document.querySelectorAll("[data-pref-tab]").forEach((button) => {
  button.addEventListener("click", () => selectPreferencesTab(button.dataset.prefTab));
});
byId("menu-copy-primary").addEventListener("click", async () => {
  const item = currentItem;
  closeInspectorMenu();
  if (!item) return;
  const label = primarySecretMenuLabel(item);
  await copyItemSecret(item.id, "primary_secret", `${label.replace(/^Copy /, "")} copied`);
});
byId("menu-copy-secondary").addEventListener("click", async () => {
  const item = currentItem;
  closeInspectorMenu();
  if (!item) return;
  await copyItemSecondaryField(item);
});
byId("menu-copy-totp").addEventListener("click", async () => {
  const id = currentItem?.id;
  closeInspectorMenu();
  if (id) await copyTotpFor(id);
});
byId("menu-open-browser").addEventListener("click", () => {
  closeInspectorMenu();
  if (currentItem?.url) openItemWebsite(currentItem.id);
});
byId("menu-open-mini").addEventListener("click", () => {
  closeInspectorMenu();
  if (currentItem?.id) popOutMiniItem(currentItem.id);
});
byId("quick-access-close").addEventListener("click", dismissQuickAccessSurface);
byId("quick-detail-back").addEventListener("click", returnToQuickAccessSearch);
byId("quick-detail-pin").addEventListener("click", toggleMiniItemAlwaysOnTop);
byId("quick-detail-close").addEventListener("click", dismissQuickAccessSurface);
byId("quick-copy-secret").addEventListener("click", copyQuickDetailSecret);
byId("quick-copy-username").addEventListener("click", copyQuickDetailUsername);
byId("quick-open-browser").addEventListener("click", openQuickDetailWebsite);
byId("quick-open-mini").addEventListener("click", openQuickDetailMiniWindow);
byId("quick-open-main").addEventListener("click", openQuickDetailInMainApp);
byId("quick-reveal-totp").addEventListener("click", toggleQuickDetailTotpReveal);
byId("quick-copy-totp").addEventListener("click", copyQuickDetailTotp);
byId("inspector-regenerate-icon").addEventListener("click", regenerateCurrentItemIcon);
byId("menu-regenerate-icon").addEventListener("click", regenerateCurrentItemIcon);
byId("edit-item").addEventListener("click", () => { closeInspectorMenu(); editCurrentItem(); });
byId("inspector-favorite").addEventListener("click", async () => {
  if (!currentItem || currentItem.trashed_at_unix != null) return;
  const id = currentItem.id;
  const generation = detailGeneration;
  const favorite = !currentItem.favorite;
  closeInspectorMenu();
  try {
    const response = await invoke("set_item_favorite", { id, favorite });
    if (generation !== detailGeneration || currentItem?.id !== id || sessionState !== "unlocked") return;
    currentItem.favorite = favorite;
    if (response.revision) currentItem.revision = response.revision;
    byId("inspector-favorite").setAttribute("aria-pressed", String(favorite));
    byId("inspector-favorite").title = favorite ? "Remove from Favorites" : "Add to Favorites";
    if (pagedVaultMode) {
      await queryPagedVaultViewport({ includeSidebarMetrics: true, resetScroll: false });
    } else {
      const existing = itemsById.get(id);
      if (existing) {
        upsertLocalItemSummary({
          ...existing,
          favorite,
          revision: currentItem.revision
        });
      }
      renderSidebar();
      renderItems();
    }
    await syncGenerationAfterLocalMutation();
  } catch (error) { notify(friendlyError(error), true); }
});
byId("clear-search").addEventListener("click", () => { byId("item-search").value = ""; renderItems(); byId("item-search").focus(); });
byId("reset-filters").addEventListener("click", resetSearchAndFilters);
byId("clear-search-filters").addEventListener("click", resetSearchAndFilters);
document.querySelectorAll("[data-quick-filter]").forEach((button) => button.addEventListener("click", () => {
  if (quickFilters.has(button.dataset.quickFilter)) quickFilters.delete(button.dataset.quickFilter);
  else quickFilters.add(button.dataset.quickFilter);
  renderItems();
}));
byId("sort-items").addEventListener("change", async () => { await savePreferences({ sort_by: byId("sort-items").value }); renderItems(); });
byId("sort-files").addEventListener("change", renderFilesTable);
document.querySelectorAll("#theme-switcher [data-theme-mode]").forEach((button) => {
  button.addEventListener("click", () => savePreferences({ theme_mode: button.dataset.themeMode }));
});
byId("pref-theme").addEventListener("change", () => savePreferences({ theme_mode: byId("pref-theme").value }));
byId("pref-auto-lock").addEventListener("change", () => savePreferences({ auto_lock_seconds: Number(byId("pref-auto-lock").value) }));
byId("pref-fixed-lock").addEventListener("change", () => savePreferences({ fixed_lock_seconds: Number(byId("pref-fixed-lock").value) }));
byId("pref-lock-on-screen-lock").addEventListener("change", () => savePreferences({ lock_on_screen_lock: byId("pref-lock-on-screen-lock").checked }));
byId("pref-master-password-cadence").addEventListener("change", () => applyMasterPasswordCadenceSelection(byId("pref-master-password-cadence").value));
byId("pref-keep-in-background").addEventListener("change", () => savePreferences({ keep_in_background: byId("pref-keep-in-background").checked }));
byId("pref-lock-on-close").addEventListener("change", () => savePreferences({ lock_on_window_close: byId("pref-lock-on-close").checked }));
byId("pref-amber-activity-cue").addEventListener("change", () => savePreferences({ secret_access_amber_cue: byId("pref-amber-activity-cue").checked }));
byId("pref-sound-activity-cue").addEventListener("change", () => {
  syncActivityCueControls();
  savePreferences({ secret_access_sound_cue: byId("pref-sound-activity-cue").checked });
});
byId("pref-activity-chime").addEventListener("change", () => savePreferences({ secret_access_chime: byId("pref-activity-chime").value }));
byId("preview-activity-chime").addEventListener("click", async () => {
  try {
    await invoke("preview_system_chime", { chimeId: byId("pref-activity-chime").value });
  } catch (error) {
    notify(friendlyError(error), true);
  }
});
byId("reverify-password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const targetCadence = pendingCadenceAfterReverify;
  await runForm(event.target, "Verifying Master Password…", async () => {
    if (targetCadence !== null) {
      await invoke("set_master_password_cadence", {
        cadenceSecs: targetCadence,
        ...currentAuthArgs()
      });
      await savePreferences({ master_password_cadence_seconds: targetCadence });
    } else {
      await invoke("reverify_master_password", currentAuthArgs());
    }
    pendingCadenceAfterReverify = null;
    closeModal();
    await refreshStatus();
    notify(targetCadence !== null
      ? `Master Password verified and schedule updated to every ${targetCadence === 604800 ? "week (7 days)" : "month (30 days)"}.`
      : "Master Password verified. Your periodic security check timer has been reset.");
  });
});
byId("quit-app-completely").addEventListener("click", async () => {
  try { await invoke("quit_application"); } catch (error) { notify(friendlyError(error), true); }
});
byId("collapse-sidebar").addEventListener("click", () => savePreferences({ sidebar_collapsed: !desktopPreferences.sidebar_collapsed }));
byId("save-preferences").addEventListener("click", async () => {
  const desiredCadence = Number(byId("pref-master-password-cadence").value) === 604800 ? 604800 : 2592000;
  await savePreferences({
    theme_mode: byId("pref-theme").value,
    auto_lock_seconds: Number(byId("pref-auto-lock").value),
    fixed_lock_seconds: Number(byId("pref-fixed-lock").value),
    clipboard_clear_seconds: Number(byId("pref-clipboard").value),
    sort_by: byId("pref-sort").value,
    lock_requires_password: byId("pref-lock-requires-password").checked,
    keep_in_background: byId("pref-keep-in-background").checked,
    lock_on_window_close: byId("pref-lock-on-close").checked,
    lock_on_screen_lock: byId("pref-lock-on-screen-lock").checked,
    secret_access_amber_cue: byId("pref-amber-activity-cue").checked,
    secret_access_sound_cue: byId("pref-sound-activity-cue").checked,
    secret_access_chime: byId("pref-activity-chime").value
  });
  if (sessionState === "unlocked" && currentStatus?.master_password_cadence_secs && desiredCadence !== currentStatus.master_password_cadence_secs) {
    await applyMasterPasswordCadenceSelection(desiredCadence);
    return;
  }
  await savePreferences({ master_password_cadence_seconds: desiredCadence });
  renderItems();
  notify("Desktop preferences saved.");
});
byId("clear-clipboard-now").addEventListener("click", async () => {
  try {
    await invoke("clear_clipboard");
    copyGeneration += 1;
    hideClipboardCountdown();
  } catch (error) {
    notify(friendlyError(error), true);
  }
});
byId("sidebar-lock").addEventListener("click", () => byId("lock-button").click());
byId("vault-switcher").addEventListener("click", () => {
  if (sessionState !== "unlocked") return;
  const menu = byId("vault-switcher-menu");
  if (menu.hidden) {
    renderVaultSwitcherMenu();
    menu.hidden = false;
    byId("vault-switcher").setAttribute("aria-expanded", "true");
  } else {
    closeVaultSwitcherMenu();
  }
});
document.querySelectorAll("[data-collapse-section]").forEach((button) => button.addEventListener("click", () => {
  const target = byId(button.dataset.collapseSection);
  target.hidden = !target.hidden;
  button.setAttribute("aria-expanded", String(!target.hidden));
}));
byId("add-personal-folder").addEventListener("click", () => openPersonalFolder());
byId("personal-folder-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const id = byId("personal-folder-id").value;
  await runForm(event.target, id ? "Renaming…" : "Creating…", async () => {
    if (id) await invoke("rename_personal_folder", { folderId: id, name: byId("personal-folder-name").value });
    else await invoke("create_personal_folder", { name: byId("personal-folder-name").value });
    closeModal();
    await refreshPersonalFolders();
    populateLocationSelects();
    renderItems();
    await syncGenerationAfterLocalMutation();
    notify(id ? "Folder renamed." : "Personal Folder created.");
  });
});
byId("delete-personal-folder-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const folderId = byId("delete-personal-folder-id").value;
  if (!folderId) return;
  await runForm(event.target, "Deleting folder…", async () => {
    await invoke("delete_personal_folder", { folderId });
    closeModal();
    if (activeScope.kind === "personal" && activeScope.id === folderId) {
      activeScope = { kind: "all", id: null };
      updateNewItemSplitButton();
    }
    await Promise.all([refreshPersonalFolders(), refreshItems(), syncGenerationAfterLocalMutation()]);
    populateLocationSelects();
    renderSidebar();
    renderItems();
    notify("Folder deleted. Its items remain safely in All Items.");
  });
});
byId("sidebar-new-shared").addEventListener("click", () => guardUnsavedItemDraft(() => { showView("folders"); byId("folder-name").focus(); }));
byId("manage-sharing").addEventListener("click", () => guardUnsavedItemDraft(() => {
  showView("folders");
  if (activeScope.kind === "shared") {
    byId("invite-folder").value = activeScope.id;
    byId("folder-sync-id").value = activeScope.id;
  }
}));
document.querySelectorAll("[data-new-type]").forEach((button) => button.addEventListener("click", () => {
  closeModal();
  if (button.dataset.newType === "file") { showView("files"); byId("file-name").focus(); }
  else openItemComposer(button.dataset.newType);
}));
byId("open-generator").addEventListener("click", () => openGenerator());
byId("regenerate-secret").addEventListener("click", generateSecret);
byId("copy-generated-secret").addEventListener("click", () => copy_secret(generatorValue, `Generated secret copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`));
byId("fill-generated-secret").addEventListener("click", applyGeneratedSecret);
document.querySelectorAll("[data-generator-mode]").forEach((button) => button.addEventListener("click", () => {
  generatorMode = button.dataset.generatorMode;
  document.querySelectorAll("[data-generator-mode]").forEach((entry) => { entry.classList.toggle("active", entry === button); entry.setAttribute("aria-selected", String(entry === button)); });
  document.querySelectorAll("[data-generator-options]").forEach((entry) => { entry.hidden = entry.dataset.generatorOptions !== generatorMode; });
  generateSecret();
}));
for (const id of ["generator-password-length", "generator-word-count", "generator-pin-length"]) {
  byId(id).addEventListener("input", () => { byId(`${id}-value`).value = byId(id).value; generateSecret(); });
}
for (const id of ["generator-upper", "generator-lower", "generator-digits", "generator-symbols", "generator-ambiguous", "generator-separator", "generator-capitalize", "generator-number"]) byId(id).addEventListener("input", generateSecret);
byId("generate-ssh-key").addEventListener("click", generateSshKey);
byId("inspect-ssh-public").addEventListener("click", inspectSshPublicKey);
byId("item-folder").addEventListener("change", () => { if (byId("item-folder").value) byId("item-personal-folder").value = ""; renderOrganizationControls(); });
byId("live-totp").addEventListener("click", (event) => { if (event.target.closest("button")) return; byId("copy-totp").click(); });
byId("quick-access-open").addEventListener("click", openQuickAccess);
byId("quick-access-search").addEventListener("input", () => { quickAccessIndex = 0; renderQuickAccess(); });
byId("toggle-mini-window").addEventListener("click", () => toggleCompactWindow());
byId("mini-expand").addEventListener("click", () => toggleCompactWindow(false));
byId("mini-pin-toggle").addEventListener("click", async () => {
  miniAlwaysOnTop = !miniAlwaysOnTop;
  try { await invoke("set_quick_access_window", { compact: true, alwaysOnTop: miniAlwaysOnTop }); byId("mini-pin-toggle").textContent = miniAlwaysOnTop ? "Pinned on top" : "Pin on top"; } catch (error) { miniAlwaysOnTop = !miniAlwaysOnTop; notify(friendlyError(error), true); }
});
byId("run-lookout").addEventListener("click", openLookoutStepUpModal);
byId("lookout-use-password").addEventListener("click", () => {
  setStepUpAuthMode("lookout", "password");
  byId("current-password").focus();
});
byId("lookout-use-biometric").addEventListener("click", () => {
  setStepUpAuthMode("lookout", "biometric");
  focusFirstModalControl(byId("step-up-lookout-modal"));
});
byId("lookout-biometric-submit").addEventListener("click", async () => {
  await runStepUpModalAction("lookout", true, "Scanning vault…", () => executeLookoutScan(true));
});
byId("step-up-lookout-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const useBio = stepUpAuthMode === "biometric" && canUseBiometricStepUp();
  await runStepUpModalAction("lookout", useBio, "Scanning vault…", () => executeLookoutScan(useBio));
});
byId("harvest-incident-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!activeIncidentId) return;
  const targetId = activeIncidentId;
  await runForm(event.target, "Verifying Master Password…", async () => {
    await invoke("acknowledge_harvest_incident", { incidentId: targetId, ...currentAuthArgs() });
    byId("current-password").value = "";
    await refreshStatus();
    const remaining = currentStatus?.unacknowledged_harvest_incidents || [];
    if (remaining.length > 0 && activeModal === "harvest-incident-modal") {
      renderHarvestIncidentDetail(remaining[remaining.length - 1]);
      notify("Incident acknowledged. Reviewing next unacknowledged event.");
    } else {
      closeModal();
      notify("Security incident acknowledged.");
    }
  });
});
byId("export-vault-open").addEventListener("click", openExportVaultModal);
byId("export-format").addEventListener("change", syncExportModalFormat);
byId("export-include-trashed").addEventListener("change", syncExportCsvOmissionNotice);
byId("export-use-password").addEventListener("click", () => {
  setStepUpAuthMode("export", "password");
  byId("current-password").focus();
});
byId("export-use-biometric").addEventListener("click", () => {
  setStepUpAuthMode("export", "biometric");
  focusFirstModalControl(byId("export-vault-modal"));
});
byId("choose-export-path").addEventListener("click", async () => {
  const ext = exportExtensionForFormat(byId("export-format").value);
  const button = byId("choose-export-path");
  button.disabled = true;
  try {
    const selected = await invoke("choose_save_file", {
      defaultName: `coyote-export.${ext}`,
      prompt: `Choose where to save your .${ext} export (outside your Vault Data Folder)`,
      enforceDefaultExtension: true
    });
    if (selected) setPathInput("export-out-path", selected);
  } catch (error) { notify(friendlyError(error), true); } finally { button.disabled = false; }
});
byId("export-biometric-submit").addEventListener("click", async () => {
  await runStepUpModalAction("export", true, "Exporting vault…", () => executeVaultExport(true));
});
byId("export-vault-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const useBio = stepUpAuthMode === "biometric" && canUseBiometricStepUp();
  await runStepUpModalAction("export", useBio, "Exporting vault…", () => executeVaultExport(useBio));
});

byId("inspector-export-public").addEventListener("click", async () => {
  if (!currentItem?.details?.public_key) return;
  try {
    const outPath = await invoke("choose_save_file", { defaultName: `${currentItem.title.replace(/[^a-zA-Z0-9._-]/g, "-")}.pub`, prompt: "Export SSH public key", enforceDefaultExtension: true });
    if (outPath) { await invoke("export_ssh_public_key", { id: currentItem.id, outPath }); notify("Public key exported. The private key remains encrypted."); }
  } catch (error) { notify(friendlyError(error), true); }
});

document.addEventListener("keydown", async (event) => {
  const mod = event.metaKey || event.ctrlKey;
  if (mod && !event.altKey && !event.shiftKey && event.key === ",") {
    event.preventDefault();
    if (windowRole !== "main") {
      await invoke("open_item_in_main_window", { id: null }).catch(() => {});
    } else {
      openPreferences();
    }
    return;
  }
  if (mod && !event.altKey && !event.shiftKey && event.key.toLocaleLowerCase() === "q") {
    event.preventDefault();
    await invoke("send_to_background").catch(() => {});
    return;
  }
  if (mod && event.altKey && !event.shiftKey && event.key.toLocaleLowerCase() === "q") {
    event.preventDefault();
    await invoke("quit_application").catch(() => {});
    return;
  }
  if (activeModal === "item-type-picker" && !mod && !event.altKey) {
    if (/^[1-7]$/.test(event.key)) { event.preventDefault(); document.querySelectorAll("#item-type-grid [data-new-type]")[Number(event.key) - 1]?.click(); return; }
    if (["ArrowDown", "ArrowUp", "ArrowLeft", "ArrowRight"].includes(event.key)) { event.preventDefault(); typePickerIndex = (typePickerIndex + (["ArrowDown", "ArrowRight"].includes(event.key) ? 1 : -1) + 7) % 7; highlightTypePicker(); return; }
  }
  if (byId("folder-context-menu") && !byId("folder-context-menu").hidden && !mod && !event.altKey && ["ArrowDown", "ArrowUp"].includes(event.key)) {
    event.preventDefault();
    const menuItems = [...byId("folder-context-menu").querySelectorAll('button[role="menuitem"]')];
    if (menuItems.length > 0) {
      const currentIdx = menuItems.indexOf(document.activeElement);
      const nextIdx = currentIdx < 0 ? 0 : (currentIdx + (event.key === "ArrowDown" ? 1 : -1) + menuItems.length) % menuItems.length;
      menuItems[nextIdx]?.focus();
    }
    return;
  }
  if (byId("new-item-menu") && !byId("new-item-menu").hidden && !mod && !event.altKey && ["ArrowDown", "ArrowUp"].includes(event.key)) {
    event.preventDefault();
    const menuItems = [...byId("new-item-menu").querySelectorAll('button[role="menuitem"]')];
    if (menuItems.length > 0) {
      const currentIdx = menuItems.indexOf(document.activeElement);
      const nextIdx = currentIdx < 0 ? 0 : (currentIdx + (event.key === "ArrowDown" ? 1 : -1) + menuItems.length) % menuItems.length;
      menuItems[nextIdx]?.focus();
    }
    return;
  }
  if (activeModal === "quick-access-modal") {
    if (!byId("quick-access-detail").hidden) {
      if (mod && event.key.toLocaleLowerCase() === "b" && quickDetailItem?.url) { event.preventDefault(); await openQuickDetailWebsite(); return; }
      if (mod && event.key.toLocaleLowerCase() === "o") { event.preventDefault(); await openQuickDetailInMainApp(); return; }
      return;
    }
    if (["ArrowDown", "ArrowUp"].includes(event.key)) { event.preventDefault(); quickAccessIndex = Math.max(0, Math.min(quickAccessResults.length - 1, quickAccessIndex + (event.key === "ArrowDown" ? 1 : -1))); renderQuickAccess(); return; }
    if (event.key === "Enter") { event.preventDefault(); await executeQuickAccess(event.altKey ? "totp" : event.shiftKey ? "copy_secret" : mod ? "secondary" : "inspect"); return; }
    if (mod && event.key.toLocaleLowerCase() === "b") { event.preventDefault(); await executeQuickAccess("browser"); return; }
    if (mod && event.key.toLocaleLowerCase() === "o") { event.preventDefault(); await executeQuickAccess("view"); return; }
    if (mod && event.key.toLocaleLowerCase() === "c") {
      const input = byId("quick-access-search");
      if (input.selectionStart === input.selectionEnd) { event.preventDefault(); await executeQuickAccess("copy_secret"); return; }
    }
  }
  if (sessionState !== "unlocked") return;
  if (!byId("emergency-keyfile-modal").hidden || recoveryReturnEmergency) {
    if (mod && !event.shiftKey && event.key.toLocaleLowerCase() === "l") {
      event.preventDefault();
      byId("lock-button").click();
    }
    return;
  }
  if (mod && event.key.toLocaleLowerCase() === "k") { event.preventDefault(); activeModal === "quick-access-modal" ? closeModal() : openQuickAccess(); }
  else if (mod && event.key.toLocaleLowerCase() === "f") { event.preventDefault(); if (currentView !== "vault") setActiveScope("all"); byId("item-search").focus(); }
  else if (event.key === "/" && !event.target?.closest?.("input, textarea, select") && !activeModal) { event.preventDefault(); byId("item-search").focus(); }
  else if (mod && event.key.toLocaleLowerCase() === "n") { event.preventDefault(); newItem(); }
  else if (mod && event.key.toLocaleLowerCase() === "g") { event.preventDefault(); openGenerator(); }
  else if (mod && event.key.toLocaleLowerCase() === "e") { event.preventDefault(); editCurrentItem(); }
  else if (mod && event.key.toLocaleLowerCase() === "s" && !byId("item-form").hidden) { event.preventDefault(); byId("item-form").requestSubmit(); }
  else if (mod && event.key === "\\") { event.preventDefault(); await savePreferences({ sidebar_collapsed: !desktopPreferences.sidebar_collapsed }); }
  else if (mod && event.shiftKey && event.key.toLocaleLowerCase() === "m") { event.preventDefault(); await toggleCompactWindow(); }
  else if (mod && event.shiftKey && event.key.toLocaleLowerCase() === "l") {
    event.preventDefault();
    if (itemHasLargeTypeValue()) byId("large-type-menu").click();
  }
  else if (mod && event.altKey && !event.shiftKey && event.key.toLocaleLowerCase() === "l") { event.preventDefault(); await lockWorkspace(true); }
  else if (mod && event.key.toLocaleLowerCase() === "l") { event.preventDefault(); byId("lock-button").click(); }
  else if (
    ["ArrowDown", "ArrowUp"].includes(event.key) &&
    currentView === "vault" &&
    byId("item-form").hidden &&
    !activeModal &&
    (!event.target?.closest?.("input, textarea, select") || event.target === byId("item-search"))
  ) {
    event.preventDefault();
    const delta = event.key === "ArrowDown" ? 1 : -1;
    const list = byId("item-list");
    if (pagedVaultMode) {
      if (pagedTotalMatched <= 0) return;
      const baseIdx = typeof pagedSelectedIndex === "number" ? pagedSelectedIndex : -1;
      const next = Math.max(0, Math.min(pagedTotalMatched - 1, baseIdx + delta));
      if (list) {
        const rowTop = next * VIRTUAL_ROW_PITCH_PX;
        const rowBottom = rowTop + VIRTUAL_ROW_PITCH_PX;
        const viewport = Math.max(360, Number(list.clientHeight) || 720);
        const currentScroll = Math.max(0, Number(list.scrollTop) || 0);
        if (rowTop < currentScroll) {
          list.scrollTop = rowTop;
        } else if (rowBottom > currentScroll + viewport) {
          list.scrollTop = rowBottom - viewport;
        }
      }
      if (!pagedWindowItems.has(next)) {
        const ok = await queryPagedVaultViewport({
          offset: Math.max(0, next - 40),
          replaceWindow: false,
          includeSidebarMetrics: false
        });
        if (!ok) return;
      } else {
        renderVirtualItemWindow(true);
      }
      const targetId = pagedWindowItems.get(next)?.id
        || (delta > 0 ? pagedNextItemId : pagedPrevItemId);
      if (targetId) {
        pagedSelectedIndex = next;
        await selectItem(targetId);
        document.querySelector(`[data-item-id="${targetId}"]`)?.focus({ preventScroll: true });
        document.querySelector(`[data-item-id="${targetId}"]`)?.scrollIntoView?.({ block: "nearest" });
      }
      return;
    }
    const selected = filteredItems.findIndex((item) => item.id === currentItem?.id);
    const next = Math.max(0, Math.min(filteredItems.length - 1, selected + delta));
    if (filteredItems.length > VIRTUAL_LIST_THRESHOLD && list) {
      const rowTop = next * VIRTUAL_ROW_PITCH_PX;
      const rowBottom = rowTop + VIRTUAL_ROW_PITCH_PX;
      const viewport = Math.max(360, Number(list.clientHeight) || 720);
      const currentScroll = Math.max(0, Number(list.scrollTop) || 0);
      if (rowTop < currentScroll) {
        list.scrollTop = rowTop;
      } else if (rowBottom > currentScroll + viewport) {
        list.scrollTop = rowBottom - viewport;
      }
      renderVirtualItemWindow(true);
    } else if (next >= renderedItemCount) {
      appendNextItemBatch(next + 40);
    }
    const item = filteredItems[next];
    if (item) {
      await selectItem(item.id);
      document.querySelector(`[data-item-id="${item.id}"]`)?.focus({ preventScroll: true });
      document.querySelector(`[data-item-id="${item.id}"]`)?.scrollIntoView?.({ block: "nearest" });
    }
  }
});

// --- Tags, Linked Items, Trash & Large Type ---

function renderTagChips(markDirty = false) {
  if (markDirty) itemFormDirty = true;
  const list = byId("tag-chip-list");
  clearChildren(list);
  for (const tag of currentTags) {
    const chip = document.createElement("span");
    chip.className = "tag-chip";
    const text = document.createElement("span");
    text.textContent = formatTag(tag);
    chip.append(text, makeButton("×", () => {
      currentTags = currentTags.filter((entry) => entry !== tag);
      renderTagChips(true);
    }, "tag-chip-remove"));
    chip.querySelector("button").setAttribute("aria-label", `Remove ${tag}`);
    list.append(chip);
  }
  if (byId("item-form")?.hidden) return;
  const known = byId("known-tags-list");
  clearChildren(known);
  for (const [tag] of sidebarMetrics.sortedTags) {
    const option = document.createElement("option");
    option.value = tag;
    known.append(option);
  }
}

function setTagChips(tags) {
  currentTags = [...new Set(tags)];
  renderTagChips(false);
}

function commitTagInput() {
  const input = byId("item-tag-entry");
  const raw = input.value;
  if (!raw.trim()) return;
  let added = false;
  for (const part of raw.split(/[\s,]+/)) {
    const tag = part.trim().replace(/^#+/, "");
    if (!tag) continue;
    if ([...tag].length > 64) {
      notify("Tags are limited to 64 characters.", true);
      continue;
    }
    if (/[\p{Cc}\p{Cf}]/u.test(tag)) {
      notify("Tags cannot contain control or directional formatting characters.", true);
      continue;
    }
    if (currentTags.some((existing) => existing.toLocaleLowerCase() === tag.toLocaleLowerCase())) continue;
    if (currentTags.length >= 16) {
      notify("An item can have at most 16 tags.", true);
      break;
    }
    currentTags.push(tag);
    added = true;
  }
  input.value = "";
  renderTagChips(added);
}

async function populateItemLinkSelectPaged(select, selected, filterQuery) {
  if (!select || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const seq = ++pagedItemLinkSeq;
  try {
    const response = await invoke("query_items", {
      query: {
        scope: { kind: "all" },
        search_query: String(filterQuery || "").trim(),
        sort_by: desktopPreferences.sort_by || "title_asc",
        require_favorites: false,
        require_totp: false,
        require_files: false,
        exclude_expired: false,
        now_unix: Math.floor(Date.now() / 1000),
        offset: 0,
        limit: MAX_SELECT_ITEM_OPTIONS + 1,
        selected_id: null,
        include_sidebar_metrics: false
      }
    });
    if (epoch !== workspaceEpoch || seq !== pagedItemLinkSeq || sessionState !== "unlocked" || select.isConnected === false) return;
    clearChildren(select);
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "Select an item";
    select.append(placeholder);
    const page = response?.page;
    const pageItems = Array.isArray(page?.items) ? page.items : [];
    let totalMatches = Number(page?.total_matched || pageItems.length);
    let matched = 0;
    let includedSelected = !selected;
    for (const item of pageItems) {
      if (item.id === currentItem?.id) {
        totalMatches = Math.max(0, totalMatches - 1);
        continue;
      }
      itemsById.set(item.id, item);
      if (matched < MAX_SELECT_ITEM_OPTIONS) {
        const option = document.createElement("option");
        option.value = item.id;
        option.textContent = `${item.title}${item.subtitle ? ` (${item.subtitle})` : ""}`;
        select.append(option);
        matched += 1;
        if (item.id === selected) includedSelected = true;
      }
    }
    if (!includedSelected && selected) {
      let selectedItem = itemsById.get(selected) || null;
      if (!selectedItem) {
        const sumResp = await invoke("get_item_summary", { id: selected }).catch(() => null);
        if (epoch !== workspaceEpoch || seq !== pagedItemLinkSeq || sessionState !== "unlocked") return;
        selectedItem = sumResp?.item || null;
        if (selectedItem) itemsById.set(selectedItem.id, selectedItem);
      }
      const option = document.createElement("option");
      option.value = selected;
      option.textContent = selectedItem
        ? `${selectedItem.title}${selectedItem.subtitle ? ` (${selectedItem.subtitle})` : ""}`
        : "Previously linked item (unavailable)";
      select.append(option);
    }
    if (totalMatches > MAX_SELECT_ITEM_OPTIONS) {
      const hint = document.createElement("option");
      hint.value = "";
      hint.disabled = true;
      hint.textContent = `Showing ${MAX_SELECT_ITEM_OPTIONS} of ${totalMatches} items — type to filter`;
      select.append(hint);
    }
    select.value = selected;
  } catch (_error) {
    // Keep current options on transient error.
  }
}

function populateItemLinkSelect(select, selected = "", filterQuery = "") {
  clearChildren(select);
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "Select an item";
  select.append(placeholder);
  if (pagedVaultMode) {
    if (selected) {
      const existing = itemsById.get(selected);
      const opt = document.createElement("option");
      opt.value = selected;
      opt.textContent = existing ? `${existing.title}${existing.subtitle ? ` (${existing.subtitle})` : ""}` : "Loading linked item…";
      select.append(opt);
      select.value = selected;
    }
    populateItemLinkSelectPaged(select, selected, filterQuery);
    return;
  }
  const orderedIndices = ensureCachedSortOrder();
  const query = String(filterQuery || "").trim().toLocaleLowerCase();
  let matched = 0;
  let totalMatches = 0;
  let includedSelected = !selected;
  for (let pos = 0; pos < orderedIndices.length; pos += 1) {
    const idx = orderedIndices[pos];
    const item = allItems[idx];
    if (!item || item.id === currentItem?.id || item.trashed_at_unix != null) continue;
    if (query) {
      const entry = indexedEntries[idx];
      if (!entry || !entry.searchBlob.includes(query)) continue;
    }
    totalMatches += 1;
    if (matched < MAX_SELECT_ITEM_OPTIONS) {
      const option = document.createElement("option");
      option.value = item.id;
      option.textContent = `${item.title}${item.subtitle ? ` (${item.subtitle})` : ""}`;
      select.append(option);
      matched += 1;
      if (item.id === selected) includedSelected = true;
    }
  }
  if (!includedSelected && selected) {
    const selectedItem = itemsById.get(selected);
    const option = document.createElement("option");
    option.value = selected;
    option.textContent = selectedItem
      ? `${selectedItem.title}${selectedItem.subtitle ? ` (${selectedItem.subtitle})` : ""}`
      : "Previously linked item (unavailable)";
    select.append(option);
  }
  if (totalMatches > MAX_SELECT_ITEM_OPTIONS) {
    const hint = document.createElement("option");
    hint.value = "";
    hint.disabled = true;
    hint.textContent = `Showing ${MAX_SELECT_ITEM_OPTIONS} of ${totalMatches} items — type to filter`;
    select.append(hint);
  }
  select.value = selected;
}

async function openLinkedItem(targetId) {
  const epoch = workspaceEpoch;
  let target = itemsById.get(targetId) || allItems.find((item) => item.id === targetId) || null;
  if (!target && pagedVaultMode) {
    const resp = await invoke("get_item_summary", { id: targetId }).catch(() => null);
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    target = resp?.item || null;
    if (target) {
      itemsById.set(target.id, target);
      missingSummaryIds.delete(target.id);
    }
  }
  if (!target) { notify("The linked item is no longer in this vault.", true); return; }
  setActiveScope(target.trashed_at_unix != null ? "trash" : "all");
  await selectItem(targetId);
}

function appendLinkedItemRow(list, target, linkLabel) {
  const row = makeButton("", () => openLinkedItem(target.id), "linked-item-row");
  row.append(itemAvatar(target.item_type, false, target));
  const text = document.createElement("span");
  const title = document.createElement("strong");
  title.textContent = target.title;
  const subtitle = document.createElement("small");
  subtitle.textContent = target.subtitle || target.username || itemTypeLabel(target.item_type);
  text.append(title, subtitle);
  const label = document.createElement("span");
  label.className = "link-label";
  label.textContent = linkLabel;
  row.append(text, label);
  list.append(row);
}

async function renderLinkedItemsPaged(itemId, generation) {
  const epoch = workspaceEpoch;
  try {
    const response = await invoke("get_linked_items", { id: itemId });
    if (epoch !== workspaceEpoch || generation !== detailGeneration || sessionState !== "unlocked" || currentItem?.id !== itemId) return;
    const section = byId("linked-items-section");
    const list = byId("linked-items-list");
    clearChildren(list);
    const links = Array.isArray(response?.links) ? response.links : [];
    for (const edge of links) {
      if (!edge?.item) continue;
      itemsById.set(edge.item.id, edge.item);
      appendLinkedItemRow(list, edge.item, edge.label);
    }
    section.hidden = list.children.length === 0;
  } catch (_error) {
    // Keep linked items section hidden on transient failure.
  }
}

function renderLinkedItems() {
  const section = byId("linked-items-section");
  const list = byId("linked-items-list");
  clearChildren(list);
  if (!currentItem) { section.hidden = true; return; }
  if (pagedVaultMode) {
    section.hidden = true;
    renderLinkedItemsPaged(currentItem.id, detailGeneration);
    return;
  }
  const links = [];
  for (const field of currentItem.custom_fields || []) {
    if (field.kind === "item_link" && field.value) links.push({ targetId: field.value, label: field.label });
  }
  for (const sourceId of incomingLinksById.get(currentItem.id) || []) {
    links.push({ targetId: sourceId, label: "Linked from" });
  }
  for (const link of links) {
    const target = itemsById.get(link.targetId);
    if (!target) continue;
    appendLinkedItemRow(list, target, link.label);
  }
  section.hidden = list.children.length === 0;
}

function closeInspectorMenu() {
  byId("inspector-more-menu").hidden = true;
  byId("inspector-more-button").setAttribute("aria-expanded", "false");
}

function toggleInspectorMenu() {
  closeFolderContextMenu();
  closeNewItemMenu();
  const menu = byId("inspector-more-menu");
  menu.hidden = !menu.hidden;
  byId("inspector-more-button").setAttribute("aria-expanded", String(!menu.hidden));
  if (!menu.hidden) menu.querySelector("button:not([hidden])")?.focus();
}

async function attachToCurrentItem() {
  if (!currentItem || currentItem.trashed_at_unix != null) return;
  const itemId = currentItem.id;
  const generation = detailGeneration;
  closeInspectorMenu();
  try {
    const inputPath = await invoke("choose_file", { prompt: "Attach an encrypted file to this item" });
    if (!inputPath) return;
    await invoke("add_file", {
      inputPath,
      filename: filename(inputPath),
      mimeType: "application/octet-stream",
      notes: null,
      folderId: currentItem.folder_id,
      parentId: itemId
    });
    await Promise.all([refreshFiles(), refreshSingleItemSummary(itemId), syncGenerationAfterLocalMutation()]);
    if (generation === detailGeneration && currentItem?.id === itemId && sessionState === "unlocked") renderInspectorAttachments();
    notify("File encrypted and attached to this item.");
  } catch (error) { notify(friendlyError(error), true); }
}

async function trashCurrentItem() {
  const id = currentItem?.id;
  if (!id) return;
  closeInspectorMenu();
  try {
    await invoke("trash_item", { id });
    setActiveScope("trash", null, true);
    await Promise.all([refreshSingleItemSummary(id), refreshFiles(), syncGenerationAfterLocalMutation()]);
    await selectItem(id, true);
    notify("Item moved to Trash. Its attachments moved with it.");
  } catch (error) { notify(friendlyError(error), true); }
}

async function restoreCurrentItem() {
  const id = currentItem?.id;
  if (!id) return;
  try {
    await invoke("restore_item", { id });
    setActiveScope("all", null, true);
    await Promise.all([refreshSingleItemSummary(id), refreshFiles(), syncGenerationAfterLocalMutation()]);
    await selectItem(id, true);
    notify("Item and its attachments restored.");
  } catch (error) { notify(friendlyError(error), true); }
}

function emptyCurrentTrash() {
  requestDelete(byId("empty-trash"), async () => {
    try {
      const response = await invoke("empty_trash");
      scrubDetail();
      await refreshAll();
      notify(`Permanently purged ${response.purged} trashed record(s).`);
    } catch (error) { notify(friendlyError(error), true); }
  });
}

function itemHasLargeTypeValue() {
  const details = currentItem?.details;
  return Boolean(currentItem && (currentItem.has_password || currentItem.username || currentItem.notes || details?.has_private_key || details?.has_card_number || details?.has_id_number));
}

function clearLargeType() {
  if (largeTypeState) largeTypeState.value = "";
  largeTypeState = null;
  clearChildren(byId("large-type-grid"));
  byId("large-type-title").textContent = "";
  byId("large-type-subtitle").textContent = "";
}

function renderLargeType() {
  const grid = byId("large-type-grid");
  clearChildren(grid);
  if (!largeTypeState) return;
  const grouped = byId("large-type-grouped").checked;
  let group = null;
  for (const [index, character] of [...largeTypeState.value].entries()) {
    if (!group || (grouped && index % 4 === 0)) {
      group = document.createElement("span");
      group.className = "large-type-group";
      grid.append(group);
    }
    const tile = document.createElement("span");
    tile.className = `large-type-tile ${/[0-9]/.test(character) ? "digit" : /[a-zA-Z]/.test(character) ? "letter" : "symbol"}`;
    const glyph = document.createElement("span");
    glyph.className = "large-type-character";
    glyph.textContent = /\s/.test(character) ? "␣" : character;
    const number = document.createElement("small");
    number.className = "large-type-index";
    number.textContent = String(index + 1);
    tile.append(glyph, number);
    group.append(tile);
  }
}

async function showLargeType(label, options = {}) {
  if (!currentItem) return;
  const itemId = currentItem.id;
  const generation = detailGeneration;
  try {
    let value = options.value || "";
    if (options.secret) {
      value = revealedInspectorFields.get(options.fieldKey) || "";
      if (!value) {
        value = await invoke("reveal_item_secret", { id: itemId, field: options.field });
        checkVelocityAfterSecretAccess();
      }
    }
    if (!value) { notify("This field has no value to show."); return; }
    if (generation !== detailGeneration || currentItem?.id !== itemId || sessionState !== "unlocked") return;
    largeTypeState = { value, secret: Boolean(options.secret), label };
    byId("large-type-title").textContent = label;
    byId("large-type-subtitle").textContent = currentItem.title;
    byId("large-type-grouped").checked = true;
    openModal("large-type-modal");
    renderLargeType();
  } catch (error) { notify(friendlyError(error), true); }
}

// --- 1Password (.1pux) Migration, Unified CYQ1 Connect, Sync & Distress PIN ---

function open1PuxImport() {
  if (sessionState !== "unlocked") return;
  setPathInput("import-1pux-path", "");
  byId("import-preview").hidden = true;
  byId("run-1pux-preview").disabled = true;
  byId("import-1pux-submit").disabled = true;
  openModal("import-1pux-modal");
  byId("choose-1pux-file").focus();
}

function renderImportPreview(report) {
  const preview = byId("import-preview");
  clearChildren(preview);
  for (const [label, value] of [
    ["Items", report.imported_items],
    ["Vault Folders", report.created_folders],
    ["Linked Item Relationships", report.resolved_links],
    ["Encrypted Attachments", report.imported_attachments],
    ["Passkey reminders", report.passkey_notes_count],
    ["Unresolved references retained as text", report.unresolved_links],
    ["Oversized attachments skipped", report.skipped_oversized_attachments],
    ["Excess attachments skipped", report.skipped_excess_attachments]
  ]) {
    const metric = document.createElement("div");
    metric.className = "import-metric";
    const number = document.createElement("strong");
    number.textContent = String(value);
    const text = document.createElement("span");
    text.textContent = label;
    metric.append(number, text);
    preview.append(metric);
  }
  preview.hidden = false;
  byId("import-1pux-submit").disabled = report.imported_items === 0;
}

async function run1PuxImport(dryRun) {
  const inputPath = pathValue("import-1pux-path");
  if (!inputPath) { notify("Choose a .1pux export first.", true); return; }
  const generation = ++importPreviewGeneration;
  const submit = byId("import-1pux-submit");
  submit.disabled = true;
  try {
    const response = await invoke("import_1pux", {
      inputPath,
      includeArchived: byId("import-include-archived").checked,
      includeTrashed: byId("import-include-trashed").checked,
      createVaultFolders: byId("import-create-folders").checked,
      dryRun
    });
    if (generation !== importPreviewGeneration || sessionState !== "unlocked") return;
    if (dryRun) {
      renderImportPreview(response.report);
      byId("run-1pux-preview").disabled = false;
      notify("Dry run complete. Nothing has been written to your vault.");
    } else {
      closeModal();
      await syncGenerationAfterLocalMutation();
      await refreshAll();
      notify(`Imported ${response.report.imported_items} item(s). Securely delete the plaintext .1pux export from Downloads and your system Trash.`);
    }
  } catch (error) { notify(friendlyError(error), true); }
  finally {
    if (activeModal === "import-1pux-modal") submit.disabled = byId("import-preview").hidden;
  }
}

function openKdbxImport() {
  if (sessionState !== "unlocked") return;
  setPathInput("import-kdbx-path", "");
  setPathInput("import-kdbx-keyfile", "");
  byId("clear-kdbx-keyfile").hidden = true;
  byId("import-kdbx-keyfile-details").open = false;
  byId("import-kdbx-password").value = "";
  setPasswordVisibility(byId("import-kdbx-password"), false);
  byId("import-kdbx-create-folders").checked = true;
  byId("import-kdbx-include-recycle").checked = false;
  clearChildren(byId("import-kdbx-preview"));
  byId("import-kdbx-preview").hidden = true;
  byId("run-kdbx-preview").disabled = true;
  byId("import-kdbx-submit").disabled = true;
  openModal("import-kdbx-modal");
  byId("choose-kdbx-file").focus();
}

function renderKdbxImportPreview(report) {
  const preview = byId("import-kdbx-preview");
  clearChildren(preview);
  for (const [label, value] of [
    ["Items", report.imported_items],
    ["Personal Folders", report.created_folders],
    ["Encrypted Attachments", report.imported_attachments],
    ["Recycle Bin items to Trash", report.trashed_items],
    ["Recycle Bin items skipped", report.skipped_recycle_bin],
    ["Oversized attachments skipped", report.skipped_oversized_attachments],
    ["Excess attachments skipped", report.skipped_excess_attachments],
    ["Fields clamped to limits", report.truncated_fields]
  ]) {
    const metric = document.createElement("div");
    metric.className = "import-metric";
    const number = document.createElement("strong");
    number.textContent = String(value ?? 0);
    const text = document.createElement("span");
    text.textContent = label;
    metric.append(number, text);
    preview.append(metric);
  }
  preview.hidden = false;
  byId("import-kdbx-submit").disabled = report.imported_items === 0;
}

async function runKdbxImport(dryRun) {
  const inputPath = pathValue("import-kdbx-path");
  if (!inputPath) {
    notify("Choose a .kdbx database first.", true);
    return;
  }
  const generation = ++kdbxPreviewGeneration;
  const previewBtn = byId("run-kdbx-preview");
  const submit = byId("import-kdbx-submit");
  previewBtn.disabled = true;
  submit.disabled = true;
  try {
    const passwordValue = byId("import-kdbx-password").value;
    const keyfilePath = pathValue("import-kdbx-keyfile") || null;
    const response = await invoke("import_kdbx", {
      inputPath,
      kdbxPassword: passwordValue ? passwordValue : null,
      keyfilePath,
      includeRecycleBin: byId("import-kdbx-include-recycle").checked,
      createGroupFolders: byId("import-kdbx-create-folders").checked,
      dryRun
    });
    if (generation !== kdbxPreviewGeneration || sessionState !== "unlocked") return;
    if (dryRun) {
      renderKdbxImportPreview(response.report);
      notify("Preview complete. Nothing has been written to your vault yet.");
    } else {
      closeModal();
      await syncGenerationAfterLocalMutation();
      await refreshAll();
      notify(`Imported ${response.report.imported_items} item(s) from KeePassXC.`);
    }
  } catch (error) {
    if (generation === kdbxPreviewGeneration && activeModal === "import-kdbx-modal") {
      clearChildren(byId("import-kdbx-preview"));
      byId("import-kdbx-preview").hidden = true;
    }
    notify(friendlyError(error), true);
  } finally {
    if (activeModal === "import-kdbx-modal") {
      previewBtn.disabled = !pathValue("import-kdbx-path");
      submit.disabled = byId("import-kdbx-preview").hidden;
    }
  }
}

function openConnectVault() {
  clearNotices();
  stopRecoveryCamera();
  const profile = findProfile(selectedProfileId());
  setPathInput("connect-data-dir", profile?.data_dir || inspection?.data_dir || "");
  byId("connect-display-name").value = profile?.display_name || "";
  byId("connect-recovery-key").value = "";
  byId("connect-master-password").value = "";
  byId("connect-key-validity").textContent = "Enter, load, or scan your 12-group CYQ1 Recovery Kit.";
  delete byId("connect-key-validity").dataset.valid;
  const useKeychain = bootstrap.keychain_available !== false;
  byId("connect-use-keychain").checked = useKeychain;
  byId("connect-use-keychain").disabled = bootstrap.keychain_available === false;
  byId("connect-use-keychain-label").textContent = `Seal new 512-bit Device Key in ${keychainName()}`;
  byId("connect-keyfile-row").hidden = useKeychain;
  setPathInput("connect-keyfile", "");
  byId("connect-biometric-row").hidden = !inspection?.biometric_available;
  byId("connect-biometric-label").textContent = `Enable ${biometricName()} on this device`;
  byId("connect-enable-biometric").checked = false;
  byId("connect-error").hidden = true;
  openModal("connect-vault-modal");
}

async function validateConnectRecoveryKey() {
  const input = byId("connect-recovery-key");
  const cleaned = input.value.toUpperCase().replace(/[\t\r\n ]/g, "");
  if (cleaned !== input.value) input.value = cleaned;
  const generation = ++recoveryValidationGeneration;
  const compact = normalizedRecoveryCode(cleaned);
  const badge = byId("connect-key-validity");
  if (compact.length !== 60) {
    badge.textContent = compact.length ? "CYQ1 Recovery Kit code is incomplete." : "Enter, load, or scan your 12-group CYQ1 Recovery Kit.";
    badge.dataset.valid = "false";
    return false;
  }
  badge.textContent = "Checking CYQ1 CRC-32 checksum…";
  badge.dataset.valid = "false";
  try {
    const response = await invoke("inspect_recovery_qr", { qrCode: cleaned });
    const valid = Boolean(response?.inspection?.version === 1 || response === true);
    if (generation !== recoveryValidationGeneration || input.value !== cleaned) return false;
    if (valid) {
      const grouped = `CYQ1-${compact.match(/.{1,5}/g).join("-")}`;
      input.value = grouped;
    }
    badge.textContent = valid ? "CYQ1 Recovery Kit checksum verified." : "CYQ1 Recovery Kit checksum does not match.";
    badge.dataset.valid = String(valid);
    return valid;
  } catch (error) {
    if (generation === recoveryValidationGeneration) {
      badge.textContent = friendlyError(error);
      badge.dataset.valid = "false";
    }
    return false;
  }
}

function showRecoveryKit(qr) {
  renderRecoveryQr(qr);
  openModal("recovery-qr-preview-modal");
}

async function syncNowDataFolder() {
  try {
    const response = await invoke("sync_data_directory", { folderId: null, sharedDir: null });
    await refreshAll();
    await refreshStatus();
    notify(`Vault Data Folder synced: ${response.report.inserted} new, ${response.report.merged} updated item(s).`);
  } catch (error) { notify(friendlyError(error), true); }
}

async function compactNowDataFolder() {
  const button = byId("compact-data-folder");
  button.disabled = true;
  try {
    const response = await invoke("compact_data_directory");
    await refreshStatus();
    notify(`Compacted ${response.compacted_groups} delta group(s); reclaimed ${response.reclaimed_blobs} unreferenced CAS blob(s).`);
  } catch (error) { notify(friendlyError(error), true); }
  finally { button.disabled = false; }
}

async function refreshWorkspaceFromBackground() {
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const editing = !byId("item-form").hidden;
  const selectedId = currentItem?.id;
  missingSummaryIds.clear();
  try {
    await Promise.all([
      refreshItems({ deferRender: true }),
      refreshFiles(),
      refreshFolders({ deferRender: true }),
      refreshPersonalFolders({ deferRender: true }),
      refreshIntegrationCapabilities()
    ]);
  } catch (error) {
    if (epoch === workspaceEpoch && sessionState === "unlocked") {
      handleTransientWorkspaceFailure(error);
    }
    return;
  }
  if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
  const querySeqAtItemsEnd = pagedQuerySeq;
  syncFolderNameCaches();
  if (!pagedVaultMode) {
    rebuildSearchIndex();
  }
  populateLocationSelects();
  if (!editing && selectedId && !byId("inspector-content").hidden) {
    let summary = itemsById.get(selectedId) || allItems.find((entry) => entry.id === selectedId) || null;
    if (!summary && pagedVaultMode) {
      const sumResp = await invoke("get_item_summary", { id: selectedId }).catch(() => null);
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      summary = sumResp?.item || null;
      if (summary) itemsById.set(summary.id, summary);
    }
    const inMatchingScope = summary && ((activeScope.kind === "trash") === (summary.trashed_at_unix != null));
    if (!inMatchingScope) {
      scrubDetail();
    } else {
      const generation = detailGeneration;
      const prevRevision = currentItem?.revision;
      try {
        const response = await invoke("get_item", { id: selectedId, reveal: false });
        if (generation !== detailGeneration || sessionState !== "unlocked" || currentItem?.id !== selectedId) return;
        if (response.item?.revision !== prevRevision) {
          revealedInspectorFields.clear();
        }
        currentItem = response.item;
        if (totpRevealed && currentItem.has_totp && sessionState === "unlocked") {
          byId("live-totp").hidden = false;
          syncTotpEyeIcon(true);
          if (totpSnapshot) renderTotpSnapshot();
        } else {
          startTotp();
        }
        renderInspector();
      } catch (_error) {
        if (generation === detailGeneration) scrubDetail();
      }
    }
  }
  renderSidebar();
  if (pagedVaultMode) {
    if (pagedQuerySeq === querySeqAtItemsEnd) {
      renderPagedVaultDom(true);
    }
  } else {
    renderItems();
  }
  if (currentView === "lookout") renderLookout();
}

function primarySecretFieldKeyForItem(item) {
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

function primarySecretMenuLabel(item) {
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

function secondaryPublicMenuInfo(item) {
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

async function copyItemSecondaryField(item) {
  const info = secondaryPublicMenuInfo(item);
  if (!info) return;
  if (info.kind === "username") {
    await copyPublicText(item.username, "Username copied.");
  } else if (info.kind === "ssh_public") {
    if (item.details?.public_key) {
      await copyPublicText(item.details.public_key, "Public key copied.");
    } else {
      await copySshPublicKey(item.id);
    }
  } else if (info.kind === "api_key_id") {
    const direct = item.details?.access_key_id || item.username;
    if (direct) {
      await copyPublicText(direct, "Key ID copied.");
    } else {
      try {
        const response = await invoke("get_item", { id: item.id, reveal: false });
        if (sessionState !== "unlocked") return;
        await copyPublicText(response.item?.details?.access_key_id || response.item?.username || "", "Key ID copied.");
      } catch (error) { notify(friendlyError(error), true); }
    }
  } else if (info.kind === "card_cvv") {
    await copyItemSecret(item.id, "card_cvv", "CVV copied");
  } else if (info.kind === "identity_email") {
    if (item.details?.email) {
      await copyPublicText(item.details.email, "Email copied.");
    } else {
      try {
        const response = await invoke("get_item", { id: item.id, reveal: false });
        if (sessionState !== "unlocked") return;
        await copyPublicText(response.item?.details?.email || "", "Email copied.");
      } catch (error) { notify(friendlyError(error), true); }
    }
  }
}

byId("inspector-more-button").addEventListener("click", toggleInspectorMenu);
byId("menu-attach-file").addEventListener("click", attachToCurrentItem);
byId("attach-current-file").addEventListener("click", attachToCurrentItem);
byId("menu-move-trash").addEventListener("click", trashCurrentItem);
byId("restore-item-action").addEventListener("click", restoreCurrentItem);
byId("empty-trash").addEventListener("click", emptyCurrentTrash);
byId("large-type-menu").addEventListener("click", () => {
  closeInspectorMenu();
  if (!currentItem) return;
  const secretFieldKey = primarySecretFieldKeyForItem(currentItem);
  if (secretFieldKey) {
    showLargeType(currentItem.item_type === "secure_note" ? "Secure Note" : "Primary secret", { secret: true, field: "primary_secret", fieldKey: secretFieldKey });
  } else if (currentItem.username) {
    showLargeType("Username", { value: currentItem.username });
  } else if (currentItem.notes) {
    showLargeType("Notes", { value: currentItem.notes });
  }
});
byId("large-type-grouped").addEventListener("change", renderLargeType);
byId("large-type-copy").addEventListener("click", async () => {
  if (!largeTypeState) return;
  if (largeTypeState.secret) await copy_secret(largeTypeState.value, "Large-type secret copied.");
  else await copyPublicText(largeTypeState.value, "Field copied.");
});
byId("import-1pux-open").addEventListener("click", open1PuxImport);
byId("choose-1pux-file").addEventListener("click", async () => {
  const selected = await invoke("choose_file", { prompt: "Choose a 1Password .1pux export" });
  if (!selected) return;
  setPathInput("import-1pux-path", selected);
  byId("run-1pux-preview").disabled = false;
  byId("import-1pux-submit").disabled = true;
  await run1PuxImport(true);
});
byId("run-1pux-preview").addEventListener("click", () => run1PuxImport(true));
byId("import-1pux-submit").addEventListener("click", () => run1PuxImport(false));
for (const id of ["import-create-folders", "import-include-archived", "import-include-trashed"]) {
  byId(id).addEventListener("change", () => { if (pathValue("import-1pux-path")) run1PuxImport(true); });
}
byId("import-kdbx-open").addEventListener("click", openKdbxImport);
byId("choose-kdbx-file").addEventListener("click", async () => {
  const selected = await invoke("choose_file", { prompt: "Choose a KeePassXC .kdbx database" });
  if (!selected) return;
  setPathInput("import-kdbx-path", selected);
  clearChildren(byId("import-kdbx-preview"));
  byId("import-kdbx-preview").hidden = true;
  byId("run-kdbx-preview").disabled = false;
  byId("import-kdbx-submit").disabled = true;
  byId("import-kdbx-password").focus();
});
byId("choose-kdbx-keyfile").addEventListener("click", async () => {
  const selected = await invoke("choose_file", { prompt: "Choose your optional KeePassXC keyfile" });
  if (!selected) return;
  setPathInput("import-kdbx-keyfile", selected);
  byId("clear-kdbx-keyfile").hidden = false;
  clearChildren(byId("import-kdbx-preview"));
  byId("import-kdbx-preview").hidden = true;
  byId("import-kdbx-submit").disabled = true;
});
byId("clear-kdbx-keyfile").addEventListener("click", () => {
  setPathInput("import-kdbx-keyfile", "");
  byId("clear-kdbx-keyfile").hidden = true;
  clearChildren(byId("import-kdbx-preview"));
  byId("import-kdbx-preview").hidden = true;
  byId("import-kdbx-submit").disabled = true;
});
byId("import-kdbx-password").addEventListener("input", () => {
  if (!byId("import-kdbx-preview").hidden) {
    clearChildren(byId("import-kdbx-preview"));
    byId("import-kdbx-preview").hidden = true;
    byId("import-kdbx-submit").disabled = true;
  }
});
byId("run-kdbx-preview").addEventListener("click", () => runKdbxImport(true));
byId("import-kdbx-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (byId("import-kdbx-preview").hidden) {
    await runKdbxImport(true);
  } else {
    await runKdbxImport(false);
  }
});
for (const id of ["import-kdbx-create-folders", "import-kdbx-include-recycle"]) {
  byId(id).addEventListener("change", () => {
    if (pathValue("import-kdbx-path") && !byId("import-kdbx-preview").hidden) {
      runKdbxImport(true);
    }
  });
}

byId("open-connect-vault").addEventListener("click", openConnectVault);
byId("unlock-connect-folder").addEventListener("click", openConnectVault);
byId("pair-connect-vault").addEventListener("click", openConnectVault);
byId("open-recovery-connect").addEventListener("click", openConnectVault);
byId("choose-connect-data-dir").addEventListener("click", async () => {
  const selected = await invoke("choose_folder", { prompt: "Choose your Coyote Vault Data Folder" });
  if (selected) setPathInput("connect-data-dir", selected);
});
byId("connect-use-keychain").addEventListener("change", () => {
  byId("connect-keyfile-row").hidden = byId("connect-use-keychain").checked;
});
byId("connect-recovery-key").addEventListener("input", validateConnectRecoveryKey);
byId("load-connect-recovery-kit").addEventListener("click", async () => {
  const selected = await invoke("choose_file", { prompt: "Load a Coyote CYQ1 Recovery Kit (.txt)" });
  if (!selected) return;
  try {
    const recoveryKey = await invoke("load_recovery_kit", { path: selected });
    byId("connect-recovery-key").value = recoveryKey;
    await validateConnectRecoveryKey();
  } catch (error) { formError("connect-error", friendlyError(error)); }
});
byId("scan-connect-qr-photo").addEventListener("click", async () => {
  const imagePath = await invoke("choose_file", { prompt: "Choose a photo or screenshot of your CYQ1 Recovery QR" });
  if (!imagePath) return;
  try {
    const decoded = await invoke("decode_qr_image_file", { imagePath });
    await acceptScannedConnectCode(decoded);
  } catch (_nativeError) {
    try {
      const dataUrl = await invoke("read_qr_image_data_url", { imagePath });
      await acceptScannedConnectCode(await decodeWithBarcodeDetector(dataUrl));
    } catch (error) {
      formError("connect-error", `${friendlyError(error)} You can also type the printed 12-group CYQ1 code.`);
    }
  }
});
byId("scan-connect-qr-camera").addEventListener("click", async () => {
  if (recoveryStream) {
    stopRecoveryCamera();
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    byId("recovery-camera-status").textContent = "Camera access is unavailable. Use Scan QR Image or enter the printed code.";
    byId("recovery-camera-status").hidden = false;
    return;
  }
  try {
    recoveryStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
    const video = byId("recovery-camera-preview");
    video.srcObject = recoveryStream;
    video.hidden = false;
    await video.play();
    byId("recovery-camera-status").textContent = "Point the camera at your CYQ1 Recovery QR sheet.";
    byId("recovery-camera-status").hidden = false;
    scanRecoveryFrame();
  } catch (_error) {
    stopRecoveryCamera();
    byId("recovery-camera-status").textContent = "Camera permission was unavailable. Use Scan QR Image or enter the printed code.";
    byId("recovery-camera-status").hidden = false;
  }
});

byId("connect-vault-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearNotices();
  const submit = byId("connect-submit");
  if (submit.disabled) return;
  try {
    const valid = await validateConnectRecoveryKey();
    if (!valid) {
      formError("connect-error", "Check your CYQ1 Recovery Kit code. Its format or CRC-32 checksum is invalid.");
      return;
    }
    const dataDir = pathValue("connect-data-dir");
    if (!dataDir) {
      formError("connect-error", "Choose your Coyote Vault Data Folder.");
      return;
    }
    const rememberInKeychain = byId("connect-use-keychain").checked;
    const keyfilePath = rememberInKeychain ? null : (pathValue("connect-keyfile") || null);
    const biometricRequested = Boolean(byId("connect-enable-biometric").checked);
    submit.disabled = true;
    submit.textContent = "Verifying Setup Capsule & syncing 512 KiB blocks…";
    const response = await invoke("connect_vault_data_folder", {
      displayName: optional(byId("connect-display-name").value),
      dataDir,
      recoveryQrCode: byId("connect-recovery-key").value,
      masterPassword: byId("connect-master-password").value,
      rememberInKeychain,
      keyfilePath,
      enrollBiometric: biometricRequested
    });
    if (response.used_keychain) {
      setPathInput("unlock-keyfile", "");
      setPathInput("current-keyfile", "");
    } else if (response.keyfile_path) {
      rememberKeyfile(response.keyfile_path);
    }
    closeModal();
    userSwitchedVault = false;
    byId("unlock-profile-id").value = response.profile.profile_id;
    await Promise.all([refreshProfiles(), refreshStatus(), inspectSelectedProfile()]);
    notify(biometricRequested && !response.biometric_enrolled
      ? "Vault ready. Biometric unlock was skipped and can be enabled anytime in Security."
      : `Vault connected: ${response.imported_items} item(s) and ${response.imported_files} encrypted file(s).`);
  } catch (error) {
    formError("connect-error", friendlyError(error));
  } finally {
    byId("connect-master-password").value = "";
    submit.disabled = false;
    submit.textContent = "Connect Vault Data Folder";
  }
});

byId("view-recovery-kit").addEventListener("click", () => {
  if (currentStatus?.pending_recovery_kit_rotation) {
    openPendingRotatedRecoveryKitModal();
    return;
  }
  retrievingPendingRotatedKit = false;
  byId("recovery-view-title").textContent = "View / Print CYQ1 Recovery Kit";
  openModal("recovery-view-modal", "recovery-view-form");
});
byId("recovery-view-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const pendingMode = retrievingPendingRotatedKit || Boolean(currentStatus?.pending_recovery_kit_rotation);
  await runForm(event.target, "Verifying…", async () => {
    const response = await invoke(
      pendingMode ? "retrieve_pending_recovery_kit" : "generate_recovery_qr",
      currentAuthArgs()
    );
    closeModal(true);
    pendingRotatedKitNeedsFinalize = pendingMode;
    showRecoveryKit(response.qr);
  });
});
byId("rotate-recovery-kit-open").addEventListener("click", () => {
  openModal("recovery-rotate-modal", "recovery-rotate-form");
});
byId("recovery-rotate-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Rotating CYQ1 Kit…", async () => {
    const response = await invoke("rotate_recovery_kit", { ...currentAuthArgs() });
    closeModal(true);
    pendingRotatedKitNeedsFinalize = true;
    await Promise.all([refreshProfiles(), refreshStatus()]);
    showRecoveryKit(response.qr);
  });
});

byId("sync-now-action").addEventListener("click", syncNowDataFolder);
byId("compact-data-folder").addEventListener("click", compactNowDataFolder);

byId("set-distress-pin-open").addEventListener("click", () => {
  openDistressPinModal(false);
});
byId("verify-distress-pin-open").addEventListener("click", () => {
  byId("verify-distress-pin-input").value = "";
  byId("verify-distress-pin-result").hidden = true;
  byId("verify-distress-pin-result").textContent = "";
  byId("verify-distress-pin-result").classList.remove("warning-callout");
  openModal("verify-distress-pin-modal");
});
byId("clear-distress-pin-open").addEventListener("click", () => {
  openModal("clear-distress-pin-modal", "clear-distress-pin-form");
});
byId("distress-pin-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const pin = byId("distress-pin-input").value;
  if (Array.from(pin).length < 8) {
    notify("Your Distress PIN must be at least 8 characters.", true);
    return;
  }
  if (pin !== byId("distress-pin-confirm").value) {
    notify("The Distress PIN entries do not match.", true);
    return;
  }
  if (pin === byId("current-password").value) {
    notify("Your Distress PIN must be different from your Master Password.", true);
    return;
  }
  await runForm(event.target, "Configuring emergency action…", async () => {
    await invoke("set_distress_pin", {
      ...currentAuthArgs(),
      distressPin: pin
    });
    closeModal();
    await refreshStatus();
    notify("Distress PIN configured. Local wipe is irreversible when triggered.");
  });
});
byId("verify-distress-pin-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const candidatePin = byId("verify-distress-pin-input").value;
  await runForm(event.target, "Verifying remembered PIN…", async () => {
    const response = await invoke("verify_distress_pin", {
      candidatePin
    });
    byId("verify-distress-pin-input").value = "";
    const resultBox = byId("verify-distress-pin-result");
    resultBox.hidden = false;
    if (response.matches) {
      resultBox.classList.remove("warning-callout");
      resultBox.textContent = "Verified: that matches your active Emergency Distress PIN. Zero keys were modified.";
    } else {
      resultBox.classList.add("warning-callout");
      resultBox.textContent = "Does not match your active Emergency Distress PIN. You can check another entry or set a new PIN.";
    }
  });
});
byId("clear-distress-pin-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await runForm(event.target, "Clearing emergency action…", async () => {
    await invoke("clear_distress_pin", { ...currentAuthArgs() });
    closeModal();
    await refreshStatus();
    notify("Distress PIN cleared.");
  });
});

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element)) return;
  if (!event.target.closest("#folder-context-menu") && !event.target.closest(".folder-more-btn")) closeFolderContextMenu();
  if (!event.target.closest("#inspector-more-menu") && !event.target.closest("#inspector-more-button")) closeInspectorMenu();
  if (!event.target.closest("#new-item-split")) closeNewItemMenu();
  if (!event.target.closest("#vault-switcher-menu") && !event.target.closest("#vault-switcher")) closeVaultSwitcherMenu();
});
byId("item-tag-entry").addEventListener("keydown", (event) => {
  if (event.isComposing) return;
  if (["Enter", ",", " ", "Tab"].includes(event.key)) {
    if (["Enter", ",", " "].includes(event.key) || event.target.value.trim()) event.preventDefault();
    if (event.target.value.trim()) commitTagInput();
  } else if (event.key === "Backspace" && !event.target.value && currentTags.length > 0) {
    event.preventDefault();
    currentTags.pop();
    renderTagChips(true);
  }
});
byId("item-tag-entry").addEventListener("input", (event) => {
  if (event.isComposing || !/[\s,]/.test(event.target.value)) return;
  const lastDelimiter = event.target.value.search(/[\s,][^\s,]*$/u);
  if (lastDelimiter < 0) return;
  const trailing = event.target.value.slice(lastDelimiter + 1);
  event.target.value = event.target.value.slice(0, lastDelimiter + 1);
  commitTagInput();
  event.target.value = trailing;
});
byId("item-tag-entry").addEventListener("blur", commitTagInput);
byId("item-tag-entry").addEventListener("paste", () => setTimeout(commitTagInput, 0));
byId("generator-exclude").addEventListener("input", generateSecret);

// --- Startup & Foreground Synchronization ---

async function start() {
  applyThemeMode(desktopPreferences.theme_mode);
  try {
    bootstrap = await invoke("desktop_bootstrap");
    registeredProfiles = Array.isArray(bootstrap.profiles) ? bootstrap.profiles : [];
    desktopPreferences = { ...desktopPreferences, ...(bootstrap.preferences || {}) };
    applyThemeMode(desktopPreferences.theme_mode);
    byId("sort-items").value = desktopPreferences.sort_by;
    byId("pref-sort").value = desktopPreferences.sort_by;
    byId("pref-clipboard").value = String(desktopPreferences.clipboard_clear_seconds);
    byId("pref-auto-lock").value = String(desktopPreferences.auto_lock_seconds ?? 1200);
    byId("pref-fixed-lock").value = String(desktopPreferences.fixed_lock_seconds ?? 0);
    byId("pref-lock-on-screen-lock").checked = desktopPreferences.lock_on_screen_lock !== false;
    byId("pref-master-password-cadence").value = String(desktopPreferences.master_password_cadence_seconds || 2592000);
    byId("pref-lock-requires-password").checked = Boolean(desktopPreferences.lock_requires_password);
    byId("pref-keep-in-background").checked = bootstrap.tray_available !== false && desktopPreferences.keep_in_background !== false;
    byId("pref-keep-in-background").disabled = bootstrap.tray_available === false;
    byId("pref-lock-on-close").checked = Boolean(desktopPreferences.lock_on_window_close);
    byId("pref-amber-activity-cue").checked = desktopPreferences.secret_access_amber_cue !== false;
    byId("pref-sound-activity-cue").checked = desktopPreferences.secret_access_sound_cue !== false;
    populateSystemChimeSelect(bootstrap.system_chimes);
    if (byId("new-item-shortcut")) byId("new-item-shortcut").textContent = newItemShortcutLabel();
    updateNewItemSplitButton();
    byId("app").classList.toggle("sidebar-collapsed", Boolean(desktopPreferences.sidebar_collapsed));
    const rememberedId = bootstrap.remembered_profile_id || registeredProfiles[0]?.profile_id || "";
    byId("unlock-profile-id").value = rememberedId;
    setPathInput("init-data-dir", "");
    setPathInput("init-keyfile", "");
    await refreshStatus();
    await inspectSelectedProfile();
    if (sessionState !== "unlocked") {
      if (!inspection.vault_exists && registeredProfiles.length === 0 && sessionState === "cold_locked") selectAuthMode("init");
      else selectAuthMode("unlock");
      renderAuth();
      if (windowRole !== "main") {
        await markAuxiliaryWindowReady();
      }
    }
  } catch (error) {
    byId("daemon-error").hidden = false;
    byId("daemon-error-detail").textContent = friendlyError(error);
    if (windowRole !== "main") {
      await markAuxiliaryWindowReady();
    }
  } finally {
    startupComplete = true;
    setInterval(() => {
      if (windowBackgrounded || document.hidden) return;
      refreshStatus();
    }, 5000);
  }
}

function syncForegroundState() {
  windowBackgrounded = false;
  if (!startupComplete) return;
  refreshStatus();
  if (sessionState === "unlocked" && totpRevealed && currentItem?.has_totp && Date.now() >= totpExpiresAtMs - 1000) refreshTotpCode();
}

function scrubTransientSecretsForBackground() {
  windowBackgrounded = true;
  if (windowRole !== "main" && document.documentElement) {
    document.documentElement.dataset.auxReady = "false";
  }
  exitCompactWindowIfNeeded();
  scrubQuickAccessDetail();
  if (activeModal && windowRole === "main") closeModal();
  document.querySelectorAll("[data-secret]").forEach((element) => {
    if (!element.closest("#item-form") || byId("item-form").hidden) element.value = "";
  });
  resetAllPasswordVisibility();
  stopRecoveryCamera();
  scrubRecoveryQr();
  clearGenerator();
  clearLargeType();
  if (byId("item-form").hidden && currentItem && sessionState === "unlocked") {
    revealedInspectorFields.clear();
    startTotp();
    renderInspector();
  }
}

function transitionUiToLocked(markBackgrounded = false) {
  windowBackgrounded = Boolean(markBackgrounded || document.hidden);
  if (windowRole !== "main" && document.documentElement) {
    document.documentElement.dataset.auxReady = "false";
  }
  exitCompactWindowIfNeeded();
  scrubQuickAccessDetail();
  scrubAllSecrets();
  closeAllModals(true);
  sessionState = "cold_locked";
  byId("vault-switcher").hidden = true;
  byId("sidebar-preferences").hidden = true;
  closeVaultSwitcherMenu();
  showMasterPassword = false;
  byId("navigation").hidden = true;
  byId("state-label").textContent = "Locked";
  byId("state-dot").style.background = "#edb163";
  byId("lock-button").hidden = true;
  if (byId("header-workspace-tools")) byId("header-workspace-tools").hidden = true;
  if (byId("header-lock-group")) byId("header-lock-group").hidden = true;
  if (byId("require-password-lock-button")) byId("require-password-lock-button").hidden = true;
  byId("sidebar-lock").hidden = true;
  selectAuthMode("unlock");
  showView("auth");
  byId("auth-tabs").hidden = windowRole !== "main";
  renderAuth();
  refreshStatus();
}

window.__TAURI__?.event?.listen?.("coyote-window-hidden", () => transitionUiToLocked(true));
window.__TAURI__?.event?.listen?.("coyote-window-backgrounded", scrubTransientSecretsForBackground);
window.__TAURI__?.event?.listen?.("coyote-tray-locked", () => transitionUiToLocked(false));
window.__TAURI__?.event?.listen?.("coyote-harvest-locked", handleHarvestLockTransition);
window.__TAURI__?.event?.listen?.("coyote-tray-quick-access", () => {
  if (sessionState === "unlocked") openQuickAccess();
});
window.__TAURI__?.event?.listen?.("coyote-quick-access-reset", async () => {
  if (sessionState === "unlocked") {
    openQuickAccess();
    await markAuxiliaryWindowReady();
  }
});
window.__TAURI__?.event?.listen?.("coyote-mini-select-item", async (event) => {
  miniItemTargetId = event?.payload || miniItemTargetId;
  if (sessionState === "unlocked" && miniItemTargetId) {
    await openQuickAccessItemDetail(miniItemTargetId);
    await markAuxiliaryWindowReady();
  }
});
window.__TAURI__?.event?.listen?.("coyote-main-select-item", async (event) => {
  const id = event?.payload;
  if (windowRole === "main" && sessionState === "unlocked" && id) {
    setActiveScope("all");
    await selectItem(id);
  }
});
window.__TAURI__?.event?.listen?.("coyote-open-preferences", () => {
  if (windowRole === "main") openPreferences();
});
window.matchMedia?.("(prefers-color-scheme: light)")?.addEventListener?.("change", () => {
  if (desktopPreferences.theme_mode === "system") applyThemeMode("system");
});

byId("item-form").addEventListener("input", () => { itemFormDirty = true; });
byId("item-form").addEventListener("change", () => { itemFormDirty = true; });

start();
window.addEventListener("focus", syncForegroundState);
document.addEventListener("visibilitychange", () => { if (!document.hidden) syncForegroundState(); });
