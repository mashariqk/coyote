// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Coyote Desktop Zero-Knowledge WebView Controller (`ui/app.js`).
 *
 * Purpose:
 * Orchestrates Coyote Desktop's vanilla ES-module frontend across the spatial 3-pane main
 * workspace (collapsible navigation sidebar, virtualized item list, read-only Inspector / lazy
 * item composer) as well as standalone floating `quick-access` and `mini-item` auxiliary windows,
 * delegating all vault cryptography, secret storage, and SQLite access to `coyoted` over the
 * isolated Tauri IPC bridge.
 *
 * Architectural & Security Invariants:
 * 1. DOM Hygiene: Builds dynamic UI strictly via `document.createElement` and `textContent`
 *    (zero HTML-string parsing APIs, zero remote script or favicon loads, zero native browser
 *    modal dialogs).
 * 2. Secret Concealment & Zero-JS-Exposure Copy: Keeps secret fields masked (`••••••••••••`)
 *    until explicit eye-icon reveal (`reveal_item_secret`), pipes unrevealed secrets directly
 *    from `coyoted` into the concealed native OS clipboard (`copy_item_secret`), fetches TOTP
 *    codes lazily on explicit reveal/copy gestures, and scrubs revealed DOM fields, QR canvases,
 *    Large Type tiles, modals, and active clipboards on lock or background hide.
 * 3. Race-Guarded Async Lifecycle & 50,000+-Item Scalability: Guards asynchronous workspace
 *    queries with `workspaceEpoch`, `lockTransitionEpoch`, and monotonic sequence counters so
 *    post-lock or post-switch responses never repopulate stale data; activates `pagedVaultMode`
 *    above `PAGED_VAULT_THRESHOLD` (2,000 items) to stream 200-item `query_items` slices into a
 *    constant-DOM 60 px-pitch virtualized viewport (`renderVirtualItemWindow`).
 * 4. Lock Isolation & Coercion Stealth: Keeps `#vault-switcher` and `[data-vault-only]`
 *    Preferences sections hidden and inert whenever `sessionState !== "unlocked"`, and never
 *    re-inspects profile slot badges on failed unlock attempts so Emergency Distress PIN
 *    execution leaves zero visual side-channel on the lock screen.
 * 5. Auxiliary Window Readiness, Lookout & Draft Resilience: Hydrates `quick-access` and
 *    `mini-item` surfaces before revealing hidden native windows (`reveal_auxiliary_window`),
 *    gates full-vault Lookout audits and exports behind explicit Step-Up authentication with
 *    cancellable breach-audit polling, and protects dirty `#item-form` drafts with in-app
 *    discard confirmation (`#unsaved-changes-modal`) and degraded-daemon outage concealment.
 */

import { PASSPHRASE_WORDS } from "./wordlist.js";
import { COYOTE_ICON_DATA } from "./coyote-icon.js";
import {
  DOMAIN_MONOGRAM_PALETTES,
  KNOWN_WEBSITE_BRANDS,
  applySeedVariantToDescriptor,
  defaultTypeSymbol,
  deriveMonogramFromLabel,
  fnv1aHash,
  registrableBrandToken
} from "./modules/brand_icons.js";
import { breachPhaseLabel, lookoutItemMatchesFilter } from "./modules/lookout_ui.js";
import {
  createBlankEmergencySlots,
  formatGroupedFingerprint,
  formatWaitingCountdown
} from "./modules/emergency_ui.js";
import {
  formatPasskeySummaryLabel,
  sshAlgorithmFromKeyType,
  sshAlgorithmLabel
} from "./modules/passkeys_ssh_ui.js";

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
let coyoteDropModalGeneration = 0;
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
let cxfPreviewGeneration = 0;
let cxfPreviewHasImportable = false;
let cxfPreviewInFlight = false;
let cxfCommitGeneration = 0;
let cxfCommitInFlight = false;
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
let emergencyRefreshSeq = 0;
let emergencyStatusState = null;
let guardianPassesState = [];
let emergencySetupMode = "2of3";
let emergencyCustomTotal = 3;
let emergencyCustomThreshold = 2;
let emergencySetupSlots = [];
let issuedGuardianInvites = [];
let activeGuardianPassId = null;
let guardianInspectSeq = 0;
let guardianInspectedToken = "";
let guardianInspectionState = null;
let guardianReleaseStep = "locator";
let guardianCountdownTimer = null;
let emergencyCeremonyState = null;
let browserPairingsRefreshSeq = 0;
let browserPairingsState = [];
let activeBrowserPairingTicket = null;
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
const LINK_FILTER_DEBOUNCE_MS = 120;
let fileParentFilterTimer = null;
const activeItemLinkFilterTimers = new Set();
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

/**
 * Marks a non-main (`quick-access` or `mini-item`) WebView document as hydrated and asks the
 * Tauri bridge to reveal the hidden native auxiliary window without flashing `#auth-view`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once `dataset.auxReady` is set and `reveal_auxiliary_window` completes.
 */
async function markAuxiliaryWindowReady() {
  if (windowRole === "main") return;
  if (document.documentElement) {
    document.documentElement.dataset.auxReady = "true";
  }
  await invoke("reveal_auxiliary_window").catch(() => {});
}

// --- Notifications & Input Helpers ---

/**
 * Cancels any pending toast auto-dismiss timer, hides the global `#notice` banner, and clears
 * all visible `.inline-error` form validation messages.
 * Inputs: None.
 * @returns {void} Mutates `#notice` and `.inline-error` DOM nodes in place.
 */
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

/**
 * Displays a transient toast message in `#notice` with optional error styling and schedules
 * automatic dismissal after 6 seconds.
 * @param {string} message - Human-readable notification text to render via `textContent`.
 * @param {boolean} [isError=false] - Whether to apply the error visual state to `#notice`.
 * @returns {void} Updates `#notice` visibility and resets `noticeTimer`.
 */
function notify(message, isError = false) {
  clearNotices();
  byId("notice-text").textContent = message;
  byId("notice").classList.toggle("error", isError);
  byId("notice").classList.add("visible");
  noticeTimer = setTimeout(clearNotices, 6000);
}

/**
 * Populates and un-hides a specific inline form validation error element by DOM ID.
 * @param {string} id - Target `.inline-error` element ID.
 * @param {string} message - Validation failure message to display.
 * @returns {void} Sets `textContent` and `hidden = false` on the target element.
 */
function formError(id, message) {
  const element = byId(id);
  element.textContent = message;
  element.hidden = false;
}

/**
 * Trims a string form value and normalizes whitespace-only or empty input to `null` for optional
 * Tauri IPC payload fields.
 * @param {string} value - Raw input string from a form control.
 * @returns {string|null} Trimmed non-empty string, or `null` when empty.
 */
function optional(value) {
  const trimmed = value.trim();
  return trimmed.length ? trimmed : null;
}

/**
 * Collapses accidentally duplicated leading web URL scheme prefixes (`HTTP_PREFIX` /
 * `HTTPS_PREFIX`) when a user pastes a full URL over the prefilled login scheme prefix.
 * @param {string} raw - Raw URL field text entered or pasted by the user.
 * @returns {string} Deduplicated URL string preserving the user's chosen scheme.
 */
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

/**
 * Checks whether a URL string is empty or consists solely of a bare scheme prefix without a
 * hostname or authority segment.
 * @param {string} raw - Candidate URL string to inspect.
 * @returns {boolean} `true` if the value is empty or only a bare scheme token; otherwise `false`.
 */
function isBareUrlSchemeOnly(raw) {
  const lower = String(raw || "").trim().toLocaleLowerCase();
  return !lower || lower === HTTPS_PREFIX || lower === HTTP_PREFIX || lower === "https:" || lower === "http:" || lower === "://";
}

/**
 * Sanitizes a website or endpoint input prior to saving an item, discarding bare scheme
 * placeholders and prepending `HTTPS_PREFIX` to schemeless `login` URLs.
 * @param {string} raw - Raw `#item-url` control value.
 * @param {string} itemType - Vault item category identifier (such as `"login"` or `"api_credential"`).
 * @returns {string|null} Normalized URL string ready for persistence, or `null` if empty.
 */
function normalizeWebsiteUrlForSave(raw, itemType) {
  const deduped = sanitizeWebsiteInputWhileTyping(String(raw || "").trim()).trim();
  if (isBareUrlSchemeOnly(deduped)) return null;
  if (itemType === "login" && !/^[a-z][a-z0-9+.-]*:\/\//i.test(deduped)) {
    return `${HTTPS_PREFIX}${deduped}`;
  }
  return deduped;
}

/**
 * Reports whether the workspace is currently unlocked with `#item-form` visible and marked dirty
 * by unsaved user edits.
 * Inputs: None.
 * @returns {boolean} `true` when an open item draft has unsaved changes; otherwise `false`.
 */
function hasDirtyOpenItemForm() {
  return Boolean(sessionState === "unlocked" && byId("item-form") && !byId("item-form").hidden && itemFormDirty);
}

/**
 * Cancels any pending `120 ms` debounce timers for `#file-parent-filter` and `.item-link-filter-input`
 * controls so stale filter queries cannot fire after closing an editor or locking the vault.
 * Inputs: None.
 * @returns {void} Clears active link and file-parent filter debounce timers.
 */
function clearPendingLinkFilterTimers() {
  if (fileParentFilterTimer !== null) {
    clearTimeout(fileParentFilterTimer);
    fileParentFilterTimer = null;
  }
  for (const timerId of activeItemLinkFilterTimers) {
    clearTimeout(timerId);
  }
  activeItemLinkFilterTimers.clear();
}

/**
 * Protects unsaved `#item-form` edits by either executing `action` immediately when clean or
 * deferring `action` behind the in-app `#unsaved-changes-modal` confirmation dialog bound to the
 * active `workspaceEpoch`.
 * @param {Function} action - Continuation callback to run immediately or upon confirmed discard.
 * @returns {*} Return value of `action()` when invoked immediately, or `undefined` when modal-gated.
 */
function guardUnsavedItemDraft(action) {
  if (!hasDirtyOpenItemForm()) {
    return action();
  }
  pendingUnsavedDiscardAction = { action, epoch: workspaceEpoch };
  openModal("unsaved-changes-modal");
  return undefined;
}

/**
 * Clears the dirty-draft flag, closes `#unsaved-changes-modal`, and invokes the deferred
 * navigation continuation stored by `guardUnsavedItemDraft` only if the vault remains unlocked in
 * the exact same `workspaceEpoch`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after the pending discard continuation finishes or is suppressed.
 */
async function confirmDiscardUnsavedItemDraft() {
  const pending = pendingUnsavedDiscardAction;
  pendingUnsavedDiscardAction = null;
  itemFormDirty = false;
  closeModal();
  if (
    pending &&
    typeof pending.action === "function" &&
    sessionState === "unlocked" &&
    pending.epoch === workspaceEpoch
  ) {
    await pending.action();
  }
}

/**
 * Parses and validates an optional YubiKey decimal serial number string within the 32-bit
 * unsigned integer range `1..=4294967295`.
 * @param {string} value - Raw serial number input text.
 * @returns {number|null} Validated integer serial number, or `null` if blank.
 */
function parseSerial(value) {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!/^[0-9]+$/.test(trimmed)) throw new Error("YubiKey serial must be a whole number from 1 to 4294967295.");
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 4294967295) throw new Error("YubiKey serial is out of range.");
  return parsed;
}

/**
 * Reads a YubiKey serial input element by ID and validates its numeric value via `parseSerial`.
 * @param {string} id - DOM ID of the serial number `<input>` element.
 * @returns {number|null} Validated integer YubiKey serial, or `null` if blank.
 */
function serialArgument(id) {
  return parseSerial(byId(id).value);
}

/**
 * Parses an optional whole-number `<input>` field by ID and enforces inclusive `[min, max]`
 * bounds with a descriptive `Error` message on invalid input.
 * @param {string} id - DOM ID of the numeric `<input>` control.
 * @param {string} label - Human-readable field name used in validation errors.
 * @param {number} min - Minimum allowed integer value (inclusive).
 * @param {number} max - Maximum allowed integer value (inclusive).
 * @returns {number|null} Parsed safe integer within bounds, or `null` when empty.
 */
function parseOptionalInt(id, label, min, max) {
  const raw = byId(id).value.trim();
  if (!raw) return null;
  if (!/^[0-9]+$/.test(raw)) throw new Error(`${label} must be a whole number.`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) throw new Error(`${label} is out of range.`);
  return value;
}

/**
 * Replaces a leading user home directory prefix with `~` for compact filesystem path display in
 * inputs, tooltips, and vault switcher labels.
 * @param {string} value - Absolute filesystem path string.
 * @returns {string} Home-abbreviated display path, or `""` when empty.
 */
function formatFriendlyPath(value) {
  if (!value) return "";
  const home = bootstrap.home_dir || "";
  if (home && (value === home || value.startsWith(`${home}/`) || value.startsWith(`${home}\\`))) return `~${value.slice(home.length)}`;
  return value;
}

/**
 * Stores an exact filesystem path in an input's `dataset.path` and `title` attributes while
 * displaying its `~`-shortened form in `input.value`.
 * @param {string} id - DOM ID of the readonly path `<input>` element.
 * @param {string} value - Raw absolute path selected via native dialog, or `""` to clear.
 * @returns {void} Updates `dataset.path`, `value`, and `title` on the target input.
 */
function setPathInput(id, value) {
  const input = byId(id);
  if (!input) return;
  input.dataset.path = value || "";
  input.value = value ? formatFriendlyPath(value) : "";
  input.title = value || "";
}

/**
 * Retrieves the canonical filesystem path stored on a path `<input>` (`dataset.path` with
 * fallback to `input.value`).
 * @param {string} id - DOM ID of the path `<input>` element.
 * @returns {string} Underlying filesystem path string, or `""` if missing.
 */
function pathValue(id) {
  const input = byId(id);
  if (!input) return "";
  return input.dataset.path || input.value;
}

/**
 * Extracts the trailing leaf filename segment from a POSIX or Windows filesystem path.
 * @param {string} value - Filesystem path string.
 * @returns {string} Final path component after `/` or `\`, or the original string.
 */
function filename(value) {
  return value.split(/[\\/]/).pop() || value;
}

/**
 * Resolves the target vault profile ID from `#unlock-profile-id`, falling back to the daemon's
 * active profile or the first registered profile.
 * Inputs: None.
 * @returns {string|null} Active or selected `profile_id`, or `null` when no profiles exist.
 */
function selectedProfileId() {
  return byId("unlock-profile-id").value || currentStatus?.active_profile_id || registeredProfiles[0]?.profile_id || null;
}

/**
 * Looks up a registered vault profile entry in `registeredProfiles` by `profile_id`.
 * @param {string|null} profileId - Vault profile identifier to search for.
 * @returns {Object|null} Matching profile summary object, or `null` if not found.
 */
function findProfile(profileId) {
  if (!profileId) return null;
  return registeredProfiles.find((entry) => entry.profile_id === profileId) || null;
}

/**
 * Determines the human-friendly vault display name for headers, switchers, and recovery sheets,
 * falling back through daemon status, registered profile metadata, inspection state, and
 * `"Personal Vault"`.
 * Inputs: None.
 * @returns {string} Display title for the currently active or selected vault profile.
 */
function activeProfileTitle() {
  if (currentStatus?.active_profile_name) return currentStatus.active_profile_name;
  const selected = findProfile(selectedProfileId());
  if (selected?.display_name) return selected.display_name;
  if (inspection?.display_name) return inspection.display_name;
  return "Personal Vault";
}

/**
 * Returns the platform-appropriate OS credential store name for the active host platform
 * (`macOS Keychain`, `Windows Credential Store (DPAPI)`, or `Linux Secret Service`).
 * Inputs: None.
 * @returns {string} Localized platform credential store label.
 */
function keychainName() {
  if (bootstrap.platform === "macos") return "macOS Keychain";
  if (bootstrap.platform === "windows") return "Windows Credential Store (DPAPI)";
  if (bootstrap.platform === "linux") return "Linux Secret Service";
  return "your system credential store";
}

/**
 * Returns the uppercase onboarding status badge confirming that the 512-bit Device Key is sealed
 * in the host platform's system credential store.
 * Inputs: None.
 * @returns {string} Platform-specific uppercase badge caption for `#emergency-badge`.
 */
function emergencyKeychainBadge() {
  if (bootstrap.platform === "macos") return "VAULT READY · DEVICE KEY SEALED IN MACOS KEYCHAIN";
  if (bootstrap.platform === "windows") return "VAULT READY · DEVICE KEY SEALED IN WINDOWS CREDENTIAL STORE";
  if (bootstrap.platform === "linux") return "VAULT READY · DEVICE KEY SEALED IN LINUX SECRET SERVICE";
  return "VAULT READY · DEVICE KEY SEALED IN SYSTEM CREDENTIAL STORE";
}

/**
 * Formats the platform keyboard shortcut hint for opening Preferences (`⌘,` on macOS or
 * `Ctrl+,` elsewhere).
 * Inputs: None.
 * @returns {string} Display label for the Preferences shortcut.
 */
function preferencesShortcutLabel() {
  return bootstrap.platform === "macos" ? "⌘," : "Ctrl+,";
}

/**
 * Formats the platform keyboard shortcut hint for creating a new vault item (`⌘N` on macOS or
 * `Ctrl+N` elsewhere).
 * Inputs: None.
 * @returns {string} Display label for the New Item shortcut.
 */
function newItemShortcutLabel() {
  return bootstrap.platform === "macos" ? "⌘N" : "Ctrl+N";
}

/**
 * Returns the platform-native biometric unlock brand name (`Touch ID` on macOS, `Windows Hello`
 * on Windows, or `Biometrics` elsewhere).
 * Inputs: None.
 * @returns {string} Platform biometric authentication label.
 */
function biometricName() {
  if (bootstrap.platform === "macos") return "Touch ID";
  if (bootstrap.platform === "windows") return "Windows Hello";
  return "Biometrics";
}

/**
 * Returns a friendly default device enrollment label (`This Mac`, `This PC`, or `This Computer`)
 * for biometric slot enrollment and onboarding copy.
 * Inputs: None.
 * @returns {string} Default human-readable label for the current machine.
 */
function defaultDeviceLabel() {
  if (bootstrap.platform === "macos") return "This Mac";
  if (bootstrap.platform === "windows") return "This PC";
  return "This Computer";
}

/**
 * Returns the platform-conventional file manager reveal button caption (`Show in Finder`,
 * `Show in File Explorer`, or `Show in Folder`).
 * Inputs: None.
 * @returns {string} Action label for revealing a file in the OS file manager.
 */
function revealLabel() {
  if (bootstrap.platform === "macos") return "Show in Finder";
  if (bootstrap.platform === "windows") return "Show in File Explorer";
  return "Show in Folder";
}

/**
 * Extracts the daemon session state string (`"unlocked"`, `"soft_locked"`, or `"cold_locked"`)
 * from a daemon status payload.
 * @param {Object} status - Daemon status object returned by `daemon_status`.
 * @returns {string} Normalized daemon session state identifier.
 */
function stateName(status) { return status.state; }

/**
 * Removes all child nodes from a DOM element safely using `replaceChildren()`.
 * @param {Element} element - Parent DOM element whose children should be cleared.
 * @returns {void} Empties `element` in place.
 */
function clearChildren(element) {
  element.replaceChildren();
}

/**
 * Creates a `<td>` table cell populated exclusively via `textContent`.
 * @param {string} text - Plaintext cell content.
 * @returns {HTMLTableCellElement} Newly constructed `<td>` element.
 */
function makeCell(text) {
  const cell = document.createElement("td");
  cell.textContent = text;
  return cell;
}

/**
 * Constructs a `<button type="button">` element with safe `textContent` labeling and attaches a
 * click event listener.
 * @param {string} label - Button caption assigned via `textContent`.
 * @param {Function} handler - Click event callback attached to the button.
 * @param {string} [className="secondary"] - CSS class string applied to the button.
 * @returns {HTMLButtonElement} Configured button element.
 */
function makeButton(label, handler, className = "secondary") {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = label;
  button.addEventListener("click", handler);
  return button;
}

const deleteTimers = new WeakMap();

/**
 * Cancels any pending two-step delete confirmation timeout on `button` and restores its original
 * label and non-confirming visual state.
 * @param {HTMLButtonElement|null} button - Destructive action button to reset.
 * @returns {void} Clears `deleteTimers` state and `dataset.deleteConfirming` on `button`.
 */
function resetDeleteButton(button) {
  if (!button) return;
  const timer = deleteTimers.get(button);
  if (timer) clearTimeout(timer);
  deleteTimers.delete(button);
  if (button.dataset.deleteLabel) button.textContent = button.dataset.deleteLabel;
  delete button.dataset.deleteConfirming;
  button.classList.remove("delete-confirm");
}

/**
 * Implements a two-click inline destructive confirmation pattern (replacing native browser
 * confirmation dialogs): arms `"Confirm delete"` for 4 seconds on first click and runs `action`
 * on the second click.
 * @param {HTMLButtonElement} button - Delete button tracking confirmation state.
 * @param {Function} action - Destructive callback executed once the second click confirms.
 * @returns {void} Either arms confirmation state or resets the button and invokes `action()`.
 */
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

/**
 * Creates a `<span>` pill badge element with optional `"current"` highlight styling.
 * @param {string} text - Badge caption assigned via `textContent`.
 * @param {boolean} [current=false] - Whether to include the `"current"` modifier class.
 * @returns {HTMLSpanElement} Newly created `.badge` span element.
 */
function makeBadge(text, current = false) {
  const badge = document.createElement("span");
  badge.className = current ? "badge current" : "badge";
  badge.textContent = text;
  return badge;
}

// --- Secret Field & Composer Helpers ---

let secretInputSequence = 0;

/**
 * Maps a snake_case vault item category code to its compact badge label (`Login`, `Note`,
 * `Card`, `Identity`, `SSH`, or `API`).
 * @param {string} itemType - Internal item type identifier.
 * @returns {string} Short human-readable item type badge label.
 */
function itemTypeLabel(itemType) {
  return ({ login: "Login", secure_note: "Note", payment_card: "Card", identity: "Identity", ssh_key: "SSH", api_credential: "API" })[itemType] || "Item";
}

/**
 * Maps a snake_case vault item category code to its full singular noun phrase (`Login`,
 * `Secure Note`, `Payment Card`, `Identity`, `SSH Key`, or `API Credential`).
 * @param {string} itemType - Internal item type identifier.
 * @returns {string} Full human-readable item category title.
 */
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

/**
 * Clones `#eye-toggle-template`, assigns a unique ID to `input` if needed, wires the toggle's
 * `data-toggle-password` target, and binds secret reveal/hide behavior via `bindEyeToggle`.
 * @param {HTMLInputElement|HTMLTextAreaElement} input - Secret form control to pair with an eye toggle.
 * @returns {HTMLButtonElement} Configured `.eye-toggle` button element.
 */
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

/**
 * Initializes a secret `<input>` or `<textarea>` in `#item-form`, recording whether an encrypted
 * value is already stored (`dataset.present`), clearing `dataset.dirty`, and setting a masked
 * placeholder when unrevealed secret data exists on the item.
 * @param {string} id - DOM ID of the secret form control.
 * @param {string|null|undefined} value - Plaintext secret value if loaded/new, or empty/null when unrevealed.
 * @param {boolean} present - Whether an encrypted secret value currently exists in the vault item.
 * @returns {void} Mutates the target input's value, `dataset.present`, `dataset.dirty`, and placeholder.
 */
function setSecretField(id, value, present) {
  const input = byId(id);
  input.value = value || "";
  input.dataset.present = String(Boolean(present));
  delete input.dataset.dirty;
  input.placeholder = present ? "•••••••••••• (stored — use the eye icon or type to replace)" : "";
}

/**
 * Synchronizes the SSH keypair generator button caption and `#ssh-key-type` / `#ssh-public-key`
 * placeholders with the currently selected `#ssh-algorithm` option.
 * Inputs: None.
 * @returns {void} Updates SSH composer labels and placeholders in `#item-form`.
 */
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

/**
 * Refreshes the offline brand or monogram avatar preview (`#item-type-avatar`) in the item
 * composer header based on the active `#item-type`, `#item-url`, and `#item-title` inputs.
 * Inputs: None.
 * @returns {void} Updates `#item-type-avatar` via `applyAvatarToElement`.
 */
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

/**
 * Reconfigures `#item-form` for the selected `#item-type`, toggling category-specific field
 * groups, disabling hidden controls, adjusting password/URL/TOTP/Secure Note visibility and
 * placeholders, updating the submit label, and syncing folder organization locks.
 * Inputs: None.
 * @returns {void} Mutates `#item-form` field groups, labels, and control states in place.
 */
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

/**
 * Resolves the outbound IPC value for a secret form field: returns `null` when editing an
 * existing item whose secret input was never dirtied and remains unrevealed, preserving the
 * stored ciphertext in `coyoted` without round-tripping plaintext through JS.
 * @param {string} id - DOM ID of the secret `<input>` or `<textarea>`.
 * @returns {string|null} New/updated secret string, or `null` to keep the existing stored secret.
 */
function secretArgument(id) {
  const input = byId(id);
  if (currentItem && input.dataset.dirty !== "true" && input.value.length === 0) return null;
  return input.value;
}

/**
 * Serializes all `.custom-field-row` entries in `#custom-field-list` into the daemon's custom
 * field payload format, preserving unrevealed clean hidden secrets via `value: null` and
 * `existing_index`.
 * Inputs: None.
 * @returns {Array<{label: string, kind: string, value: string|null, existing_index: number|null}>} Ordered custom field descriptors for `add_item` / `update_item`.
 */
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

/**
 * Disables browser autocomplete, autocorrect, autocapitalize, and spellcheck on a technical or
 * secret `<input>` / `<select>` element to prevent OS text-prediction leakage.
 * @param {HTMLElement} input - Form control element to harden.
 * @returns {void} Sets technical input attributes directly on `input`.
 */
function setTechnicalFieldAttributes(input) {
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
 * @returns {HTMLDivElement|null} Newly appended `.custom-field-row` element, or `null` if the 32-field cap was reached.
 */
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
        let filterDebounceId = null;
        linkFilterInput.addEventListener("input", () => {
          if (filterDebounceId !== null) {
            clearTimeout(filterDebounceId);
            activeItemLinkFilterTimers.delete(filterDebounceId);
          }
          const scheduledEpoch = workspaceEpoch;
          filterDebounceId = setTimeout(() => {
            activeItemLinkFilterTimers.delete(filterDebounceId);
            filterDebounceId = null;
            if (sessionState !== "unlocked" || scheduledEpoch !== workspaceEpoch || !selectTarget.isConnected) {
              return;
            }
            populateItemLinkSelect(selectTarget, selectTarget.value, linkFilterInput.value);
          }, LINK_FILTER_DEBOUNCE_MS);
          activeItemLinkFilterTimers.add(filterDebounceId);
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

/**
 * Collects category-specific structured details (`payment_card`, `identity`, `ssh_key`, or
 * `api_credential`) from `#item-form` controls for `add_item` / `update_item` IPC submission.
 * Inputs: None.
 * @returns {Object|null} Tagged details payload matching `#item-type`, or `null` for `login` / `secure_note`.
 */
function detailsInput() {
  switch (byId("item-type").value) {
    case "payment_card": return { kind: "payment_card", cardholder_name: byId("card-holder").value, brand: optional(byId("card-brand").value), card_number: secretArgument("card-number"), expiry_month: parseOptionalInt("card-exp-month", "Expiry month", 1, 12), expiry_year: parseOptionalInt("card-exp-year", "Expiry year", 2000, 2200), cvv: secretArgument("card-cvv"), pin: secretArgument("card-pin"), billing_zip: optional(byId("card-billing-zip").value) };
    case "identity": return { kind: "identity", full_name: byId("identity-full-name").value, email: optional(byId("identity-email").value), phone: optional(byId("identity-phone").value), company: optional(byId("identity-company").value), address_line1: optional(byId("identity-address1").value), address_line2: optional(byId("identity-address2").value), city: optional(byId("identity-city").value), state_or_region: optional(byId("identity-region").value), postal_code: optional(byId("identity-postal").value), country: optional(byId("identity-country").value), id_number: secretArgument("identity-id") };
    case "ssh_key": return { kind: "ssh_key", public_key: byId("ssh-public-key").value, private_key: secretArgument("ssh-private-key"), fingerprint: optional(byId("ssh-fingerprint").value), key_type: optional(byId("ssh-key-type").value), ssh_agent_enabled: Boolean(byId("item-ssh-agent-enabled")?.checked) };
    case "api_credential": return { kind: "api_credential", access_key_id: byId("api-access-key-id").value, scope: optional(byId("api-scope").value), expires_at_unix: apiExpiryInput() };
    default: return null;
  }
}

// --- Memory & DOM Scrubbing ---

/**
 * Zeroes the `.value` of every `<input>` and `<textarea>` inside a dynamic container prior to
 * detaching its DOM subtree so transient plaintext does not linger in detached form controls.
 * @param {Element|null} container - Parent container holding dynamic secret or history inputs.
 * @returns {void} Clears `.value` on all descendant inputs and textareas.
 */
function scrubDynamicFieldInputs(container) {
  if (!container) return;
  container.querySelectorAll("input, textarea").forEach((element) => {
    element.value = "";
  });
}

/**
 * Advances `detailGeneration`, stops live TOTP timers, clears `currentItem`, wipes all hydrated
 * `#item-form` inputs, custom fields, password history entries, and revealed Inspector secrets,
 * and restores the right-hand pane to `#empty-detail`.
 * Inputs: None.
 * @returns {void} Scrubs composer and Inspector DOM state and resets `itemFormDirty`.
 */
function scrubDetail() {
  detailGeneration += 1;
  clearPendingLinkFilterTimers();
  stopTotp();
  resetDeleteButton(byId("delete-item"));
  resetDeleteButton(byId("clear-password-history"));
  currentItem = null;
  const formEl = byId("item-form");
  const needFormScrub = itemFormHydrated || Boolean(formEl && !formEl.hidden);
  if (needFormScrub) {
    byId("item-folder").disabled = false;
    byId("item-folder").title = "";
    if (byId("item-ssh-agent-enabled")) byId("item-ssh-agent-enabled").checked = false;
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
    if (byId("item-require-step-up")) byId("item-require-step-up").checked = false;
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
  if (byId("menu-authorize-ssh-agent")) byId("menu-authorize-ssh-agent").hidden = true;
  byId("inspector-export-public").hidden = true;
  itemFormDirty = false;
  syncSelectedItemRowHighlight(null);
  byId("empty-detail").hidden = false;
}

/**
 * Invalidates active clipboard countdown generations, invokes `clear_clipboard` on the Tauri
 * bridge to scrub any copied secret from the OS clipboard, and hides `#clipboard-timer-pill`.
 * Inputs: None.
 * @returns {void} Triggers native clipboard clear and resets countdown UI state.
 */
function scrubActiveClipboardState() {
  copyGeneration += 1;
  invoke("clear_clipboard").catch(() => {});
  hideClipboardCountdown();
}

/**
 * Stops breach-audit polling, discards cached Lookout and breach-audit reports, clears metric
 * cards and result rows, and resets the Lookout health score ring to its pre-scan state.
 * Inputs: None.
 * @returns {void} Resets Lookout state variables and clears `#lookout-metrics` / `#lookout-results`.
 */
function scrubLookoutDom() {
  stopBreachAuditPolling();
  breachAuditStatus = null;
  pendingBreachCheckAfterLookout = false;
  lookoutReport = null;
  lookoutFilter = "all";
  lookoutRenderLimit = LOOKOUT_PAGE_SIZE;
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

/**
 * Clears the active Anti-Harvesting Velocity Guard incident ID and wipes all incident switcher
 * tabs, summaries, blocked-target callouts, and exposed-item rows from `#harvest-incident-modal`.
 * Inputs: None.
 * @returns {void} Resets `#harvest-incident-modal` DOM nodes and `activeIncidentId`.
 */
function scrubHarvestIncidentModal() {
  activeIncidentId = null;
  clearChildren(byId("harvest-incident-switcher"));
  byId("harvest-incident-switcher").hidden = true;
  byId("harvest-incident-summary").textContent = "";
  byId("harvest-incident-blocked").textContent = "";
  byId("harvest-incident-blocked").hidden = true;
  clearChildren(byId("harvest-incident-list"));
}

/**
 * Exits compact mini-launcher mode on the main window if active, removing `.compact-quick-access`
 * styling and restoring standard window dimensions via `set_quick_access_window`.
 * Inputs: None.
 * @returns {void} Resets `compactWindow` and notifies the Tauri window controller.
 */
function exitCompactWindowIfNeeded() {
  if (!compactWindow) return;
  compactWindow = false;
  document.body.classList.remove("compact-quick-access");
  invoke("set_quick_access_window", { compact: false, alwaysOnTop: false }).catch(() => {});
}

/**
 * Cancels any scheduled exponential-backoff `daemon_status` reconnection timer during transient
 * daemon unavailability.
 * Inputs: None.
 * @returns {void} Clears `degradedRetryTimer` if active.
 */
function clearDegradedRetryTimer() {
  if (degradedRetryTimer) {
    clearTimeout(degradedRetryTimer);
    degradedRetryTimer = null;
  }
}

/**
 * Clears transient daemon-outage retry timers, resets `consecutiveStatusFailures` and
 * `daemonDegraded`, and hides `#workspace-degraded-banner`.
 * Inputs: None.
 * @returns {void} Restores normal connected workspace banner state.
 */
function resetDegradedWorkspaceState() {
  clearDegradedRetryTimer();
  consecutiveStatusFailures = 0;
  daemonDegraded = false;
  if (byId("workspace-degraded-banner")) byId("workspace-degraded-banner").hidden = true;
  if (byId("degraded-discard-draft")) byId("degraded-discard-draft").hidden = true;
}

/**
 * Checks whether `#item-form` is currently open (visible) in the workspace pane regardless of
 * whether edits have dirtied it yet.
 * Inputs: None.
 * @returns {boolean} `true` if `#item-form` exists and is not hidden; otherwise `false`.
 */
function hasOpenItemDraft() {
  const form = byId("item-form");
  return Boolean(form && !form.hidden);
}

/**
 * Conceals revealed read-only secrets (live TOTP, clipboard timer pill, Large Type modal, and
 * revealed Inspector secret rows) after repeated daemon status failures while leaving any open
 * `#item-form` draft intact.
 * Inputs: None.
 * @returns {void} Hides transient read-only secrets and re-renders a masked Inspector if open.
 */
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

/**
 * Schedules an exponential-backoff `refreshStatus()` retry (1 s up to 8 s) guarded by
 * `workspaceEpoch` and `lockTransitionEpoch` while the unlocked workspace awaits daemon recovery.
 * Inputs: None.
 * @returns {void} Arms `degradedRetryTimer` when `sessionState === "unlocked"`.
 */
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

/**
 * Handles an IPC failure while unlocked: immediately transitions to the Velocity Guard lock
 * screen if rapid bulk secret access was detected, or enters degraded reconnection mode that
 * preserves any open `#item-form` draft while hiding revealed read-only secrets after 3 failures.
 * @param {*} error - Error object or message rejected by a Tauri IPC command.
 * @returns {void} Updates `#workspace-degraded-banner` and schedules status retry or harvest-locks.
 */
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

/**
 * Explicitly discards any preserved `#item-form` draft during a prolonged daemon outage, scrubs
 * all in-memory and DOM secrets, closes modals, and switches to `#auth-view` with `#daemon-error`.
 * Inputs: None.
 * @returns {void} Scrubs workspace state and displays the service-unavailable screen.
 */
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

/**
 * Updates `#velocity-warning-banner` when `recent_secret_targets_in_window` reaches 7..9 distinct
 * secret targets within 10 seconds, warning the user to pause before target #10 triggers an
 * automatic Anti-Harvesting Velocity Guard lock.
 * @param {Object|null} status - Latest daemon status snapshot containing velocity window counts.
 * @returns {void} Toggles `#velocity-warning-banner` and emits a toast when the count climbs.
 */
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

/**
 * Triggers an immediate `refreshStatus()` poll after a secret reveal, copy, TOTP fetch, or
 * password-history read so velocity warnings and Velocity Guard lock transitions surface promptly.
 * Inputs: None.
 * @returns {void} Initiates an asynchronous daemon status refresh when unlocked.
 */
function checkVelocityAfterSecretAccess() {
  if (sessionState === "unlocked") {
    refreshStatus();
  }
}

/**
 * Generates an accurate privacy and network-posture disclosure explaining what data (if any)
 * leaves the device for the selected password breach source (`raw_dump` vs online k-anonymity)
 * and site/account breach mode (`Disabled`, `PublicDefault`, or `Byok`).
 * @param {string} passwordSource - Selected password check source (`"raw_dump"` or `"online"`).
 * @param {string} accountMode - Selected site/account breach mode (`"Disabled"`, `"PublicDefault"`, or `"Byok"`).
 * @returns {string} Human-readable privacy disclosure paragraph.
 */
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

/**
 * Refreshes `#lookout-breach-privacy-note` in `#lookout-view` to reflect the active local
 * Lookout zero-network guarantee alongside the configured data-breach integration posture.
 * Inputs: None.
 * @returns {void} Updates `#lookout-breach-privacy-note` text content.
 */
function updateLookoutPrivacyDisclosure() {
  const note = byId("lookout-breach-privacy-note");
  if (!note) return;
  const passwordSource = integrationCapabilities?.local_raw_dump_configured ? "raw_dump" : "online";
  const accountMode = integrationCapabilities?.account_breach_mode || "PublicDefault";
  note.textContent = `Local Lookout scans make zero network requests. ${breachPrivacyDisclosureText(passwordSource, accountMode)}`;
}

/**
 * Commits a pending CYQ1 Recovery Kit rotation via `finalize_recovery_kit_rotation` once the user
 * finishes viewing/saving the newly rotated kit, cleaning up the superseded blind-sync folder.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after finalization and a follow-up `refreshStatus()` call.
 */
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

/**
 * Opens `#recovery-view-modal` in pending-rotation confirmation mode so the user can verify
 * their Master Password, inspect the newly rotated CYQ1 kit, and finalize sync-channel cleanup.
 * Inputs: None.
 * @returns {void} Configures `retrievingPendingRotatedKit` and opens `#recovery-view-modal`.
 */
function openPendingRotatedRecoveryKitModal() {
  retrievingPendingRotatedKit = true;
  byId("recovery-view-title").textContent = "Confirm Rotated CYQ1 Recovery Kit";
  openModal("recovery-view-modal", "recovery-view-form");
}

/**
 * Performs a comprehensive workspace security scrub on lock, profile switch, or fatal daemon
 * disconnect: increments `lockTransitionEpoch` and `workspaceEpoch`, clears all `[data-secret]`
 * inputs, QR canvases, cameras, clipboards, generators, Large Type tiles, Lookout reports,
 * harvest modals, paged/indexed item caches, and rendered lists.
 * Inputs: None.
 * @returns {void} Zeroes all sensitive DOM controls, timers, and in-memory item collections.
 */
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
  browserPairingsRefreshSeq += 1;
  browserPairingsState = [];
  scrubBrowserPairingTicketDom();
  if (byId("browser-pairings-badge")) {
    byId("browser-pairings-badge").textContent = "0 paired";
    byId("browser-pairings-badge").classList.remove("ready-badge");
  }
  if (byId("browser-pairings-list")) {
    clearChildren(byId("browser-pairings-list"));
    byId("browser-pairings-list").hidden = true;
  }
  pendingUnsavedDiscardAction = null;
  clearPendingLinkFilterTimers();
  if (byId("preferences-draft-return-bar")) byId("preferences-draft-return-bar").hidden = true;
  closeFolderContextMenu();
  closeAliasPopover(false);
  document.querySelectorAll("[data-secret]").forEach((element) => { element.value = ""; });
  byId("current-yubikey-serial").value = "";
  setPathInput("current-keyfile", "");
  setPathInput("emergency-keyfile-path", "");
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
  scrubCoyoteDropModals();
  revealedInspectorFields.clear();
  allItems = [];
  allFiles = [];
  allVaultFiles = [];
  filesRenderLimit = FILES_PAGE_SIZE;
  filesTableDirty = false;
  clearChildren(byId("file-list"));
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
  cxfPreviewGeneration += 1;
  cxfPreviewHasImportable = false;
  cxfPreviewInFlight = false;
  cxfCommitGeneration += 1;
  cxfCommitInFlight = false;
  if (byId("import-cxf-preview")) {
    clearChildren(byId("import-cxf-preview"));
    byId("import-cxf-preview").hidden = true;
  }
  setPathInput("import-cxf-path", "");
  if (byId("choose-cxf-file")) byId("choose-cxf-file").disabled = false;
  if (byId("import-cxf-passphrase")) {
    byId("import-cxf-passphrase").value = "";
    byId("import-cxf-passphrase").disabled = false;
  }
  clearChildren(byId("home-advisories"));
  byId("home-advisories").hidden = true;
  scrubEmergencyRecoveryDomAndState();
}

// --- Navigation, Profiles & Session State ---

/**
 * Synchronizes `aria-pressed`, accessible labels, and open/slashed eye icons on the Quick Access
 * `#quick-reveal-totp` toggle button.
 * @param {boolean} revealed - Whether the Quick Access 2FA code is currently visible.
 * @returns {void} Updates `#quick-reveal-totp` attributes and child icon visibility.
 */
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

/**
 * Advances `quickDetailGeneration`, stops the Quick Access TOTP interval timer, clears revealed
 * Quick Access secret fields, and returns `#quick-access-modal` from detail card view to search.
 * Inputs: None.
 * @returns {void} Scrubs `#quick-access-detail` DOM nodes and resets Quick Access TOTP state.
 */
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

/**
 * Enforces lock-aware visibility in `#security-view` (Preferences): hides `#preferences-tabs` and
 * all `[data-vault-only]` cards when locked so only app-level General preferences are exposed,
 * and filters preference cards by `activePreferencesTab` when unlocked.
 * Inputs: None.
 * @returns {void} Updates tab active states, locked/draft banners, and preference card visibility.
 */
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

/**
 * Switches the active Preferences category filter tab (`all`, `general`, `security`, `sync`,
 * `integrations`, etc.) and re-evaluates card visibility.
 * @param {string} tab - Target `data-pref-tab` identifier (defaults to `"all"` if empty).
 * @returns {void} Updates `activePreferencesTab` and calls `syncPreferencesView()`.
 */
function selectPreferencesTab(tab) {
  activePreferencesTab = tab || "all";
  syncPreferencesView();
}

/**
 * Navigates to `#security-view` (Preferences), guarding any dirty `#item-form` draft unless
 * `preserveItemDraft` is set (used when jumping to Integrations from Alias Studio) and defaulting
 * to `"general"` while locked.
 * @param {string|null} [tab=null] - Optional initial Preferences tab to activate.
 * @param {boolean} [preserveItemDraft=false] - Whether to keep an open `#item-form` draft intact for quick return.
 * @returns {void} Transitions to `#security-view` and optionally triggers silent mailbox verification.
 */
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

/**
 * Switches the primary workspace pane among `auth`, `vault`, `lookout`, `files`, `folders`, and
 * `security`, enforcing that vault-backed views cannot be entered unless `sessionState === "unlocked"`
 * and closing transient popovers/menus and unpreserved item drafts on view change.
 * @param {string} name - Target view name from `views`.
 * @param {boolean} [preserveNotices=false] - Whether to keep existing `#notice` banners visible across the switch.
 * @param {boolean} [preserveItemDraft=false] - Whether to skip `scrubDetail()` so an open `#item-form` draft survives.
 * @returns {void} Toggles `#{view}-view` visibility, updates `#view-title`, and refreshes sidebar/view UI.
 */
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
  if (name === "security") {
    syncPreferencesView();
    if (sessionState === "unlocked") {
      refreshEmergencyRecovery();
    }
  }
  if (name === "files" && sessionState === "unlocked") {
    populateFileParentSelect();
    if (filesTableDirty) renderFilesTable();
  }
  renderSidebar();
  if (name === "lookout" && sessionState === "unlocked") {
    pollBreachAuditOnce();
    renderLookout();
  }
}

/**
 * Toggles `#auth-view` between `"unlock"` (`#unlock-panel`) and `"init"` (`#init-panel`), forcing
 * `"init"` mode automatically when no registered vault profiles or inspectable vault exist yet.
 * @param {string} mode - Requested authentication tab (`"unlock"` or `"init"`).
 * @returns {void} Updates auth panel visibility, tab `aria-selected` states, and `#view-title`.
 */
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

/**
 * Fetches the multi-vault profile registry via `list_profiles`, initializes `#unlock-profile-id`
 * if unset, and refreshes the lock-screen quick-switch pills.
 * Inputs: None.
 * @returns {Promise<Array<Object>>} Resolves to the updated `registeredProfiles` array.
 */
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

/**
 * Inspects the currently selected vault profile via `inspect_profile` to discover OS keychain
 * Device Key enrollment, detected `.key` paths, YubiKey requirements, and biometric availability,
 * then updates `#auth-view` via `renderAuth()`.
 * Inputs: None.
 * @returns {Promise<Object>} Resolves to the latest profile `inspection` metadata object.
 */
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

/**
 * Updates `title` and `aria-label` tooltips on Quick Lock (`#lock-button`) and Deep Lock
 * (`#require-password-lock-button`) with platform shortcuts and biometric availability context.
 * Inputs: None.
 * @returns {void} Mutates lock button accessibility labels and tooltips.
 */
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

/**
 * Renders `#auth-view` from `inspection`, `currentStatus`, and `bootstrap`, controlling Velocity
 * Guard and periodic Master Password banners, biometric hero vs Master Password form visibility,
 * OS credential store vs `.key` file readiness pills, and two-factor vault creation copy.
 * Inputs: None.
 * @returns {void} Synchronizes all lock-screen and vault-initialization DOM controls.
 */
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
  if (windowRole === "main" && sessionState !== "unlocked") {
    refreshLockedCeremonyResumeBanner();
  }
}

/**
 * Updates the Vault Data Folder sync posture card (`#data-folder-path`, `#data-folder-status-pill`,
 * `#data-folder-sync-status`, and `#sync-update-required`) from `currentStatus`.
 * Inputs: None.
 * @returns {void} Renders blind-pool watcher status, last sync timestamp, and format-upgrade warnings.
 */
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

/**
 * Executes a single `daemon_status` poll guarded by `lockTransitionEpoch`, reconciling lock/unlock
 * state transitions, Velocity Guard banners, `#vault-switcher` lock isolation, background
 * `vault_generation` workspace refreshes, auxiliary window hydration, Distress PIN status copy,
 * and transient degraded-daemon fallback handling.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once UI state matches the latest daemon session posture.
 */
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
      if (currentView === "lookout") renderLookout();
      else syncLookoutSidebarCount();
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

/**
 * Coalesces concurrent `refreshStatusOnce()` requests so overlapping callers share a single
 * in-flight status loop with at most one queued follow-up pass.
 * Inputs: None.
 * @returns {Promise<void>} Resolves when the active (and any queued) status refresh completes.
 */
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

/**
 * Resolves a shared folder UUID to its decrypted display name from `sharedFolderNameById` or
 * `allFolders`, defaulting to `"Personal"` when unshared.
 * @param {string|null|undefined} id - Shared folder UUID.
 * @returns {string} Shared folder name or `"Personal"`.
 */
function folderName(id) {
  return sharedFolderNameById.get(id)
    || allFolders.find((folder) => folder.folder_id === id)?.name
    || "Personal";
}

/**
 * Replaces all `<option>` children of a `<select>` element with `{ value, label }` entries while
 * preserving the previously selected value when still present.
 * @param {string} id - DOM ID of the target `<select>` element.
 * @param {Array<{value: string, label: string}>} entries - Ordered option descriptors to render.
 * @param {string|null} [selected=null] - Explicit option value to select instead of the prior DOM value.
 * @returns {void} Rebuilds `<option>` nodes on the target `<select>`.
 */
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

/**
 * Locks `#file-folder` to the parent item's shared folder whenever an encrypted file upload is
 * attached to a specific parent item in `#file-parent`.
 * Inputs: None.
 * @returns {void} Synchronizes `#file-folder` value and `disabled` state.
 */
function syncFileFolderLock() {
  const parentId = byId("file-parent").value;
  const parent = parentId ? itemsById.get(parentId) : null;
  if (parent) byId("file-folder").value = parent.folder_id || "";
  byId("file-folder").disabled = parentId !== "";
}

/**
 * Streams up to `MAX_SELECT_ITEM_OPTIONS` (200) matching active item summaries from `coyoted` via
 * `query_items` to populate `#file-parent` in `pagedVaultMode` without loading full 50k+ snapshots,
 * preserving any currently selected parent item via `get_item_summary` if outside the top slice.
 * @param {string} query - Lowercased filter string from `#file-parent-filter`.
 * @param {string} currentSelected - Currently selected parent item UUID, or `""`.
 * @returns {Promise<void>} Resolves after updating `#file-parent` options and folder lock state.
 */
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

/**
 * Populates the `#file-parent` attachment target `<select>` (capped at 200 filterable items),
 * delegating to `populateFileParentSelectPaged` in `pagedVaultMode` or scanning `cachedSortOrder`
 * in local-index mode.
 * Inputs: None.
 * @returns {void} Rebuilds `#file-parent` options and toggles `#file-parent-filter` visibility.
 */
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

/**
 * Refreshes shared-folder and personal-folder `<select>` menus across the item composer, file
 * uploader, and shared-folder invite/sync/revoke forms, plus `#file-parent` when appropriate.
 * Inputs: None.
 * @returns {void} Repopulates folder and parent-item `<select>` controls.
 */
function populateLocationSelects() {
  const folders = allFolders.map((folder) => ({ value: folder.folder_id, label: folder.name }));
  for (const id of ["item-folder", "file-folder"]) fillSelect(id, [{ value: "", label: "Personal · Not shared" }, ...folders]);
  for (const id of ["invite-folder", "folder-sync-id", "revoke-member-folder"]) fillSelect(id, folders);
  fillSelect("item-personal-folder", [{ value: "", label: "All Items · Unfiled" }, ...allPersonalFolders.map((folder) => ({ value: folder.folder_id, label: folder.name }))]);
  if (currentView === "files" || (!pagedVaultMode && allItems.length <= MAX_SELECT_ITEM_OPTIONS)) {
    populateFileParentSelect();
  }
}

/**
 * Polls `daemon_status` after a local item, file, folder, or import mutation to advance
 * `lastVaultGeneration` in lockstep so the next periodic poll does not trigger a redundant
 * `refreshWorkspaceFromBackground()` pass.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after updating `currentStatus`, velocity banners, and advisories.
 */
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

/**
 * Translates the frontend `activeScope` descriptor (`all`, `favorites`, `trash`, `category`,
 * `personal`, `shared`, or `tag`) into the tagged `ItemQueryScope` enum expected by `query_items`.
 * Inputs: None.
 * @returns {Object} Tagged scope filter payload for `coyoted` paged queries.
 */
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

/**
 * Hydrates `sidebarMetrics` (active, favorite, trash, per-category, per-personal-folder, and
 * sorted tag counts) from pre-aggregated metrics returned by `query_items` in `pagedVaultMode`.
 * @param {Object|null} metrics - Daemon-computed `sidebar_metrics` payload.
 * @returns {void} Replaces `sidebarMetrics` maps and counters in place.
 */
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

/**
 * Merges a 200-item `query_items` viewport slice into `pagedWindowItems` and bounded `itemsById`
 * caches, updating total match counts, selection index, and prev/next keyboard neighbor IDs.
 * @param {Object|null} page - Paged query result returned by `query_items`.
 * @param {boolean} [replaceWindow=true] - Whether to clear `pagedWindowItems` before inserting the slice.
 * @returns {void} Updates paged viewport caches, neighbor pointers, and optional `sidebarMetrics`.
 */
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

/**
 * Updates `pagedSelectedIndex`, `pagedPrevItemId`, and `pagedNextItemId` from already-cached
 * `pagedWindowItems` entries when the user selects an item within the loaded virtual window.
 * @param {string|null} selectedId - UUID of the newly selected vault item.
 * @returns {void} Refreshes cached neighbor pointers if `selectedId` resides in `pagedWindowItems`.
 */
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

/**
 * Synchronizes `#vault-view` chrome, empty states, item count captions, filter reset controls,
 * and the virtualized `#item-list` viewport when operating in `pagedVaultMode` (> 2,000 items).
 * @param {boolean} [forceVirtual=false] - Whether to reset virtual window indices and force row rebuild.
 * @returns {void} Updates `#item-list` virtualized rows and vault toolbar indicators.
 */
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

/**
 * Requests a 200-item slice (`query_items`) from `coyoted` for the active scope, search query,
 * quick filters, sort order, and scroll offset, guarded by `workspaceEpoch` and `pagedQuerySeq`.
 * @param {Object} [options={}] - Viewport query options (`offset`, `resetScroll`, `replaceWindow`, `includeSidebarMetrics`, `deferDom`).
 * @returns {Promise<boolean>} Resolves to `true` if the response was current and applied, or `false` if stale/locked.
 */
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

/**
 * Streams an adjacent 200-item window from `coyoted` during virtualized `#item-list` scrolling,
 * coalescing concurrent scroll requests via `pagedScrollInFlightCount` and `pagedScrollPendingCheck`.
 * @param {number} targetOffset - Starting 0-based item index to prefetch into `pagedWindowItems`.
 * @returns {void} Initiates non-blocking `queryPagedVaultViewport` prefetch and re-renders on completion.
 */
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

/**
 * Batch-fetches missing `ItemSummary` records in 512-ID chunks via `get_item_summaries` in
 * `pagedVaultMode` (used by Lookout and harvest-incident views) and records absent IDs in
 * `missingSummaryIds` to prevent repeated lookups.
 * @param {Array<string>} ids - Candidate item UUIDs needed in `itemsById`.
 * @returns {Promise<void>} Resolves once all available summaries are cached or the epoch changes.
 */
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

/**
 * Performs an `O(1)` point refresh of a single mutated item via `get_item_summary` (updating the
 * local search index or re-querying the current 200-item paged viewport) without reloading a full
 * 50,000-item vault list.
 * @param {string} id - UUID of the created or modified vault item.
 * @returns {Promise<void>} Resolves after updating summary caches, sidebar counts, and `#item-list`.
 */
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

/**
 * Refreshes the vault item listing, automatically switching into `pagedVaultMode` (`query_items`)
 * when `currentStatus.item_count > PAGED_VAULT_THRESHOLD` (2,000) or fetching `list_items` and
 * rebuilding the local conjunctive search index for standard-sized vaults.
 * @param {Object} [options={}] - Refresh options (`deferRender` to coalesce parallel `refreshAll` renders).
 * @returns {Promise<void>} Resolves once item state is synchronized for the active `workspaceEpoch`.
 */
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

/**
 * Updates `.selected` and `aria-selected` attributes across currently mounted `.item-row` DOM
 * nodes in `#item-list` without rebuilding the list.
 * @param {string|null} selectedId - UUID of the selected item, or `null` when cleared.
 * @returns {void} Toggles selection state on rendered `#item-list` children.
 */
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

/**
 * Constructs a single `.item-row` option element (offline brand/monogram avatar, title, favorite
 * star, subtitle, and expiry/2FA/attachment/size/folder badges) free of inline copy buttons or
 * row overflow menus.
 * @param {Object} item - Decrypted `ItemSummary` object to render.
 * @param {number} nowUnix - Current UNIX timestamp in seconds for live expiration badging.
 * @param {boolean} sortBySize - Whether size sorting is active (to show byte-size badges on fileless items).
 * @returns {HTMLDivElement} Accessible `.item-row` element wired for click and Enter/Space selection.
 */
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

/**
 * Renders a constant-DOM virtualized slice of `.item-row` elements inside `#item-list` using a
 * 60 px row pitch (`VIRTUAL_ROW_PITCH_PX`) and 24-row overscan (`VIRTUAL_OVERSCAN_ROWS`) for
 * both `pagedVaultMode` and >1,000-item local lists.
 * @param {boolean} [force=false] - Whether to bypass the 8-row scroll hysteresis check and re-render immediately.
 * @returns {void} Updates `#item-list` top/bottom spacer padding and visible row children.
 */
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

/**
 * Appends the next 200-item batch (`ITEM_RENDER_BATCH_SIZE`) of `.item-row` elements to
 * `#item-list` when `filteredItems.length <= VIRTUAL_LIST_THRESHOLD` (1,000 items).
 * @param {number|null} [minTargetCount=null] - Optional minimum total row count to ensure is rendered (e.g. around a selected item).
 * @returns {void} Appends `.item-row` nodes and advances `renderedItemCount`.
 */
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

/**
 * Filters, sorts, and renders `#item-list` along with empty states, scope captions, item counts,
 * Trash purge controls, and quick-filter pill states, using paged viewport queries in
 * `pagedVaultMode`, 60 px virtualization above 1,000 items, or 200-item incremental batches below.
 * Inputs: None.
 * @returns {void} Synchronizes `#vault-view` list DOM with active filters and search input.
 */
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

/**
 * Lazily hydrates `#item-form` controls from `currentItem` (title, type, credentials, masked
 * secret placeholders, custom fields, category details, tags, folder locks, and password history
 * count) while keeping unrevealed secrets masked on the daemon side.
 * @param {Object} [options={}] - Hydration options (`preserveRevealed` to retain an active revealed TOTP display).
 * @returns {void} Populates `#item-form` fields and resets password visibility toggles.
 */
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
  if (byId("item-require-step-up")) byId("item-require-step-up").checked = Boolean(currentItem.require_step_up);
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
  if (byId("item-ssh-agent-enabled")) byId("item-ssh-agent-enabled").checked = Boolean(details?.ssh_agent_enabled);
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

/**
 * Fetches unrevealed metadata for vault item `id` (`get_item` with `reveal: false`), guarding any
 * unsaved `#item-form` draft and verifying `detailGeneration` and active/Trash scope alignment
 * before rendering the read-only Inspector.
 * @param {string} id - Vault item UUID to inspect.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft confirmation was already satisfied.
 * @returns {Promise<void>} Resolves once `#inspector-content` and selection highlights are updated.
 */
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
  } catch (error) {
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(id, () => selectItem(id, true));
      return;
    }
    notify(friendlyError(error), true);
  }
}

/**
 * Populates an unmodified empty secret `<input>` / `<textarea>` with a newly revealed secret
 * string and marks `dataset.present = "true"`.
 * @param {string} id - DOM ID of the target secret control.
 * @param {string|null|undefined} value - Plaintext secret fetched from `coyoted`.
 * @returns {void} Writes `value` into the clean input without marking it user-dirtied.
 */
function revealCleanInput(id, value) {
  const input = byId(id);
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
 * @returns {Promise<boolean>} Resolves to `true` if the secret was revealed into the input; otherwise `false`.
 */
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
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(targetId, () => revealSelected(inputId));
      return false;
    }
    notify(friendlyError(error), true);
    return false;
  }
}

// --- Live TOTP & Password History ---

/**
 * Synchronizes `aria-pressed`, accessible tooltip/label text, and open/slashed eye SVG icons on
 * the Inspector `#reveal-totp` button.
 * @param {boolean} revealed - Whether live 2FA digits are currently revealed.
 * @returns {void} Updates `#reveal-totp` attributes and icon visibility.
 */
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

/**
 * Clears the Inspector TOTP countdown interval, discards `totpSnapshot`, resets `#totp-code` to
 * masked bullets (`••• •••`), and hides `#live-totp`.
 * Inputs: None.
 * @returns {void} Stops live 2FA timers and scrubs TOTP digits from the Inspector DOM.
 */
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

/**
 * Formats and renders the active 6- or 8-digit live TOTP code, issuer caption, remaining seconds,
 * and progress bar width inside `#live-totp` while `totpRevealed` is true.
 * Inputs: None.
 * @returns {void} Updates `#totp-code`, `#totp-issuer`, `#totp-countdown`, and `#totp-progress-bar`.
 */
function renderTotpSnapshot() {
  if (!totpSnapshot || !totpRevealed) return;
  const code = totpSnapshot.code || "";
  byId("totp-code").textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;
  byId("totp-issuer").textContent = totpSnapshot.issuer || currentItem?.title || "Authenticator";
  byId("totp-countdown").textContent = `${totpSnapshot.seconds_remaining}s`;
  byId("totp-progress-bar").style.width = `${Math.max(0, Math.min(100, totpSnapshot.seconds_remaining / totpSnapshot.period * 100))}%`;
}

/**
 * Requests a fresh TOTP code snapshot from `coyoted` via `generate_totp` for `currentItem`,
 * triggers a Velocity Guard status check, and updates `#live-totp` if revealed.
 * Inputs: None.
 * @returns {Promise<boolean>} Resolves to `true` when a valid snapshot is stored for `currentItem`; otherwise `false`.
 */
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
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(id, () => refreshTotpCode());
      return false;
    }
    notify(friendlyError(error), true);
    if (!totpRevealed || sessionState !== "unlocked" || !currentItem?.has_totp) {
      stopTotp();
    }
    return false;
  } finally {
    totpRefreshing = false;
  }
}

/**
 * Prepares the `#live-totp` banner in its masked state (`••• •••`) when `currentItem.has_totp` is
 * true without fetching live TOTP digits until an explicit user reveal or copy gesture.
 * Inputs: None.
 * @returns {void} Resets prior TOTP timers and un-hides `#live-totp` in masked mode when applicable.
 */
function startTotp() {
  stopTotp();
  if (!currentItem?.has_totp || sessionState !== "unlocked") return;
  byId("live-totp").hidden = false;
  byId("totp-issuer").textContent = `${currentItem.title || "Authenticator"} · Click eye to show or copy`;
}

/**
 * Toggles live 2FA visibility in the Inspector: scrubs digits and stops the 1-second timer when
 * hiding, or fetches `refreshTotpCode()` and starts automatic period rollover updates when revealing.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once TOTP reveal state and countdown timers are updated.
 */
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

/**
 * Fetches previous passwords for `currentItem` via `get_password_history` when
 * `#password-history-panel` is expanded, rendering masked readonly inputs with eye toggles,
 * concealed clipboard copy buttons, and one-click form restore actions.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after rendering `#password-history-list` and checking Velocity Guard state.
 */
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
  } catch (error) {
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(targetId, () => loadPasswordHistory());
      return;
    }
    notify(friendlyError(error), true);
  }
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
    } catch (error) {
      if (isStepUpRequiredError(error)) {
        const targetId = currentItem.id;
        openItemStepUpPrompt(targetId, async () => {
          await invoke("clear_password_history", { id: targetId });
          if (currentItem?.id === targetId) currentItem.password_history_count = 0;
          scrubDynamicFieldInputs(byId("password-history-list"));
          clearChildren(byId("password-history-list"));
          byId("password-history-panel").open = false;
          byId("password-history-panel").hidden = true;
          historyLoaded = false;
          notify("Password history cleared and securely scrubbed.");
        });
        return;
      }
      notify(friendlyError(error), true);
    }
  });
});

/**
 * Formats a byte count into a human-readable `B`, `KB`, or `MB` string for file tables, item
 * attachment badges, and size-sorted rows.
 * @param {number} value - Raw size in bytes.
 * @returns {string} Formatted byte-size label.
 */
function formatBytes(value) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(value < 10240 ? 1 : 0)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * Returns a shallow-copied array of non-trashed encrypted files sorted according to `#sort-files`
 * (`name_asc`, `size_desc`, `size_asc`, or `updated_desc`).
 * Inputs: None.
 * @returns {Array<Object>} Sorted active encrypted file metadata records.
 */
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

/**
 * Renders the `#file-list` table and `#files-summary-count` in `#files-view`, wiring verified
 * export (`save_file`), inline filename rename (`update_file`), and two-step delete (`delete_file`)
 * actions for each encrypted file.
 * Inputs: None.
 * @returns {void} Rebuilds `#file-list` rows and resets any armed delete confirmation buttons.
 */
function renderFilesTable() {
  filesTableDirty = false;
  document.querySelectorAll("[data-delete-confirming]").forEach(resetDeleteButton);
  const totalBytes = allFiles.reduce((sum, file) => sum + Number(file.byte_len || 0), 0);
  if (byId("files-summary-count")) {
    byId("files-summary-count").textContent = allFiles.length > 0
      ? `${allFiles.length} encrypted file${allFiles.length === 1 ? "" : "s"} · ${formatBytes(totalBytes)} total`
      : "0 encrypted files";
  }
  const list = byId("file-list");
  clearChildren(list);
  const sorted = sortedActiveFiles();
  const visibleFiles = sorted.slice(0, filesRenderLimit);
  for (const file of visibleFiles) {
    const row = document.createElement("tr");
    const actions = document.createElement("td");
    const buttons = document.createElement("div");
    buttons.className = "row";
    buttons.append(
      makeButton("Save", async () => {
        const epoch = workspaceEpoch;
        const destPath = await invoke("choose_save_file", { defaultName: file.filename, prompt: "Save a verified copy", enforceDefaultExtension: false });
        if (!destPath || epoch !== workspaceEpoch || sessionState !== "unlocked") return;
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
      ...(file.folder_id ? [makeButton("Unshare to Personal", async () => {
        try { await unshareSharedFile(file.id, file.parent_id); } catch (error) { notify(friendlyError(error), true); }
      })] : []),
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
  if (sorted.length > visibleFiles.length) {
    const remaining = sorted.length - visibleFiles.length;
    const step = Math.min(FILES_PAGE_SIZE, remaining);
    const moreRow = document.createElement("tr");
    const moreCell = document.createElement("td");
    moreCell.colSpan = 4;
    moreCell.append(
      makeButton(`Show ${step} more files (${remaining} remaining)`, () => {
        filesRenderLimit += FILES_PAGE_SIZE;
        renderFilesTable();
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
 * @returns {Promise<void>} Resolves once file collections (and `#file-list` if visible) are updated.
 */
async function refreshFiles() {
  const epoch = workspaceEpoch;
  const seq = ++filesRefreshSeq;
  const response = await invoke("list_files", { folderId: null, attachedTo: null });
  if (epoch !== workspaceEpoch || seq !== filesRefreshSeq || sessionState !== "unlocked") return;
  allVaultFiles = Array.isArray(response.files) ? response.files : [];
  allFiles = allVaultFiles.filter((file) => file.trashed_at_unix == null);
  filesRenderLimit = FILES_PAGE_SIZE;
  const totalBytes = allFiles.reduce((sum, file) => sum + Number(file.byte_len || 0), 0);
  if (byId("files-summary-count")) {
    byId("files-summary-count").textContent = allFiles.length > 0
      ? `${allFiles.length} encrypted file${allFiles.length === 1 ? "" : "s"} · ${formatBytes(totalBytes)} total`
      : "0 encrypted files";
  }
  if (currentView === "files") {
    renderFilesTable();
  } else {
    filesTableDirty = true;
  }
}

/**
 * Fetches shared folders via `list_folders` guarded by `workspaceEpoch` and `foldersRefreshSeq`,
 * updates folder name caches, renders shared-folder cards with quick-invite buttons in
 * `#folder-list`, and updates location selects unless deferred.
 * @param {Object} [options={}] - Refresh options (`deferRender` to skip intermediate index/select rebuilds).
 * @returns {Promise<void>} Resolves once `allFolders` and `#folder-list` are synchronized.
 */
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

/**
 * Formats an unlock slot's internal label (`primary` or `biometric:<device>`) into a consumer-facing
 * display title using the platform biometric name.
 * @param {Object} slot - Unlock slot summary returned by `list_slots`.
 * @returns {string} Human-readable unlock method title.
 */
function slotDisplayName(slot) {
  if (slot.label === "primary" || slot.label === "Primary") return "Primary Master Password";
  if (slot.label.startsWith("biometric:")) return `${biometricName()} — ${slot.label.slice("biometric:".length)}`;
  return slot.label;
}

/**
 * Computes factor summary badge descriptors (`Current Session`, `Touch ID / Windows Hello + Device Key`,
 * or `Master Password + Keychain/Disk .key + YubiKey`) for an unlock slot card.
 * @param {Object} slot - Unlock slot summary returned by `list_slots`.
 * @returns {Array<{text: string, current: boolean}>} Badge descriptors to render on the slot card.
 */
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

/**
 * Fetches enrolled unlock slots via `list_slots` guarded by `workspaceEpoch` and `slotsRefreshSeq`,
 * rendering `#slot-list` cards while disabling removal on the last human slot, active human slot,
 * or sole local keychain-backed human Device Key slot.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once `currentSlots` and `#slot-list` are rendered.
 */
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

/**
 * Runs a parallel workspace hydration (`refreshProfiles`, `refreshItems`, `refreshFiles`,
 * `refreshFolders`, `refreshPersonalFolders`, `refreshSlots`, `refreshIntegrationCapabilities`,
 * and `pollBreachAuditOnce`) and coalesces index, sidebar, item-list, advisory, and Lookout
 * rendering into a single pass guarded by `workspaceEpoch`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once all unlocked workspace views and caches are synchronized.
 */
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
    pollBreachAuditOnce(),
    currentView === "security" ? refreshEmergencyRecovery() : Promise.resolve()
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
  if (currentView === "lookout") renderLookout();
  else syncLookoutSidebarCount();
}

/**
 * Immediately transitions the UI into a `cold_locked` Velocity Guard state upon rapid bulk secret
 * access detection: records `harvestLockedProfileId`, scrubs all secrets and clipboards, closes
 * modals, reveals `#unlock-harvest-banner`, forces Master Password entry, and polls `refreshStatus()`.
 * Inputs: None.
 * @returns {void} Scrubs the workspace and focuses `#unlock-password` on `#auth-view`.
 */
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

/**
 * Translates raw Tauri/daemon error strings into clear user-facing guidance, intercepting
 * Anti-Harvesting Velocity Guard lock errors (`handleHarvestLockTransition`) and suppressing
 * lock-screen re-inspection on unexpected auth-failure locks.
 * @param {*} error - Caught IPC or validation error value.
 * @returns {string} Sanitized, actionable error message string.
 */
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

/**
 * Records a verified disk `.key` Device Key path in both `#unlock-keyfile` and `#current-keyfile`
 * so subsequent in-session Step-Up prompts can reuse the selected path automatically.
 * @param {string|null|undefined} path - Filesystem path to the `.key` file.
 * @returns {void} Updates `#unlock-keyfile` and `#current-keyfile` path inputs when non-empty.
 */
function rememberKeyfile(path) {
  if (path) {
    setPathInput("unlock-keyfile", path);
    setPathInput("current-keyfile", path);
  }
}

/**
 * Selects the best non-biometric human unlock slot from `currentSlots` to guide Step-Up
 * authentication prompts, prioritizing the active human slot and keychain-backed slots without
 * hardware YubiKey requirements.
 * Inputs: None.
 * @returns {Object|null} Preferred human slot summary, or `null` if none are loaded.
 */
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

/**
 * Configures the shared `#current-auth-fields` Step-Up form fragment based on
 * `preferredHumanSlot()`, toggling OS credential store Device Key notes, manual `.key` file
 * picker prompts, and YubiKey serial/FIDO2 PIN fields.
 * Inputs: None.
 * @returns {void} Updates `#current-auth-fields` visibility and helper text.
 */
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

/**
 * Collects and validates non-biometric human Step-Up credentials (`currentPassword`,
 * `keyfilePaths`, `useYubikey`, `yubikeySerial`, and `fido2Pin`) from `#current-auth-fields` for
 * privileged daemon mutations.
 * Inputs: None.
 * @returns {{currentPassword: string, keyfilePaths: Array<string>, useYubikey: boolean, yubikeySerial: number|null, fido2Pin: string|null}} Step-Up authentication payload.
 */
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

/**
 * Detaches `#current-auth-fields` from a closing modal form back into `#auth-fields-parking`,
 * wiping entered Master Password, FIDO2 PIN, YubiKey serial, and manual `.key` override state.
 * Inputs: None.
 * @returns {void} Scrubs and parks `#current-auth-fields` in hidden storage.
 */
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

/**
 * Moves the shared `#current-auth-fields` Step-Up credential block into the target modal form
 * (at `[data-auth-mount-first]` or immediately before its submit button) and runs
 * `configureCurrentAuth()`.
 * @param {string} formId - DOM ID of the `<form>` requiring human Step-Up authentication.
 * @returns {void} Mounts and configures `#current-auth-fields` inside `formId`.
 */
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

/**
 * Moves keyboard focus to the first enabled, visible interactive control (`input`, `select`, or
 * primary action `button`) inside an opened modal dialog.
 * @param {Element} modal - Modal container element to search for a focusable control.
 * @returns {void} Focuses the first eligible descendant control if found.
 */
function focusFirstModalControl(modal) {
  const candidates = modal.querySelectorAll("input:not([readonly]):not([type=checkbox]):not([type=radio]):not([type=hidden]), select, button.primary, button:not(.modal-close)");
  for (const el of candidates) {
    if (!el.disabled && !el.closest("[hidden]")) {
      el.focus();
      return;
    }
  }
}

/**
 * Opens modal dialog `id` inside `#modal-backdrop` (closing any previously active modal and
 * transient menus), optionally mounts `#current-auth-fields` into `formId`, and focuses the
 * modal's primary control.
 * @param {string} id - DOM ID of the `.modal` element to display.
 * @param {string} [formId] - Optional `<form>` ID inside the modal that needs `#current-auth-fields`.
 * @returns {void} Updates `activeModal`, reveals `#modal-backdrop`, and manages Step-Up field mounting.
 */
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

/**
 * Closes `activeModal`, scrubbing modal-specific secrets (generator preview, Quick Access detail,
 * Large Type tiles, harvest incident state, recovery camera/QR canvas, and `[data-secret]` inputs),
 * parking `#current-auth-fields`, finalizing pending rotated CYQ1 kits, and returning to
 * `#emergency-keyfile-modal` during onboarding when applicable.
 * @param {boolean} [transitioningToAnotherModal=false] - Whether `#modal-backdrop` should stay visible for an immediate replacement modal.
 * @param {boolean} [preserveNotices=false] - Whether to leave active `#notice` banners visible.
 * @returns {void} Scrubs and hides the active modal and resets modal-scoped state flags.
 */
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
  if (activeModal === "import-cxf-modal") {
    cxfPreviewGeneration += 1;
    cxfPreviewHasImportable = false;
    cxfPreviewInFlight = false;
  }
  if (activeModal === "harvest-incident-modal") scrubHarvestIncidentModal();
  if (activeModal === "coyote-drop-create-modal" || activeModal === "coyote-drop-open-modal") scrubCoyoteDropModals();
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
  if (
    closing === "emergency-setup-modal" ||
    closing === "emergency-invites-modal" ||
    closing === "accept-guardian-pass-modal" ||
    closing === "guardian-approval-modal" ||
    closing === "emergency-recover-modal"
  ) {
    scrubEmergencyModalControls(closing);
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

/**
 * Force-closes any active modal as well as `#emergency-keyfile-modal` and `#modal-backdrop`,
 * clearing onboarding CYQ1 and Distress PIN follow-up flags during lock or fatal error transitions.
 * @param {boolean} [preserveNotices=false] - Whether to retain any visible `#notice` toast.
 * @returns {void} Hides all modal surfaces and resets onboarding modal state.
 */
function closeAllModals(preserveNotices = false) {
  recoveryReturnEmergency = false;
  onboardingRecoveryQr = null;
  promptDistressAfterOnboarding = false;
  setPathInput("emergency-keyfile-path", "");
  if (activeModal) closeModal(false, preserveNotices);
  byId("emergency-keyfile-modal").hidden = true;
  byId("modal-backdrop").hidden = true;
}

/**
 * Configures and opens `#distress-pin-modal` for either post-onboarding optional setup or
 * Preferences configuration/update of the Emergency Distress PIN.
 * @param {boolean} [isOnboarding=false] - Whether to show onboarding skip controls and introductory copy.
 * @returns {void} Clears PIN inputs, sets platform credential-wipe warnings, and opens `#distress-pin-modal`.
 */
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

/**
 * Displays `#emergency-keyfile-modal` immediately after vault creation (`create_vault`),
 * presenting either OS credential store Device Key confirmation + CYQ1 Recovery Kit setup or
 * manual `.key` backup actions before entering the workspace.
 * @param {Object} created - Response payload from `create_vault` (`stored_in_keychain`, `keyfile_path`, `recovery_qr`).
 * @returns {void} Populates and reveals `#emergency-keyfile-modal` and stages Distress PIN onboarding.
 */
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

/**
 * Dismisses `#emergency-keyfile-modal` once `#emergency-ack` is checked, navigates into
 * `#vault-view`, and prompts optional Emergency Distress PIN enrollment if not yet configured.
 * Inputs: None.
 * @returns {void} Closes onboarding recovery modal and transitions to `#vault-view`.
 */
function closeEmergency() {
  if (!byId("emergency-ack").checked) return;
  const shouldPromptDistress = promptDistressAfterOnboarding && !currentStatus?.distress_pin_configured;
  const shouldFinalizeRotated = pendingRotatedKitNeedsFinalize && sessionState === "unlocked";
  promptDistressAfterOnboarding = false;
  onboardingRecoveryQr = null;
  setPathInput("emergency-keyfile-path", "");
  byId("emergency-keyfile-modal").hidden = true;
  clearNotices();
  showView("vault");
  if (shouldFinalizeRotated) {
    finalizeRotatedRecoveryKitIfNeeded();
  }
  if (shouldPromptDistress) {
    openDistressPinModal(true);
  }
}

/**
 * Detects whether an IPC error string returned by the Tauri bridge encodes
 * `DaemonErrorKind::StepUpRequired`.
 * @param {unknown} error - Rejected value from `invoke(...)`.
 * @returns {boolean} `true` when per-item Step-Up authorization is required.
 */
function isStepUpRequiredError(error) {
  return String(error || "").includes("STEP_UP_REQUIRED:");
}

/**
 * Requests a 60-second Step-Up authorization lease for `itemId` using human Master Password
 * verification and runs `onAuthorized` once `coyoted` accepts.
 * @param {string} itemId - UUID of the Step-Up protected vault item.
 * @param {Function} onAuthorized - Callback invoked after `authorize_item_step_up` succeeds.
 * @returns {void}
 */
function openItemStepUpPrompt(itemId, onAuthorized) {
  const epoch = workspaceEpoch;
  openSharedStepUpModal(
    "Step-Up Authentication Required",
    "This item requires Step-Up verification before accessing, copying, editing, deleting, or sharing it. Confirm your Master Password to authorize access for 60 seconds.",
    "Authorize (60s)",
    "Verifying…",
    async (authArgs) => {
      await invoke("authorize_item_step_up", { itemId, biometric: false, ...authArgs });
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      closeModal();
      if (typeof onAuthorized === "function") await onAuthorized();
    }
  );
}

/**
 * Unshares a shared-folder file into standalone personal scope (`parent_id = null`), prompting
 * for parent-item Step-Up verification if required, and refreshes the file list.
 * @param {string} fileId - UUID of the shared-folder file to unshare.
 * @param {string|null} [parentItemId=null] - Optional parent item UUID for Step-Up retries.
 * @returns {Promise<void>} Resolves once the file is moved to personal scope.
 */
async function unshareSharedFile(fileId, parentItemId = null) {
  const epoch = workspaceEpoch;
  try {
    const response = await invoke("unshare_folder_file", { fileId });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    await Promise.all([refreshFiles(), syncGenerationAfterLocalMutation()]);
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    notify(`Moved file to Personal Vault (${response.file_id || "done"}).`);
  } catch (error) {
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    if (isStepUpRequiredError(error) && parentItemId) {
      openItemStepUpPrompt(parentItemId, () => unshareSharedFile(fileId, parentItemId));
      return;
    }
    throw error;
  }
}

/**
 * Unshares a shared-folder item into Personal Vault scope (prompting for Step-Up auth when
 * `require_step_up` is enabled) and selects the newly minted personal copy.
 * @param {string} itemId - UUID of the shared-folder item to unshare.
 * @returns {Promise<void>} Resolves once the personal clone is created and displayed.
 */
async function unshareCurrentSharedItem(itemId) {
  if (!itemId || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  closeInspectorMenu();
  try {
    const response = await invoke("unshare_folder_item", { id: itemId });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    const newId = response.id;
    await Promise.all([refreshItems(), refreshFiles(), syncGenerationAfterLocalMutation()]);
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    if (newId) await selectItem(newId, true);
    notify("Moved item to Personal Vault.");
  } catch (error) {
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(itemId, () => unshareCurrentSharedItem(itemId));
      return;
    }
    notify(friendlyError(error), true);
  }
}

/**
 * Clears all inputs, tokens, generated passphrases, and decrypted payload DOM nodes inside the
 * Coyote Drop create and open modals so no secret persists after close or lock.
 * Inputs: None.
 * @returns {void}
 */
function scrubCoyoteDropModals() {
  coyoteDropModalGeneration += 1;
  for (const id of [
    "drop-create-token-output",
    "drop-create-passphrase-output",
    "drop-create-note",
    "drop-open-token",
    "drop-open-passphrase"
  ]) {
    const el = byId(id);
    if (el) el.value = "";
  }
  if (byId("drop-create-contact-path")) setPathInput("drop-create-contact-path", "");
  if (byId("drop-create-result")) byId("drop-create-result").hidden = true;
  if (byId("drop-create-passphrase-row")) byId("drop-create-passphrase-row").hidden = true;
  if (byId("drop-open-result")) {
    clearChildren(byId("drop-open-result"));
    byId("drop-open-result").hidden = true;
  }
}

/**
 * Opens `#coyote-drop-create-modal` initialized for `currentItem`.
 * Inputs: None.
 * @returns {void}
 */
function openCoyoteDropCreateModal() {
  if (!currentItem || currentItem.trashed_at_unix != null || sessionState !== "unlocked") return;
  closeInspectorMenu();
  scrubCoyoteDropModals();
  byId("drop-create-mode").value = "passphrase";
  byId("drop-create-contact-row").hidden = true;
  byId("drop-create-ttl").value = "twenty_four_hours";
  openModal("coyote-drop-create-modal");
}

/**
 * Submits the active Coyote Drop creation form for `itemId`, preserving the caller's selected
 * mode, contact path, TTL, and note across Step-Up retries while rejecting stale post-`await`
 * responses if the modal closed or session locked.
 * @param {string} itemId - UUID of the item to seal.
 * @param {Object} draft - Captured form parameters (`usePassphrase`, `contactPath`, `ttl`, `note`).
 * @returns {Promise<void>} Resolves once the drop token is rendered or retry prompt opened.
 */
async function submitCoyoteDropCreate(itemId, draft) {
  const epoch = workspaceEpoch;
  const gen = coyoteDropModalGeneration;
  try {
    const res = await createCoyoteDropShare(
      itemId,
      draft.usePassphrase,
      draft.contactPath,
      draft.ttl,
      draft.note
    );
    if (gen !== coyoteDropModalGeneration || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "coyote-drop-create-modal") {
      return;
    }
    byId("drop-create-token-output").value = res.token || "";
    byId("drop-create-passphrase-row").hidden = !res.passphrase;
    byId("drop-create-passphrase-output").value = res.passphrase || "";
    byId("drop-create-result").hidden = false;
    notify("Coyote Drop created.");
  } catch (error) {
    if (gen !== coyoteDropModalGeneration || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "coyote-drop-create-modal") {
      return;
    }
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(itemId, () => {
        if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
        openModal("coyote-drop-create-modal");
        byId("drop-create-mode").value = draft.usePassphrase ? "passphrase" : "pqc";
        byId("drop-create-contact-row").hidden = draft.usePassphrase;
        setPathInput("drop-create-contact-path", draft.contactPath || "");
        byId("drop-create-ttl").value = draft.ttl;
        byId("drop-create-note").value = draft.note || "";
        return submitCoyoteDropCreate(itemId, draft);
      });
      return;
    }
    notify(friendlyError(error), true);
  }
}

/**
 * Opens `#coyote-drop-open-modal` in a clean reset state.
 * Inputs: None.
 * @returns {void}
 */
function openCoyoteDropOpenModal() {
  scrubCoyoteDropModals();
  openModal("coyote-drop-open-modal");
}

/**
 * Seals `itemId` into a serverless `CYDP1-` Coyote Drop token using either PQC Contact Card mode
 * or a freshly generated 5-word EFF passphrase.
 * @param {string} itemId - UUID of the active vault item to share.
 * @param {boolean} usePassphrase - `true` for 5-word EFF passphrase mode, `false` for PQC Contact Card.
 * @param {string|null} recipientContactPath - `.coyote-contact` path when `usePassphrase` is `false`.
 * @param {string} ttl - Drop TTL (`one_hour`, `twenty_four_hours`, `seven_days`, `thirty_days`).
 * @param {string|null} senderNote - Optional note for the recipient (`<= 512` chars).
 * @returns {Promise<object>} Daemon `CoyoteDropCreated` response payload.
 */
async function createCoyoteDropShare(itemId, usePassphrase, recipientContactPath, ttl, senderNote) {
  return invoke("create_coyote_drop", {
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
 * @returns {Promise<object>} Daemon `CoyoteDropOpened` response payload.
 */
async function openCoyoteDropShare(tokenOrPath, passphrase) {
  return invoke("open_coyote_drop", {
    tokenOrPath,
    passphrase: passphrase || null
  });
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
 * @returns {void} Stores `pendingSharedStepUp` and opens `#shared-step-up-modal`.
 */
function openSharedStepUpModal(title, copy, submitLabel, busyLabel, operation) {
  if (sessionState !== "unlocked") return;
  byId("shared-step-up-title").textContent = title;
  byId("shared-step-up-copy").textContent = copy;
  byId("shared-step-up-submit").textContent = submitLabel;
  pendingSharedStepUp = { busyLabel, operation };
  openModal("shared-step-up-modal", "shared-step-up-form");
}

/**
 * Processes errors thrown by authenticated security forms: formats the message via `friendlyError`,
 * refreshes daemon status if the vault was unlocked, scrubs the UI back to `#auth-view` if the
 * daemon locked the session (e.g. Velocity Guard or Distress/tamper lock), and shows an error toast.
 * @param {*} error - Error thrown by an authenticated Tauri IPC invocation.
 * @returns {Promise<void>} Resolves after status reconciliation and user notification.
 */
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

/**
 * Executes an async `<form>` submission handler while disabling the submit button, showing
 * `busyLabel`, routing errors through `handleSecurityActionError`, and resetting password field
 * visibility and button state on completion.
 * @param {HTMLFormElement} form - Submitted `<form>` element.
 * @param {string} busyLabel - Temporary progress caption applied to the submit control.
 * @param {Function} action - Async callback performing the form's IPC mutation.
 * @returns {Promise<void>} Resolves when `action` completes or its error is handled.
 */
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

/**
 * Updates `#password-match-hint` on `#init-form` in real time as the user types into
 * `#init-password` and `#init-confirm`, indicating match status and length guidance.
 * Inputs: None.
 * @returns {void} Sets `#password-match-hint` text content.
 */
function updatePasswordHint() {
  const first = byId("init-password").value;
  const second = byId("init-confirm").value;
  if (!first && !second) byId("password-match-hint").textContent = "Use a long, memorable password. Both entries must match.";
  else if (first !== second) byId("password-match-hint").textContent = "Passwords do not match yet.";
  else if (first.length < 12) byId("password-match-hint").textContent = "Passwords match. A longer password is easier to remember and harder to guess.";
  else byId("password-match-hint").textContent = "Passwords match.";
}

byId("choose-init-data-dir").addEventListener("click", async () => {
  const epoch = workspaceEpoch;
  try {
    const selected = await invoke("choose_folder", { prompt: "Choose a Vault Data Folder" });
    if (selected && epoch === workspaceEpoch && !byId("init-panel").hidden) {
      setPathInput("init-data-dir", selected);
      if (pathValue("init-keyfile")) {
        const warning = await invoke("check_risky_keyfile_path", { dataDir: selected, keyfilePath: pathValue("init-keyfile") });
        if (epoch !== workspaceEpoch || byId("init-panel").hidden) return;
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

/**
 * Locks the vault via `lock_vault` in either Quick Lock mode (`soft_locked` when biometric quick
 * unlock is enrolled and permitted) or Deep Lock mode (`requireMasterPassword = true` /
 * `cold_locked`), immediately scrubbing all DOM secrets, clipboards, and modals before showing `#auth-view`.
 * @param {boolean} [requireMasterPassword=false] - Whether to force Master Password entry on the next unlock (Deep Lock).
 * @returns {Promise<void>} Resolves once the daemon is locked and `#auth-view` is re-rendered.
 */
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

/**
 * Toggles a secret `<input>` (`type="text"` vs `"password"`) or Secure Note `<textarea>`
 * (`.concealed` class) and synchronizes its paired `[data-toggle-password]` eye button icon and
 * ARIA state.
 * @param {HTMLInputElement|HTMLTextAreaElement} input - Target secret control.
 * @param {boolean} visible - `true` to reveal plaintext; `false` to mask it.
 * @returns {void} Mutates `input` masking state and its associated eye-toggle button.
 */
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

/**
 * Re-masks every `[data-secret]` control in the document (keeping `#item-notes` unmasked only
 * when `#item-type` is not `"secure_note"`).
 * Inputs: None.
 * @returns {void} Calls `setPasswordVisibility` across all `[data-secret]` elements.
 */
function resetAllPasswordVisibility() {
  document.querySelectorAll("[data-secret]").forEach((input) => {
    if (input.id === "item-notes" && byId("item-type").value !== "secure_note") {
      setPasswordVisibility(input, true);
    } else {
      setPasswordVisibility(input, false);
    }
  });
}

/**
 * Attaches focus-preserving `mousedown` and secret reveal/hide `click` handlers to an
 * `.eye-toggle` button, lazily calling `revealSelected()` for unrevealed clean `#item-form`
 * fields and re-clearing clean fetched values on hide.
 * @param {HTMLButtonElement} button - `.eye-toggle` button with `data-toggle-password` set.
 * @returns {void} Registers `mousedown` and `click` listeners on `button`.
 */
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
    const epoch = workspaceEpoch;
    const wasModal = activeModal;
    try {
      const save = button.dataset.picker === "save";
      const args = save ? { defaultName: button.dataset.defaultName || null, prompt: button.dataset.prompt || null, enforceDefaultExtension: true } : { prompt: button.dataset.prompt || null };
      const selected = await invoke(save ? "choose_save_file" : "choose_file", args);
      if (selected && epoch === workspaceEpoch && activeModal === wasModal) {
        setPathInput(button.dataset.target, selected);
        if (button.dataset.target === "current-keyfile") configureCurrentAuth();
        if (button.dataset.target === "file-input" && byId("file-name").value.trim() === "") byId("file-name").value = filename(selected);
        if (button.dataset.target === "unlock-keyfile") setPathInput("current-keyfile", selected);
        if (button.dataset.target === "init-keyfile") {
          const warning = await invoke("check_risky_keyfile_path", { dataDir: pathValue("init-data-dir") || null, keyfilePath: selected });
          if (epoch !== workspaceEpoch || activeModal !== wasModal) return;
          byId("init-keyfile-warning").hidden = !warning;
          byId("init-keyfile-warning").textContent = warning || "";
        }
        if (button.dataset.target === "backup-keyfile-path") {
          const warning = await invoke("check_risky_keyfile_path", { dataDir: currentStatus?.data_dir || null, keyfilePath: selected });
          if (epoch !== workspaceEpoch || activeModal !== wasModal) return;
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
    const epoch = workspaceEpoch;
    try {
      const selected = await invoke("choose_file", { prompt: "Select a Coyote recipient public key" });
      if (!selected || epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      const bundle = await invoke("load_public_key", { path: selected });
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      byId("invite-recipient").value = JSON.stringify(bundle);
    } catch (error) { notify(friendlyError(error), true); } finally { button.disabled = false; }
  });
});

byId("emergency-ack").addEventListener("change", () => { byId("emergency-continue").disabled = !byId("emergency-ack").checked; });
byId("emergency-continue").addEventListener("click", closeEmergency);
byId("emergency-backup").addEventListener("click", async () => {
  const sourcePath = pathValue("emergency-keyfile-path");
  if (!sourcePath || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const destPath = await invoke("choose_save_file", { defaultName: "coyote-backup.key", prompt: "Save a backup copy of your 512-bit Device Key (.key) outside your Vault Data Folder", enforceDefaultExtension: true });
  if (!destPath || epoch !== workspaceEpoch || sessionState !== "unlocked" || byId("emergency-keyfile-modal").hidden || pathValue("emergency-keyfile-path") !== sourcePath) return;
  try {
    await invoke("backup_keyfile", { sourcePath, destPath });
    if (epoch === workspaceEpoch && !byId("emergency-keyfile-modal").hidden) {
      byId("emergency-backup-status").hidden = false;
    }
  } catch (error) { notify(friendlyError(error), true); }
});
byId("emergency-reveal").addEventListener("click", async () => {
  try { await invoke("reveal_in_folder", { targetPath: pathValue("emergency-keyfile-path") }); } catch (error) { notify(friendlyError(error), true); }
});
byId("emergency-copy").addEventListener("click", async () => {
  await copyPublicText(pathValue("emergency-keyfile-path"), "Keyfile path copied.");
});

// --- Item CRUD & Clipboard Actions ---

/**
 * Determines whether the active vault scope is a single item category (excluding `"files"`),
 * allowing `#new-item` to open that category's composer directly instead of `#item-type-picker`.
 * Inputs: None.
 * @returns {string|null} Scoped item type identifier (e.g. `"login"` or `"ssh_key"`), or `null` in multi-type views.
 */
function contextualNewItemType() {
  if (currentView === "vault" && activeScope.kind === "category" && activeScope.id && activeScope.id !== "files") {
    return activeScope.id;
  }
  return null;
}

/**
 * Updates `#new-item-label` and `#new-item` tooltip text to reflect context-aware creation
 * (`New Login`, `New SSH Key`, etc. in category views, or `New Item` otherwise).
 * Inputs: None.
 * @returns {void} Updates `#new-item-label` text and `#new-item` title attribute.
 */
function updateNewItemSplitButton() {
  const labelEl = byId("new-item-label");
  const buttonEl = byId("new-item");
  if (!labelEl || !buttonEl) return;
  const scopedType = contextualNewItemType();
  const label = scopedType ? `New ${itemTypeFullLabel(scopedType)}` : "New Item";
  labelEl.textContent = label;
  buttonEl.title = `${label} (${newItemShortcutLabel()})`;
}

/**
 * Hides the `#new-item-menu` split-button dropdown and resets `aria-expanded="false"` on
 * `#new-item-menu-toggle`.
 * Inputs: None.
 * @returns {void} Closes `#new-item-menu`.
 */
function closeNewItemMenu() {
  const menu = byId("new-item-menu");
  const toggle = byId("new-item-menu-toggle");
  if (menu) menu.hidden = true;
  if (toggle) toggle.setAttribute("aria-expanded", "false");
}

/**
 * Toggles the `#new-item-menu` category dropdown on `#new-item-split` while unlocked, closing any
 * competing popovers and focusing the first menu option when opened.
 * Inputs: None.
 * @returns {void} Opens or closes `#new-item-menu` and updates `aria-expanded`.
 */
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

/**
 * Starts new-item creation when unlocked: guards any dirty `#item-form` draft, then opens
 * `openItemComposer` directly in single-category views or opens `#item-type-picker` otherwise.
 * Inputs: None.
 * @returns {void} Launches the item composer or `#item-type-picker` modal.
 */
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

/**
 * Copies an already-loaded secret string (such as a revealed field, generated secret, TOTP code,
 * or CYQ1 recovery code) into the concealed native OS clipboard via `copy_secret` and starts the
 * auto-clear countdown pill.
 * @param {string} value - Secret string to place on the native concealed clipboard.
 * @param {string} label - Toast confirmation message to display on success.
 * @returns {Promise<boolean>} Resolves to `true` when copied, or `false` if empty or rejected.
 */
async function copy_secret(value, label) {
  if (sessionState !== "unlocked") return false;
  if (!value) { notify("There is no secret to copy."); return false; }
  const epoch = workspaceEpoch;
  try {
    const countdown = await invoke("copy_secret", { secret: value });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return false;
    startClipboardCountdown(countdown);
    notify(label);
    return true;
  } catch (error) { notify(friendlyError(error), true); return false; }
}

/**
 * Copies a secret field from `#item-form`, routing unrevealed unmodified item fields directly
 * from `coyoted` to the OS clipboard via `copyItemSecret` (`copy_item_secret`) so plaintext never
 * enters JS memory, or falling back to `copy_secret` for unsaved user-typed edits.
 * @param {string} inputId - DOM ID of the secret form control to copy.
 * @param {string} label - Confirmation toast message.
 * @returns {Promise<void>} Resolves once the clipboard operation and toast notification complete.
 */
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

/**
 * Fallback WebView QR decoder that scans an image `data:` URL using `BarcodeDetector` to extract
 * an `otpauth://totp` URI when native Rust image decoding did not match.
 * @param {string} dataUrl - Base64 `data:` URL of the selected QR image file.
 * @returns {Promise<string>} Resolves to the decoded `otpauth://totp...` URI string.
 */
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
  const epoch = workspaceEpoch;
  const generation = detailGeneration;
  try {
    const imagePath = await invoke("choose_file", { prompt: "Select a TOTP QR image" });
    if (!imagePath || epoch !== workspaceEpoch || generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
    let value;
    try {
      value = await invoke("decode_totp_qr_image_file", { imagePath });
    } catch (_nativeError) {
      if (epoch !== workspaceEpoch || generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
      const dataUrl = await invoke("read_qr_image_data_url", { imagePath });
      if (epoch !== workspaceEpoch || generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
      value = await detectTotpDataUrl(dataUrl);
    }
    if (epoch !== workspaceEpoch || generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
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
  const epoch = workspaceEpoch;
  const generation = detailGeneration;
  try {
    const keyPath = await invoke("choose_file", { prompt: "Import an SSH private key" });
    if (!keyPath || epoch !== workspaceEpoch || generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
    const value = await invoke("read_private_key_file", { keyPath });
    if (epoch !== workspaceEpoch || generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
    const inspected = await invoke("inspect_ssh_key", { publicKey: null, privateKey: value });
    if (epoch !== workspaceEpoch || generation !== detailGeneration || sessionState !== "unlocked" || byId("item-form").hidden) return;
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

/**
 * Copies non-secret public text (usernames, URLs, public SSH keys, UUIDs, fingerprints) to the
 * clipboard via `copy_public_text` (with `navigator.clipboard.writeText` fallback + Rust timer
 * disarm), hiding any prior secret-clear countdown pill.
 * @param {string} value - Non-secret plaintext string to copy.
 * @param {string} label - Toast confirmation message shown on copy.
 * @returns {Promise<boolean>} Resolves to `true` when copied, or `false` if empty or failed.
 */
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

/**
 * Draws an unbiased uniform random integer in `[0, size)` using rejection sampling over
 * `window.crypto.getRandomValues` (`Uint32Array`) for password, passphrase, and PIN generation.
 * @param {number} size - Positive safe integer upper bound (alphabet or wordlist length).
 * @returns {number} Cryptographically random integer index in `0..size - 1`.
 */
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
      requireStepUp: Boolean(byId("item-require-step-up")?.checked),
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
    if (id) {
      try {
        await invoke("update_item", { id, ...args });
      } catch (error) {
        if (isStepUpRequiredError(error)) {
          openItemStepUpPrompt(id, async () => {
            await invoke("update_item", { id, ...args });
            itemFormDirty = false;
            await Promise.all([refreshSingleItemSummary(id), syncGenerationAfterLocalMutation()]);
            await selectItem(id, true);
            resetAllPasswordVisibility();
            notify("Item saved with fresh encryption.");
          });
          return;
        }
        throw error;
      }
    } else {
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
    } catch (error) {
      if (isStepUpRequiredError(error)) {
        openItemStepUpPrompt(deletedId, async () => {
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
        });
        return;
      }
      notify(friendlyError(error), true);
    }
  });
});

byId("file-parent-filter").addEventListener("input", () => {
  if (fileParentFilterTimer !== null) {
    clearTimeout(fileParentFilterTimer);
  }
  const scheduledEpoch = workspaceEpoch;
  fileParentFilterTimer = setTimeout(() => {
    fileParentFilterTimer = null;
    if (sessionState !== "unlocked" || scheduledEpoch !== workspaceEpoch) {
      return;
    }
    populateFileParentSelect();
  }, LINK_FILTER_DEBOUNCE_MS);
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
  const epoch = workspaceEpoch;
  const inputPath = await invoke("choose_file", { prompt: "Choose a Coyote folder invite" });
  if (!inputPath || epoch !== workspaceEpoch || sessionState !== "unlocked") return;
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

/**
 * Prompts the user to pick a shared cloud/NAS sync directory and invokes `sync_data_directory`
 * for `folderId`, refreshing workspace state and reporting inserted/merged/skipped shard counts.
 * @param {string} folderId - Shared folder UUID to synchronize.
 * @returns {Promise<void>} Resolves after syncing the shared folder and refreshing the workspace.
 */
async function syncSharedFolder(folderId) {
  const epoch = workspaceEpoch;
  const sharedDir = await invoke("choose_folder", { prompt: "Choose the shared sync folder on iCloud, Dropbox, OneDrive, Syncthing, or a NAS" });
  if (!sharedDir || epoch !== workspaceEpoch || sessionState !== "unlocked") return;
  try {
    const response = await invoke("sync_data_directory", { folderId, sharedDir });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    await syncGenerationAfterLocalMutation();
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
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
  const epoch = workspaceEpoch;
  const outPath = await invoke("choose_save_file", { defaultName: "coyote-public-key.json", prompt: "Save your sharing public key", enforceDefaultExtension: true });
  if (!outPath || epoch !== workspaceEpoch || sessionState !== "unlocked") return;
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

/**
 * Cancels the CYQ1 live camera scan loop, stops all active `MediaStream` video tracks, and
 * detaches and hides `#recovery-camera-preview`.
 * Inputs: None.
 * @returns {void} Releases camera hardware tracks and resets camera scanning state.
 */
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

/**
 * Zeroes `currentRecoveryQr`, clears the 2D pixel buffer of `#recovery-qr-canvas`, and wipes the
 * grouped CYQ1 recovery code and metadata captions from `#recovery-qr-preview-modal`.
 * Inputs: None.
 * @returns {void} Scrubs rendered CYQ1 recovery material from canvas and text DOM nodes.
 */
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

/**
 * Renders an immutable 37-byte `CYQ1` Recovery Kit payload (`grouped_code` and `qr_modules`
 * matrix) onto `#recovery-qr-canvas` and populates `#recovery-qr-preview-modal` metadata labels.
 * @param {Object} qr - Generated CYQ1 QR payload (`grouped_code`, `qr_size`, `qr_modules`).
 * @returns {void} Draws the QR matrix onto `#recovery-qr-canvas` and stores `currentRecoveryQr`.
 */
function renderRecoveryQr(qr) {
  if (sessionState !== "unlocked") return;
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

/**
 * Opens the CYQ1 Recovery Kit flow: renders `onboardingRecoveryQr` directly in
 * `#recovery-qr-preview-modal` when launched from post-creation `#emergency-keyfile-modal`, or
 * opens the Step-Up `#recovery-qr-generate-modal` otherwise.
 * @param {boolean} fromEmergency - Whether launched from `#emergency-keyfile-modal` during onboarding.
 * @returns {void} Opens the appropriate CYQ1 preview or Step-Up generation modal.
 */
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
    const epoch = workspaceEpoch;
    const response = await invoke("generate_recovery_qr", currentAuthArgs());
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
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
  const expectedQr = currentRecoveryQr;
  if (!expectedQr || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const button = byId("save-recovery-png");
  button.disabled = true;
  let sheet = null;
  let context = null;
  try {
    const outPath = await invoke("choose_save_file", { defaultName: "coyote-recovery-qr.png", prompt: "Save Recovery QR Sheet (.png) — outside your Vault Data Folder", enforceDefaultExtension: true });
    if (!outPath || epoch !== workspaceEpoch || sessionState !== "unlocked" || currentRecoveryQr !== expectedQr) return;
    sheet = document.createElement("canvas");
    sheet.width = 800;
    sheet.height = 1040;
    context = sheet.getContext("2d");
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
    const groups = expectedQr.grouped_code.split("-");
    for (let index = 0; index < groups.length; index += 5) {
      context.fillText(groups.slice(index, index + 5).join("-"), 60, 735 + Math.floor(index / 5) * 30);
    }
    context.textAlign = "center";
    context.font = "14px sans-serif";
    context.fillText("Store separately from this computer and your Vault Data Folder. Valid across Master Password changes.", 400, 1000);
    const pngBase64 = sheet.toDataURL("image/png").split(",").pop() || "";
    await invoke("save_recovery_png", { outPath, pngBase64 });
    notify("Recovery QR image saved. Store it off this computer and outside your Vault Data Folder.");
  } catch (error) {
    notify(friendlyError(error), true);
  } finally {
    if (context && sheet) context.clearRect(0, 0, sheet.width, sheet.height);
    if (sheet) {
      sheet.width = 1;
      sheet.height = 1;
    }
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

/**
 * Normalizes a user-typed or scanned CYQ1 recovery string by uppercasing, stripping an optional
 * leading `CYQ1` header on 64+-char inputs, and removing whitespace, hyphens, and colons.
 * @param {string} value - Raw CYQ1 recovery code text.
 * @returns {string} Compact uppercase alphanumeric payload string (60 chars when complete).
 */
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

/**
 * Decodes a CYQ1 QR image `data:` URL in the WebView via `window.BarcodeDetector` when native
 * Rust QR decoding fails, preferring payloads that normalize to a 60-character CYQ1 code.
 * @param {string} dataUrl - Image `data:` URL loaded via `read_qr_image_data_url`.
 * @returns {Promise<string>} Resolves to the raw QR payload string detected in the image.
 */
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

/**
 * Populates `#connect-recovery-key` with a scanned QR string, runs CRC-32 validation via
 * `validateConnectRecoveryKey()`, and stops the camera on valid CYQ1 detection or clears invalid input.
 * @param {string} code - Raw QR code string decoded from camera or image file.
 * @returns {Promise<boolean>} Resolves to `true` when a valid CYQ1 code was accepted, or `false` otherwise.
 */
async function acceptScannedConnectCode(code) {
  const epoch = workspaceEpoch;
  if (activeModal !== "connect-vault-modal") return false;
  byId("connect-recovery-key").value = code;
  const valid = await validateConnectRecoveryKey();
  if (epoch !== workspaceEpoch || activeModal !== "connect-vault-modal") {
    stopRecoveryCamera();
    return false;
  }
  if (valid) {
    stopRecoveryCamera();
    notify("CYQ1 Recovery QR scanned and CRC-verified.");
    return true;
  }
  byId("connect-recovery-key").value = "";
  notify("The image did not contain a valid CYQ1 Recovery Code.", true);
  return false;
}

/**
 * Captures and decodes video frames from `#recovery-camera-preview` every 400 ms (via WebView
 * `BarcodeDetector` or macOS canvas-to-`decode_qr_png_base64` fallback) until a valid CYQ1
 * Recovery QR is accepted or the camera stream stops.
 * Inputs: None.
 * @returns {Promise<void>} Resolves the current frame attempt and schedules the next scan tick if still active.
 */
async function scanRecoveryFrame() {
  if (!recoveryStream || recoveryScanBusy) return;
  if (document.hidden || activeModal !== "connect-vault-modal") {
    stopRecoveryCamera();
    return;
  }
  const epoch = workspaceEpoch;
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
        let png = "";
        try {
          if (context) context.drawImage(video, 0, 0, canvas.width, canvas.height);
          png = canvas.toDataURL("image/png").split(",").pop() || "";
        } finally {
          context?.clearRect(0, 0, canvas.width, canvas.height);
          canvas.width = 1;
          canvas.height = 1;
        }
        decoded = await invoke("decode_qr_png_base64", { pngBase64: png });
      } else {
        stopRecoveryCamera();
        byId("recovery-camera-status").textContent = "Live camera QR decoding is unavailable in this WebView. Use Scan QR Image or type the printed code.";
        byId("recovery-camera-status").hidden = false;
        return;
      }
      if (!recoveryStream || epoch !== workspaceEpoch || document.hidden || activeModal !== "connect-vault-modal") {
        stopRecoveryCamera();
        return;
      }
      if (decoded && (await acceptScannedConnectCode(decoded))) {
        return;
      }
    }
  } catch (_error) {
    if (epoch === workspaceEpoch && activeModal === "connect-vault-modal" && !document.hidden) {
      byId("recovery-camera-status").textContent = "Camera scan is still looking. Scan QR Image or typed code also works.";
      byId("recovery-camera-status").hidden = false;
    }
  } finally {
    recoveryScanBusy = false;
  }
  if (recoveryStream && epoch === workspaceEpoch && activeModal === "connect-vault-modal" && !document.hidden) {
    recoveryScanTimer = setTimeout(scanRecoveryFrame, 400);
  }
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
const LOOKOUT_PAGE_SIZE = 150;
const FILES_PAGE_SIZE = 200;
let lookoutReport = null;
let lookoutFilter = "all";
let lookoutRenderLimit = LOOKOUT_PAGE_SIZE;
let filesRenderLimit = FILES_PAGE_SIZE;
let filesTableDirty = false;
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

/**
 * Enables or disables `#pref-activity-chime` and `#preview-activity-chime` in Preferences based
 * on whether `#pref-sound-activity-cue` is checked.
 * Inputs: None.
 * @returns {void} Updates `disabled` state on secret-access chime controls.
 */
function syncActivityCueControls() {
  const soundToggle = byId("pref-sound-activity-cue");
  const chimeSelect = byId("pref-activity-chime");
  const previewBtn = byId("preview-activity-chime");
  const soundEnabled = soundToggle ? soundToggle.checked : desktopPreferences.secret_access_sound_cue !== false;
  if (chimeSelect) chimeSelect.disabled = !soundEnabled;
  if (previewBtn) previewBtn.disabled = !soundEnabled;
}

/**
 * Populates `#pref-activity-chime` with canonical host OS system chimes discovered at bootstrap
 * (defaulting to `system_beep`) and reconciles `desktopPreferences.secret_access_chime`.
 * @param {Array<{id: string, label: string}>} chimes - Trusted system sound descriptors from `desktop_bootstrap`.
 * @returns {void} Rebuilds `#pref-activity-chime` options and syncs chime control enablement.
 */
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

/**
 * Resolves `"system"` theme mode against the OS `(prefers-color-scheme: light)` media query into
 * an effective `"light"` or `"dark"` palette name.
 * @param {string} mode - Configured theme preference (`"system"`, `"dark"`, or `"light"`).
 * @returns {string} Effective `"light"` or `"dark"` theme identifier.
 */
function resolvedTheme(mode) {
  if (mode === "light" || mode === "dark") return mode;
  return window.matchMedia?.("(prefers-color-scheme: light)")?.matches ? "light" : "dark";
}

/**
 * Applies `"system"`, `"dark"`, or `"light"` theme styling to `document.documentElement`
 * (`data-theme` and `data-theme-mode`) and synchronizes `#theme-switcher` buttons and `#pref-theme`.
 * @param {string} mode - Requested theme mode (`"system"`, `"dark"`, or `"light"`).
 * @returns {void} Updates root theme dataset attributes and theme selector controls.
 */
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

/**
 * Returns the logical byte size of a vault item for size sorting and Inspector metadata, using
 * daemon-computed `total_size_bytes` when present or summing attached active file bytes and text fields.
 * @param {Object|null} item - Vault item summary or full item record.
 * @returns {number} Total logical byte footprint of the item and its active attachments.
 */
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

/**
 * Computes the UNIX expiration timestamp (in seconds) for an item from `item.expires_at_unix`,
 * `api_credential` `details.expires_at_unix`, or the last UTC second of a `payment_card` expiry month.
 * @param {Object|null} item - Vault item summary or full item record.
 * @returns {number|null} Expiration UNIX timestamp in seconds, or `null` if non-expiring.
 */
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

/**
 * Determines whether a payment card or API credential has passed its expiration timestamp as of `nowUnix`.
 * @param {Object|null} item - Vault item summary or full item record.
 * @param {number} [nowUnix=Math.floor(Date.now() / 1000)] - Reference UNIX timestamp in seconds.
 * @returns {boolean} `true` if the item has a finite expiration timestamp `<= nowUnix`; otherwise `false`.
 */
function isItemExpired(item, nowUnix = Math.floor(Date.now() / 1000)) {
  const expiresAt = itemExpiresAtUnix(item);
  return expiresAt !== null && expiresAt <= nowUnix;
}

/**
 * Extracts a lowercased hostname (or bracket-stripped IPv6 literal) without scheme, credentials,
 * port, or path from a raw URL string for offline brand matching and search indexing.
 * @param {string|null|undefined} rawUrl - Raw item URL or endpoint string.
 * @returns {string} Normalized lowercase host token, or `""` if none is present.
 */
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

/**
 * Returns space-delimited search keyword synonyms for a vault item category so natural queries
 * like `"card"`, `"token"`, or `"ed25519"` match relevant item types.
 * @param {string} itemType - Internal vault item category code.
 * @returns {string} Lowercase space-separated alias keywords for `itemType`.
 */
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

/**
 * Splits text into lowercase Unicode alphanumeric/dot/underscore/hyphen word tokens for prefix
 * scoring and brand keyword matching.
 * @param {string|null|undefined} text - Input string to tokenize.
 * @returns {Array<string>} Non-empty lowercase word tokens.
 */
function tokenizeWords(text) {
  if (!text) return [];
  return String(text)
    .toLocaleLowerCase()
    .split(/[^\p{L}\p{N}._-]+/u)
    .filter(Boolean);
}

const personalFolderNameById = new Map();
const sharedFolderNameById = new Map();

/**
 * Rebuilds the `personalFolderNameById` and `sharedFolderNameById` lookup `Map`s from
 * `allPersonalFolders` and `allFolders` for `O(1)` folder name resolution during rendering and indexing.
 * Inputs: None.
 * @returns {void} Repopulates `personalFolderNameById` and `sharedFolderNameById`.
 */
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

/**
 * Pre-computes normalized lowercase title words, URL host segments, username, tags, personal and
 * shared folder names, custom-field labels, and category aliases for fast conjunctive local search.
 * @param {Object} item - Vault `ItemSummary` or item object to index.
 * @returns {Object} Pre-indexed search entry stored in `indexedEntries`.
 */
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

/**
 * Incrementally adjusts `sidebarMetrics` counters (active, favorite, trash, category, personal
 * folder, and tag counts) by `delta` (`+1` or `-1`) during index builds and `O(1)` point updates.
 * @param {Object|null} item - Item summary being added to or removed from metrics.
 * @param {number} delta - Signed count delta (`+1` when adding, `-1` when removing).
 * @returns {void} Mutates `sidebarMetrics` counts in place.
 */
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

/**
 * Sorts active `[tag, count]` pairs in `sidebarMetrics.tagCounts` using `TITLE_COLLATOR` and
 * stores the ordered array in `sidebarMetrics.sortedTags`.
 * Inputs: None.
 * @returns {void} Updates `sidebarMetrics.sortedTags`.
 */
function finalizeSortedSidebarTags() {
  sidebarMetrics.sortedTags = [...sidebarMetrics.tagCounts.entries()]
    .sort(([left], [right]) => TITLE_COLLATOR.compare(left, right));
}

/**
 * Records reverse item-link edges (`targetId -> [sourceItemId, ...]`) in `incomingLinksById` from
 * `item.linked_item_ids` so the Inspector can display `"Linked from"` relationships in `O(1)`.
 * @param {Object} item - Item summary whose outbound `linked_item_ids` should be registered.
 * @returns {void} Inserts `item.id` into `incomingLinksById` adjacency lists.
 */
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

/**
 * Removes reverse item-link edges originating from `item.id` out of `incomingLinksById` prior to
 * replacing or deleting an item summary in local-index mode.
 * @param {Object|null} item - Previous item summary whose outbound links are being retired.
 * @returns {void} Prunes `item.id` from `incomingLinksById`.
 */
function unregisterIncomingLinksForItem(item) {
  for (const targetId of item?.linked_item_ids || []) {
    const sources = incomingLinksById.get(targetId);
    if (!sources) continue;
    const filtered = sources.filter((sourceId) => sourceId !== item.id);
    if (filtered.length === 0) incomingLinksById.delete(targetId);
    else incomingLinksById.set(targetId, filtered);
  }
}

/**
 * Rebuilds `itemsById`, `itemArrayIndexById`, `incomingLinksById`, `indexedEntries`, and
 * `sidebarMetrics` across `allItems` in a single linear pass and invalidates `cachedSortOrder`.
 * Inputs: None.
 * @returns {void} Recomputes all client-side search indices and sidebar aggregates.
 */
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

/**
 * Performs an `O(1)` incremental insert or replacement of a single `ItemSummary` inside
 * `allItems`, `indexedEntries`, `itemsById`, `incomingLinksById`, and `sidebarMetrics`, avoiding
 * full-array re-indexing after single-item edits or favorite toggles.
 * @param {Object} summary - Fresh `ItemSummary` returned by `get_item_summary` or local mutation.
 * @returns {void} Updates local item caches, sidebar metrics, and invalidates `cachedSortOrder`.
 */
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

/**
 * Removes a deleted item's `ItemSummary` from `allItems`, `indexedEntries`, `itemsById`,
 * `itemArrayIndexById`, `incomingLinksById`, and `sidebarMetrics`, re-indexing subsequent array
 * positions and invalidating `cachedSortOrder`.
 * @param {string} id - UUID of the permanently deleted item.
 * @returns {void} Purges `id` from client-side item and sidebar caches.
 */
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

/**
 * Parses a raw search box query into conjunctive free-text terms and structured operator tokens
 * (`has:2fa`/`has:totp`, `has:file`, `is:fav`, `is:expired`/`is:active`, `tag:`/`#`, `type:`, and
 * `in:`/`folder:`).
 * @param {string} rawQuery - User-entered search string from `#item-search` or `#quick-access-search`.
 * @returns {Object} Structured query predicate and normalized free-text terms.
 */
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

/**
 * Evaluates a pre-indexed item entry against a parsed conjunctive query, enforcing operator
 * filters and expired-item exclusion rules and computing a relevance score across title, URL host,
 * username, tags, folder names, custom-field labels, and type aliases.
 * @param {Object} item - Candidate vault `ItemSummary`.
 * @param {Object} entry - Corresponding `indexedEntries` record for `item`.
 * @param {Object} parsed - Structured query object produced by `parseSearchQuery`.
 * @param {number} nowUnix - Current UNIX timestamp in seconds for expiration checks.
 * @param {boolean} [excludeExpiredByDefault=false] - Whether to exclude expired credentials unless `is:expired` was queried.
 * @returns {number} Non-negative relevance score when matched, or `-1` when filtered out.
 */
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

/**
 * Clones an inline `<svg aria-hidden="true"><use href="#..."/></svg>` sprite reference node
 * without using HTML-string parsing or inline namespace URLs.
 * @param {string} symbol - Sprite `<symbol>` ID inside `index.html` (without leading `#`).
 * @returns {SVGElement} Cloned `<svg>` icon element referencing `#${symbol}`.
 */
function svgIcon(symbol) {
  const template = byId("collapse-sidebar").querySelector("svg");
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
 * @returns {string} Personal folder display name or `"Unfiled"`.
 */
function personalFolderName(id) {
  return personalFolderNameById.get(id)
    || allPersonalFolders.find((folder) => folder.folder_id === id)?.name
    || "Unfiled";
}

/**
 * Reads the persisted user-regenerated avatar style seed (`1..16`, or `0` for default) for
 * `itemId` from `desktopPreferences.item_icon_seeds`.
 * @param {string|null|undefined} itemId - Vault item UUID.
 * @returns {number} Non-negative integer icon variant seed.
 */
function itemIconVariantSeed(itemId) {
  if (!itemId) return 0;
  const raw = desktopPreferences?.item_icon_seeds?.[itemId];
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
 * @returns {Object|null} Brand/monogram avatar descriptor, or `null` when default category icon should be used.
 */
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

/**
 * Populates an `.item-avatar` DOM element with either an offline brand SVG / domain monogram
 * (applying `--brand-bg`, `--brand-fg`, `--brand-border` CSS custom properties) or the default
 * item-category SVG icon.
 * @param {HTMLElement} avatar - Target `.item-avatar` container element.
 * @param {string} type - Vault item category identifier.
 * @param {boolean} [large=false] - Whether to attach an `aria-label` describing the item type.
 * @param {Object|string|null} [itemOrUrl=null] - Item summary/detail object (`{id, title, url}`) or raw URL string.
 * @returns {HTMLElement} The mutated `avatar` element for chaining.
 */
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

/**
 * Advances `currentItem`'s offline avatar style seed (`1..16`) in `desktopPreferences.item_icon_seeds`,
 * persists preferences via `savePreferences`, and immediately updates both `#inspector-icon` and
 * the active `#item-list` row avatar.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the new icon seed is saved and rendered.
 */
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

/**
 * Creates a fresh `<div class="item-avatar">` element populated via `applyAvatarToElement`.
 * @param {string} type - Vault item category identifier.
 * @param {boolean} [large=false] - Whether to label the avatar for assistive technologies.
 * @param {Object|string|null} [itemOrUrl=null] - Item object (`{id, title, url}`) or raw URL string.
 * @returns {HTMLDivElement} Constructed `.item-avatar` element.
 */
function itemAvatar(type, large = false, itemOrUrl = null) {
  const avatar = document.createElement("div");
  return applyAvatarToElement(avatar, type, large, itemOrUrl);
}

/**
 * Formats a tag string with a single leading `#` prefix for display in sidebar pills, Inspector
 * badges, and composer tag chips.
 * @param {string} tag - Raw tag name.
 * @returns {string} `#`-prefixed tag label.
 */
function formatTag(tag) {
  return `#${String(tag).replace(/^#+/, "")}`;
}

/**
 * Computes the human-readable heading caption for `activeScope` (`All Items`, `Favorites`,
 * `Trash`, category plural label, `Folder: ...`, `Shared: ...`, or `Tag: #...`).
 * Inputs: None.
 * @returns {string} Display label for `#active-scope-label`.
 */
function scopeLabel() {
  if (activeScope.kind === "trash") return "Trash";
  if (activeScope.kind === "favorites") return "Favorites";
  if (activeScope.kind === "category") return CATEGORY_VIEWS.find(([type]) => type === activeScope.id)?.[1] || "Items";
  if (activeScope.kind === "personal") return `Folder: ${personalFolderName(activeScope.id)}`;
  if (activeScope.kind === "shared") return `Shared: ${folderName(activeScope.id)}`;
  if (activeScope.kind === "tag") return `Tag: ${formatTag(activeScope.id)}`;
  return "All Items";
}

/**
 * Closes `#folder-context-menu`, empties its dynamic menu items, and clears `aria-expanded` and
 * `.menu-open` highlights on the originating personal-folder sidebar row.
 * Inputs: None.
 * @returns {void} Hides `#folder-context-menu` and resets folder menu tracking state.
 */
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

/**
 * Populates and opens `#delete-personal-folder-modal` for `folder`, reassuring the user that
 * deleting a Personal Folder leaves its encrypted items safely in `All Items`.
 * @param {Object|null} folder - Personal folder object (`{folder_id, name}`) to confirm deleting.
 * @returns {void} Configures and opens `#delete-personal-folder-modal` when unlocked.
 */
function openDeletePersonalFolderModal(folder) {
  if (!folder || sessionState !== "unlocked") return;
  byId("delete-personal-folder-id").value = folder.folder_id;
  byId("delete-personal-folder-title").textContent = `Delete "${folder.name}"?`;
  byId("delete-personal-folder-copy").textContent = `"${folder.name}" will be removed. Any items inside it are never deleted—they stay safely encrypted in All Items.`;
  openModal("delete-personal-folder-modal");
}

/**
 * Builds and positions the `#folder-context-menu` (`Rename Folder…` and `Delete Folder…`) anchored
 * to a Personal Folder row's `⋯` button or right-click pointer coordinates within viewport bounds.
 * @param {Object} folder - Target personal folder record (`{folder_id, name}`).
 * @param {{x: number, y: number}|null} [anchorPoint=null] - Optional contextmenu cursor coordinates.
 * @param {HTMLButtonElement|null} [triggerBtn=null] - Originating `.folder-more-btn` element.
 * @param {HTMLElement|null} [rowEl=null] - Originating `.nav-folder-row` container element.
 * @returns {void} Renders, positions, and focuses `#folder-context-menu` (or toggles closed).
 */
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

/**
 * Renders all `#navigation` sidebar counters and dynamic lists (`All Items`, `Favorites`, `Trash`,
 * category rows, Personal Folders with context-menu triggers, Shared Folders with member counts,
 * and sorted `#tag` buttons) and synchronizes active navigation button highlights.
 * Inputs: None.
 * @returns {void} Rebuilds sidebar navigation sections from `sidebarMetrics` and folder lists.
 */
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

/**
 * Transitions the vault item browser to scope `(kind, id)`, guarding unsaved `#item-form` drafts,
 * scrubbing the read-only Inspector when crossing the active/Trash boundary, resetting search and
 * quick filters, updating `#new-item-split`, and re-rendering the sidebar and item list.
 * @param {string} kind - Scope type (`"all"`, `"favorites"`, `"trash"`, `"category"`, `"personal"`, `"shared"`, or `"tag"`).
 * @param {string|null} [id=null] - Category code, folder UUID, or tag name for parameterized scopes.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft confirmation has already been approved.
 * @returns {void} Updates `activeScope` and refreshes `#vault-view`.
 */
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

/**
 * Performs deterministic ASCII tie-breaker comparison between two item UUID strings.
 * @param {string} leftId - Left item UUID.
 * @param {string} rightId - Right item UUID.
 * @returns {number} `-1`, `0`, or `1` ordering result.
 */
function compareIdsAscii(leftId, rightId) {
  return leftId < rightId ? -1 : leftId > rightId ? 1 : 0;
}

/**
 * Compares two `ItemSummary` records according to `desktopPreferences.sort_by` (`title_asc`,
 * `title_desc`, `updated_desc`, `updated_asc`, `type_asc`, `size_desc`, or `size_asc`), or by
 * `trashed_at_unix` descending when viewing Trash.
 * @param {Object} a - First item summary to compare.
 * @param {Object} b - Second item summary to compare.
 * @returns {number} Negative, zero, or positive sort comparator result.
 */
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

/**
 * Lazily computes and caches the sorted array indices of `allItems` for the active sort mode
 * (`TITLE_COLLATOR` + `compareItemsBySortOrder`), reusing `cachedSortOrder.indices` across
 * keystrokes until items or sort preferences change.
 * Inputs: None.
 * @returns {Array<number>} Ordered indices into `allItems` for the current sort key.
 */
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

/**
 * Filters `allItems` in `ensureCachedSortOrder()` order by `activeScope`, active/Trash boundary,
 * quick-filter pills (`favorites`, `totp`, `files`, `active_only`), and `parseSearchQuery`
 * conjunctive relevance scoring.
 * Inputs: None.
 * @returns {Array<Object>} Matching `ItemSummary` array ordered by relevance (with query) or sort preference.
 */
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

/**
 * Fetches item `id` without secret reveal (`get_item`, `reveal: false`) and copies its OpenSSH
 * public key to the public clipboard via `copyPublicText`.
 * @param {string} id - Vault item UUID of the `ssh_key` item.
 * @returns {Promise<void>} Resolves once the public key is copied or an error toast is shown.
 */
async function copySshPublicKey(id) {
  const epoch = workspaceEpoch;
  try {
    const response = await invoke("get_item", { id, reveal: false });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    await copyPublicText(response.item.details?.public_key || "", "Public key copied.");
  } catch (error) { notify(friendlyError(error), true); }
}

/**
 * Clears `#item-search`, empties `quickFilters`, resets `activeScope` to `All Items`, updates the
 * context-aware `#new-item-split` button, and re-renders the sidebar and item list.
 * Inputs: None.
 * @returns {void} Restores unfiltered `All Items` browsing state.
 */
function resetSearchAndFilters() {
  byId("item-search").value = "";
  quickFilters.clear();
  activeScope = { kind: "all", id: null };
  closeNewItemMenu();
  updateNewItemSplitButton();
  renderSidebar();
  renderItems();
}

/**
 * Fetches encrypted Personal Folders via `list_personal_folders` guarded by `workspaceEpoch` and
 * `personalFoldersRefreshSeq`, refreshes folder name caches, and rebuilds the search index and
 * sidebar unless `options.deferRender` is set.
 * @param {Object} [options={}] - Refresh options (`deferRender` to coalesce with `refreshAll`).
 * @returns {Promise<void>} Resolves once `allPersonalFolders` is updated.
 */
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

/**
 * Parses the `#api-expires-date` (`YYYY-MM-DD`) input as end-of-day UTC (`23:59:59Z`) and returns
 * its UNIX timestamp in seconds for `api_credential` details.
 * Inputs: None.
 * @returns {number|null} UTC expiration UNIX timestamp in seconds, or `null` when unset.
 */
function apiExpiryInput() {
  const value = byId("api-expires-date").value;
  if (!value) return null;
  const timestamp = Date.parse(`${value}T23:59:59Z`);
  if (!Number.isFinite(timestamp)) throw new Error("Choose a valid expiration date.");
  return Math.floor(timestamp / 1000);
}

/**
 * Formats a UNIX expiration timestamp (in seconds) as a UTC `YYYY-MM-DD` date string inside
 * `#api-expires-date`.
 * @param {number|null|undefined} timestamp - Expiration UNIX timestamp in seconds.
 * @returns {void} Updates `#api-expires-date` input value.
 */
function setApiExpiry(timestamp) {
  const date = Number.isFinite(timestamp) ? new Date(timestamp * 1000) : null;
  byId("api-expires-date").value = date ? `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, "0")}-${String(date.getUTCDate()).padStart(2, "0")}` : "";
}

/**
 * Commits any pending text inside `#item-tag-entry` via `commitTagInput()` and returns a shallow
 * copy of `currentTags` for item save payloads.
 * Inputs: None.
 * @returns {Array<string>} Array of deduplicated tag strings attached to the draft item.
 */
function tagsInput() {
  commitTagInput();
  return currentTags.slice();
}

/**
 * Maps a secret `#item-form` control (`#item-password`, `#card-number`, `#card-cvv`, `#card-pin`,
 * `#identity-id`, `#ssh-private-key`, `#item-notes`, or an existing `.custom-field-row`) to the
 * daemon `SecretFieldSelector` variant used by `reveal_item_secret` and `copy_item_secret`.
 * @param {HTMLElement} input - Secret `<input>` or `<textarea>` inside `#item-form`.
 * @returns {string|Object|null} Daemon field selector (`"primary_secret"`, `"card_cvv"`, `"card_pin"`, `{custom_field: {index}}`), or `null` for unsaved custom fields.
 */
function copyFieldNameForInput(input) {
  const direct = ({ "item-password": "primary_secret", "card-number": "primary_secret", "identity-id": "primary_secret", "ssh-private-key": "primary_secret", "card-cvv": "card_cvv", "card-pin": "card_pin", "item-notes": "primary_secret" })[input.id];
  if (direct) return direct;
  const row = input.closest(".custom-field-row");
  return row?.dataset.existingIndex === undefined ? null : { custom_field: { index: Number(row.dataset.existingIndex) } };
}

/**
 * Pipes a stored item secret directly from `coyoted` into the concealed native OS clipboard via
 * `copy_item_secret` without exposing plaintext to JavaScript, starts `#clipboard-timer-pill`,
 * and triggers a Velocity Guard status check.
 * @param {string} id - Vault item UUID.
 * @param {string|Object} field - Daemon `SecretFieldSelector` identifying which secret field to copy.
 * @param {string} label - Human-readable prefix for the copy confirmation toast.
 * @returns {Promise<boolean>} Resolves to `true` on successful native copy, or `false` on error.
 */
async function copyItemSecret(id, field, label) {
  try {
    const countdown = await invoke("copy_item_secret", { id, field });
    startClipboardCountdown(countdown);
    notify(`${label}. Clipboard clears in ${countdown.clear_after_secs} seconds.`);
    checkVelocityAfterSecretAccess();
    return true;
  } catch (error) {
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(id, () => copyItemSecret(id, field, label));
      return false;
    }
    notify(friendlyError(error), true);
    return false;
  }
}

/**
 * Starts the 1-second `#clipboard-timer-pill` countdown badge and circular SVG progress ring
 * tracking when the Rust bridge will automatically scrub the copied secret from the OS clipboard.
 * @param {{generation: number, clear_after_secs: number}} view - Clipboard countdown metadata returned by `copy_secret` / `copy_item_secret`.
 * @returns {void} Reveals `#clipboard-timer-pill` and updates `activeRustClipboardGeneration`.
 */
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

/**
 * Stops `clipboardUiTimer`, zeroes `activeRustClipboardGeneration`, increments
 * `clipboardGeneration`, and hides `#clipboard-timer-pill`.
 * Inputs: None.
 * @returns {void} Clears and hides the clipboard auto-clear countdown UI.
 */
function hideClipboardCountdown() {
  if (clipboardUiTimer) clearInterval(clipboardUiTimer);
  clipboardUiTimer = null;
  activeRustClipboardGeneration = 0;
  clipboardGeneration += 1;
  byId("clipboard-timer-pill").hidden = true;
  byId("clipboard-timer-label").textContent = "";
}

/**
 * Generates a fresh TOTP snapshot for item `id` via `generate_totp`, copies the code into the
 * concealed OS clipboard via `copy_secret`, and runs `checkVelocityAfterSecretAccess()`.
 * @param {string} id - Vault item UUID with TOTP configured.
 * @returns {Promise<void>} Resolves once the live 2FA code is copied or an error toast is displayed.
 */
async function copyTotpFor(id) {
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  try {
    const snapshot = await invoke("generate_totp", { id });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    await copy_secret(snapshot.code, `2FA code copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`);
    checkVelocityAfterSecretAccess();
  } catch (error) {
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(id, () => copyTotpFor(id));
      return;
    }
    notify(friendlyError(error), true);
  }
}

/**
 * Enforces mutual exclusion between Shared Folders and Personal Folders in `#item-form` and locks
 * `#item-folder` when editing an item already residing inside a Shared Folder.
 * Inputs: None.
 * @returns {void} Updates `disabled` and `title` attributes on `#item-folder` and `#item-personal-folder`.
 */
function renderOrganizationControls() {
  const lockedToShared = Boolean(currentItem?.folder_id);
  const shared = lockedToShared || Boolean(byId("item-folder").value);
  byId("item-personal-folder").disabled = shared;
  byId("item-personal-folder").title = shared ? "Items in a Shared Folder cannot also belong to a Personal Folder." : "";
  byId("item-folder").disabled = lockedToShared;
  byId("item-folder").title = lockedToShared ? "Shared-folder items stay in their folder; delete and re-add to move out." : "";
}

/**
 * Scrubs prior detail state and opens `#item-form` initialized for creating a new item of
 * category `type`, pre-selecting any active Personal or Shared Folder scope and focusing
 * `#item-title`.
 * @param {string} [type="login"] - Initial vault item category (`login`, `payment_card`, `secure_note`, `identity`, `ssh_key`, `api_credential`).
 * @returns {void} Reveals `#item-form` in clean new-item mode (`itemFormDirty = false`).
 */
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

/**
 * Updates `.keyboard-active` styling and DOM focus on the `#item-type-grid` card at
 * `typePickerIndex` during arrow-key navigation in `#item-type-picker`.
 * Inputs: None.
 * @returns {void} Highlights and focuses the active item-type picker button.
 */
function highlightTypePicker() {
  const buttons = [...document.querySelectorAll("#item-type-grid [data-new-type]")];
  buttons.forEach((button, index) => button.classList.toggle("keyboard-active", index === typePickerIndex));
  buttons[typePickerIndex]?.focus();
}

/**
 * Lazily hydrates `#item-form` from `currentItem` via `fillCurrentItemForm()` when the user clicks
 * `Edit` (or presses `Cmd+E` / `Ctrl+E`), switching the right pane from read-only Inspector to
 * the composer for non-trashed unlocked items.
 * Inputs: None.
 * @returns {void} Reveals `#item-form` populated with `currentItem` and focuses `#item-title`.
 */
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

/**
 * Builds an interactive single-click copyable `.inspector-field` row in the read-only Inspector
 * with masked secret bullets (`••••••••••••`), zero-JS-exposure native copy when unrevealed,
 * inline `"✓ Copied"` feedback, Large Type (`Aa`) launch, and eye-icon secret reveal/re-masking.
 * @param {string} label - Field label displayed above or beside the value.
 * @param {Object} [options={}] - Field configuration (`value`, `display`, `secret`, `field`, `fieldKey`, `code`, `status`).
 * @returns {HTMLDivElement} Accessible `.inspector-field` row element.
 */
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
      } catch (error) {
        if (isStepUpRequiredError(error)) {
          openItemStepUpPrompt(itemId, async () => {
            const secret = await invoke("reveal_item_secret", { id: itemId, field: options.field });
            checkVelocityAfterSecretAccess();
            if (generation !== detailGeneration || currentItem?.id !== itemId || sessionState !== "unlocked") return;
            revealedInspectorFields.set(options.fieldKey, secret);
            value.textContent = secret;
            value.classList.remove("masked");
            use?.setAttribute("href", "#eye-off-symbol");
            eye.setAttribute("aria-label", `Hide ${label}`);
            eye.title = `Hide ${label}`;
          });
          return;
        }
        notify(friendlyError(error), true);
      }
    }, "field-eye");
    eye.append(svgIcon(revealed ? "eye-off-symbol" : "eye-open-symbol"));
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
 * @returns {{text: string, expired: boolean, soon?: boolean}} Formatted expiration summary and status flags.
 */
function expiryDescription(timestamp) {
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
 * @returns {{value: string, status: string|null}} Display text and optional warning badge label.
 */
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

/**
 * Populates `#inspector-fields` with single-click copyable `.inspector-field` rows tailored to
 * `currentItem.item_type` (`login`, `payment_card`, `identity`, `ssh_key`, `api_credential`, or
 * `secure_note`), website/endpoint URL, notes, and non-link custom fields.
 * Inputs: None.
 * @returns {void} Rebuilds `#inspector-fields` children for `currentItem`.
 */
function renderInspectorFields() {
  const fields = byId("inspector-fields");
  clearChildren(fields);
  const item = currentItem;
  const details = item.details || {};
  const add = (label, options) => fields.append(inspectorField(label, options));
  if (item.item_type === "login") {
    if (item.username) add("Username", { value: item.username });
    if (item.has_password) add("Password", { secret: true, field: "primary_secret", fieldKey: "password" });
    if (item.passkey) add("Passkey", { value: `${formatPasskeySummaryLabel({ passkey_rp_id: item.passkey.rp_id, passkey_algorithm: item.passkey.algorithm })} (${item.passkey.user_name || "account"})` });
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
    add("SSH Agent", { value: details.ssh_agent_enabled ? "Enabled (opted in)" : "Disabled" });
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

/**
 * Renders active encrypted file attachments belonging to `currentItem` inside
 * `#item-attachment-list` (with `Save Copy…` and two-step `Remove` actions), hiding the section
 * when `currentItem` is in Trash.
 * Inputs: None.
 * @returns {void} Updates `#item-attachments` visibility and `#item-attachment-list` rows.
 */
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
      const epoch = workspaceEpoch;
      const destPath = await invoke("choose_save_file", { defaultName: file.filename, prompt: "Save a verified copy", enforceDefaultExtension: false });
      if (!destPath || epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      try { await invoke("save_file", { fileId: file.id, destPath }); notify("Verified file saved."); } catch (error) { notify(friendlyError(error), true); }
    }));
    if (file.folder_id) {
      row.append(makeButton("Unshare to Personal", async () => {
        try {
          await unshareSharedFile(file.id, itemId);
          if (generation === detailGeneration && currentItem?.id === itemId && sessionState === "unlocked") renderInspectorAttachments();
        } catch (error) { notify(friendlyError(error), true); }
      }));
    }
    row.append(makeButton("Remove", (event) => requestDelete(event.currentTarget, async () => {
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

/**
 * Renders the complete read-only right-hand Inspector pane (`#inspector-content`) for
 * `currentItem`: offline brand/monogram avatar, badges, clickable tag pills, favorite star, Trash
 * banner, `#inspector-more-menu` contextual copy/action items, revision/size metadata, fields,
 * attachments, and bidirectional linked items.
 * Inputs: None.
 * @returns {void} Synchronizes `#inspector-content` with `currentItem`.
 */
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
  if (currentItem.require_step_up) {
    const stepUpBadge = makeBadge("Step-Up");
    stepUpBadge.classList.add("step-up-badge");
    badges.append(stepUpBadge);
  }
  for (const tag of currentItem.tags || []) badges.append(makeButton(formatTag(tag), () => setActiveScope("tag", tag), "tag-pill-link"));
  const isTrashed = currentItem.trashed_at_unix != null;
  if (byId("inspector-regenerate-icon")) byId("inspector-regenerate-icon").hidden = isTrashed;
  if (byId("menu-regenerate-icon")) byId("menu-regenerate-icon").hidden = isTrashed;
  byId("inspector-favorite").hidden = isTrashed;
  byId("inspector-favorite").setAttribute("aria-pressed", String(Boolean(currentItem.favorite)));
  byId("inspector-favorite").title = currentItem.favorite ? "Remove from Favorites" : "Add to Favorites";
  if (byId("menu-authorize-ssh-agent")) {
    byId("menu-authorize-ssh-agent").hidden = isTrashed || currentItem.item_type !== "ssh_key" || !currentItem.details?.ssh_agent_enabled;
  }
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
  if (byId("menu-share-drop")) byId("menu-share-drop").hidden = isTrashed;
  if (byId("menu-unshare-item")) byId("menu-unshare-item").hidden = isTrashed || !currentItem.folder_id;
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

/**
 * Configures and opens `#personal-folder-modal` for either creating a new encrypted Personal
 * Folder (`folder === null`) or renaming an existing Personal Folder.
 * @param {Object|null} [folder=null] - Existing personal folder (`{folder_id, name}`) to rename, or `null` to create.
 * @returns {void} Populates form controls and opens `#personal-folder-modal`.
 */
function openPersonalFolder(folder = null) {
  byId("personal-folder-id").value = folder?.folder_id || "";
  byId("personal-folder-name").value = folder?.name || "";
  byId("personal-folder-title").textContent = folder ? "Rename Personal Folder" : "New Personal Folder";
  byId("personal-folder-description").textContent = folder ? "Only the encrypted folder name changes. Items stay exactly where they are." : "Organize your items without sharing them. Folder names are encrypted.";
  byId("personal-folder-form").querySelector("[type=submit]").textContent = folder ? "Rename folder" : "Create folder";
  openModal("personal-folder-modal");
}

/**
 * Merges `changes` into `desktopPreferences`, applies theme changes immediately, persists the
 * updated preferences via `save_desktop_preferences`, synchronizes all Preferences and workspace
 * controls, and rolls back on IPC failure.
 * @param {Object} changes - Partial `DesktopPreferences` fields to update.
 * @returns {Promise<void>} Resolves once preferences are persisted and UI controls are updated.
 */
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

/**
 * Formats the remaining time until `dueAtUnix` (periodic Master Password check deadline) as a
 * human-readable `"N days, M hours"` or `"N hours"` countdown string.
 * @param {number} dueAtUnix - Deadline UNIX timestamp in seconds.
 * @returns {string} Human-readable remaining duration string.
 */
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

/**
 * Opens `#reverify-password-modal` with `#current-auth-fields` mounted so the user can re-verify
 * their Master Password in place—either to reset an approaching periodic cadence deadline or to
 * authorize a `7`-day / `30`-day cadence schedule change.
 * @param {number|null} [pendingCadenceSecs=null] - New cadence in seconds (`604800` or `2592000`) awaiting Step-Up confirmation, or `null` for timer reset.
 * @returns {void} Sets `pendingCadenceAfterReverify` and opens `#reverify-password-modal`.
 */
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

/**
 * Applies a `7`-day (`604800` s) or `30`-day (`2592000` s) periodic Master Password requirement
 * schedule: saves locally when locked, or invokes `set_master_password_cadence` when unlocked and
 * prompts `#reverify-password-modal` if `coyoted` requires Step-Up verification.
 * @param {number|string} cadenceSecs - Selected cadence interval in seconds.
 * @returns {Promise<void>} Resolves once the cadence change is applied or deferred to Step-Up modal.
 */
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
      isStepUpRequiredError(error)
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

/**
 * Maps a Lookout or breach-audit issue code (`reused_password`, `weak_password`,
 * `missing_two_factor`, `expired`, `expiring_soon`, `compromised_password`, `site_breach`,
 * `account_breach`) to its display badge label.
 * @param {string} issue - Internal Lookout finding identifier.
 * @returns {string} Human-readable finding label.
 */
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

/**
 * Tests whether a merged Lookout report entry matches the currently selected `lookoutFilter`
 * metric card (`"all"`, `"expiring_or_expired"`, or a specific issue key).
 * @param {{issues: Array<string>}} item - Merged Lookout item finding row.
 * @returns {boolean} `true` if `item` belongs in the active Lookout filter view.
 */
function lookoutMatches(item) {
  return lookoutItemMatchesFilter(item, lookoutFilter);
}

/**
 * Updates `#breach-audit-pill` in `#lookout-view` with the active breach-check phase, step
 * progress (`Step X of Y · Trashed items excluded`), cancel button visibility, or terminal error.
 * Inputs: None.
 * @returns {void} Synchronizes `#breach-audit-pill` DOM state with `breachAuditStatus`.
 */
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

/**
 * Updates `#lookout-count` in the sidebar without rebuilding `#lookout-results` when another view
 * is active.
 * Inputs: None.
 * @returns {void} Synchronizes `#lookout-count` visibility and text.
 */
function syncLookoutSidebarCount() {
  const countEl = byId("lookout-count");
  if (!countEl) return;
  if (!lookoutReport) {
    const persistedIssues = Number(currentStatus?.last_lookout_issue_count || 0);
    countEl.hidden = !(persistedIssues > 0);
    countEl.textContent = persistedIssues > 0 ? String(persistedIssues) : "0";
    return;
  }
  const ids = new Set((lookoutReport.items || []).map((entry) => entry.item_id));
  for (const finding of (Array.isArray(breachAuditStatus?.findings) ? breachAuditStatus.findings : [])) {
    if (finding?.item_id) ids.add(finding.item_id);
  }
  countEl.hidden = ids.size === 0;
  countEl.textContent = String(ids.size);
}

/**
 * Renders `#lookout-view`: displays persisted last-scan health score and the Step-Up scan gate
 * card before an active session scan, or merges `lookoutReport` with `breachAuditStatus` findings
 * (paginated in `150`-item slices and hydrating missing summaries only for the visible slice in
 * `pagedVaultMode`) into interactive metric filter cards and reviewable item rows.
 * Inputs: None.
 * @returns {void} Rebuilds `#lookout-metrics`, paginated `#lookout-results`, and health ring indicators.
 */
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
  const isEligiblePagedItem = (id) => {
    if (!id || missingSummaryIds.has(id)) return false;
    const cached = itemsById.get(id);
    return !cached || cached.trashed_at_unix == null;
  };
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
    const card = makeButton("", () => {
      lookoutFilter = lookoutFilter === key ? "all" : key;
      lookoutRenderLimit = LOOKOUT_PAGE_SIZE;
      renderLookout();
    }, "lookout-metric");
    card.classList.toggle("active", lookoutFilter === key);
    const number = document.createElement("strong");
    number.textContent = String(count);
    const title = document.createElement("span");
    title.textContent = label;
    card.append(number, title);
    cards.append(card);
  }
  const matchedItems = visibleReportItems.filter(lookoutMatches);
  const visibleSlice = matchedItems.slice(0, lookoutRenderLimit);
  if (pagedVaultMode) {
    const neededIds = visibleSlice
      .map((entry) => entry.item_id)
      .filter((id) => id && !itemsById.has(id) && !missingSummaryIds.has(id));
    if (neededIds.length > 0) {
      const seq = ++pagedLookoutHydrateSeq;
      const epoch = workspaceEpoch;
      ensureSummariesCachedForIds(neededIds).then(() => {
        if (seq === pagedLookoutHydrateSeq && epoch === workspaceEpoch && sessionState === "unlocked" && currentView === "lookout") {
          renderLookout();
        }
      });
    }
  }
  clearChildren(results);
  for (const item of visibleSlice) {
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
  if (matchedItems.length > visibleSlice.length) {
    const remaining = matchedItems.length - visibleSlice.length;
    const step = Math.min(LOOKOUT_PAGE_SIZE, remaining);
    results.append(
      makeButton(`Show ${step} more (${remaining} remaining)`, () => {
        lookoutRenderLimit += LOOKOUT_PAGE_SIZE;
        renderLookout();
      }, "ghost lookout-load-more")
    );
  } else if (matchedItems.length === 0) {
    const empty = document.createElement("p");
    empty.className = "subtle-tip";
    empty.textContent = "No items in this category need attention.";
    results.append(empty);
  }
}

/**
 * Checks whether biometric Step-Up confirmation (`Touch ID` / `Windows Hello`) is both available
 * on the host hardware and enrolled on the active vault profile.
 * Inputs: None.
 * @returns {boolean} `true` when cryptographic biometric Step-Up can be offered; otherwise `false`.
 */
function canUseBiometricStepUp() {
  return Boolean(inspection?.biometric_available && inspection?.biometric_enrolled);
}

/**
 * Switches either the Lookout (`kind === "lookout"`) or Vault Export (`kind === "export"`)
 * Step-Up modal between `"biometric"` confirmation and human Master Password (`#current-auth-fields`)
 * entry, clearing unused secret inputs on toggle.
 * @param {string} kind - Step-Up workflow kind (`"lookout"` or `"export"`).
 * @param {string} mode - Requested authentication mode (`"biometric"` or `"password"`).
 * @returns {void} Updates Step-Up modal button/field visibility and `stepUpAuthMode`.
 */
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

/**
 * Opens `#step-up-lookout-modal` when unlocked, defaulting to biometric Step-Up if enrolled or
 * Master Password + Device Key confirmation otherwise.
 * Inputs: None.
 * @returns {void} Opens and focuses `#step-up-lookout-modal`.
 */
function openLookoutStepUpModal() {
  if (sessionState !== "unlocked") return;
  openModal("step-up-lookout-modal", "step-up-lookout-form");
  setStepUpAuthMode("lookout", canUseBiometricStepUp() ? "biometric" : "password");
  focusFirstModalControl(byId("step-up-lookout-modal"));
}

/**
 * Coordinates a Step-Up gated Lookout scan or Vault Export (`operation`), guarding against
 * concurrent submissions (`stepUpInFlight`), falling back gracefully from cancelled/failed
 * biometric prompts to Master Password entry, and routing hard auth errors to `handleSecurityActionError`.
 * @param {string} kind - Step-Up modal workflow (`"lookout"` or `"export"`).
 * @param {boolean} useBiometric - Whether to execute `operation` via biometric split-secret re-derivation.
 * @param {string} busyLabel - Progress label shown on the active submit button.
 * @param {Function} operation - Async Step-Up callback to execute.
 * @returns {Promise<void>} Resolves when `operation` finishes or falls back to password entry.
 */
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

/**
 * Invokes `audit_lookout` with either biometric or human Step-Up credentials, stores the returned
 * zero-knowledge `lookoutReport`, switches to `#lookout-view`, refreshes daemon status, and chains
 * `triggerLookoutBreachCheck()` if a breach check was waiting on Step-Up.
 * @param {boolean} useBiometric - Whether to authenticate the scan with enrolled biometrics.
 * @returns {Promise<void>} Resolves once `lookoutReport` is rendered and follow-up actions complete.
 */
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
  const epoch = workspaceEpoch;
  const response = await invoke("audit_lookout", authPayload);
  if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
  lookoutReport = response.report;
  lookoutRenderLimit = LOOKOUT_PAGE_SIZE;
  closeModal();
  if (currentView !== "lookout") showView("lookout", true);
  renderLookout();
  await refreshStatus();
  if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
  if (pendingBreachCheckAfterLookout) {
    pendingBreachCheckAfterLookout = false;
    await triggerLookoutBreachCheck();
  } else {
    notify("Full Lookout security scan complete.");
  }
}

/**
 * Formats an Anti-Harvesting Velocity Guard `HarvestAccessKind` enum value into plain consumer
 * wording for incident review rows.
 * @param {string} kind - Daemon access kind code (`secret_copy`, `secret_field_reveal`, `totp_code`, etc.).
 * @returns {string} Human-readable description of what was accessed.
 */
function accessKindLabel(kind) {
  return ({
    item_reveal: "Full item secrets",
    secret_copy: "Copied secret",
    secret_field_reveal: "Revealed secret field",
    totp_code: "2FA code",
    password_history: "Password history",
    file_read: "Encrypted file",
    autofill_fill: "Browser or OS autofill",
    drop_share: "Coyote Drop share",
    metadata_scrape: "Item details (no password returned)"
  })[kind] || "Accessed";
}

/**
 * Reports whether a harvest-incident access kind returned secret material (as opposed to
 * `"metadata_scrape"`, where no password or secret was disclosed).
 * @param {string} kind - Daemon `HarvestAccessKind` identifier.
 * @returns {boolean} `true` if secret material was returned; `false` for metadata-only reads.
 */
function isSecretExposureKind(kind) {
  return kind !== "metadata_scrape";
}

/**
 * Translates a Velocity Guard lock reason code (`secret_burst`, `secret_sustained`, or
 * `metadata_burst`) into plain language for home advisories and incident modals.
 * @param {string} reason - Daemon harvest trigger reason code.
 * @returns {string} Human-readable trigger summary phrase.
 */
function harvestReasonLabel(reason) {
  return ({
    secret_burst: "unusual rapid secret access",
    secret_sustained: "sustained automated secret access",
    metadata_burst: "rapid automated item browsing"
  })[reason] || "unusual automated access";
}

/**
 * Renders priority security advisory banners inside `#home-advisories` when unlocked:
 * unacknowledged Velocity Guard security incidents, pending rotated CYQ1 Recovery Kit
 * confirmations, `< 2 days` Master Password cadence warnings, blind-pool format update notices,
 * and 6-month Lookout checkup nudges (with 30-day snooze).
 * Inputs: None.
 * @returns {void} Rebuilds `#home-advisories` cards and toggles container visibility.
 */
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

/**
 * Renders a specific Anti-Harvesting Velocity Guard incident inside `#harvest-incident-modal`,
 * including multi-incident switcher buttons, detection timestamp and blocked target summary,
 * secret rotation status badges (`Rotated ✓` vs `Rotate secret`), and direct `Open Item` /
 * `Open Files` navigation buttons.
 * @param {Object} incident - Unacknowledged harvest incident object from `currentStatus`.
 * @returns {void} Populates `#harvest-incident-modal` detail DOM and sets `activeIncidentId`.
 */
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

/**
 * Opens `#harvest-incident-modal` with human Master Password acknowledgment fields mounted and
 * renders `incident` (prefetching missing item summaries in `pagedVaultMode`).
 * @param {Object} incident - Harvest incident record to inspect and acknowledge.
 * @returns {void} Opens `#harvest-incident-modal` and hydrates exposed-item summaries.
 */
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

/**
 * Returns the canonical file extension (`"kdbx"`, `"1pux"`, `"csv"`, `"coyote-cxf"`, or `"cxf"`)
 * for the selected vault export UI format option.
 * @param {string} format - Selected `#export-format` value.
 * @returns {string} File extension without leading dot.
 */
function exportExtensionForFormat(format) {
  if (format === "1pux") return "1pux";
  if (format === "csv") return "csv";
  if (format === "cxf_encrypted") return "coyote-cxf";
  if (format === "cxf_json") return "cxf";
  return "kdbx";
}

/**
 * Maps the UI export format value (`"kdbx"`, `"1pux"`, `"csv"`, `"cxf_encrypted"`, `"cxf_json"`)
 * to the daemon `ExportFormat` enum variant.
 * @param {string} format - Selected `#export-format` value.
 * @returns {string} Daemon IPC `format` identifier.
 */
function exportApiFormat(format) {
  if (format === "1pux") return "one_pux";
  if (format === "csv") return "csv";
  if (format === "cxf_encrypted") return "cxf_encrypted";
  if (format === "cxf_json") return "cxf_json";
  return "kdbx";
}

/**
 * Counts encrypted vault files that will be omitted when exporting to a flat `.csv` credential
 * table (respecting whether trashed records are included).
 * @param {boolean} includeTrashed - Whether `#export-include-trashed` is checked.
 * @returns {{files: number}} Count of encrypted files omitted by CSV export.
 */
function csvUnsupportedCounts(includeTrashed) {
  const files = allVaultFiles.filter((file) => includeTrashed || file.trashed_at_unix == null).length;
  return { files };
}

/**
 * Updates `#export-csv-omission-box` and its mandatory acknowledgment checkbox label when `.csv`
 * export is selected, disclosing omitted encrypted file counts and spreadsheet formula-prefix safety.
 * Inputs: None.
 * @returns {void} Toggles and populates CSV omission warnings in `#export-vault-modal`.
 */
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

/**
 * Reconfigures `#export-vault-modal` when `#export-format` changes between encrypted `.kdbx`
 * (archive password + confirmation) and unencrypted `.1pux` / `.csv` (plaintext and CSV omission
 * acknowledgments), updating any chosen output path's file extension.
 * Inputs: None.
 * @returns {void} Synchronizes export modal fields, checkboxes, and `#export-out-path` extension.
 */
function syncExportModalFormat() {
  const format = byId("export-format").value;
  const isEncrypted = format === "kdbx" || format === "cxf_encrypted";
  byId("export-kdbx-fields").hidden = !isEncrypted;
  byId("export-plaintext-fields").hidden = isEncrypted;
  if (!isEncrypted) {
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
    const updated = /\.(kdbx|1pux|csv|coyote-cxf|cxf)$/i.test(currentPath)
      ? currentPath.replace(/\.(kdbx|1pux|csv|coyote-cxf|cxf)$/i, `.${ext}`)
      : `${currentPath}.${ext}`;
    setPathInput("export-out-path", updated);
  }
}

/**
 * Resets export options to encrypted KeePass `.kdbx` defaults, opens `#export-vault-modal` when
 * unlocked, and initializes biometric or Master Password Step-Up controls.
 * Inputs: None.
 * @returns {void} Resets and opens `#export-vault-modal`.
 */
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

/**
 * Validates archive password or plaintext/CSV acknowledgments and output path, invokes
 * `export_vault` with Step-Up authentication (`useBiometric` or `currentAuthArgs()`), closes the
 * modal, refreshes status, and notifies the user with exported/omitted record counts.
 * @param {boolean} useBiometric - Whether to authorize the export using enrolled biometric Step-Up.
 * @returns {Promise<void>} Resolves once the export completes and user guidance is displayed.
 */
async function executeVaultExport(useBiometric) {
  if (sessionState !== "unlocked") return;
  const uiFormat = byId("export-format").value;
  const outPath = pathValue("export-out-path");
  if (!outPath) {
    throw new Error("Choose where to save the vault export outside your Vault Data Folder.");
  }
  let kdbxPassword = null;
  if (uiFormat === "kdbx" || uiFormat === "cxf_encrypted") {
    const first = byId("export-kdbx-password").value;
    const second = byId("export-kdbx-confirm").value;
    if ([...first].length < 12) {
      throw new Error("Use an export passphrase of at least 12 characters.");
    }
    if (first !== second) throw new Error("The export passphrase entries do not match.");
    kdbxPassword = first;
  } else {
    if (uiFormat === "csv" && !byId("export-csv-omission-ack").checked) {
      throw new Error("Confirm that you understand CSV is a limited credential table and omits files and password history.");
    }
    if (!byId("export-plaintext-ack").checked) {
      throw new Error("Confirm that you understand unencrypted exports (.1pux, .csv, .cxf) write plaintext secrets to disk.");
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
  const epoch = workspaceEpoch;
  const response = await invoke("export_vault", {
    ...authPayload,
    format: exportApiFormat(uiFormat),
    outPath,
    kdbxPassword,
    includeTrashed: byId("export-include-trashed").checked
  });
  if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
  const report = response.report;
  closeModal();
  await refreshStatus();
  if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
  if (report.format === "cxf_encrypted") {
    notify(`Encrypted FIDO CXF passkey bundle saved (${report.exported_items} passkey(s)).`);
  } else if (report.format === "cxf_json") {
    notify(`FIDO CXF passkey JSON saved (${report.exported_items} passkey(s)). Securely delete this unencrypted file after migration.`);
  } else if (report.encrypted) {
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

/**
 * Generates a cryptographically random password (with per-group character guarantees, ambiguous
 * and custom character exclusions, and Fisher-Yates shuffle), EFF wordlist passphrase, or numeric
 * PIN using `randomIndex()`, rendering color-coded character tokens and bit-entropy guidance.
 * Inputs: None.
 * @returns {void} Updates `generatorValue`, `#generator-preview` tokens, and `#generator-entropy`.
 */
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

/**
 * Scrubs `generatorValue`, clears `generatorTargetId`, and empties `#generator-preview` DOM tokens
 * when closing `#generator-modal` or locking the vault.
 * Inputs: None.
 * @returns {void} Zeroes in-memory and DOM secret generator state.
 */
function clearGenerator() {
  generatorValue = "";
  generatorTargetId = null;
  clearChildren(byId("generator-preview"));
}

/**
 * Opens `#generator-modal` optionally bound to a target secret input `targetId` (enabling the
 * `Fill & Copy` button when launched from `#item-form`) and generates a fresh secret immediately.
 * @param {string|null} [targetId=null] - Optional DOM ID of the secret field to populate on `Fill & Copy`.
 * @returns {void} Opens `#generator-modal` and runs `generateSecret()`.
 */
function openGenerator(targetId = null) {
  generatorTargetId = targetId;
  byId("fill-generated-secret").hidden = !targetId;
  openModal("generator-modal");
  generateSecret();
}

/**
 * Writes `generatorValue` into the bound `#item-form` secret input (`generatorTargetId`), marks
 * the input and item draft dirty, closes `#generator-modal`, and copies the generated secret into
 * the concealed native clipboard via `copy_secret`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after filling the target input and copying to the OS clipboard.
 */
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

/**
 * Validates a pasted OpenSSH public key via `inspect_ssh_key` and normalizes `#ssh-key-type`,
 * `#ssh-public-key`, `#ssh-fingerprint`, and `#ssh-algorithm` inside `#item-form`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once key metadata is populated or a validation error is shown.
 */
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

/**
 * Generates a new local OpenSSH keypair (`ed25519`, `ecdsa_p256`, or `ecdsa_p384`) in `coyoted`
 * via `generate_ssh_key`, populating `#ssh-key-type`, `#ssh-public-key`, `#ssh-fingerprint`, and
 * `#ssh-private-key` and marking `#item-form` dirty.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the generated keypair fields are populated in `#item-form`.
 */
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

/**
 * Filters built-in `>` command-palette actions (`New Login`, `Generate Password`,
 * `Generate SSH Key`, `Import from 1Password`, `Run Lookout`, `Toggle Mini Window`, `Lock Vault`,
 * `Lock & Require Master Password`) against `query`.
 * @param {string} query - Lowercased command query string without the leading `>`.
 * @returns {Array<{command: string, title: string, subtitle: string, symbol: string}>} Matching Quick Access command entries.
 */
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

/**
 * Renders `quickAccessResults` rows inside `#quick-access-results` with offline brand avatars,
 * command icons, expired/folder badges, and quick `Open ↗` / `Copy` buttons, highlighting
 * `quickAccessIndex`.
 * Inputs: None.
 * @returns {void} Rebuilds `#quick-access-results` option elements.
 */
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

/**
 * Streams up to 30 matching active items from `coyoted` via `query_items` for `#quick-access-modal`
 * in `pagedVaultMode` (excluding expired credentials unless `is:expired` is queried), appending
 * matching folders and tags in the main window.
 * @param {string} query - Trimmed lowercase Quick Access search query.
 * @param {number} nowUnix - Current UNIX timestamp in seconds.
 * @returns {Promise<void>} Resolves once `quickAccessResults` and `#quick-access-results` are updated.
 */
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

/**
 * Populates `#quick-access-results` from `#quick-access-search`: renders `>` palette commands when
 * prefixed with `>`, queries `renderQuickAccessPaged` in `pagedVaultMode`, or scores active
 * local items (excluding trashed and default-expired entries) plus folders and tags.
 * Inputs: None.
 * @returns {void} Updates `quickAccessResults` and renders `#quick-access-results` (or starts paged query).
 */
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

/**
 * Scrubs any previous Quick Access detail state, resets `#quick-access-search`, opens
 * `#quick-access-modal`, renders initial active/favorite results, and focuses the search box.
 * Inputs: None.
 * @returns {void} Opens `#quick-access-modal` in browse/search mode when unlocked.
 */
function openQuickAccess() {
  if (sessionState !== "unlocked") return;
  scrubQuickAccessDetail();
  byId("quick-access-search").value = "";
  quickAccessIndex = 0;
  openModal("quick-access-modal");
  renderQuickAccess();
  byId("quick-access-search").focus();
}

/**
 * Constructs a single-click copyable `.inspector-field` row inside the Quick Access / `mini-item`
 * detail card (`#quick-detail-fields`), supporting concealed `copyItemSecret` copies and
 * eye-button secret reveal via `reveal_item_secret`.
 * @param {string} itemId - UUID of the inspected Quick Access item.
 * @param {string} label - Field label caption.
 * @param {Object} [options={}] - Row options (`value`, `display`, `secret`, `field`, `fieldKey`, `code`).
 * @returns {HTMLDivElement} Interactive `.inspector-field` row for Quick Access detail view.
 */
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
      } catch (error) {
        if (isStepUpRequiredError(error)) {
          openItemStepUpPrompt(itemId, async () => {
            const secret = await invoke("reveal_item_secret", { id: itemId, field: options.field });
            checkVelocityAfterSecretAccess();
            if (generation !== quickDetailGeneration || quickDetailItem?.id !== itemId || sessionState !== "unlocked") return;
            revealedQuickFields.set(options.fieldKey, secret);
            value.textContent = secret;
            value.classList.remove("masked");
            use?.setAttribute("href", "#eye-off-symbol");
            eye.setAttribute("aria-label", `Hide ${label}`);
          });
          return;
        }
        notify(friendlyError(error), true);
      }
    }, "field-eye");
    eye.append(svgIcon("eye-open-symbol"));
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
 * @returns {void} Populates `#quick-access-detail` and sets `quickDetailItem`.
 */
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
 * @returns {Promise<void>} Resolves once the Quick Access detail card is hydrated.
 */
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

/**
 * Navigates back from `#quick-access-detail` to `#quick-access-browse` search results (or hides
 * the standalone `mini-item` window where no search list exists).
 * Inputs: None.
 * @returns {void} Scrubs Quick Access detail state and restores search focus (or dismisses `mini-item`).
 */
function returnToQuickAccessSearch() {
  if (windowRole === "mini-item") {
    dismissQuickAccessSurface();
    return;
  }
  scrubQuickAccessDetail();
  renderQuickAccess();
  byId("quick-access-search").focus();
}

/**
 * Scrubs Quick Access detail secrets and either hides the standalone `quick-access` / `mini-item`
 * auxiliary native window (`hide_auxiliary_window`) or closes `#quick-access-modal` in `main`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the Quick Access surface is scrubbed and dismissed.
 */
async function dismissQuickAccessSurface() {
  scrubQuickAccessDetail();
  if (windowRole !== "main") {
    await invoke("hide_auxiliary_window").catch(() => {});
  } else {
    closeModal();
  }
}

/**
 * Hydrates the standalone `quick-access` or `mini-item` auxiliary window after unlock or
 * background vault-generation refresh, loading `miniItemTargetId` (or the Quick Access search/card)
 * before calling `markAuxiliaryWindowReady()` so hidden auxiliary windows reveal cleanly.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the auxiliary surface is hydrated and revealed.
 */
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

/**
 * Launches the item's validated web URL in the OS default browser via `open_item_url` on the Rust
 * bridge, optionally dismissing the floating `quick-access` window afterward.
 * @param {string} id - Vault item UUID whose URL should be opened.
 * @param {boolean} [hideAuxAfter=false] - Whether to dismiss a standalone `quick-access` window after launch.
 * @returns {Promise<void>} Resolves once the browser launch command completes.
 */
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

/**
 * Spawns or retargets the standalone always-on-top `mini-item` floating window for item `id` via
 * `open_mini_item_window`, closing `#quick-access-modal` in the main window if open.
 * @param {string} id - Active vault item UUID to display in `mini-item`.
 * @returns {Promise<void>} Resolves after requesting the `mini-item` auxiliary window.
 */
async function popOutMiniItem(id) {
  if (!id || sessionState !== "unlocked") return;
  try {
    await invoke("open_mini_item_window", { id });
    if (windowRole === "main" && activeModal === "quick-access-modal") closeModal();
  } catch (error) {
    notify(friendlyError(error), true);
  }
}

/**
 * Copies `quickDetailItem`'s primary secret directly from `coyoted` to the concealed OS clipboard
 * via `copyItemSecret`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the primary secret copy completes.
 */
async function copyQuickDetailSecret() {
  if (!quickDetailItem) return;
  await copyItemSecret(quickDetailItem.id, "primary_secret", "Secret copied");
}

/**
 * Copies `quickDetailItem`'s secondary public identifier (OpenSSH public key, API access key ID,
 * or login username) to the clipboard via `copyPublicText`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the public identifier is copied.
 */
async function copyQuickDetailUsername() {
  if (!quickDetailItem) return;
  if (quickDetailItem.item_type === "ssh_key" && quickDetailItem.details?.public_key) {
    await copyPublicText(quickDetailItem.details.public_key, "Public key copied.");
  } else {
    const value = quickDetailItem.details?.access_key_id || quickDetailItem.username || "";
    await copyPublicText(value, "Username / Key ID copied.");
  }
}

/**
 * Opens `quickDetailItem.url` in the system browser via `openItemWebsite`, auto-dismissing the
 * floating `quick-access` window when invoked from tray Quick Access.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after launching the item website.
 */
async function openQuickDetailWebsite() {
  if (!quickDetailItem?.url) return;
  await openItemWebsite(quickDetailItem.id, windowRole === "quick-access");
}

/**
 * Pops `quickDetailItem` out into the standalone `mini-item` floating window via `popOutMiniItem`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after opening the `mini-item` window.
 */
async function openQuickDetailMiniWindow() {
  if (!quickDetailItem) return;
  await popOutMiniItem(quickDetailItem.id);
}

/**
 * Reveals and selects `quickDetailItem` inside the 3-pane `main` Coyote window (invoking
 * `open_item_in_main_window` from auxiliary windows, or closing the modal and calling `selectItem`
 * directly in `main`).
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the item is focused in the main window.
 */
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

/**
 * Formats and renders the revealed 6- or 8-digit TOTP code and remaining-seconds caption inside
 * `#quick-detail-totp` on the Quick Access / `mini-item` detail card.
 * Inputs: None.
 * @returns {void} Updates `#quick-totp-code` and `#quick-totp-issuer`.
 */
function renderQuickDetailTotpSnapshot() {
  if (!quickDetailTotpSnapshot || !quickDetailTotpRevealed) return;
  const code = quickDetailTotpSnapshot.code || "";
  byId("quick-totp-code").textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;
  byId("quick-totp-issuer").textContent = `${quickDetailTotpSnapshot.issuer || quickDetailItem?.title || "Authenticator"} · ${quickDetailTotpSnapshot.seconds_remaining}s`;
}

/**
 * Fetches a fresh TOTP snapshot via `generate_totp` for `quickDetailItem` guarded by
 * `quickDetailGeneration`, checks Velocity Guard posture, and updates `#quick-detail-totp`.
 * Inputs: None.
 * @returns {Promise<boolean>} Resolves to `true` when a current TOTP snapshot was stored; otherwise `false`.
 */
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
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(itemId, () => refreshQuickDetailTotpCode());
      return false;
    }
    notify(friendlyError(error), true);
    return false;
  }
}

/**
 * Toggles live 2FA visibility on `#quick-detail-totp`: masks digits and stops `quickDetailTotpTimer`
 * when hiding, or fetches `refreshQuickDetailTotpCode()` and starts 1-second rollover updates when showing.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once Quick Access TOTP reveal state is updated.
 */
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

/**
 * Generates and copies a live 2FA code for `quickDetailItem` into the concealed clipboard via
 * `copyTotpFor`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the 2FA code is copied.
 */
async function copyQuickDetailTotp() {
  if (!quickDetailItem?.has_totp) return;
  await copyTotpFor(quickDetailItem.id);
}

/**
 * Toggles always-on-top window pinning (`miniAlwaysOnTop`) on the `mini-item` window via
 * `set_quick_access_window` and updates `#quick-detail-pin` button text.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after updating native window always-on-top state.
 */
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

/**
 * Copies the secondary public field of a Quick Access item (`copySshPublicKey` for SSH keys or
 * `item.username` via `copyPublicText`).
 * @param {Object} item - Vault item summary selected in Quick Access.
 * @returns {Promise<void>} Resolves once the public field is copied or a notice is shown.
 */
async function quickSecondaryCopy(item) {
  if (item.item_type === "ssh_key") await copySshPublicKey(item.id);
  else if (item.username) await copyPublicText(item.username, "Username / Key ID copied.");
  else notify("This item has no public username or key to copy.");
}

/**
 * Executes the chosen keyboard or pointer action (`inspect`, `view`, `browser`, `secondary`,
 * `totp`, or `copy_secret`) on the highlighted `quickAccessResults[quickAccessIndex]` entry
 * (navigating to folders/tags, running `>` commands, or acting on active vault items).
 * @param {string} action - Action verb to perform on the selected Quick Access result.
 * @returns {Promise<void>} Resolves once the Quick Access command, navigation, or copy completes.
 */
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

/**
 * Toggles compact always-on-top mini-launcher mode on the main window via
 * `set_quick_access_window`, resetting scope to `All Items` and focusing `#item-search`.
 * @param {boolean} [force] - Optional explicit boolean state (`true` for compact, `false` for full 3-pane).
 * @returns {Promise<void>} Resolves after resizing/reconfiguring the window and updating `.compact-quick-access`.
 */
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

/**
 * Hides `#vault-switcher-menu` and resets `aria-expanded="false"` on `#vault-switcher`.
 * Inputs: None.
 * @returns {void} Closes the vault profile switcher popover.
 */
function closeVaultSwitcherMenu() {
  byId("vault-switcher-menu").hidden = true;
  byId("vault-switcher").setAttribute("aria-expanded", "false");
}

/**
 * Hard-locks any currently unlocked or soft-locked daemon session (`lock_vault`, `hard: true`),
 * scrubs all in-memory and DOM secrets, and hides `#vault-switcher` before changing vault profiles.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the previous vault session is locked and scrubbed.
 */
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

/**
 * Guards unsaved `#item-form` drafts, hard-locks and scrubs the active workspace via
 * `lockForProfileSwitch()`, selects `profileId` on `#auth-view`, inspects the target profile, and
 * refreshes daemon status.
 * @param {string} profileId - Target registered vault `profile_id` to switch to.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft discard was already confirmed.
 * @returns {Promise<void>} Resolves once `#auth-view` is ready to unlock `profileId`.
 */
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

/**
 * Guards unsaved `#item-form` drafts, hard-locks and scrubs the active session, transitions to
 * `#auth-view`, and opens `#connect-vault-modal` to pair an existing Vault Data Folder with CYQ1.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft discard was already confirmed.
 * @returns {Promise<void>} Resolves once the session is locked and `#connect-vault-modal` is open.
 */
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

/**
 * Guards unsaved `#item-form` drafts, hard-locks and scrubs the active session, switches
 * `#auth-view` into `"init"` mode, and focuses `#init-display-name` to create an additional vault.
 * @param {boolean} [skipUnsavedGuard=false] - Whether unsaved-draft discard was already confirmed.
 * @returns {Promise<void>} Resolves once `#init-panel` is focused in `#auth-view`.
 */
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

/**
 * Renders profile quick-switch pill buttons (`#unlock-vault-quick-switch`) on `#auth-view` when
 * two or more vault profiles are registered in `profiles.json`.
 * Inputs: None.
 * @returns {void} Rebuilds `#unlock-vault-quick-switch` pills.
 */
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

/**
 * Populates the unlocked `#vault-switcher-menu` popover with registered vault profiles (badging
 * the active profile) plus `Connect Existing Vault Folder…` and `Create New Vault…` actions.
 * Inputs: None.
 * @returns {void} Rebuilds `#vault-switcher-menu` menuitem buttons.
 */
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

/**
 * Removes a leading URL scheme prefix and trailing slashes from an endpoint URL for clean host
 * display inside `#pref-sl-base-url`.
 * @param {string|null|undefined} url - Raw SimpleLogin base URL string.
 * @returns {string} Scheme-stripped host/path string, or `""` when empty.
 */
function stripUrlSchemeForDisplay(url) {
  if (!url) return "";
  return String(url).replace(/^[a-z]+:\/\//i, "").replace(/\/+$/, "");
}

/**
 * Closes the `#alias-popover` Alias Studio card, invalidates in-flight alias option requests
 * (`aliasRequestGeneration`), resets quota/recommendation/preview/advanced controls, and optionally
 * restores focus to `#open-alias-popover`.
 * @param {boolean} [restoreFocus=false] - Whether to return focus to `#open-alias-popover` in `#item-form`.
 * @returns {void} Hides and resets `#alias-popover`.
 */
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

/**
 * Synthesizes a clean lowercase custom-alias prefix (up to 32 characters) from the current item's
 * registrable website brand token or `#item-title` when the alias provider returns no suggestion.
 * Inputs: None.
 * @returns {string} Sanitized lowercase alias prefix suggestion.
 */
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

/**
 * Updates `#alias-custom-preview` (e.g. `prefix@domain.tld`) and `#alias-prefix-error` live as
 * the user edits `#alias-custom-prefix` or changes `#alias-custom-suffix` in Alias Studio.
 * Inputs: None.
 * @returns {void} Synchronizes `#alias-custom-preview` text and visibility.
 */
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

/**
 * Writes a newly created or recommended email alias into `#item-username`, marks `#item-form`
 * dirty, closes `#alias-popover`, focuses `#item-username`, and shows a confirmation toast.
 * @param {string} aliasText - Generated or selected email alias address.
 * @param {string} [toastLabel] - Optional custom notification toast text.
 * @returns {void} Populates `#item-username` and dismisses Alias Studio.
 */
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

/**
 * Navigates from an open `#item-form` login draft into Preferences (`tab`) while preserving the
 * unsaved draft in memory/DOM (`pendingDraftReturnToVault = true`), pre-selecting SimpleLogin BYOK
 * and focusing `#pref-sl-api-key` when opening `"integrations"`.
 * @param {string} tab - Target Preferences tab identifier (such as `"integrations"`).
 * @returns {void} Opens `#security-view` with `#preferences-draft-return-bar` active.
 */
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

/**
 * Returns from Preferences (`#security-view`) back to the preserved `#item-form` draft in
 * `#vault-view` without scrubbing unsaved fields and focuses `#item-username`.
 * Inputs: None.
 * @returns {void} Hides `#preferences-draft-return-bar` and restores `#vault-view`.
 */
function returnToPreservedDraft() {
  if (!pendingDraftReturnToVault || sessionState !== "unlocked") return;
  pendingDraftReturnToVault = false;
  if (byId("preferences-draft-return-bar")) byId("preferences-draft-return-bar").hidden = true;
  showView("vault", true, true);
  if (!byId("item-form").hidden && byId("item-username")) {
    byId("item-username").focus();
  }
}

/**
 * Updates the `#alias-advanced-meta` `<details>` summary subtitle in Alias Studio to reflect
 * active multi-mailbox count, domain filter (`custom` / `public`), and custom `From:` sender name.
 * Inputs: None.
 * @returns {void} Updates `#alias-advanced-meta` text content.
 */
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

/**
 * Filters `currentAliasOptions.suffixes` by `aliasDomainFilter` (`all`, `custom`, or `public`),
 * repopulates `#alias-custom-suffix`, updates domain-filter toggle buttons, and refreshes the
 * live custom alias preview.
 * Inputs: None.
 * @returns {void} Rebuilds `#alias-custom-suffix` `<option>` elements and updates preview metadata.
 */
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

/**
 * Collects the selected SimpleLogin forwarding mailbox IDs from `#alias-mailbox-checklist` (when
 * multiple mailboxes exist) or falls back to `#alias-custom-mailbox`.
 * Inputs: None.
 * @returns {Array<number>} Non-empty array of positive integer mailbox IDs when configured, or `[]`.
 */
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

/**
 * Determines the descriptive note to attach to a new SimpleLogin alias, honoring explicit user
 * edits in `#alias-custom-note` (including clearing to empty) or defaulting to `#item-title`.
 * Inputs: None.
 * @returns {string|null} Optional note string for `create_random_alias` / `create_custom_alias`.
 */
function resolvedAliasNote() {
  const noteInput = byId("alias-custom-note");
  if (noteInput && noteInput.dataset.userEdited === "true") {
    return optional(noteInput.value);
  }
  const customVal = noteInput ? optional(noteInput.value) : null;
  return customVal ?? optional(byId("item-title").value);
}

/**
 * Hydrates `#alias-popover` from `fetch_alias_options` results: quota banner, domain-matched
 * existing alias recommendation, suggested prefix, filtered domain suffixes, default mailbox
 * `<select>`, and multi-mailbox forwarding checkboxes.
 * @param {Object} options - `AliasOptions` payload returned by `fetch_alias_options`.
 * @returns {void} Populates Alias Studio controls and stores `currentAliasOptions`.
 */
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

/**
 * Toggles the `#alias-popover` Alias Studio inside `#item-form`: redirects to Integrations
 * Preferences (preserving the open draft) if no alias provider is configured, or fetches live
 * suffixes, recommendations, and mailboxes via `fetch_alias_options`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once Alias Studio is closed, redirected, or hydrated.
 */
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

/**
 * Creates a random word-based or UUID-based email alias via `create_random_alias` guarded by
 * `aliasRequestGeneration` and fills the resulting address into `#item-username`.
 * @param {string} kind - Random alias mode (`"word"` or `"uuid"`).
 * @returns {Promise<void>} Resolves after creating and applying the alias or displaying an error.
 */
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

/**
 * Validates `#alias-custom-prefix` and `#alias-custom-suffix`, invokes `create_custom_alias` with
 * selected mailbox IDs, note, and optional sender display name, and fills `#item-username`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the custom alias is created and applied.
 */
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

/**
 * Maps an `EmailAliasMode` enum variant (`Disabled`, `Byok`, `ManagedRelay`) to its consumer
 * `<option>` label in Integrations Preferences.
 * @param {string} mode - Daemon email alias provider mode string.
 * @returns {string} Human-readable option label.
 */
function aliasModeOptionLabel(mode) {
  return ({
    Disabled: "Off",
    Byok: "SimpleLogin API Key (BYOK)",
    ManagedRelay: "Coyote Managed Relay"
  })[mode] || mode;
}

/**
 * Maps an `AccountBreachMode` enum variant (`PublicDefault`, `Byok`, `ManagedRelay`, `Disabled`)
 * to its consumer `<option>` label in Integrations Preferences.
 * @param {string} mode - Daemon site/account breach mode string.
 * @returns {string} Human-readable option label.
 */
function accountModeOptionLabel(mode) {
  return ({
    PublicDefault: "Public Site Breach Catalog (Free)",
    Byok: "Site Catalog + HIBP Email Breach Key (BYOK)",
    ManagedRelay: "Coyote Managed Relay",
    Disabled: "Off"
  })[mode] || mode;
}

/**
 * Updates `#pref-hibp-raw-dump-display` (`dataset.rawPath` and `~`-formatted display value) and
 * toggles `#clear-hibp-dump-path` for offline local HIBP password-dump searches.
 * @param {string|null|undefined} rawPath - Selected local HIBP dump file or split-range folder path.
 * @returns {void} Updates raw-dump path display and clear button visibility.
 */
function setRawDumpSelection(rawPath) {
  const input = byId("pref-hibp-raw-dump-display");
  if (!input) return;
  const clean = rawPath ? String(rawPath) : "";
  input.dataset.rawPath = clean;
  input.value = clean ? formatFriendlyPath(clean) : "";
  if (byId("clear-hibp-dump-path")) byId("clear-hibp-dump-path").hidden = !clean;
}

/**
 * Synchronizes the SimpleLogin mailbox verification button (`#refresh-sl-mailboxes`) and default
 * mailbox selector (`#pref-sl-mailbox-row` / `#pref-sl-default-mailbox`) with `verifiedSimpleLoginMailboxes`
 * and saved integration capabilities.
 * Inputs: None.
 * @returns {void} Updates SimpleLogin mailbox `<select>` options and row visibility.
 */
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

/**
 * Toggles BYOK API-key fieldsets and local raw-dump path rows in `#integrations-preferences-card`
 * according to the selected SimpleLogin and HIBP modes, and refreshes privacy disclosures.
 * Inputs: None.
 * @returns {void} Synchronizes Integrations form conditional sections and privacy notes.
 */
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

/**
 * Hydrates `#integrations-preferences-card` controls, status badges, masked saved-key placeholders,
 * rate-limit inputs, and local raw-dump paths from `coyoted`'s `IntegrationCapabilities` snapshot.
 * @param {Object|null} caps - `IntegrationCapabilities` payload returned by the daemon.
 * @returns {void} Updates `integrationCapabilities` and populates Integrations Preferences DOM.
 */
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

/**
 * Queries `get_integration_capabilities` from `coyoted` guarded by `workspaceEpoch` and
 * `integrationsRefreshSeq` and renders the returned capabilities into Preferences.
 * Inputs: None.
 * @returns {Promise<Object|null>} Resolves to the updated `integrationCapabilities`, or `null` if locked/stale.
 */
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

/**
 * Builds an `update_integration_settings` argument fragment that preserves the currently saved
 * HIBP breach-check settings unchanged while SimpleLogin fields auto-save on `blur` or `change`.
 * Inputs: None.
 * @returns {Object} Preserved HIBP arguments for `update_integration_settings`.
 */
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

/**
 * Automatically persists and verifies SimpleLogin BYOK configuration changes on `blur`/`change`
 * (mode toggle, API key entry/removal, self-hosted base URL, default mailbox, or hostname sharing)
 * without requiring a separate manual form submit, deduplicating via `lastAutoSavedSimpleLoginSignature`.
 * @param {string} [trigger="blur"] - Event source identifier (`"blur"`, `"change"`, `"mode"`, `"base_url"`, `"mailbox"`, `"share"`, `"clear"`).
 * @returns {Promise<void>} Resolves once SimpleLogin settings are saved and mailboxes verified if needed.
 */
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

/**
 * Saves any pending SimpleLogin BYOK key/URL edits (when non-silent), verifies SimpleLogin API
 * connectivity via `fetch_alias_options`, populates `verifiedSimpleLoginMailboxes` and the default
 * mailbox selector, and persists an initial default mailbox ID when none was stored yet.
 * @param {boolean} [silent=false] - Whether to suppress spinner toasts and validation errors during background hydration.
 * @returns {Promise<void>} Resolves once mailbox verification finishes and UI badges are updated.
 */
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

/**
 * Validates and submits the full `#integrations-settings-form` (SimpleLogin alias mode/key/URL/mailbox
 * and HIBP password source/raw-dump path/account mode/BYOK key/RPM limit) via
 * `update_integration_settings`, returning to any preserved login draft afterward.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once encrypted integration settings are saved in the vault.
 */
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

/**
 * Cancels any pending 400 ms `breachPollTimer` timeout polling background data-breach audit progress.
 * Inputs: None.
 * @returns {void} Clears `breachPollTimer`.
 */
function stopBreachAuditPolling() {
  if (breachPollTimer) {
    clearTimeout(breachPollTimer);
    breachPollTimer = null;
  }
}

/**
 * Polls `get_breach_audit_status` guarded by `workspaceEpoch`, updates `breachAuditStatus`,
 * re-renders `#lookout-view` when active, and either schedules the next 400 ms poll while running
 * or announces completion once finished.
 * Inputs: None.
 * @returns {Promise<Object|null>} Resolves to the latest `breachAuditStatus`, or `null` when locked/stale.
 */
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
      const prev = breachAuditStatus;
      const wasRunning = Boolean(prev?.running);
      const next = response.status;
      const findingsChanged =
        !prev ||
        Boolean(prev.running) !== Boolean(next.running) ||
        prev.checked_at_unix !== next.checked_at_unix ||
        prev.compromised_passwords !== next.compromised_passwords ||
        prev.breached_sites !== next.breached_sites ||
        prev.breached_accounts !== next.breached_accounts ||
        (Array.isArray(prev.findings) ? prev.findings.length : 0) !==
          (Array.isArray(next.findings) ? next.findings.length : 0);
      breachAuditStatus = next;
      if (currentView === "lookout") {
        if (findingsChanged) {
          renderLookout();
        } else {
          renderBreachProgressPill();
          if (byId("check-data-breaches")) {
            byId("check-data-breaches").disabled = Boolean(breachAuditStatus?.running);
            byId("check-data-breaches").textContent = breachAuditStatus?.running ? "Checking Breaches…" : "Check Data Breaches";
          }
        }
      }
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

/**
 * Schedules a 400 ms timer tick to invoke `pollBreachAuditOnce()` while a background data-breach
 * check is running in `coyoted`.
 * Inputs: None.
 * @returns {void} Arms `breachPollTimer`.
 */
function startBreachAuditPolling() {
  stopBreachAuditPolling();
  breachPollTimer = setTimeout(() => {
    pollBreachAuditOnce();
  }, 400);
}

/**
 * Starts an on-demand data-breach check (`start_breach_audit` with `forceRefresh: true`),
 * automatically chaining through `#step-up-lookout-modal` (`pendingBreachCheckAfterLookout = true`)
 * if `coyoted` requires fresh Step-Up authentication first.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once breach auditing starts (and begins polling) or opens Step-Up.
 */
async function triggerLookoutBreachCheck() {
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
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
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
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

/**
 * Stops local breach-audit polling and requests cancellation of an in-flight background breach
 * audit in `coyoted` via `cancel_breach_audit`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once cancellation status is reflected in `#lookout-view`.
 */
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

/**
 * Handles `Escape` in strict layered priority: closes open dropdowns/context menus/Alias Studio
 * first, backs out of Quick Access detail or dismisses modals/auxiliary windows, closes onboarding
 * emergency dialogs, returns from draft-preserved or locked Preferences, guards closing `#item-form`,
 * and finally resets active vault search/filters.
 * Inputs: None.
 * @returns {void} Dismisses the topmost transient UI layer.
 */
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
  const epoch = workspaceEpoch;
  try {
    const selected = await invoke("choose_file", { prompt: "Select local HIBP pwnedpasswords.txt raw dump" });
    if (selected && epoch === workspaceEpoch && sessionState === "unlocked" && currentView === "security") {
      pendingClearRawDumpPath = false;
      setRawDumpSelection(selected);
    }
  } catch (error) { notify(friendlyError(error), true); }
});
byId("choose-hibp-dump-folder").addEventListener("click", async () => {
  const epoch = workspaceEpoch;
  try {
    const selected = await invoke("choose_folder", { prompt: "Select split HIBP 00000.txt..FFFFF.txt dump folder" });
    if (selected && epoch === workspaceEpoch && sessionState === "unlocked" && currentView === "security") {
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
  const epoch = workspaceEpoch;
  button.disabled = true;
  try {
    const selected = await invoke("choose_save_file", {
      defaultName: `coyote-export.${ext}`,
      prompt: `Choose where to save your .${ext} export (outside your Vault Data Folder)`,
      enforceDefaultExtension: true
    });
    if (selected && epoch === workspaceEpoch && sessionState === "unlocked" && activeModal === "export-vault-modal") {
      setPathInput("export-out-path", selected);
    }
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
  if (!currentItem?.details?.public_key || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const itemId = currentItem.id;
  const defaultName = `${currentItem.title.replace(/[^a-zA-Z0-9._-]/g, "-")}.pub`;
  try {
    const outPath = await invoke("choose_save_file", { defaultName, prompt: "Export SSH public key", enforceDefaultExtension: true });
    if (outPath && epoch === workspaceEpoch && sessionState === "unlocked" && currentItem?.id === itemId) {
      await invoke("export_ssh_public_key", { id: itemId, outPath });
      notify("Public key exported. The private key remains encrypted.");
    }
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

/**
 * Renders removable `#tag` chip pills inside `#tag-chip-list` for `currentTags`, optionally marks
 * `#item-form` dirty, and refreshes the `#known-tags-list` autocomplete `<datalist>`.
 * @param {boolean} [markDirty=false] - Whether to set `itemFormDirty = true` after tag mutation.
 * @returns {void} Rebuilds `#tag-chip-list` and `#known-tags-list`.
 */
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

/**
 * Deduplicates `tags`, assigns them to `currentTags`, and renders composer tag chips without
 * marking the form dirty.
 * @param {Array<string>} tags - Initial tag strings for the item composer.
 * @returns {void} Replaces `currentTags` and updates `#tag-chip-list`.
 */
function setTagChips(tags) {
  currentTags = [...new Set(tags)];
  renderTagChips(false);
}

/**
 * Tokenizes whitespace- or comma-delimited tags in `#item-tag-entry`, enforcing the 64-character
 * length limit, rejecting control/directional formatting characters, deduplicating case-insensitively
 * up to 16 tags per item, clearing `#item-tag-entry`, and re-rendering tag chips.
 * Inputs: None.
 * @returns {void} Appends valid tags to `currentTags` and updates `#tag-chip-list`.
 */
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

/**
 * Queries `coyoted` via `query_items` (capped at `MAX_SELECT_ITEM_OPTIONS = 200` options) to
 * populate a custom-field `item_link` `<select>` in `pagedVaultMode`, excluding `currentItem.id`
 * and preserving any previously linked target item via `get_item_summary`.
 * @param {HTMLSelectElement} select - Target linked-item `<select>` element.
 * @param {string} selected - Currently linked target item UUID, or `""`.
 * @param {string} filterQuery - Optional search filter entered in `.item-link-filter-input`.
 * @returns {Promise<void>} Resolves once `select` options are populated for the active epoch.
 */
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

/**
 * Populates a custom-field `item_link` `<select>` with up to 200 filterable active items
 * (excluding `currentItem.id`), delegating to `populateItemLinkSelectPaged` in `pagedVaultMode`
 * or scanning `ensureCachedSortOrder()` locally.
 * @param {HTMLSelectElement} select - Target `<select>` control in `.custom-field-row`.
 * @param {string} [selected=""] - Currently selected target item UUID.
 * @param {string} [filterQuery=""] - Substring filter from `.item-link-filter-input`.
 * @returns {void} Rebuilds `<option>` nodes on `select` (and starts paged query if applicable).
 */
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

/**
 * Navigates to a linked vault item `targetId` (resolving its summary via `get_item_summary` in
 * `pagedVaultMode` if uncached), switching scope to `trash` or `all` to match the target item's
 * state before calling `selectItem(targetId)`.
 * @param {string} targetId - Destination linked item UUID.
 * @returns {Promise<void>} Resolves once the linked item is selected in the Inspector.
 */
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

/**
 * Appends a clickable `.linked-item-row` button (offline brand avatar, title, subtitle, and
 * relationship label) to `#linked-items-list`.
 * @param {HTMLElement} list - `#linked-items-list` container element.
 * @param {Object} target - Linked target `ItemSummary` object.
 * @param {string} linkLabel - Outbound custom-field label or `"Linked from"`.
 * @returns {void} Appends the constructed linked-item button to `list`.
 */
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

/**
 * Fetches outbound and inbound linked item summaries for `itemId` from `coyoted` via
 * `get_linked_items` in `pagedVaultMode` and renders them inside `#linked-items-section`.
 * @param {string} itemId - Inspected item UUID.
 * @param {number} generation - `detailGeneration` token captured when rendering the Inspector.
 * @returns {Promise<void>} Resolves once `#linked-items-list` and section visibility are updated.
 */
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

/**
 * Renders bidirectional item relationships (outbound `item_link` custom fields and inbound
 * `incomingLinksById` references) in `#linked-items-section` for `currentItem`, using
 * `renderLinkedItemsPaged` in `pagedVaultMode`.
 * Inputs: None.
 * @returns {void} Populates `#linked-items-list` and toggles `#linked-items-section`.
 */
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

/**
 * Hides `#inspector-more-menu` and resets `aria-expanded="false"` on `#inspector-more-button`.
 * Inputs: None.
 * @returns {void} Closes the Inspector `⋯` overflow menu.
 */
function closeInspectorMenu() {
  byId("inspector-more-menu").hidden = true;
  byId("inspector-more-button").setAttribute("aria-expanded", "false");
}

/**
 * Toggles the `#inspector-more-menu` overflow menu in the Inspector header, closing competing
 * folder/new-item menus and focusing the first visible menu action when opened.
 * Inputs: None.
 * @returns {void} Toggles `#inspector-more-menu` visibility and `aria-expanded`.
 */
function toggleInspectorMenu() {
  closeFolderContextMenu();
  closeNewItemMenu();
  const menu = byId("inspector-more-menu");
  menu.hidden = !menu.hidden;
  byId("inspector-more-button").setAttribute("aria-expanded", String(!menu.hidden));
  if (!menu.hidden) menu.querySelector("button:not([hidden])")?.focus();
}

/**
 * Prompts for a local file via `choose_file`, encrypts and attaches it to `currentItem` via
 * `add_file` (inheriting `currentItem.folder_id`), refreshes file/item state, and re-renders
 * `#item-attachment-list`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the file is encrypted, attached, and displayed.
 */
async function attachToCurrentItem() {
  if (!currentItem || currentItem.trashed_at_unix != null || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const itemId = currentItem.id;
  const initialFolderId = currentItem.folder_id;
  const generation = detailGeneration;
  closeInspectorMenu();
  try {
    const inputPath = await invoke("choose_file", { prompt: "Attach an encrypted file to this item" });
    if (!inputPath || epoch !== workspaceEpoch || generation !== detailGeneration || sessionState !== "unlocked" || currentItem?.id !== itemId) return;
    await invoke("add_file", {
      inputPath,
      filename: filename(inputPath),
      mimeType: "application/octet-stream",
      notes: null,
      folderId: currentItem.folder_id ?? initialFolderId,
      parentId: itemId
    });
    await Promise.all([refreshFiles(), refreshSingleItemSummary(itemId), syncGenerationAfterLocalMutation()]);
    if (generation === detailGeneration && currentItem?.id === itemId && sessionState === "unlocked") renderInspectorAttachments();
    notify("File encrypted and attached to this item.");
  } catch (error) { notify(friendlyError(error), true); }
}

/**
 * Soft-deletes `currentItem` (and its attached files) into encrypted Trash via `trash_item`,
 * switches `activeScope` to `"trash"`, refreshes point summaries and files, and re-selects the
 * trashed item in the Inspector.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the item is moved to Trash and inspected there.
 */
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
  } catch (error) {
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(id, () => trashCurrentItem());
      return;
    }
    notify(friendlyError(error), true);
  }
}

/**
 * Restores a trashed `currentItem` (and its attachments) back to active items via `restore_item`,
 * switches `activeScope` to `"all"`, refreshes point summaries and files, and re-selects the item.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the item is restored to active vault scope.
 */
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

/**
 * Uses two-click inline confirmation (`requestDelete` on `#empty-trash`) to permanently purge all
 * trashed items and files via `empty_trash`, scrubbing the Inspector and refreshing the workspace.
 * Inputs: None.
 * @returns {void} Arms two-step confirmation or executes permanent Trash purge.
 */
function emptyCurrentTrash() {
  requestDelete(byId("empty-trash"), async () => {
    const epoch = workspaceEpoch;
    try {
      const response = await invoke("empty_trash");
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      scrubDetail();
      await syncGenerationAfterLocalMutation();
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      await refreshAll();
      notify(`Permanently purged ${response.purged} trashed record(s).`);
    } catch (error) { notify(friendlyError(error), true); }
  });
}

/**
 * Checks whether `currentItem` has at least one secret or primary text field eligible for
 * character-indexed Large Type display.
 * Inputs: None.
 * @returns {boolean} `true` if Large Type can display a value for `currentItem`; otherwise `false`.
 */
function itemHasLargeTypeValue() {
  const details = currentItem?.details;
  return Boolean(currentItem && (currentItem.has_password || currentItem.username || currentItem.notes || details?.has_private_key || details?.has_card_number || details?.has_id_number));
}

/**
 * Zeroes `largeTypeState.value`, clears `largeTypeState`, and removes all `.large-type-tile` DOM
 * nodes and headings from `#large-type-modal`.
 * Inputs: None.
 * @returns {void} Scrubs Large Type secret characters from memory and DOM.
 */
function clearLargeType() {
  if (largeTypeState) largeTypeState.value = "";
  largeTypeState = null;
  clearChildren(byId("large-type-grid"));
  byId("large-type-title").textContent = "";
  byId("large-type-subtitle").textContent = "";
}

/**
 * Renders `largeTypeState.value` as 1-indexed, character-classified (`.digit`, `.letter`,
 * `.symbol`) `.large-type-tile` elements inside `#large-type-grid`, grouped into 4-character blocks
 * when `#large-type-grouped` is checked.
 * Inputs: None.
 * @returns {void} Rebuilds `#large-type-grid` character tiles.
 */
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

/**
 * Opens `#large-type-modal` for an Inspector field (`label`), lazily revealing secret fields via
 * `reveal_item_secret` (and checking Velocity Guard state) when not already revealed in
 * `revealedInspectorFields`.
 * @param {string} label - Field title shown in `#large-type-title`.
 * @param {Object} [options={}] - Field descriptor (`value`, `secret`, `field`, `fieldKey`).
 * @returns {Promise<void>} Resolves once `largeTypeState` is populated and `#large-type-modal` is rendered.
 */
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
  } catch (error) {
    if (isStepUpRequiredError(error)) {
      openItemStepUpPrompt(itemId, () => showLargeType(label, options));
      return;
    }
    notify(friendlyError(error), true);
  }
}

// --- 1Password (.1pux) Migration, Unified CYQ1 Connect, Sync & Distress PIN ---

/**
 * Resets `.1pux` migration controls and preview metrics, opens `#import-1pux-modal` when unlocked,
 * and focuses `#choose-1pux-file`.
 * Inputs: None.
 * @returns {void} Resets and opens `#import-1pux-modal`.
 */
function open1PuxImport() {
  if (sessionState !== "unlocked") return;
  setPathInput("import-1pux-path", "");
  byId("import-preview").hidden = true;
  byId("run-1pux-preview").disabled = true;
  byId("import-1pux-submit").disabled = true;
  openModal("import-1pux-modal");
  byId("choose-1pux-file").focus();
}

/**
 * Renders dry-run `.1pux` import counts (items, folders, resolved/unresolved item links,
 * encrypted attachments, passkey reminders, and skipped oversized/excess files) into
 * `#import-preview` and enables `#import-1pux-submit` when `imported_items > 0`.
 * @param {Object} report - Dry-run migration report returned by `import_1pux`.
 * @returns {void} Populates `#import-preview` metric tiles.
 */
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

/**
 * Executes `import_1pux` against `#import-1pux-path` in either `dryRun: true` preview mode or
 * live import mode (`dryRun: false`), guarded by `importPreviewGeneration`, and refreshes the
 * workspace and advises secure plaintext cleanup after live import.
 * @param {boolean} dryRun - `true` to preview without writing to the vault; `false` to commit the import.
 * @returns {Promise<void>} Resolves once preview rendering or full vault refresh completes.
 */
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

/**
 * Resets KeePassXC `.kdbx` path, optional keyfile, archive password, options, and preview tiles,
 * opens `#import-kdbx-modal` when unlocked, and focuses `#choose-kdbx-file`.
 * Inputs: None.
 * @returns {void} Resets and opens `#import-kdbx-modal`.
 */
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

/**
 * Renders dry-run KeePassXC `.kdbx` import metrics (items, Personal Folders, encrypted attachments,
 * Recycle Bin items routed to Trash or skipped, skipped attachments, and clamped fields) into
 * `#import-kdbx-preview`.
 * @param {Object} report - Dry-run report returned by `import_kdbx`.
 * @returns {void} Populates `#import-kdbx-preview` and updates `#import-kdbx-submit` enablement.
 */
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

/**
 * Invokes `import_kdbx` with the selected `.kdbx` database path, password, optional keyfile, and
 * folder/Recycle Bin flags in either dry-run preview mode or live import mode, guarded by
 * `kdbxPreviewGeneration`.
 * @param {boolean} dryRun - `true` to preview counts without writing; `false` to import into the vault.
 * @returns {Promise<void>} Resolves once the `.kdbx` preview or post-import `refreshAll()` finishes.
 */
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

/**
 * Resets `#import-cxf-modal` fields and opens the FIDO Passkey (`CXF`) import workflow when unlocked.
 * Inputs: None.
 * @returns {void} Initializes `#import-cxf-modal` controls and focuses `#choose-cxf-file`.
 */
function openCxfImport() {
  if (sessionState !== "unlocked" || cxfCommitInFlight) return;
  cxfPreviewGeneration += 1;
  cxfPreviewHasImportable = false;
  cxfPreviewInFlight = false;
  setPathInput("import-cxf-path", "");
  byId("choose-cxf-file").disabled = false;
  byId("import-cxf-passphrase").disabled = false;
  byId("import-cxf-passphrase").value = "";
  setPasswordVisibility(byId("import-cxf-passphrase"), false);
  clearChildren(byId("import-cxf-preview"));
  byId("import-cxf-preview").hidden = true;
  byId("run-cxf-preview").disabled = true;
  byId("import-cxf-submit").disabled = true;
  openModal("import-cxf-modal");
  byId("choose-cxf-file").focus();
}

/**
 * Renders dry-run FIDO `CXF` passkey import metrics (importable passkeys, skipped duplicates,
 * and skipped non-passkey records) into `#import-cxf-preview`.
 * @param {Object} report - Dry-run report returned by `import_cxf`.
 * @returns {void} Populates `#import-cxf-preview` and updates `#import-cxf-submit` enablement.
 */
function renderCxfImportPreview(report) {
  const preview = byId("import-cxf-preview");
  clearChildren(preview);
  for (const [label, value] of [
    ["Passkeys to Import", report.imported_items],
    ["Duplicate Passkeys Skipped", report.skipped_duplicates],
    ["Non-Passkey Records Skipped", report.skipped_non_passkey_items]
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
  cxfPreviewHasImportable = Number(report.imported_items ?? 0) > 0;
  byId("import-cxf-submit").disabled = !cxfPreviewHasImportable;
}

/**
 * Invokes `import_cxf` with the selected `.coyote-cxf` or `.cxf` path and optional passphrase in
 * either dry-run preview or live commit mode, guarded by `cxfPreviewGeneration` and `workspaceEpoch`.
 * @param {boolean} dryRun - `true` to preview passkey counts without writing; `false` to import.
 * @returns {Promise<void>} Resolves once the preview or post-import `refreshAll()` completes.
 */
async function runCxfImport(dryRun) {
  if (cxfCommitInFlight || (dryRun && cxfPreviewInFlight)) return;
  if (!dryRun && (cxfPreviewInFlight || !cxfPreviewHasImportable)) return;
  const inputPath = pathValue("import-cxf-path");
  if (!inputPath) {
    notify("Choose a .coyote-cxf or .cxf passkey file first.", true);
    return;
  }
  const epoch = workspaceEpoch;
  const generation = ++cxfPreviewGeneration;
  const commitGen = dryRun ? cxfCommitGeneration : ++cxfCommitGeneration;
  const chooseBtn = byId("choose-cxf-file");
  const passphraseInput = byId("import-cxf-passphrase");
  const previewBtn = byId("run-cxf-preview");
  const submit = byId("import-cxf-submit");
  if (dryRun) {
    cxfPreviewInFlight = true;
  } else {
    cxfCommitInFlight = true;
    chooseBtn.disabled = true;
    passphraseInput.disabled = true;
  }
  previewBtn.disabled = true;
  submit.disabled = true;
  try {
    const passphraseValue = passphraseInput.value;
    const response = await invoke("import_cxf", {
      inputPath,
      passphrase: passphraseValue ? passphraseValue : null,
      dryRun
    });
    if (dryRun) {
      if (
        generation !== cxfPreviewGeneration ||
        epoch !== workspaceEpoch ||
        sessionState !== "unlocked" ||
        activeModal !== "import-cxf-modal"
      ) {
        return;
      }
      renderCxfImportPreview(response.report);
      notify("Passkey preview complete. Nothing has been written to your vault yet.");
    } else {
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      cxfPreviewHasImportable = false;
      if (activeModal === "import-cxf-modal") closeModal();
      await syncGenerationAfterLocalMutation();
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      await refreshAll();
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      notify(`Imported ${response.report.imported_items} passkey(s) from FIDO CXF.`);
    }
  } catch (error) {
    if (dryRun) {
      if (generation !== cxfPreviewGeneration || epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      if (activeModal === "import-cxf-modal") {
        cxfPreviewHasImportable = false;
        clearChildren(byId("import-cxf-preview"));
        byId("import-cxf-preview").hidden = true;
      }
      notify(friendlyError(error), true);
    } else {
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      if (activeModal === "import-cxf-modal") {
        cxfPreviewHasImportable = false;
        clearChildren(byId("import-cxf-preview"));
        byId("import-cxf-preview").hidden = true;
      }
      notify(friendlyError(error), true);
    }
  } finally {
    if (dryRun) {
      if (generation === cxfPreviewGeneration) {
        cxfPreviewInFlight = false;
        if (activeModal === "import-cxf-modal" && !cxfCommitInFlight) {
          previewBtn.disabled = !pathValue("import-cxf-path");
          submit.disabled = byId("import-cxf-preview").hidden || !cxfPreviewHasImportable;
        }
      }
    } else if (commitGen === cxfCommitGeneration) {
      cxfCommitInFlight = false;
      chooseBtn.disabled = false;
      passphraseInput.disabled = false;
      if (activeModal === "import-cxf-modal") {
        previewBtn.disabled = !pathValue("import-cxf-path");
        submit.disabled = byId("import-cxf-preview").hidden || !cxfPreviewHasImportable;
      }
    }
  }
}

/**
 * Resets and opens `#connect-vault-modal` for connecting an existing Vault Data Folder on a new or
 * recovered device using an immutable 37-byte `CYQ1` Recovery Kit + current Master Password,
 * configuring OS credential store sealing vs manual `.key` file output and optional biometrics.
 * Inputs: None.
 * @returns {void} Initializes `#connect-vault-modal` controls and opens the dialog.
 */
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

/**
 * Normalizes `#connect-recovery-key` input to uppercase, verifies 60-character compact CYQ1 length,
 * validates the embedded CRC-32 checksum via `inspect_recovery_qr` guarded by
 * `recoveryValidationGeneration`, and formats valid codes into `CYQ1-XXXXX-...` groups.
 * Inputs: None.
 * @returns {Promise<boolean>} Resolves to `true` when the CYQ1 code passes format and CRC-32 verification; otherwise `false`.
 */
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

/**
 * Draws `qr` onto `#recovery-qr-canvas` via `renderRecoveryQr` and opens `#recovery-qr-preview-modal`
 * for printing, PNG export, or concealed recovery-code copy.
 * @param {Object} qr - CYQ1 QR payload (`grouped_code`, `qr_size`, `qr_modules`).
 * @returns {void} Renders `qr` and opens `#recovery-qr-preview-modal`.
 */
function showRecoveryKit(qr) {
  if (sessionState !== "unlocked") return;
  renderRecoveryQr(qr);
  openModal("recovery-qr-preview-modal");
}

/**
 * Triggers an immediate bidirectional blind-pool sync of the active Vault Data Folder via
 * `sync_data_directory`, refreshes all workspace views and daemon status, and reports inserted and
 * merged item counts.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once Vault Data Folder sync and UI refresh complete.
 */
async function syncNowDataFolder() {
  const epoch = workspaceEpoch;
  try {
    const response = await invoke("sync_data_directory", { folderId: null, sharedDir: null });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    await syncGenerationAfterLocalMutation();
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    await refreshAll();
    notify(`Vault Data Folder synced: ${response.report.inserted} new, ${response.report.merged} updated item(s).`);
  } catch (error) { notify(friendlyError(error), true); }
}

/**
 * Invokes `compact_data_directory` to merge delta shards and reclaim unreferenced CAS blobs in the
 * Vault Data Folder blind pool while maintaining the uniform 512 KiB quantum-of-8 invariant.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after compaction finishes and `refreshStatus()` updates sync metrics.
 */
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

/**
 * Silently reconciles items, files, folders, personal folders, and integration capabilities when
 * `daemon_status` detects an external `vault_generation` bump (e.g. background Vault Data Folder
 * watcher sync or CLI mutation): never touches an open `#item-form` editor, scrubs the read-only
 * Inspector if the selected item vanished or crossed the active/Trash boundary, and preserves any
 * user-revealed live TOTP display across the refresh.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once background vault changes are merged into the active UI.
 */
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
      refreshIntegrationCapabilities(),
      currentView === "security" ? refreshEmergencyRecovery() : Promise.resolve()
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

/**
 * Identifies the primary secret field key (`"password"`, `"card_number"`, `"identity_id"`,
 * `"private_key"`, or `"note"`) present on `item`, or `null` if the item currently holds no
 * primary secret.
 * @param {Object|null} item - Vault item summary or detail object.
 * @returns {string|null} Logical secret field key, or `null` when absent.
 */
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

/**
 * Returns the category-specific action caption (`Copy Password`, `Copy Card Number`,
 * `Copy Secure Note`, `Copy Private Key`, `Copy API Secret`, or `Copy Government ID`) for
 * `#menu-copy-primary` in `#inspector-more-menu`.
 * @param {Object|null} item - Currently inspected vault item.
 * @returns {string} Menu button label for copying `item`'s primary secret.
 */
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

/**
 * Determines the secondary copy action descriptor (`{ kind, label }`) for `#menu-copy-secondary`
 * in `#inspector-more-menu` (`Copy Username`, `Copy Public Key`, `Copy Key ID`, `Copy CVV`, or
 * `Copy Email`), or `null` when unavailable.
 * @param {Object|null} item - Currently inspected vault item.
 * @returns {{kind: string, label: string}|null} Secondary menu copy descriptor, or `null`.
 */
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

/**
 * Copies `item`'s secondary field as described by `secondaryPublicMenuInfo(item)`, using
 * `copyItemSecret` for payment-card CVVs and `copyPublicText` (fetching unrevealed item details if
 * needed) for usernames, SSH public keys, API key IDs, and identity emails.
 * @param {Object} item - Vault item whose secondary field should be copied.
 * @returns {Promise<void>} Resolves once the secondary field copy completes.
 */
async function copyItemSecondaryField(item) {
  const info = secondaryPublicMenuInfo(item);
  if (!info || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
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
        if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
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
        if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
        await copyPublicText(response.item?.details?.email || "", "Email copied.");
      } catch (error) { notify(friendlyError(error), true); }
    }
  }
}

byId("inspector-more-button").addEventListener("click", toggleInspectorMenu);
byId("menu-attach-file").addEventListener("click", attachToCurrentItem);
byId("attach-current-file").addEventListener("click", attachToCurrentItem);
byId("menu-share-drop")?.addEventListener("click", openCoyoteDropCreateModal);
byId("menu-unshare-item")?.addEventListener("click", () => {
  if (currentItem?.id) unshareCurrentSharedItem(currentItem.id);
});
byId("open-coyote-drop-nav")?.addEventListener("click", openCoyoteDropOpenModal);
byId("drop-create-mode")?.addEventListener("change", () => {
  byId("drop-create-contact-row").hidden = byId("drop-create-mode").value !== "pqc";
});
byId("choose-drop-contact")?.addEventListener("click", async () => {
  const epoch = workspaceEpoch;
  const gen = coyoteDropModalGeneration;
  const selected = await invoke("choose_file", { prompt: "Choose recipient .coyote-contact card" });
  if (!selected || gen !== coyoteDropModalGeneration || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "coyote-drop-create-modal") {
    return;
  }
  setPathInput("drop-create-contact-path", selected);
});
byId("coyote-drop-create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!currentItem || sessionState !== "unlocked") return;
  const draft = {
    usePassphrase: byId("drop-create-mode").value !== "pqc",
    contactPath: pathValue("drop-create-contact-path") || null,
    ttl: byId("drop-create-ttl").value || "twenty_four_hours",
    note: byId("drop-create-note").value || null
  };
  await submitCoyoteDropCreate(currentItem.id, draft);
});
byId("coyote-drop-open-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const epoch = workspaceEpoch;
  const gen = coyoteDropModalGeneration;
  const tokenOrPath = byId("drop-open-token").value.trim();
  const passphrase = byId("drop-open-passphrase").value || null;
  try {
    const res = await openCoyoteDropShare(tokenOrPath, passphrase);
    if (epoch !== workspaceEpoch || gen !== coyoteDropModalGeneration || activeModal !== "coyote-drop-open-modal") {
      return;
    }
    const payload = res.payload || {};
    const box = byId("drop-open-result");
    clearChildren(box);
    const titleEl = document.createElement("strong");
    titleEl.textContent = payload.title || "Coyote Drop";
    const metaEl = document.createElement("p");
    metaEl.className = "muted";
    metaEl.textContent = [payload.username, payload.url, payload.sender_note].filter(Boolean).join(" · ");
    box.append(titleEl, metaEl);
    if (payload.password) {
      const pwRow = document.createElement("div");
      pwRow.className = "row";
      const copyBtn = makeButton("Copy Password", () => copy_secret(payload.password, "Drop password copied."), "secondary");
      pwRow.append(copyBtn);
      box.append(pwRow);
    }
    box.hidden = false;
    byId("drop-open-passphrase").value = "";
    notify("Coyote Drop decrypted.");
  } catch (error) {
    if (epoch !== workspaceEpoch || gen !== coyoteDropModalGeneration || activeModal !== "coyote-drop-open-modal") {
      return;
    }
    notify(friendlyError(error), true);
  }
});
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
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_file", { prompt: "Choose a 1Password .1pux export" });
  if (!selected || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "import-1pux-modal") return;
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
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_file", { prompt: "Choose a KeePassXC .kdbx database" });
  if (!selected || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "import-kdbx-modal") return;
  setPathInput("import-kdbx-path", selected);
  clearChildren(byId("import-kdbx-preview"));
  byId("import-kdbx-preview").hidden = true;
  byId("run-kdbx-preview").disabled = false;
  byId("import-kdbx-submit").disabled = true;
  byId("import-kdbx-password").focus();
});
byId("choose-kdbx-keyfile").addEventListener("click", async () => {
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_file", { prompt: "Choose your optional KeePassXC keyfile" });
  if (!selected || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "import-kdbx-modal") return;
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
byId("import-cxf-open").addEventListener("click", openCxfImport);
byId("choose-cxf-file").addEventListener("click", async () => {
  if (cxfCommitInFlight) return;
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_file", { prompt: "Choose a FIDO CXF (.coyote-cxf or .cxf) passkey bundle" });
  if (!selected || cxfCommitInFlight || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "import-cxf-modal") return;
  cxfPreviewGeneration += 1;
  cxfPreviewHasImportable = false;
  cxfPreviewInFlight = false;
  setPathInput("import-cxf-path", selected);
  clearChildren(byId("import-cxf-preview"));
  byId("import-cxf-preview").hidden = true;
  byId("run-cxf-preview").disabled = false;
  byId("import-cxf-submit").disabled = true;
  byId("import-cxf-passphrase").focus();
});
byId("import-cxf-passphrase").addEventListener("input", () => {
  if (cxfCommitInFlight) return;
  cxfPreviewGeneration += 1;
  cxfPreviewHasImportable = false;
  cxfPreviewInFlight = false;
  if (!byId("import-cxf-preview").hidden) {
    clearChildren(byId("import-cxf-preview"));
    byId("import-cxf-preview").hidden = true;
  }
  byId("run-cxf-preview").disabled = !pathValue("import-cxf-path");
  byId("import-cxf-submit").disabled = true;
});
byId("run-cxf-preview").addEventListener("click", () => runCxfImport(true));
byId("import-cxf-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (cxfCommitInFlight || cxfPreviewInFlight) return;
  if (byId("import-cxf-preview").hidden) {
    await runCxfImport(true);
  } else if (cxfPreviewHasImportable) {
    await runCxfImport(false);
  }
});

byId("open-connect-vault").addEventListener("click", openConnectVault);
byId("unlock-connect-folder").addEventListener("click", openConnectVault);
byId("pair-connect-vault").addEventListener("click", openConnectVault);
byId("open-recovery-connect").addEventListener("click", openConnectVault);
byId("choose-connect-data-dir").addEventListener("click", async () => {
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_folder", { prompt: "Choose your Coyote Vault Data Folder" });
  if (selected && epoch === workspaceEpoch && activeModal === "connect-vault-modal") {
    setPathInput("connect-data-dir", selected);
  }
});
byId("connect-use-keychain").addEventListener("change", () => {
  byId("connect-keyfile-row").hidden = byId("connect-use-keychain").checked;
});
byId("connect-recovery-key").addEventListener("input", validateConnectRecoveryKey);
byId("load-connect-recovery-kit").addEventListener("click", async () => {
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_file", { prompt: "Load a Coyote CYQ1 Recovery Kit (.txt)" });
  if (!selected || epoch !== workspaceEpoch || activeModal !== "connect-vault-modal") return;
  try {
    const recoveryKey = await invoke("load_recovery_kit", { path: selected });
    if (epoch !== workspaceEpoch || activeModal !== "connect-vault-modal") return;
    byId("connect-recovery-key").value = recoveryKey;
    await validateConnectRecoveryKey();
  } catch (error) { formError("connect-error", friendlyError(error)); }
});
byId("scan-connect-qr-photo").addEventListener("click", async () => {
  const epoch = workspaceEpoch;
  const imagePath = await invoke("choose_file", { prompt: "Choose a photo or screenshot of your CYQ1 Recovery QR" });
  if (!imagePath || epoch !== workspaceEpoch || activeModal !== "connect-vault-modal") return;
  try {
    const decoded = await invoke("decode_qr_image_file", { imagePath });
    if (epoch !== workspaceEpoch || activeModal !== "connect-vault-modal") return;
    await acceptScannedConnectCode(decoded);
  } catch (_nativeError) {
    try {
      const dataUrl = await invoke("read_qr_image_data_url", { imagePath });
      const decoded = await decodeWithBarcodeDetector(dataUrl);
      if (epoch !== workspaceEpoch || activeModal !== "connect-vault-modal") return;
      await acceptScannedConnectCode(decoded);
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
  const epoch = workspaceEpoch;
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
    if (epoch !== workspaceEpoch || document.hidden || activeModal !== "connect-vault-modal") {
      stream.getTracks().forEach((track) => track.stop());
      stopRecoveryCamera();
      return;
    }
    recoveryStream = stream;
    const video = byId("recovery-camera-preview");
    video.srcObject = recoveryStream;
    video.hidden = false;
    await video.play();
    if (!recoveryStream || epoch !== workspaceEpoch || document.hidden || activeModal !== "connect-vault-modal") {
      stopRecoveryCamera();
      return;
    }
    byId("recovery-camera-status").textContent = "Point the camera at your CYQ1 Recovery QR sheet.";
    byId("recovery-camera-status").hidden = false;
    scanRecoveryFrame();
  } catch (_error) {
    stopRecoveryCamera();
    if (epoch === workspaceEpoch && activeModal === "connect-vault-modal" && !document.hidden) {
      byId("recovery-camera-status").textContent = "Camera permission was unavailable. Use Scan QR Image or enter the printed code.";
      byId("recovery-camera-status").hidden = false;
    }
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
    const epoch = workspaceEpoch;
    const response = await invoke(
      pendingMode ? "retrieve_pending_recovery_kit" : "generate_recovery_qr",
      currentAuthArgs()
    );
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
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
    const epoch = workspaceEpoch;
    const response = await invoke("rotate_recovery_kit", { ...currentAuthArgs() });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    closeModal(true);
    pendingRotatedKitNeedsFinalize = true;
    await Promise.all([refreshProfiles(), refreshStatus()]);
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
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

// --- Trusted Contact Emergency Recovery (ADR-036) ---

/**
 * Stops any active 1-second guardian waiting-timer interval in `#guardian-approval-modal`.
 * Inputs: None.
 * @returns {void} Clears `guardianCountdownTimer`.
 */
function stopGuardianCountdownTimer() {
  if (guardianCountdownTimer) {
    clearInterval(guardianCountdownTimer);
    guardianCountdownTimer = null;
  }
}

/**
 * Resolves `(threshold, total)` for the active `#emergency-setup-modal` mode (`2of3`, `1of1`, `3of5`, or `custom`).
 * Inputs: None.
 * @returns {{threshold: number, total: number}} Active quorum parameters (`1 <= threshold <= total <= 8`).
 */
function resolveEmergencySetupQuorum() {
  if (emergencySetupMode === "1of1") return { threshold: 1, total: 1 };
  if (emergencySetupMode === "3of5") return { threshold: 3, total: 5 };
  if (emergencySetupMode === "custom") {
    const total = Math.max(1, Math.min(8, Number(emergencyCustomTotal) || 3));
    const threshold = Math.max(1, Math.min(total, Number(emergencyCustomThreshold) || 1));
    return { threshold, total };
  }
  return { threshold: 2, total: 3 };
}

/**
 * Rebuilds the `#emergency-custom-threshold` `<select>` options (`1..=emergencyCustomTotal`) while
 * clamping `emergencyCustomThreshold <= emergencyCustomTotal`.
 * Inputs: None.
 * @returns {void} Synchronizes `#emergency-custom-total` and `#emergency-custom-threshold`.
 */
function syncEmergencyCustomQuorumControls() {
  const totalSel = byId("emergency-custom-total");
  const threshSel = byId("emergency-custom-threshold");
  if (!totalSel || !threshSel) return;
  emergencyCustomTotal = Math.max(1, Math.min(8, Number(emergencyCustomTotal) || 3));
  emergencyCustomThreshold = Math.max(1, Math.min(emergencyCustomTotal, Number(emergencyCustomThreshold) || 1));
  totalSel.value = String(emergencyCustomTotal);
  clearChildren(threshSel);
  for (let m = 1; m <= emergencyCustomTotal; m += 1) {
    const opt = document.createElement("option");
    opt.value = String(m);
    opt.textContent = `${m} contact${m === 1 ? "" : "s"}`;
    threshSel.append(opt);
  }
  threshSel.value = String(emergencyCustomThreshold);
}

/**
 * Checks whether an unexpired `<state_dir>/emergency-recovery/active.bin` ceremony exists while
 * locked on the main window and toggles `#emergency-resume-banner` accordingly.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once `#emergency-resume-banner` reflects saved ceremony status.
 */
async function refreshLockedCeremonyResumeBanner() {
  const banner = byId("emergency-resume-banner");
  if (!banner || windowRole !== "main" || sessionState === "unlocked") {
    if (banner) banner.hidden = true;
    return;
  }
  const epoch = workspaceEpoch;
  try {
    const resumed = await invoke("resume_emergency_recovery_ceremony");
    if (epoch !== workspaceEpoch || sessionState === "unlocked") return;
    const ceremony = resumed?.ceremony;
    if (!ceremony?.active) {
      banner.hidden = true;
      return;
    }
    const copy = byId("emergency-resume-copy");
    if (copy) {
      if (ceremony.ready_to_complete) {
        copy.textContent = "All required trusted contact recovery codes are verified! Resume now to set your new Master Password.";
      } else if (ceremony.locator_applied) {
        const have = (ceremony.collected_guardian_indices || []).length;
        const need = Number(ceremony.threshold || 1);
        copy.textContent = `Capsule located (${have} of ${need} contact recovery code(s) collected). Resume to copy contact tickets or enter CYRS1 codes.`;
      } else {
        copy.textContent = "Saved recovery ceremony active on this computer. Resume to view your 4-Word Safety Phrase or enter your contact's CYEL1 Locator Token.";
      }
    }
    banner.hidden = false;
  } catch (_error) {
    banner.hidden = true;
  }
}

/**
 * Scrubs transient controls inside a closing Trusted Contact Emergency Recovery modal without
 * wiping persistent unlocked Preferences cards.
 * @param {string} modalId - DOM ID of the closing emergency modal.
 * @returns {void} Clears token textareas, countdown intervals, and transient modal state.
 */
function scrubEmergencyModalControls(modalId) {
  if (modalId === "emergency-setup-modal") {
    emergencySetupSlots = createBlankEmergencySlots();
    clearChildren(byId("emergency-contact-slots"));
    byId("emergency-owner-label").value = "";
    byId("emergency-verification-question").value = "";
    byId("emergency-setup-error").hidden = true;
    byId("emergency-setup-error").textContent = "";
  }
  if (modalId === "emergency-invites-modal") {
    for (const inv of issuedGuardianInvites) {
      if (inv && typeof inv === "object") inv.invite_token = "";
    }
    issuedGuardianInvites = [];
    clearChildren(byId("emergency-issued-invites-list"));
  }
  if (modalId === "accept-guardian-pass-modal") {
    byId("accept-guardian-token-input").value = "";
    byId("accept-guardian-error").hidden = true;
    byId("accept-guardian-error").textContent = "";
  }
  if (modalId === "guardian-approval-modal") {
    stopGuardianCountdownTimer();
    guardianInspectSeq += 1;
    guardianInspectedToken = "";
    activeGuardianPassId = null;
    guardianInspectionState = null;
    guardianReleaseStep = "locator";
    byId("guardian-approval-owner").textContent = "";
    byId("guardian-approval-threshold-badge").textContent = "";
    byId("guardian-timer-headline").textContent = "";
    byId("guardian-timer-detail").textContent = "";
    byId("guardian-requester-note").textContent = "";
    byId("guardian-requester-note").hidden = true;
    byId("guardian-verification-question-text").textContent = "";
    byId("guardian-verification-question-box").hidden = true;
    byId("guardian-request-token").value = "";
    byId("guardian-challenge-token").value = "";
    byId("guardian-issued-token").value = "";
    byId("guardian-issued-token-box").hidden = true;
    byId("guardian-sas-phrase").textContent = "";
    if (byId("guardian-sas-card")) byId("guardian-sas-card").hidden = false;
    byId("guardian-sas-confirmed").checked = false;
    byId("guardian-sas-confirmed").disabled = false;
    byId("guardian-inspection-panel").hidden = true;
    byId("guardian-approval-error").hidden = true;
    byId("guardian-approval-error").textContent = "";
  }
  if (modalId === "emergency-recover-modal") {
    emergencyCeremonyState = null;
    setPathInput("emergency-recover-data-dir", "");
    setPathInput("emergency-new-keyfile", "");
    byId("emergency-recover-note").value = "";
    byId("emergency-recover-display-name").value = "";
    byId("emergency-locator-input").value = "";
    byId("emergency-share-reply-input").value = "";
    byId("emergency-new-password").value = "";
    byId("emergency-confirm-password").value = "";
    byId("recover-sas-phrase").textContent = "";
    clearChildren(byId("emergency-challenge-cards"));
    byId("emergency-recover-error").hidden = true;
    byId("emergency-recover-error").textContent = "";
  }
}

/**
 * Scrubs all Trusted Contact Emergency Recovery tokens, timers, rosters, and wizard DOM nodes
 * during vault lock, profile switch, or background window concealment.
 * Inputs: None.
 * @returns {void} Resets all emergency recovery memory state and DOM elements.
 */
function scrubEmergencyRecoveryDomAndState() {
  emergencyRefreshSeq += 1;
  guardianInspectSeq += 1;
  guardianInspectedToken = "";
  stopGuardianCountdownTimer();
  emergencyStatusState = null;
  guardianPassesState = [];
  emergencySetupMode = "2of3";
  emergencyCustomTotal = 3;
  emergencyCustomThreshold = 2;
  emergencySetupSlots = createBlankEmergencySlots();
  for (const inv of issuedGuardianInvites) {
    if (inv && typeof inv === "object") inv.invite_token = "";
  }
  issuedGuardianInvites = [];
  activeGuardianPassId = null;
  guardianInspectionState = null;
  guardianReleaseStep = "locator";
  emergencyCeremonyState = null;
  setPathInput("emergency-recover-data-dir", "");
  setPathInput("emergency-new-keyfile", "");
  if (byId("emergency-cooldown-hours")) byId("emergency-cooldown-hours").value = "48";
  if (byId("emergency-custom-quorum-row")) byId("emergency-custom-quorum-row").hidden = true;
  for (const id of [
    "emergency-owner-label",
    "emergency-verification-question",
    "accept-guardian-token-input",
    "guardian-request-token",
    "guardian-challenge-token",
    "guardian-issued-token",
    "emergency-recover-note",
    "emergency-recover-display-name",
    "emergency-locator-input",
    "emergency-share-reply-input",
    "emergency-new-password",
    "emergency-confirm-password"
  ]) {
    if (byId(id)) byId(id).value = "";
  }
  for (const id of [
    "guardian-approval-owner",
    "guardian-approval-threshold-badge",
    "guardian-timer-headline",
    "guardian-timer-detail",
    "guardian-requester-note",
    "guardian-verification-question-text",
    "guardian-sas-phrase",
    "recover-sas-phrase",
    "emergency-setup-error",
    "accept-guardian-error",
    "guardian-approval-error",
    "emergency-recover-error"
  ]) {
    if (byId(id)) byId(id).textContent = "";
  }
  for (const errId of [
    "emergency-setup-error",
    "accept-guardian-error",
    "guardian-approval-error",
    "emergency-recover-error"
  ]) {
    if (byId(errId)) byId(errId).hidden = true;
  }
  for (const id of [
    "emergency-guardian-roster",
    "emergency-contact-slots",
    "emergency-issued-invites-list",
    "guardian-pass-list",
    "emergency-challenge-cards"
  ]) {
    if (byId(id)) clearChildren(byId(id));
  }
  if (byId("emergency-resume-banner")) byId("emergency-resume-banner").hidden = true;
  renderEmergencyOwnerCard();
  renderGuardianPassesCard();
  if (byId("guardian-requester-note")) byId("guardian-requester-note").hidden = true;
  if (byId("guardian-verification-question-box")) byId("guardian-verification-question-box").hidden = true;
  if (byId("guardian-sas-card")) byId("guardian-sas-card").hidden = false;
  if (byId("guardian-sas-confirmed")) {
    byId("guardian-sas-confirmed").checked = false;
    byId("guardian-sas-confirmed").disabled = false;
  }
  if (byId("guardian-issued-token-box")) byId("guardian-issued-token-box").hidden = true;
  if (byId("guardian-inspection-panel")) byId("guardian-inspection-panel").hidden = true;
}

/**
 * Renders the owner's `Trusted Contact Emergency Recovery` card in Preferences (`#emergency-owner-card`).
 * Inputs: None.
 * @returns {void} Updates badge, policy summary, enrolled contact roster, and button labels.
 */
function renderEmergencyOwnerCard() {
  const status = emergencyStatusState;
  const badge = byId("emergency-status-badge");
  const summary = byId("emergency-status-summary");
  const roster = byId("emergency-guardian-roster");
  const setupBtn = byId("open-emergency-setup");
  const disableBtn = byId("open-emergency-disable");
  if (!badge || !summary || !roster || !setupBtn || !disableBtn) return;
  clearChildren(roster);
  if (!status?.active) {
    badge.textContent = "Not configured";
    badge.classList.remove("ready-badge");
    summary.textContent = "Split an encrypted recovery capsule across trusted contacts inside your synced Vault Data Folder—protected by a 4-Word Safety Phrase live-call check, mandatory waiting timer, and automatic post-recovery channel rotation.";
    roster.hidden = true;
    setupBtn.textContent = "Configure Trusted Contacts…";
    disableBtn.hidden = true;
    return;
  }
  const modeLabel = `${status.threshold} of ${status.total_guardians} Contact${status.total_guardians === 1 ? "" : "s"}`;
  const waitLabel = status.cooldown_hours > 0 ? `${status.cooldown_hours}h waiting timer` : "Immediate after live call";
  badge.textContent = `Active · ${modeLabel}`;
  badge.classList.add("ready-badge");
  summary.textContent = `Policy epoch #${status.policy_epoch} · ${modeLabel} required · ${waitLabel}.${status.verification_question ? ` Live-call question: "${status.verification_question}"` : ""}`;
  setupBtn.textContent = "Configure / Update Trusted Contacts…";
  disableBtn.hidden = false;
  for (const guardian of status.guardians || []) {
    const row = document.createElement("div");
    row.className = "card slot-card";
    const info = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = `Contact #${guardian.guardian_index} · ${guardian.label}`;
    const fp = document.createElement("p");
    fp.className = "fingerprint";
    fp.textContent = formatGroupedFingerprint(guardian.fingerprint);
    info.append(title, fp);
    row.append(info, makeBadge("Enrolled", true));
    roster.append(row);
  }
  roster.hidden = roster.children.length === 0;
}

/**
 * Renders the contact's `Trusted Contact Passes You Hold` card in Preferences (`#guardian-pass-list`).
 * Inputs: None.
 * @returns {void} Rebuilds pass cards with waiting-timer badges and review/remove actions.
 */
function renderGuardianPassesCard() {
  const countBadge = byId("guardian-passes-count-badge");
  const list = byId("guardian-pass-list");
  if (!countBadge || !list) return;
  clearChildren(list);
  const count = guardianPassesState.length;
  countBadge.textContent = `${count} pass${count === 1 ? "" : "es"}`;
  if (count === 0) return;
  for (const pass of guardianPassesState) {
    const card = document.createElement("div");
    card.className = "card slot-card";
    const content = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = `${pass.owner_display_name} · Contact #${pass.guardian_index}`;
    const badges = document.createElement("div");
    badges.append(
      makeBadge(`${pass.threshold} of ${pass.total_guardians} Trusted Contact${pass.total_guardians === 1 ? "" : "s"}`),
      makeBadge(pass.cooldown_hours > 0 ? `${pass.cooldown_hours}h waiting timer` : "Immediate after call")
    );
    if (pass.active_claim) {
      const claimBadge = makeBadge(
        pass.active_claim.ready
          ? "Timer complete · Ready to approve"
          : `Waiting · Ready in ${formatWaitingCountdown(pass.active_claim.remaining_seconds)}`,
        pass.active_claim.ready
      );
      if (!pass.active_claim.ready) claimBadge.classList.add("warning-badge");
      badges.append(claimBadge);
    }
    const fp = document.createElement("p");
    fp.textContent = `Accepted ${new Date(pass.accepted_at_unix * 1000).toLocaleDateString()}`;
    content.append(title, badges, fp);
    const actions = document.createElement("div");
    actions.className = "security-actions";
    const reviewBtn = makeButton("Review Recovery Request…", () => openGuardianApprovalModal(pass.pass_id), "primary");
    const removeBtn = makeButton("Remove Pass", () => deleteGuardianPassById(pass.pass_id), "danger-subtle");
    actions.append(reviewBtn, removeBtn);
    card.append(content, actions);
    list.append(card);
  }
}

/**
 * Fetches both `get_emergency_recovery_status` and `list_guardian_passes` in parallel (`O(1)` /
 * `O(|passes| <= 64)` point-key lookups) guarded by `workspaceEpoch` and `emergencyRefreshSeq`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once both Preferences cards are synchronized.
 */
async function refreshEmergencyRecovery() {
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const seq = ++emergencyRefreshSeq;
  const browserSeq = ++browserPairingsRefreshSeq;
  try {
    const [statusResp, passesResp, browserResp] = await Promise.all([
      invoke("get_emergency_recovery_status"),
      invoke("list_guardian_passes"),
      invoke("list_browser_pairings").catch(() => ({ pairings: [] }))
    ]);
    if (epoch !== workspaceEpoch || seq !== emergencyRefreshSeq || sessionState !== "unlocked") return;
    emergencyStatusState = statusResp?.status || null;
    guardianPassesState = Array.isArray(passesResp?.passes)
      ? passesResp.passes.map((pass) => stampGuardianPassFetchedAt(pass))
      : [];
    renderEmergencyOwnerCard();
    renderGuardianPassesCard();
    if (browserSeq === browserPairingsRefreshSeq) {
      browserPairingsState = Array.isArray(browserResp?.pairings) ? browserResp.pairings : [];
      renderBrowserPairingsCard();
    }
  } catch (_error) {
    // Silent during transient refresh; foreground actions surface explicit errors.
  }
}

/**
 * Exports the active vault's `.coyote-contact` public-key card via native save dialog.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after writing `.coyote-contact` outside `data_dir`.
 */
async function exportMyContactCard() {
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const slug = activeProfileTitle().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "coyote";
  const outPath = await invoke("choose_save_file", {
    defaultName: `${slug}.coyote-contact`,
    prompt: "Save your Coyote Contact Card (.coyote-contact) to share with a trusted contact",
    enforceDefaultExtension: true
  });
  if (!outPath || epoch !== workspaceEpoch || sessionState !== "unlocked") return;
  try {
    await invoke("export_contact_card", { outPath });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    notify("Contact Card (.coyote-contact) saved. Send it to your vault owner and confirm your 32-character fingerprint.");
  } catch (error) {
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    notify(friendlyError(error), true);
  }
}

/**
 * Loads a `.coyote-contact` file into slot `slotIndex` of `#emergency-setup-modal` via native file
 * dialog and `load_contact_card`, resetting that slot's fingerprint confirmation checkbox.
 * @param {number} slotIndex - 0-based contact slot index (`0..2`).
 * @returns {Promise<void>} Resolves after validating the contact card and re-rendering slots.
 */
async function chooseContactCardForSlot(slotIndex) {
  const epoch = workspaceEpoch;
  const inputPath = await invoke("choose_file", {
    prompt: `Choose Contact #${slotIndex + 1}'s Coyote Contact Card (.coyote-contact)`
  });
  if (!inputPath || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "emergency-setup-modal") return;
  try {
    const loaded = await invoke("load_contact_card", { inputPath });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "emergency-setup-modal") return;
    if (currentStatus?.public_key_fingerprint && loaded.fingerprint === currentStatus.public_key_fingerprint) {
      formError("emergency-setup-error", "You cannot enroll your own vault as its own trusted contact.");
      return;
    }
    const slot = emergencySetupSlots[slotIndex];
    if (!slot) return;
    if (!slot.label.trim() && loaded.label_hint) {
      slot.label = loaded.label_hint;
    }
    slot.fingerprint = loaded.fingerprint;
    slot.publicKey = loaded.public_key;
    slot.verified = false;
    byId("emergency-setup-error").hidden = true;
    renderEmergencyContactSlots();
  } catch (error) {
    formError("emergency-setup-error", friendlyError(error));
  }
}

/**
 * Renders the 3 (`2of3` mode) or 1 (`1of1` mode) contact enrollment cards inside
 * `#emergency-contact-slots` using `document.createElement` and `textContent`.
 * Inputs: None.
 * @returns {void} Rebuilds `#emergency-contact-slots` DOM controls.
 */
function renderEmergencyContactSlots() {
  const container = byId("emergency-contact-slots");
  if (!container) return;
  clearChildren(container);
  const { total } = resolveEmergencySetupQuorum();
  const sampleNames = ["Alex", "Jordan", "Sam", "Taylor", "Morgan", "Casey", "Riley", "Avery"];
  for (let idx = 0; idx < total; idx += 1) {
    const slot = emergencySetupSlots[idx];
    const card = document.createElement("div");
    card.className = "emergency-contact-slot";
    card.dataset.slotIndex = String(idx);

    const header = document.createElement("div");
    header.className = "emergency-slot-header";
    const heading = document.createElement("strong");
    heading.textContent = total === 1 ? "Trusted Contact (1 of 1)" : `Trusted Contact #${idx + 1}`;
    const loadBtn = makeButton("Load Contact Card (.coyote-contact)…", () => chooseContactCardForSlot(idx), "secondary");
    loadBtn.id = `emergency-load-contact-${idx}`;
    header.append(heading, loadBtn);

    const nameLabel = document.createElement("label");
    nameLabel.textContent = "Contact name";
    const nameInput = document.createElement("input");
    nameInput.id = `emergency-contact-name-${idx}`;
    nameInput.maxLength = 64;
    nameInput.autocomplete = "off";
    nameInput.placeholder = sampleNames[idx] || `Contact ${idx + 1}`;
    nameInput.value = slot.label;
    nameInput.addEventListener("input", () => {
      slot.label = nameInput.value;
    });
    nameLabel.append(nameInput);

    const fpBox = document.createElement("div");
    fpBox.id = `emergency-contact-fp-${idx}`;
    fpBox.className = `emergency-fingerprint-pill${slot.fingerprint ? " loaded" : ""}`;
    fpBox.textContent = slot.fingerprint
      ? `Fingerprint: ${formatGroupedFingerprint(slot.fingerprint)}`
      : "Load this contact's .coyote-contact card to display their 32-character post-quantum key fingerprint.";

    const verifyLabel = document.createElement("label");
    verifyLabel.className = "check";
    const verifyCheck = document.createElement("input");
    verifyCheck.id = `emergency-contact-verified-${idx}`;
    verifyCheck.type = "checkbox";
    verifyCheck.checked = Boolean(slot.fingerprint && slot.verified);
    verifyCheck.disabled = !slot.fingerprint;
    verifyCheck.addEventListener("change", () => {
      slot.verified = verifyCheck.checked;
    });
    const verifyText = document.createElement("span");
    verifyText.textContent = " Verified fingerprint with contact";
    verifyLabel.append(verifyCheck, verifyText);

    card.append(header, nameLabel, fpBox, verifyLabel);
    container.append(card);
  }
}

/**
 * Switches `#emergency-setup-modal` among `"2of3"`, `"1of1"`, `"3of5"`, and `"custom"` (`M of N`
 * up to `8` contacts), updating tab `aria-selected` states and re-rendering contact slots.
 * @param {string} mode - `"2of3"`, `"1of1"`, `"3of5"`, or `"custom"`.
 * @returns {void} Updates `emergencySetupMode` and calls `renderEmergencyContactSlots()`.
 */
function setEmergencySetupMode(mode) {
  emergencySetupMode = ["1of1", "3of5", "custom"].includes(mode) ? mode : "2of3";
  for (const [id, tabMode] of [
    ["emergency-mode-2of3", "2of3"],
    ["emergency-mode-1of1", "1of1"],
    ["emergency-mode-3of5", "3of5"],
    ["emergency-mode-custom", "custom"]
  ]) {
    const btn = byId(id);
    if (btn) {
      const selected = emergencySetupMode === tabMode;
      btn.classList.toggle("active", selected);
      btn.setAttribute("aria-selected", String(selected));
    }
  }
  const customRow = byId("emergency-custom-quorum-row");
  if (customRow) {
    customRow.hidden = emergencySetupMode !== "custom";
  }
  if (emergencySetupMode === "custom") {
    syncEmergencyCustomQuorumControls();
  }
  renderEmergencyContactSlots();
}

/**
 * Initializes `#emergency-setup-modal` from `emergencyStatusState` (preserving arbitrary `1..=8`
 * contact rosters and `M of N` thresholds without truncation, or defaulting to `2-of-3` + `48h`)
 * and mounts `#current-auth-fields` into `#emergency-setup-form`.
 * Inputs: None.
 * @returns {void} Opens `#emergency-setup-modal`.
 */
function openEmergencySetupModal() {
  if (sessionState !== "unlocked") return;
  emergencySetupSlots = createBlankEmergencySlots();
  const active = emergencyStatusState?.active ? emergencyStatusState : null;
  if (active && Array.isArray(active.guardians)) {
    for (let idx = 0; idx < Math.min(8, active.guardians.length); idx += 1) {
      const g = active.guardians[idx];
      emergencySetupSlots[idx] = {
        label: g.label || "",
        fingerprint: g.fingerprint || "",
        publicKey: g.public_key || null,
        verified: true
      };
    }
  }
  let initialMode = "2of3";
  if (active) {
    if (active.total_guardians === 1 && active.threshold === 1) {
      initialMode = "1of1";
    } else if (active.total_guardians === 3 && active.threshold === 2) {
      initialMode = "2of3";
    } else if (active.total_guardians === 5 && active.threshold === 3) {
      initialMode = "3of5";
    } else {
      initialMode = "custom";
      emergencyCustomTotal = active.total_guardians;
      emergencyCustomThreshold = active.threshold;
    }
  } else {
    emergencyCustomTotal = 3;
    emergencyCustomThreshold = 2;
  }
  byId("emergency-cooldown-hours").value = String(active ? active.cooldown_hours : 48);
  byId("emergency-owner-label").value = active?.owner_display_name || activeProfileTitle();
  byId("emergency-verification-question").value = active?.verification_question || "";
  byId("emergency-setup-error").hidden = true;
  byId("emergency-setup-error").textContent = "";
  setEmergencySetupMode(initialMode);
  openModal("emergency-setup-modal", "emergency-setup-form");
}

/**
 * Renders the newly minted `CYGI1-...` Guardian Passes inside `#emergency-invites-modal` with
 * per-contact `.coyote-guardian` save and concealed clipboard copy actions.
 * Inputs: None.
 * @returns {void} Populates `#emergency-issued-invites-list`.
 */
function renderIssuedGuardianInvitesModal() {
  const list = byId("emergency-issued-invites-list");
  if (!list) return;
  clearChildren(list);
  for (const invite of issuedGuardianInvites) {
    const card = document.createElement("div");
    card.className = "card slot-card";
    const info = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = `Contact #${invite.guardian_index} · ${invite.label}`;
    const fp = document.createElement("p");
    fp.className = "fingerprint";
    fp.textContent = formatGroupedFingerprint(invite.fingerprint);
    const statusPill = makeBadge("Not yet exported");
    info.append(title, fp, statusPill);

    const actions = document.createElement("div");
    actions.className = "security-actions";
    const slug = String(invite.label || `contact-${invite.guardian_index}`)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "") || `contact-${invite.guardian_index}`;
    const saveBtn = makeButton("Save Guardian Pass (.coyote-guardian)…", async () => {
      const tokenToSave = invite.invite_token;
      if (!tokenToSave) return;
      const epoch = workspaceEpoch;
      const outPath = await invoke("choose_save_file", {
        defaultName: `${slug}.coyote-guardian`,
        prompt: `Save sealed Guardian Pass for ${invite.label} — outside your Vault Data Folder`,
        enforceDefaultExtension: true
      });
      if (!outPath || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "emergency-invites-modal") return;
      try {
        await invoke("save_guardian_invite", {
          inviteToken: tokenToSave,
          outPath
        });
        if (epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "emergency-invites-modal") return;
        saveBtn.textContent = "Saved (.coyote-guardian)";
        statusPill.textContent = "Saved to file";
        statusPill.classList.add("ready-badge");
        notify(`Guardian Pass saved for ${invite.label}.`);
      } catch (error) {
        if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
        notify(friendlyError(error), true);
      }
    }, "primary");
    const copyBtn = makeButton("Copy Invite Code", async () => {
      if (!invite.invite_token || sessionState !== "unlocked" || activeModal !== "emergency-invites-modal") return;
      await copy_secret(
        invite.invite_token,
        `Guardian Pass invite code for ${invite.label} copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`
      );
      statusPill.textContent = "Copied to clipboard";
      statusPill.classList.add("ready-badge");
    }, "secondary");
    actions.append(saveBtn, copyBtn);
    card.append(info, actions);
    list.append(card);
  }
}

/**
 * Validates all visible contact slots in `#emergency-setup-form`, submits
 * `configure_emergency_recovery` with non-biometric human Step-Up credentials, updates the owner
 * card, and opens `#emergency-invites-modal` to export per-contact `.coyote-guardian` passes.
 * @param {Event} event - Form submit event.
 * @returns {Promise<void>} Resolves once configuration succeeds or displays an inline error.
 */
async function handleEmergencySetupSubmit(event) {
  event.preventDefault();
  const { threshold, total } = resolveEmergencySetupQuorum();
  const seenFingerprints = new Set();
  const guardians = [];
  for (let idx = 0; idx < total; idx += 1) {
    const slot = emergencySetupSlots[idx];
    const label = String(slot?.label || "").trim();
    if (!label) {
      formError("emergency-setup-error", `Enter a name for Trusted Contact #${idx + 1}.`);
      return;
    }
    if (!slot?.publicKey || !slot?.fingerprint) {
      formError("emergency-setup-error", `Load a .coyote-contact card for ${label}.`);
      return;
    }
    if (currentStatus?.public_key_fingerprint && slot.fingerprint === currentStatus.public_key_fingerprint) {
      formError("emergency-setup-error", "You cannot enroll your own vault as its own trusted contact.");
      return;
    }
    if (seenFingerprints.has(slot.fingerprint)) {
      formError("emergency-setup-error", "Each trusted contact must have a distinct Coyote public key.");
      return;
    }
    if (!slot.verified) {
      formError("emergency-setup-error", `Confirm that you verified ${label}'s 32-character fingerprint.`);
      return;
    }
    seenFingerprints.add(slot.fingerprint);
    guardians.push({
      label,
      public_key: slot.publicKey
    });
  }
  const cooldownHours = Number(byId("emergency-cooldown-hours").value);
  const ownerDisplayName = optional(byId("emergency-owner-label").value);
  const verificationQuestion = optional(byId("emergency-verification-question").value);
  await runForm(event.target, "Sealing 512 KiB Emergency Capsule…", async () => {
    const epoch = workspaceEpoch;
    const response = await invoke("configure_emergency_recovery", {
      ownerDisplayName,
      threshold,
      cooldownHours,
      verificationQuestion,
      guardians,
      ...currentAuthArgs()
    });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    emergencyStatusState = response.status;
    issuedGuardianInvites = Array.isArray(response.invites) ? response.invites : [];
    renderEmergencyOwnerCard();
    await syncGenerationAfterLocalMutation();
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    closeModal(true);
    renderIssuedGuardianInvitesModal();
    openModal("emergency-invites-modal");
    notify("Emergency Capsule published to your Vault Data Folder. Export each contact's sealed Guardian Pass.");
  });
}

/**
 * Opens `#emergency-disable-modal` with `#current-auth-fields` mounted for human Step-Up.
 * Inputs: None.
 * @returns {void} Opens `#emergency-disable-modal`.
 */
function openEmergencyDisableModal() {
  if (sessionState !== "unlocked") return;
  openModal("emergency-disable-modal", "emergency-disable-form");
}

/**
 * Submits `disable_emergency_recovery` with non-biometric human Step-Up credentials and refreshes
 * the owner card.
 * @param {Event} event - Form submit event.
 * @returns {Promise<void>} Resolves after disabling Emergency Recovery.
 */
async function handleEmergencyDisableSubmit(event) {
  event.preventDefault();
  await runForm(event.target, "Retiring Emergency Capsule…", async () => {
    const epoch = workspaceEpoch;
    const response = await invoke("disable_emergency_recovery", { ...currentAuthArgs() });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    emergencyStatusState = response.status;
    closeModal();
    renderEmergencyOwnerCard();
    await syncGenerationAfterLocalMutation();
    notify("Trusted Contact Emergency Recovery disabled.");
  });
}

/**
 * Imports a `.coyote-guardian` file via native file picker and `accept_guardian_invite_from_path`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after storing the `GuardianPass` and refreshing the list.
 */
async function acceptGuardianPassFromFile() {
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const inputPath = await invoke("choose_file", {
    prompt: "Choose a Coyote Guardian Pass (.coyote-guardian)"
  });
  if (!inputPath || epoch !== workspaceEpoch || sessionState !== "unlocked") return;
  try {
    const response = await invoke("accept_guardian_invite_from_path", { inputPath });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    await Promise.all([refreshEmergencyRecovery(), syncGenerationAfterLocalMutation()]);
    notify(`Guardian Pass accepted for ${response.pass.owner_display_name} (Contact #${response.pass.guardian_index}).`);
  } catch (error) {
    notify(friendlyError(error), true);
  }
}

/**
 * Opens `#accept-guardian-pass-modal` for pasting an armored `CYGI1-...` Guardian Invite code.
 * Inputs: None.
 * @returns {void} Clears input/errors and opens `#accept-guardian-pass-modal`.
 */
function openPasteGuardianPassModal() {
  if (sessionState !== "unlocked") return;
  byId("accept-guardian-token-input").value = "";
  byId("accept-guardian-error").hidden = true;
  byId("accept-guardian-error").textContent = "";
  openModal("accept-guardian-pass-modal");
}

/**
 * Submits `accept_guardian_invite` from `#accept-guardian-pass-form` and refreshes held passes.
 * @param {Event} event - Form submit event.
 * @returns {Promise<void>} Resolves once the pasted Guardian Pass is accepted.
 */
async function handleAcceptGuardianPassSubmit(event) {
  event.preventDefault();
  const inviteToken = byId("accept-guardian-token-input").value.trim();
  if (!inviteToken) {
    formError("accept-guardian-error", "Paste a CYGI1 Guardian Pass invite code.");
    return;
  }
  await runForm(event.target, "Decrypting Guardian Pass…", async () => {
    const epoch = workspaceEpoch;
    const response = await invoke("accept_guardian_invite", { inviteToken });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    closeModal();
    await Promise.all([refreshEmergencyRecovery(), syncGenerationAfterLocalMutation()]);
    notify(`Guardian Pass accepted for ${response.pass.owner_display_name} (Contact #${response.pass.guardian_index}).`);
  });
}

/**
 * Deletes a stored Guardian Pass (`passId`) from the active vault and refreshes `#guardian-pass-list`.
 * @param {string} passId - Target `GuardianPass` UUID.
 * @returns {Promise<void>} Resolves once the pass is deleted.
 */
async function deleteGuardianPassById(passId) {
  if (sessionState !== "unlocked" || !passId) return;
  const epoch = workspaceEpoch;
  try {
    await invoke("delete_guardian_pass", { passId });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    await Promise.all([refreshEmergencyRecovery(), syncGenerationAfterLocalMutation()]);
    notify("Guardian Pass removed from your vault.");
  } catch (error) {
    notify(friendlyError(error), true);
  }
}

/**
 * Looks up the currently selected `GuardianPassView` for `activeGuardianPassId`.
 * Inputs: None.
 * @returns {Object|null} Active `GuardianPassView` or `null`.
 */
function findActiveGuardianPass() {
  if (!activeGuardianPassId) return null;
  return guardianPassesState.find((entry) => entry.pass_id === activeGuardianPassId) || null;
}

/**
 * Annotates a daemon `PendingGuardianClaimView` with a local receipt timestamp so live countdowns
 * enforce both `remaining_seconds` (daemon monotonic timer) and `unlocks_at_unix`.
 * @param {Object|null|undefined} claim - `PendingGuardianClaimView` returned by `coyoted`.
 * @returns {Object|null} Annotated claim view or `null`.
 */
function stampGuardianClaimFetchedAt(claim) {
  if (!claim || typeof claim !== "object") return null;
  claim._fetchedAtMs = Date.now();
  return claim;
}

/**
 * Stamps `_fetchedAtMs` onto `pass.active_claim` when hydrating `GuardianPassView` records.
 * @param {Object|null|undefined} pass - `GuardianPassView` returned by `coyoted`.
 * @returns {Object|null} Annotated `GuardianPassView` or `null`.
 */
function stampGuardianPassFetchedAt(pass) {
  if (pass?.active_claim) stampGuardianClaimFetchedAt(pass.active_claim);
  return pass || null;
}

/**
 * Computes the live remaining waiting-timer seconds for an active guardian claim, taking the
 * maximum of `coyoted`'s monotonic `remaining_seconds` countdown and client `unlocks_at_unix`.
 * @param {Object|null} claim - `PendingGuardianClaimView` from pass or inspection state.
 * @returns {number} Remaining seconds (`0` when ready or absent).
 */
function claimRemainingSeconds(claim) {
  if (!claim) return 0;
  if (claim.ready && Number(claim.remaining_seconds || 0) === 0) {
    return 0;
  }
  const fetchedAtMs = Number(claim._fetchedAtMs || 0);
  const elapsedSecs = fetchedAtMs > 0 ? Math.max(0, Math.floor((Date.now() - fetchedAtMs) / 1000)) : 0;
  const byDaemon = Math.max(0, Number(claim.remaining_seconds || 0) - elapsedSecs);
  const byClock = Math.max(0, Number(claim.unlocks_at_unix || 0) - Math.floor(Date.now() / 1000));
  return Math.max(byDaemon, byClock);
}

/**
 * Switches the post-timer release tab inside `#guardian-approval-modal` between `"locator"`
 * (`Step A · Copy Locator Token (CYEL1)`) and `"share"` (`Step B · Copy Recovery Code (CYRS1)`).
 * @param {string} step - `"locator"` or `"share"`.
 * @returns {void} Updates tab classes, Step B ticket input visibility, and primary action button state.
 */
function setGuardianReleaseStep(step) {
  guardianReleaseStep = step === "share" ? "share" : "locator";
  const locTab = byId("guardian-step-locator-tab");
  const shareTab = byId("guardian-step-share-tab");
  const isLocator = guardianReleaseStep === "locator";
  if (locTab && shareTab) {
    locTab.classList.toggle("active", isLocator);
    locTab.setAttribute("aria-selected", String(isLocator));
    shareTab.classList.toggle("active", !isLocator);
    shareTab.setAttribute("aria-selected", String(!isLocator));
  }
  byId("guardian-step-locator-desc").hidden = byId("guardian-release-tabs").hidden || !isLocator;
  byId("guardian-step-share-fields").hidden = byId("guardian-release-tabs").hidden || isLocator;
  syncGuardianApprovalActionState();
}

/**
 * Updates the waiting-timer countdown banner, release tabs, 1-click cancel button, and primary
 * Step-Up submit button inside `#guardian-approval-modal`.
 * Inputs: None.
 * @returns {void} Synchronizes `#guardian-approval-modal` timer and submit button state.
 */
function syncGuardianApprovalActionState() {
  const pass = findActiveGuardianPass();
  if (!pass) return;
  const inspection = guardianInspectionState;
  const rawRequestToken = byId("guardian-request-token").value.trim();
  const hasUnverifiedRequestInput = Boolean(rawRequestToken) && (!inspection || guardianInspectedToken !== rawRequestToken);
  const claim = (inspection && inspection.matches_active_claim ? inspection.active_claim : null) || pass.active_claim || null;
  const hasInspectedRequest = Boolean(inspection) && !hasUnverifiedRequestInput;
  const matchesClaim = Boolean(claim && !hasUnverifiedRequestInput && (!hasInspectedRequest || inspection.matches_active_claim));
  const cooldownHours = Number(pass.cooldown_hours || 0);
  const remaining = matchesClaim ? claimRemainingSeconds(claim) : 0;
  const timerReady = matchesClaim && remaining === 0;
  const immediateMode = cooldownHours === 0 && !hasUnverifiedRequestInput && (hasInspectedRequest || Boolean(claim));

  const banner = byId("guardian-timer-banner");
  const headline = byId("guardian-timer-headline");
  const detail = byId("guardian-timer-detail");
  const cancelBtn = byId("cancel-guardian-claim-btn");
  const releaseTabs = byId("guardian-release-tabs");
  const submitBtn = byId("guardian-action-submit");
  const sasConfirmed = byId("guardian-sas-confirmed").checked;

  banner.classList.remove("counting", "ready");
  cancelBtn.hidden = !pass.active_claim;

  if (matchesClaim && remaining > 0) {
    banner.classList.add("counting");
    headline.textContent = `Ready in ${formatWaitingCountdown(remaining)}`;
    detail.textContent = `Mandatory ${cooldownHours}-hour waiting period unlocks ${new Date(claim.unlocks_at_unix * 1000).toLocaleString()}.`;
    releaseTabs.hidden = true;
    byId("guardian-step-locator-desc").hidden = true;
    byId("guardian-step-share-fields").hidden = true;
    submitBtn.textContent = `Waiting Timer Active · Ready in ${formatWaitingCountdown(remaining)}`;
    submitBtn.disabled = true;
    return;
  }

  if (timerReady || immediateMode) {
    banner.classList.add("ready");
    headline.textContent = cooldownHours > 0
      ? `${cooldownHours}-hour waiting period complete`
      : "Immediate approval enabled after live-call check";
    detail.textContent = "Step A provides the Locator Token (needed from any 1 contact). Step B unwraps your recovery share once your contact sends their CYEC1 ticket (zero second wait).";
    releaseTabs.hidden = false;
    const isLocator = guardianReleaseStep === "locator";
    byId("guardian-step-locator-desc").hidden = !isLocator;
    byId("guardian-step-share-fields").hidden = isLocator;
    if (isLocator) {
      const hasReqToken = Boolean(byId("guardian-request-token").value.trim());
      submitBtn.textContent = hasReqToken
        ? "Verify Master Password & Copy Locator Token (CYEL1)"
        : "Paste CYER1 Request Code Above for Step A (or Select Step B)";
      submitBtn.disabled = !sasConfirmed || !hasReqToken;
    } else {
      const hasChallenge = Boolean(byId("guardian-challenge-token").value.trim());
      const hasVerifiedReq = Boolean(byId("guardian-request-token").value.trim()) && hasInspectedRequest;
      const canStartAndApprove = matchesClaim || (cooldownHours === 0 && hasVerifiedReq);
      submitBtn.textContent = "Verify Master Password & Copy Recovery Code (CYRS1)";
      submitBtn.disabled = !sasConfirmed || !hasChallenge || !canStartAndApprove;
    }
    return;
  }

  releaseTabs.hidden = true;
  byId("guardian-step-locator-desc").hidden = true;
  byId("guardian-step-share-fields").hidden = true;
  headline.textContent = `${cooldownHours}-hour mandatory waiting period required`;
  detail.textContent = pass.active_claim && hasInspectedRequest && !inspection.matches_active_claim
    ? "This request carries a different recovery key; starting its timer will replace the previous pending claim."
    : `Confirm all 4 Safety Phrase words on a live call before starting the ${cooldownHours}-hour waiting timer.`;
  submitBtn.textContent = `Verify Master Password & Start ${cooldownHours}-Hour Waiting Timer`;
  submitBtn.disabled = !sasConfirmed || !hasInspectedRequest;
}

/**
 * Renders the 4-Word Safety Phrase, requester note, optional owner verification question, and
 * countdown controls inside `#guardian-approval-modal` from `guardianInspectionState` or an
 * existing `pass.active_claim`.
 * Inputs: None.
 * @returns {void} Updates `#guardian-inspection-panel` visibility and contents.
 */
function renderGuardianInspectionPanel() {
  const pass = findActiveGuardianPass();
  if (!pass) return;
  const inspection = guardianInspectionState;
  const claim = pass.active_claim;
  const rawRequestToken = byId("guardian-request-token").value.trim();
  const hasUnverifiedRequestInput = Boolean(rawRequestToken) && (!inspection || guardianInspectedToken !== rawRequestToken);
  const panel = byId("guardian-inspection-panel");
  const sasCard = byId("guardian-sas-card");
  const sasConfirm = byId("guardian-sas-confirmed");
  if ((!inspection && !claim) || (hasUnverifiedRequestInput && !claim)) {
    byId("guardian-sas-phrase").textContent = "";
    byId("guardian-requester-note").textContent = "";
    byId("guardian-requester-note").hidden = true;
    byId("guardian-verification-question-text").textContent = "";
    byId("guardian-verification-question-box").hidden = true;
    if (sasCard) sasCard.hidden = false;
    sasConfirm.checked = false;
    sasConfirm.disabled = false;
    panel.hidden = true;
    byId("guardian-action-submit").disabled = true;
    return;
  }
  panel.hidden = false;
  if (hasUnverifiedRequestInput && claim) {
    byId("guardian-sas-phrase").textContent = "";
    if (sasCard) sasCard.hidden = true;
    byId("guardian-requester-note").textContent = "";
    byId("guardian-requester-note").hidden = true;
    sasConfirm.checked = false;
    sasConfirm.disabled = true;
  } else {
    if (sasCard) sasCard.hidden = false;
    sasConfirm.disabled = false;
    const sasWords = inspection?.sas_words || claim?.sas_words || [];
    byId("guardian-sas-phrase").textContent = sasWords.join(" · ");
    const noteText = inspection?.requester_note || claim?.requester_note || "";
    const noteEl = byId("guardian-requester-note");
    noteEl.hidden = !noteText;
    noteEl.textContent = noteText ? `Note from requester: "${noteText}"` : "";
  }

  const question = (!hasUnverifiedRequestInput && inspection?.verification_question) || pass.verification_question || "";
  const qBox = byId("guardian-verification-question-box");
  qBox.hidden = !question;
  byId("guardian-verification-question-text").textContent = question;
  syncGuardianApprovalActionState();
}

/**
 * Opens `#guardian-approval-modal` for Guardian Pass `passId`, starting a foreground 1-second
 * countdown ticker while the modal is open and mounting `#current-auth-fields` into
 * `#guardian-action-form`.
 * @param {string} passId - Target `GuardianPass` UUID.
 * @returns {void} Configures and opens `#guardian-approval-modal`.
 */
function openGuardianApprovalModal(passId) {
  if (sessionState !== "unlocked") return;
  activeGuardianPassId = passId;
  const pass = findActiveGuardianPass();
  if (!pass) return;
  guardianInspectSeq += 1;
  guardianInspectedToken = "";
  guardianInspectionState = null;
  guardianReleaseStep = "locator";
  byId("guardian-request-token").value = "";
  byId("guardian-challenge-token").value = "";
  byId("guardian-issued-token").value = "";
  byId("guardian-issued-token-box").hidden = true;
  byId("guardian-sas-confirmed").checked = false;
  byId("guardian-approval-error").hidden = true;
  byId("guardian-approval-error").textContent = "";
  byId("guardian-approval-threshold-badge").textContent = `${pass.threshold} of ${pass.total_guardians} Trusted Contact${pass.total_guardians === 1 ? "" : "s"}`;
  byId("guardian-approval-owner").textContent = `Helping recover: ${pass.owner_display_name} (Pass #${pass.guardian_index})`;
  renderGuardianInspectionPanel();
  setGuardianReleaseStep("locator");
  stopGuardianCountdownTimer();
  guardianCountdownTimer = setInterval(() => {
    if (activeModal !== "guardian-approval-modal" || sessionState !== "unlocked") {
      stopGuardianCountdownTimer();
      return;
    }
    syncGuardianApprovalActionState();
  }, 1000);
  openModal("guardian-approval-modal", "guardian-action-form");
}

/**
 * Inspects the pasted `CYER1-...` recovery request in `#guardian-request-token` via
 * `inspect_emergency_recovery_request` and displays the 4-Word Safety Phrase.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once inspection state is rendered.
 */
async function inspectCurrentGuardianRequest() {
  if (sessionState !== "unlocked" || !activeGuardianPassId) return;
  const requestToken = byId("guardian-request-token").value.trim();
  if (!requestToken) {
    formError("guardian-approval-error", "Paste or load a CYER1 recovery request code first.");
    return;
  }
  const epoch = workspaceEpoch;
  const seq = ++guardianInspectSeq;
  const targetPassId = activeGuardianPassId;
  guardianInspectedToken = "";
  guardianInspectionState = null;
  byId("guardian-sas-confirmed").checked = false;
  byId("guardian-issued-token").value = "";
  byId("guardian-issued-token-box").hidden = true;
  renderGuardianInspectionPanel();
  try {
    const response = await invoke("inspect_emergency_recovery_request", {
      passId: targetPassId,
      requestToken
    });
    if (
      epoch !== workspaceEpoch
      || seq !== guardianInspectSeq
      || sessionState !== "unlocked"
      || activeGuardianPassId !== targetPassId
      || activeModal !== "guardian-approval-modal"
      || byId("guardian-request-token").value.trim() !== requestToken
    ) {
      return;
    }
    if (response?.inspection?.active_claim) {
      stampGuardianClaimFetchedAt(response.inspection.active_claim);
    }
    guardianInspectionState = response.inspection;
    guardianInspectedToken = requestToken;
    byId("guardian-sas-confirmed").checked = false;
    byId("guardian-issued-token").value = "";
    byId("guardian-issued-token-box").hidden = true;
    byId("guardian-approval-error").hidden = true;
    renderGuardianInspectionPanel();
  } catch (error) {
    if (seq !== guardianInspectSeq || activeModal !== "guardian-approval-modal") return;
    formError("guardian-approval-error", friendlyError(error));
  }
}

/**
 * Loads a `CYER1-...` recovery request file into `#guardian-request-token` via native picker and
 * immediately runs `inspectCurrentGuardianRequest()`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after loading and inspecting the request file.
 */
async function loadGuardianRequestFile() {
  if (sessionState !== "unlocked" || !activeGuardianPassId) return;
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_file", { prompt: "Choose a Coyote Recovery Request file (CYER1)" });
  if (!selected || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "guardian-approval-modal") return;
  try {
    const token = await invoke("read_emergency_token_file", { path: selected });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "guardian-approval-modal") return;
    byId("guardian-request-token").value = token;
    await inspectCurrentGuardianRequest();
  } catch (error) {
    formError("guardian-approval-error", friendlyError(error));
  }
}

/**
 * Loads a Step-2 `CYEC1-...` per-contact challenge ticket file into `#guardian-challenge-token`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after reading the challenge ticket file.
 */
async function loadGuardianChallengeFile() {
  if (sessionState !== "unlocked" || !activeGuardianPassId) return;
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_file", { prompt: "Choose your Coyote Contact Ticket file (CYEC1)" });
  if (!selected || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "guardian-approval-modal") return;
  try {
    const token = await invoke("read_emergency_token_file", { path: selected });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "guardian-approval-modal") return;
    byId("guardian-challenge-token").value = token;
    byId("guardian-approval-error").hidden = true;
    syncGuardianApprovalActionState();
  } catch (error) {
    formError("guardian-approval-error", friendlyError(error));
  }
}

/**
 * Cancels the active waiting-timer recovery claim on `activeGuardianPassId` in 1 click without
 * requiring Step-Up authentication.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after cancelling the claim and refreshing pass state.
 */
async function cancelCurrentGuardianClaim() {
  if (sessionState !== "unlocked" || !activeGuardianPassId) return;
  const epoch = workspaceEpoch;
  const passId = activeGuardianPassId;
  try {
    const response = await invoke("cancel_guardian_recovery_claim", { passId });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    const idx = guardianPassesState.findIndex((entry) => entry.pass_id === passId);
    if (idx >= 0 && response?.pass) guardianPassesState[idx] = response.pass;
    if (guardianInspectionState) {
      guardianInspectionState.active_claim = null;
      guardianInspectionState.matches_active_claim = false;
    }
    byId("guardian-issued-token").value = "";
    byId("guardian-issued-token-box").hidden = true;
    renderGuardianPassesCard();
    renderGuardianInspectionPanel();
    await syncGenerationAfterLocalMutation();
    notify("Recovery request cancelled. Zero tokens or shares were released.");
  } catch (error) {
    formError("guardian-approval-error", friendlyError(error));
  }
}

/**
 * Handles `#guardian-action-form` submission across all three guardian approval modes (starting
 * the waiting timer, exporting Step-A `CYEL1` Locator Token, or approving Step-B `CYRS1` Recovery
 * Code) using human Step-Up credentials.
 * @param {Event} event - Form submit event.
 * @returns {Promise<void>} Resolves once the daemon operation completes and updates the modal.
 */
async function handleGuardianActionSubmit(event) {
  event.preventDefault();
  const pass = findActiveGuardianPass();
  if (!pass || sessionState !== "unlocked") return;
  if (!byId("guardian-sas-confirmed").checked) {
    formError("guardian-approval-error", "Confirm the 4-Word Safety Phrase on a live call before proceeding.");
    return;
  }
  const passId = pass.pass_id;
  const inspection = guardianInspectionState;
  const requestToken = byId("guardian-request-token").value.trim();
  const hasUnverifiedRequestInput = Boolean(requestToken) && (!inspection || guardianInspectedToken !== requestToken);
  if (hasUnverifiedRequestInput) {
    formError("guardian-approval-error", "Verify the pasted CYER1 recovery request code and confirm its 4-Word Safety Phrase first.");
    return;
  }
  const claim = (inspection && inspection.matches_active_claim ? inspection.active_claim : null) || pass.active_claim || null;
  const matchesClaim = Boolean(claim && (!inspection || inspection.matches_active_claim));
  const cooldownHours = Number(pass.cooldown_hours || 0);
  const remaining = matchesClaim ? claimRemainingSeconds(claim) : 0;
  const timerReady = matchesClaim && remaining === 0;
  const immediateMode = cooldownHours === 0 && (Boolean(inspection) || Boolean(claim));

  if (!timerReady && !immediateMode) {
    if (!requestToken || !inspection || guardianInspectedToken !== requestToken) {
      formError("guardian-approval-error", "Verify the pasted CYER1 recovery request code and confirm its 4-Word Safety Phrase first.");
      return;
    }
    await runForm(event.target, "Starting waiting timer…", async () => {
      const epoch = workspaceEpoch;
      const response = await invoke("start_guardian_recovery_claim", {
        passId,
        requestToken,
        ...currentAuthArgs()
      });
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      const idx = guardianPassesState.findIndex((entry) => entry.pass_id === passId);
      if (idx >= 0 && response?.pass) guardianPassesState[idx] = stampGuardianPassFetchedAt(response.pass);
      if (guardianInspectionState && response?.pass?.active_claim) {
        guardianInspectionState.active_claim = response.pass.active_claim;
        guardianInspectionState.matches_active_claim = true;
      }
      byId("current-password").value = "";
      renderGuardianPassesCard();
      await syncGenerationAfterLocalMutation();
      notify(`${cooldownHours}-hour waiting timer started.`);
    });
    if (activeModal === "guardian-approval-modal" && sessionState === "unlocked") {
      renderGuardianInspectionPanel();
    }
    return;
  }

  if (guardianReleaseStep === "locator") {
    if (!requestToken || (Boolean(inspection) && guardianInspectedToken !== requestToken)) {
      formError("guardian-approval-error", "Paste and verify the CYER1 recovery request code to seal the Locator Token.");
      return;
    }
    await runForm(event.target, "Sealing Locator Token…", async () => {
      const epoch = workspaceEpoch;
      const auth = currentAuthArgs();
      if (!matchesClaim && cooldownHours === 0) {
        if (!inspection || guardianInspectedToken !== requestToken) {
          throw new Error("Verify the CYER1 recovery request code and confirm its 4-Word Safety Phrase first.");
        }
        const started = await invoke("start_guardian_recovery_claim", {
          passId,
          requestToken,
          ...auth
        });
        if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
        const idx = guardianPassesState.findIndex((entry) => entry.pass_id === passId);
        if (idx >= 0 && started?.pass) guardianPassesState[idx] = stampGuardianPassFetchedAt(started.pass);
        if (guardianInspectionState && started?.pass?.active_claim) {
          guardianInspectionState.active_claim = started.pass.active_claim;
          guardianInspectionState.matches_active_claim = true;
        }
      }
      const issued = await invoke("export_guardian_locator_token", {
        passId,
        requestToken,
        ...auth
      });
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      byId("current-password").value = "";
      byId("guardian-issued-token-label").textContent = "STEP A · LOCATOR TOKEN (CYEL1) READY";
      byId("guardian-issued-token").value = issued.token;
      byId("guardian-issued-token-box").hidden = false;
      renderGuardianPassesCard();
      await syncGenerationAfterLocalMutation();
      await copy_secret(
        issued.token,
        `Locator Token (CYEL1) copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`
      );
    });
    if (activeModal === "guardian-approval-modal" && sessionState === "unlocked") {
      renderGuardianInspectionPanel();
    }
    return;
  }

  const challengeToken = byId("guardian-challenge-token").value.trim();
  if (!challengeToken) {
    formError("guardian-approval-error", "Paste your contact's Step-2 CYEC1 ticket first.");
    return;
  }
  if (!matchesClaim && !(cooldownHours === 0 && requestToken && inspection && guardianInspectedToken === requestToken)) {
    formError("guardian-approval-error", "Paste and verify the CYER1 recovery request code (and confirm the 4-Word Safety Phrase) before approving a recovery share.");
    return;
  }
  await runForm(event.target, "Sealing Recovery Code…", async () => {
    const epoch = workspaceEpoch;
    const auth = currentAuthArgs();
    if (!matchesClaim && cooldownHours === 0 && requestToken) {
      if (!inspection || guardianInspectedToken !== requestToken) {
        throw new Error("Verify the CYER1 recovery request code and confirm its 4-Word Safety Phrase first.");
      }
      const started = await invoke("start_guardian_recovery_claim", {
        passId,
        requestToken,
        ...auth
      });
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      const idx = guardianPassesState.findIndex((entry) => entry.pass_id === passId);
      if (idx >= 0 && started?.pass) guardianPassesState[idx] = stampGuardianPassFetchedAt(started.pass);
      if (guardianInspectionState && started?.pass?.active_claim) {
        guardianInspectionState.active_claim = started.pass.active_claim;
        guardianInspectionState.matches_active_claim = true;
      }
    }
    const issued = await invoke("approve_guardian_recovery_share", {
      passId,
      challengeToken,
      ...auth
    });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    byId("current-password").value = "";
    byId("guardian-issued-token-label").textContent = "STEP B · RECOVERY CODE (CYRS1) READY";
    byId("guardian-issued-token").value = issued.token;
    byId("guardian-issued-token-box").hidden = false;
    await syncGenerationAfterLocalMutation();
    await copy_secret(
      issued.token,
      `Recovery Code (CYRS1) copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`
    );
  });
  if (activeModal === "guardian-approval-modal" && sessionState === "unlocked") {
    renderGuardianInspectionPanel();
  }
}

/**
 * Copies the issued `CYEL1-...` or `CYRS1-...` token from `#guardian-issued-token` into the
 * concealed OS clipboard.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the token is copied.
 */
async function copyGuardianIssuedToken() {
  const token = byId("guardian-issued-token").value.trim();
  if (!token) return;
  await copy_secret(
    token,
    `Token copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`
  );
}

/**
 * Saves the issued `CYEL1-...` or `CYRS1-...` token from `#guardian-issued-token` to an external
 * file via `save_emergency_token_file`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after writing the token file.
 */
async function saveGuardianIssuedToken() {
  if (sessionState !== "unlocked" || activeModal !== "guardian-approval-modal") return;
  const token = byId("guardian-issued-token").value.trim();
  if (!token) return;
  const epoch = workspaceEpoch;
  const defaultName = token.startsWith("CYEL1-") ? "coyote-locator-reply.txt" : "coyote-recovery-share.txt";
  const outPath = await invoke("choose_save_file", {
    defaultName,
    prompt: "Save emergency recovery token file — outside your Vault Data Folder",
    enforceDefaultExtension: true
  });
  if (!outPath || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "guardian-approval-modal") return;
  if (byId("guardian-issued-token").value.trim() !== token) return;
  try {
    await invoke("save_emergency_token_file", { token, outPath });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    notify("Emergency token file saved.");
  } catch (error) {
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    notify(friendlyError(error), true);
  }
}

/**
 * Synchronizes the disabled state of `#complete-emergency-recovery-submit` based on threshold
 * share readiness (`emergencyCeremonyState?.ready_to_complete`) and new Master Password presence.
 * Inputs: None.
 * @returns {void} Updates `#complete-emergency-recovery-submit.disabled`.
 */
function syncEmergencyCompleteSubmitState() {
  const ready = Boolean(emergencyCeremonyState?.active && emergencyCeremonyState?.ready_to_complete);
  const pw = byId("emergency-new-password").value;
  const confirmPw = byId("emergency-confirm-password").value;
  byId("complete-emergency-recovery-submit").disabled = !ready || !pw || pw !== confirmPw;
}

/**
 * Renders the 3-step clean-device recovery wizard (`#emergency-recover-modal`) from
 * `emergencyCeremonyState`, restoring any saved `data_dir`, 4-Word Safety Phrase, `CYEC1` contact
 * ticket cards, and `k of t` share collection counters across restarts.
 * @param {Object|null} ceremony - `EmergencyCeremonyView` returned by `coyoted`.
 * @returns {void} Synchronizes all wizard step panels and challenge cards.
 */
function renderEmergencyCeremonyState(ceremony) {
  emergencyCeremonyState = ceremony && ceremony.active ? ceremony : null;
  const active = Boolean(emergencyCeremonyState);
  byId("cancel-emergency-ceremony-btn").hidden = !active;
  byId("emergency-ceremony-active-panel").hidden = !active;
  byId("emergency-recover-step2-form").hidden = !active;
  byId("begin-emergency-ceremony-submit").textContent = active
    ? "Start Over With Selected Folder"
    : "Generate Request Code & Safety Phrase";

  if (!active) {
    byId("recover-sas-phrase").textContent = "";
    clearChildren(byId("emergency-challenge-cards"));
    byId("emergency-recover-step3-panel").hidden = true;
    syncEmergencyCompleteSubmitState();
    return;
  }

  if (emergencyCeremonyState.data_dir) {
    setPathInput("emergency-recover-data-dir", emergencyCeremonyState.data_dir);
  }
  if (emergencyCeremonyState.requester_note != null) {
    byId("emergency-recover-note").value = emergencyCeremonyState.requester_note;
  }
  byId("recover-sas-phrase").textContent = (emergencyCeremonyState.sas_words || []).join(" · ");

  const cards = byId("emergency-challenge-cards");
  clearChildren(cards);
  for (const ch of emergencyCeremonyState.challenges || []) {
    const card = document.createElement("div");
    card.className = "card slot-card";
    const info = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = `Ticket for Contact #${ch.guardian_index}`;
    const fp = document.createElement("p");
    fp.className = "fingerprint";
    fp.textContent = `Contact key: ${formatGroupedFingerprint(ch.recipient_fingerprint)}`;
    info.append(title, fp);
    if (ch.reply_received) {
      info.append(makeBadge("Recovery code received", true));
    }
    const actions = document.createElement("div");
    actions.className = "security-actions";
    const copyBtn = makeButton(`Copy Ticket for Contact #${ch.guardian_index} (CYEC1)`, async () => {
      await copyPublicText(
        ch.challenge_token,
        `Ticket for Contact #${ch.guardian_index} (CYEC1) copied. Send it to Contact #${ch.guardian_index}.`
      );
    }, "primary");
    const saveBtn = makeButton("Save Ticket…", async () => {
      const epoch = workspaceEpoch;
      const outPath = await invoke("choose_save_file", {
        defaultName: `coyote-contact-${ch.guardian_index}-ticket.txt`,
        prompt: `Save Contact #${ch.guardian_index} Ticket (CYEC1) — outside your Vault Data Folder`,
        enforceDefaultExtension: true
      });
      if (!outPath || epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
      try {
        await invoke("save_emergency_token_file", { token: ch.challenge_token, outPath });
        if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
        notify(`Ticket saved for Contact #${ch.guardian_index}.`);
      } catch (error) {
        if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
        notify(friendlyError(error), true);
      }
    }, "secondary");
    actions.append(copyBtn, saveBtn);
    card.append(info, actions);
    cards.append(card);
  }

  const locatorApplied = Boolean(emergencyCeremonyState.locator_applied);
  byId("emergency-recover-step3-panel").hidden = !locatorApplied;
  if (locatorApplied) {
    const collected = (emergencyCeremonyState.collected_guardian_indices || []).length;
    const required = Number(emergencyCeremonyState.threshold || 1);
    const ready = Boolean(emergencyCeremonyState.ready_to_complete);
    const progress = byId("emergency-share-progress");
    progress.textContent = ready ? `${collected} of ${required} ready` : `${collected} of ${required} collected`;
    progress.classList.toggle("ready-badge", ready);
  }
  syncEmergencyCompleteSubmitState();
}

/**
 * Opens `#emergency-recover-modal` from `#connect-vault-modal`, configuring platform credential
 * store / biometric controls and resuming any saved `<state_dir>/emergency-recovery/active.bin`
 * ceremony automatically.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once `#emergency-recover-modal` is opened and hydrated.
 */
async function openEmergencyRecoverWizard() {
  const inheritedDir = pathValue("connect-data-dir") || findProfile(selectedProfileId())?.data_dir || inspection?.data_dir || "";
  const inheritedName = byId("connect-display-name").value || findProfile(selectedProfileId())?.display_name || "";
  closeModal(true);
  setPathInput("emergency-recover-data-dir", inheritedDir);
  byId("emergency-recover-note").value = "";
  byId("emergency-locator-input").value = "";
  byId("emergency-share-reply-input").value = "";
  byId("emergency-recover-display-name").value = inheritedName;
  byId("emergency-new-password").value = "";
  byId("emergency-confirm-password").value = "";
  const useKeychain = bootstrap.keychain_available !== false;
  byId("emergency-use-keychain").checked = useKeychain;
  byId("emergency-use-keychain").disabled = bootstrap.keychain_available === false;
  byId("emergency-use-keychain-label").textContent = `Seal new 512-bit Device Key in ${keychainName()}`;
  byId("emergency-manual-keyfile-row").hidden = useKeychain;
  setPathInput("emergency-new-keyfile", "");
  byId("emergency-biometric-row").hidden = !inspection?.biometric_available;
  byId("emergency-biometric-label").textContent = `Enable ${biometricName()} on this device`;
  byId("emergency-enable-biometric").checked = false;
  byId("emergency-recover-error").hidden = true;
  byId("emergency-recover-error").textContent = "";
  renderEmergencyCeremonyState(null);
  openModal("emergency-recover-modal");
  const epoch = workspaceEpoch;
  try {
    const resumed = await invoke("resume_emergency_recovery_ceremony");
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    renderEmergencyCeremonyState(resumed?.ceremony || null);
  } catch (_error) {
    // Keep Step 1 ready when no prior ceremony is saved.
  }
}

/**
 * Chooses the Vault Data Folder for `#emergency-recover-modal` Step 1 via native folder dialog.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after updating `#emergency-recover-data-dir`.
 */
async function chooseEmergencyRecoverFolder() {
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_folder", { prompt: "Choose your Coyote Vault Data Folder" });
  if (selected && epoch === workspaceEpoch && activeModal === "emergency-recover-modal") {
    setPathInput("emergency-recover-data-dir", selected);
    byId("emergency-recover-error").hidden = true;
  }
}

/**
 * Starts a new clean-device recovery ceremony via `begin_emergency_recovery_ceremony` and renders
 * the 4-Word Safety Phrase and `CYER1` Request Code controls.
 * @param {Event} event - Form submit event.
 * @returns {Promise<void>} Resolves once Step 1 ceremony state is persisted and rendered.
 */
async function handleBeginEmergencyCeremonySubmit(event) {
  event.preventDefault();
  const dataDir = pathValue("emergency-recover-data-dir");
  if (!dataDir) {
    formError("emergency-recover-error", "Choose your Coyote Vault Data Folder first.");
    return;
  }
  const epoch = workspaceEpoch;
  const submit = byId("begin-emergency-ceremony-submit");
  submit.disabled = true;
  try {
    const response = await invoke("begin_emergency_recovery_ceremony", {
      dataDir,
      requesterNote: optional(byId("emergency-recover-note").value)
    });
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    byId("emergency-recover-error").hidden = true;
    renderEmergencyCeremonyState(response.ceremony);
    refreshLockedCeremonyResumeBanner();
    notify("Recovery ceremony started. Send the CYER1 Request Code to your trusted contacts and read your 4-Word Safety Phrase on a live call.");
  } catch (error) {
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    formError("emergency-recover-error", friendlyError(error));
  } finally {
    submit.disabled = false;
  }
}

/**
 * Copies the active ceremony's `CYER1-...` Request Code to the clipboard.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once `CYER1` is copied.
 */
async function copyEmergencyRequestCode() {
  const token = emergencyCeremonyState?.request_token;
  if (!token) return;
  await copyPublicText(token, "Request Code (CYER1) copied. Send it to your trusted contacts.");
}

/**
 * Saves the active ceremony's `CYER1-...` Request Code to an external text file.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once the request file is written.
 */
async function saveEmergencyRequestFile() {
  const token = emergencyCeremonyState?.request_token;
  if (!token || activeModal !== "emergency-recover-modal") return;
  const epoch = workspaceEpoch;
  const outPath = await invoke("choose_save_file", {
    defaultName: "coyote-recovery-request.txt",
    prompt: "Save Recovery Request Code (CYER1) — outside your Vault Data Folder",
    enforceDefaultExtension: true
  });
  if (!outPath || epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
  try {
    await invoke("save_emergency_token_file", { token, outPath });
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    notify("Recovery Request file saved.");
  } catch (error) {
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    formError("emergency-recover-error", friendlyError(error));
  }
}

/**
 * Loads a `CYEL1-...` Locator Token file into `#emergency-locator-input`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after reading the Locator Token file.
 */
async function loadEmergencyLocatorFile() {
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_file", { prompt: "Choose a Locator Token file (CYEL1)" });
  if (!selected || epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
  try {
    const token = await invoke("read_emergency_token_file", { path: selected });
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    byId("emergency-locator-input").value = token;
    byId("emergency-recover-error").hidden = true;
  } catch (error) {
    formError("emergency-recover-error", friendlyError(error));
  }
}

/**
 * Applies a Step-2 `CYEL1-...` Locator Token via `apply_emergency_locator_token`, scanning
 * `data_dir` locally for `<0x07>.bin` and rendering per-contact `CYEC1` challenge cards.
 * @param {Event} event - Form submit event.
 * @returns {Promise<void>} Resolves once challenge cards are extracted and displayed.
 */
async function handleApplyEmergencyLocatorSubmit(event) {
  event.preventDefault();
  const locatorToken = byId("emergency-locator-input").value.trim();
  if (!locatorToken) {
    formError("emergency-recover-error", "Paste or load a CYEL1 Locator Token from any 1 trusted contact.");
    return;
  }
  const epoch = workspaceEpoch;
  const submit = byId("apply-emergency-locator-submit");
  submit.disabled = true;
  try {
    const response = await invoke("apply_emergency_locator_token", { locatorToken });
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    byId("emergency-locator-input").value = "";
    byId("emergency-recover-error").hidden = true;
    renderEmergencyCeremonyState(response.ceremony);
    refreshLockedCeremonyResumeBanner();
    notify("Emergency Capsule located locally. Copy each contact's CYEC1 ticket for Step 3.");
  } catch (error) {
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    formError("emergency-recover-error", friendlyError(error));
  } finally {
    submit.disabled = false;
  }
}

/**
 * Loads a Step-3 `CYRS1-...` Share Reply file into `#emergency-share-reply-input`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after reading the Share Reply file.
 */
async function loadEmergencyShareFile() {
  const epoch = workspaceEpoch;
  const selected = await invoke("choose_file", { prompt: "Choose a Contact Recovery Code file (CYRS1)" });
  if (!selected || epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
  try {
    const token = await invoke("read_emergency_token_file", { path: selected });
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    byId("emergency-share-reply-input").value = token;
    byId("emergency-recover-error").hidden = true;
  } catch (error) {
    formError("emergency-recover-error", friendlyError(error));
  }
}

/**
 * Submits a Step-3 `CYRS1-...` Share Reply token via `submit_emergency_share_reply` and updates
 * `k of t` progress.
 * @param {Event} event - Form submit event.
 * @returns {Promise<void>} Resolves once the share reply is validated and recorded.
 */
async function handleSubmitEmergencyShareSubmit(event) {
  event.preventDefault();
  const replyToken = byId("emergency-share-reply-input").value.trim();
  if (!replyToken) {
    formError("emergency-recover-error", "Paste or load a CYRS1 recovery code from a trusted contact.");
    return;
  }
  const epoch = workspaceEpoch;
  const submit = byId("submit-emergency-share-btn");
  submit.disabled = true;
  try {
    const response = await invoke("submit_emergency_share_reply", { replyToken });
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    byId("emergency-share-reply-input").value = "";
    byId("emergency-recover-error").hidden = true;
    renderEmergencyCeremonyState(response.ceremony);
    refreshLockedCeremonyResumeBanner();
    const collected = (response.ceremony?.collected_guardian_indices || []).length;
    const required = Number(response.ceremony?.threshold || 1);
    notify(response.ceremony?.ready_to_complete
      ? `All ${required} required recovery codes verified! Choose a new Master Password below.`
      : `Recovery code verified (${collected} of ${required} collected).`);
  } catch (error) {
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    formError("emergency-recover-error", friendlyError(error));
  } finally {
    submit.disabled = false;
  }
}

/**
 * Completes clean-device recovery via `complete_emergency_recovery`, cuts over to a fresh blind
 * sync channel + refreshed `0x07` capsule under the new Master Password, unlocks the recovered
 * workspace, and opens `#recovery-qr-preview-modal` in rotation-finalization mode so saving/closing
 * purges the old channel (`finalize_recovery_kit_rotation`).
 * @param {Event} event - Form submit event.
 * @returns {Promise<void>} Resolves once recovery cutover completes and the new CYQ1 sheet opens.
 */
async function handleCompleteEmergencyRecoverySubmit(event) {
  event.preventDefault();
  if (!emergencyCeremonyState?.ready_to_complete) {
    formError("emergency-recover-error", "Collect all required CYRS1 recovery codes before completing recovery.");
    return;
  }
  const newPassword = byId("emergency-new-password").value;
  if (!newPassword || newPassword !== byId("emergency-confirm-password").value) {
    formError("emergency-recover-error", "New Master Password entries must match.");
    return;
  }
  const rememberInKeychain = byId("emergency-use-keychain").checked;
  const keyfilePath = rememberInKeychain ? null : (pathValue("emergency-new-keyfile") || null);
  const biometricRequested = Boolean(byId("emergency-enable-biometric").checked);
  const submit = byId("complete-emergency-recovery-submit");
  submit.disabled = true;
  submit.textContent = "Reconstructing vault & rotating blind sync channel…";
  try {
    const response = await invoke("complete_emergency_recovery", {
      displayName: optional(byId("emergency-recover-display-name").value),
      newMasterPassword: newPassword,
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
    const postEpoch = workspaceEpoch;
    await Promise.all([refreshProfiles(), refreshStatus(), inspectSelectedProfile()]);
    if (postEpoch !== workspaceEpoch || sessionState !== "unlocked") return;
    pendingRotatedKitNeedsFinalize = true;
    if (!response.used_keychain && response.keyfile_path) {
      showEmergency({
        stored_in_keychain: false,
        keyfile_path: response.keyfile_path,
        recovery_qr: response.recovery_qr
      });
    } else {
      showRecoveryKit(response.recovery_qr);
    }
    notify(`Vault recovered (${response.imported_items} item(s), ${response.imported_files} encrypted file(s)). Save your new CYQ1 Recovery Kit to retire the old sync channel.`);
  } catch (error) {
    formError("emergency-recover-error", friendlyError(error));
  } finally {
    byId("emergency-new-password").value = "";
    byId("emergency-confirm-password").value = "";
    submit.textContent = "Recover Vault & Mint New CYQ1 Kit";
    syncEmergencyCompleteSubmitState();
  }
}

/**
 * Cancels the active clean-device recovery ceremony (`cancel_emergency_recovery_ceremony`),
 * zero-wiping `<state_dir>/emergency-recovery/active.bin` and resetting the wizard to Step 1.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once `active.bin` is cleared.
 */
async function cancelActiveEmergencyCeremony() {
  const epoch = workspaceEpoch;
  try {
    await invoke("cancel_emergency_recovery_ceremony");
    if (epoch !== workspaceEpoch) return;
    if (byId("emergency-resume-banner")) byId("emergency-resume-banner").hidden = true;
    if (activeModal === "emergency-recover-modal") {
      byId("emergency-locator-input").value = "";
      byId("emergency-share-reply-input").value = "";
      renderEmergencyCeremonyState(null);
    }
    notify("Saved recovery ceremony cleared from this device.");
  } catch (error) {
    if (epoch !== workspaceEpoch || activeModal !== "emergency-recover-modal") return;
    formError("emergency-recover-error", friendlyError(error));
  }
}

/**
 * Renders the paired Chrome and Firefox extensions roster inside Preferences (`#browser-extensions-card`).
 * Inputs: None.
 * @returns {void} Updates badge count, ticket display, and per-browser revoke buttons.
 */
function renderBrowserPairingsCard() {
  const badge = byId("browser-pairings-badge");
  const list = byId("browser-pairings-list");
  if (!badge || !list) return;
  clearChildren(list);
  const count = browserPairingsState.length;
  badge.textContent = `${count} paired`;
  badge.classList.toggle("ready-badge", count > 0);
  if (count === 0) {
    list.hidden = true;
    return;
  }
  for (const item of browserPairingsState) {
    const row = document.createElement("div");
    row.className = "card slot-card";
    const info = document.createElement("div");
    const title = document.createElement("strong");
    const familyLabel = item.browser_family === "firefox" ? "Firefox" : "Chromium";
    title.textContent = `${item.label} · ${familyLabel}`;
    const originText = document.createElement("p");
    originText.className = "fingerprint";
    originText.textContent = item.extension_origin;
    info.append(title, originText);
    const revokeBtn = document.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = "danger-subtle";
    revokeBtn.textContent = "Revoke";
    revokeBtn.addEventListener("click", () => {
      revokeBrowserPairingById(item.pairing_id);
    });
    row.append(info, revokeBtn);
    list.append(row);
  }
  list.hidden = false;
}

/**
 * Refreshes the paired browser extensions list from `coyoted` while unlocked.
 * Inputs: None.
 * @returns {Promise<void>} Resolves once `browserPairingsState` and `#browser-pairings-list` update.
 */
async function refreshBrowserPairings() {
  void refreshSshAgentStatus();
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const seq = ++browserPairingsRefreshSeq;
  try {
    const resp = await invoke("list_browser_pairings");
    if (epoch !== workspaceEpoch || seq !== browserPairingsRefreshSeq || sessionState !== "unlocked") return;
    browserPairingsState = Array.isArray(resp?.pairings) ? resp.pairings : [];
    renderBrowserPairingsCard();
  } catch (_error) {
    // Non-blocking background refresh.
  }
}

/**
 * Requests a 120-second 4-word EFF browser extension pairing code from `coyoted`.
 * @param {SubmitEvent} event - Submit event from `#browser-pairing-form`.
 * @returns {Promise<void>} Displays the issued pairing code inside `#browser-pairing-ticket-box`.
 */
async function handleBeginBrowserPairingSubmit(event) {
  event.preventDefault();
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const label = (byId("browser-pairing-label")?.value || "").trim() || "Browser Extension";
  try {
    const resp = await invoke("begin_browser_pairing", { label });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    activeBrowserPairingTicket = resp?.pairing_code || "";
    byId("browser-pairing-code-value").textContent = activeBrowserPairingTicket;
    byId("browser-pairing-ticket-meta").textContent = `Active for "${resp?.label || label}" · expires in 2 minutes (5-attempt limit).`;
    byId("browser-pairing-ticket-box").hidden = false;
    notify("4-word browser pairing code generated. Enter it in the Coyote browser extension.");
  } catch (error) {
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    notify(friendlyError(error), true);
  }
}

/**
 * Scrubs any active 4-word browser extension pairing ticket from JS memory and hides
 * `#browser-pairing-ticket-box`.
 * Inputs: None.
 * @returns {void} Zeroes `activeBrowserPairingTicket` and clears `#browser-pairing-code-value` and `#browser-pairing-ticket-meta`.
 */
function scrubBrowserPairingTicketDom() {
  activeBrowserPairingTicket = null;
  if (byId("browser-pairing-ticket-box")) byId("browser-pairing-ticket-box").hidden = true;
  if (byId("browser-pairing-code-value")) byId("browser-pairing-code-value").textContent = "";
  if (byId("browser-pairing-ticket-meta")) byId("browser-pairing-ticket-meta").textContent = "";
}

/**
 * Copies the active 4-word browser pairing code to the concealed OS clipboard via `copy_secret`.
 * Inputs: None.
 * @returns {Promise<void>} Resolves after copying the pairing ticket and starting the auto-clear countdown.
 */
async function copyActiveBrowserPairingCode() {
  if (!activeBrowserPairingTicket || sessionState !== "unlocked") return;
  await copy_secret(
    activeBrowserPairingTicket,
    `Pairing code copied; clipboard clears in ${desktopPreferences.clipboard_clear_seconds} seconds.`
  );
}

/**
 * Revokes an enrolled browser extension pairing by UUID and refreshes the pairings card.
 * @param {string} pairingId - Paired browser UUID to revoke.
 * @returns {Promise<void>} Resolves once revoked.
 */
async function revokeBrowserPairingById(pairingId) {
  if (!pairingId || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  try {
    await invoke("revoke_browser_pairing", { pairingId });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    scrubBrowserPairingTicketDom();
    await refreshBrowserPairings();
    notify("Browser extension pairing revoked.");
  } catch (error) {
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    notify(friendlyError(error), true);
  }
}

/**
 * Registers Chrome/Chromium/Brave/Edge and Firefox Native Messaging host JSON manifests on this OS account.
 * @param {SubmitEvent} event - Submit event from `#browser-native-host-form`.
 * @returns {Promise<void>} Resolves after `install_browser_native_host` completes.
 */
async function handleInstallBrowserNativeHostSubmit(event) {
  event.preventDefault();
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const chromeExtensionId = (byId("browser-chrome-ext-id")?.value || "").trim() || null;
  const firefoxExtensionId = (byId("browser-firefox-ext-id")?.value || "").trim() || null;
  try {
    const resp = await invoke("install_browser_native_host", {
      chromeExtensionId,
      firefoxExtensionId
    });
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    const count = Array.isArray(resp?.written_manifests) ? resp.written_manifests.length : 0;
    if (chromeExtensionId) {
      notify(`Registered ${count} Chrome/Chromium and Firefox Native Messaging host manifest${count === 1 ? "" : "s"} for Coyote Browser Bridge.`);
    } else {
      notify(`Registered ${count} Firefox Native Messaging host manifest${count === 1 ? "" : "s"}. Paste your 32-character Chrome Extension ID above to also register Chrome, Brave, or Edge.`);
    }
  } catch (error) {
    if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
    notify(friendlyError(error), true);
  }
}

emergencySetupSlots = createBlankEmergencySlots();
byId("open-emergency-setup").addEventListener("click", openEmergencySetupModal);
byId("export-contact-card-action").addEventListener("click", exportMyContactCard);
byId("open-emergency-disable").addEventListener("click", openEmergencyDisableModal);
byId("emergency-mode-2of3").addEventListener("click", () => setEmergencySetupMode("2of3"));
byId("emergency-mode-1of1").addEventListener("click", () => setEmergencySetupMode("1of1"));
byId("emergency-mode-3of5").addEventListener("click", () => setEmergencySetupMode("3of5"));
byId("emergency-mode-custom").addEventListener("click", () => setEmergencySetupMode("custom"));
byId("emergency-custom-total").addEventListener("change", () => {
  emergencyCustomTotal = Number(byId("emergency-custom-total").value) || 3;
  syncEmergencyCustomQuorumControls();
  renderEmergencyContactSlots();
});
byId("emergency-custom-threshold").addEventListener("change", () => {
  emergencyCustomThreshold = Number(byId("emergency-custom-threshold").value) || 1;
});
byId("emergency-setup-form").addEventListener("submit", handleEmergencySetupSubmit);
byId("emergency-disable-form").addEventListener("submit", handleEmergencyDisableSubmit);
byId("accept-guardian-pass-file").addEventListener("click", acceptGuardianPassFromFile);
byId("open-paste-guardian-pass").addEventListener("click", openPasteGuardianPassModal);
byId("accept-guardian-pass-form").addEventListener("submit", handleAcceptGuardianPassSubmit);
byId("load-guardian-request-file").addEventListener("click", loadGuardianRequestFile);
byId("inspect-guardian-request-btn").addEventListener("click", inspectCurrentGuardianRequest);
byId("guardian-request-token").addEventListener("input", () => {
  guardianInspectSeq += 1;
  guardianInspectedToken = "";
  guardianInspectionState = null;
  byId("guardian-sas-confirmed").checked = false;
  const compactVal = byId("guardian-request-token").value.replace(/\s+/g, "");
  if (compactVal.startsWith("CYER1-") && compactVal.length > 32) {
    inspectCurrentGuardianRequest();
  } else {
    renderGuardianInspectionPanel();
  }
});
byId("guardian-sas-confirmed").addEventListener("change", syncGuardianApprovalActionState);
byId("cancel-guardian-claim-btn").addEventListener("click", cancelCurrentGuardianClaim);
byId("guardian-step-locator-tab").addEventListener("click", () => setGuardianReleaseStep("locator"));
byId("guardian-step-share-tab").addEventListener("click", () => setGuardianReleaseStep("share"));
byId("load-guardian-challenge-file").addEventListener("click", loadGuardianChallengeFile);
byId("guardian-challenge-token").addEventListener("input", syncGuardianApprovalActionState);
byId("copy-guardian-issued-token").addEventListener("click", copyGuardianIssuedToken);
byId("save-guardian-issued-token").addEventListener("click", saveGuardianIssuedToken);
byId("guardian-action-form").addEventListener("submit", handleGuardianActionSubmit);
byId("open-emergency-recover-wizard").addEventListener("click", openEmergencyRecoverWizard);
if (byId("resume-emergency-ceremony-btn")) {
  byId("resume-emergency-ceremony-btn").addEventListener("click", openEmergencyRecoverWizard);
}
byId("cancel-emergency-ceremony-btn").addEventListener("click", cancelActiveEmergencyCeremony);
byId("choose-emergency-recover-dir").addEventListener("click", chooseEmergencyRecoverFolder);
byId("emergency-recover-step1-form").addEventListener("submit", handleBeginEmergencyCeremonySubmit);
byId("copy-emergency-request-code").addEventListener("click", copyEmergencyRequestCode);
byId("save-emergency-request-file").addEventListener("click", saveEmergencyRequestFile);
byId("load-emergency-locator-file").addEventListener("click", loadEmergencyLocatorFile);
byId("emergency-recover-step2-form").addEventListener("submit", handleApplyEmergencyLocatorSubmit);
byId("load-emergency-share-file").addEventListener("click", loadEmergencyShareFile);
byId("emergency-submit-share-form").addEventListener("submit", handleSubmitEmergencyShareSubmit);
byId("emergency-use-keychain").addEventListener("change", () => {
  byId("emergency-manual-keyfile-row").hidden = byId("emergency-use-keychain").checked;
});
byId("emergency-new-password").addEventListener("input", syncEmergencyCompleteSubmitState);
byId("emergency-confirm-password").addEventListener("input", syncEmergencyCompleteSubmitState);
byId("emergency-complete-form").addEventListener("submit", handleCompleteEmergencyRecoverySubmit);
let sshAgentStatusReqSeq = 0;

/**
 * Loads the built-in zero-knowledge `ssh-agent` status into `#ssh-agent-card`.
 * Inputs: None.
 * @returns {Promise<void>} Updates `#ssh-agent-enabled-toggle`, `#ssh-agent-confirm-toggle`, `#ssh-agent-socket-path`, and `#ssh-agent-status-badge`.
 */
async function refreshSshAgentStatus() {
  if (!byId("ssh-agent-card") || sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const seq = ++sshAgentStatusReqSeq;
  try {
    const st = await invoke("get_ssh_agent_status");
    if (!st || epoch !== workspaceEpoch || seq !== sshAgentStatusReqSeq || sessionState !== "unlocked") return;
    if (byId("ssh-agent-enabled-toggle")) byId("ssh-agent-enabled-toggle").checked = Boolean(st.enabled);
    if (byId("ssh-agent-confirm-toggle")) byId("ssh-agent-confirm-toggle").checked = Boolean(st.confirm_every_sign);
    if (byId("ssh-agent-socket-path")) byId("ssh-agent-socket-path").value = st.socket_path || "";
    if (byId("ssh-agent-status-badge")) byId("ssh-agent-status-badge").textContent = st.listening ? "Listening" : st.enabled ? "Enabled" : "Disabled";
  } catch {
    // Non-blocking background refresh.
  }
}

/**
 * Persists `ssh-agent` enable and per-sign confirmation settings via `set_ssh_agent_config`.
 * Inputs: None.
 * @returns {Promise<void>} Updates the Preferences card status badge and socket endpoint.
 */
async function handleUpdateSshAgentConfig() {
  if (sessionState !== "unlocked") return;
  const epoch = workspaceEpoch;
  const seq = ++sshAgentStatusReqSeq;
  const enabled = Boolean(byId("ssh-agent-enabled-toggle")?.checked);
  const confirmEverySign = Boolean(byId("ssh-agent-confirm-toggle")?.checked);
  try {
    const st = await invoke("set_ssh_agent_config", { enabled, confirmEverySign });
    if (epoch !== workspaceEpoch || seq !== sshAgentStatusReqSeq || sessionState !== "unlocked") return;
    if (byId("ssh-agent-socket-path")) byId("ssh-agent-socket-path").value = st?.socket_path || "";
    if (byId("ssh-agent-status-badge")) byId("ssh-agent-status-badge").textContent = st?.listening ? "Listening" : st?.enabled ? "Enabled" : "Disabled";
    notify(enabled ? (confirmEverySign ? "Built-in ssh-agent enabled (confirm every sign)." : "Built-in ssh-agent enabled.") : "Built-in ssh-agent settings saved (disabled).");
  } catch (error) {
    if (epoch !== workspaceEpoch || seq !== sshAgentStatusReqSeq || sessionState !== "unlocked") return;
    notify(friendlyError(error), true);
    await refreshSshAgentStatus();
  }
}

/**
 * Copies the daemon `SSH_AUTH_SOCK` endpoint path from `#ssh-agent-socket-path`.
 * Inputs: None.
 * @returns {Promise<void>} Copies the socket path to the clipboard via `copy_public_text`.
 */
async function copySshAgentSocket() {
  const path = byId("ssh-agent-socket-path")?.value || "";
  if (!path) return;
  try {
    await invoke("copy_public_text", { text: path });
    notify("Copied SSH_AUTH_SOCK path.");
  } catch (error) {
    notify(friendlyError(error), true);
  }
}

/**
 * Opens the shared Step-Up confirmation modal to authorize the selected opted-in SSH key for
 * `60s` on the built-in zero-knowledge `ssh-agent` (`authorize_ssh_agent_key`).
 * Inputs: None.
 * @returns {void}
 */
function openAuthorizeSshAgentPrompt() {
  if (!currentItem || currentItem.item_type !== "ssh_key" || !currentItem.details?.ssh_agent_enabled || sessionState !== "unlocked") return;
  const itemId = currentItem.id;
  const epoch = workspaceEpoch;
  openSharedStepUpModal(
    "Authorize SSH Agent (60s)",
    "Confirm your Master Password (and Device Key / YubiKey if enabled) to authorize this SSH key for signing requests over the built-in ssh-agent for 60 seconds.",
    "Authorize (60s)",
    "Authorizing…",
    async (authArgs) => {
      await invoke("authorize_ssh_agent_key", { itemId, useBiometric: false, ...authArgs });
      if (epoch !== workspaceEpoch || sessionState !== "unlocked") return;
      closeModal();
      notify("SSH key authorized for ssh-agent signing for 60 seconds.");
    }
  );
}

byId("browser-pairing-form").addEventListener("submit", handleBeginBrowserPairingSubmit);
byId("copy-browser-pairing-code").addEventListener("click", copyActiveBrowserPairingCode);
byId("browser-native-host-form").addEventListener("submit", handleInstallBrowserNativeHostSubmit);
if (byId("ssh-agent-enabled-toggle")) byId("ssh-agent-enabled-toggle").addEventListener("change", handleUpdateSshAgentConfig);
if (byId("ssh-agent-confirm-toggle")) byId("ssh-agent-confirm-toggle").addEventListener("change", handleUpdateSshAgentConfig);
if (byId("copy-ssh-agent-socket")) byId("copy-ssh-agent-socket").addEventListener("click", copySshAgentSocket);
if (byId("menu-authorize-ssh-agent")) byId("menu-authorize-ssh-agent").addEventListener("click", () => {
  closeInspectorMenu();
  openAuthorizeSshAgentPrompt();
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

/**
 * Bootstraps the Coyote Desktop WebView controller: applies initial theme, loads platform metadata,
 * profiles, chimes, and saved preferences via `desktop_bootstrap`, reconciles daemon session
 * status and profile inspection, reveals non-main auxiliary windows once hydrated, and starts the
 * 5-second foreground-only status poll (`0%` idle CPU when hidden/backgrounded).
 * Inputs: None.
 * @returns {Promise<void>} Resolves once startup hydration completes and `startupComplete` is set.
 */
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

/**
 * Marks the window foregrounded (`windowBackgrounded = false`) on window `focus` or visible
 * `visibilitychange`, immediately polling `refreshStatus()` and refreshing any expired revealed
 * TOTP code.
 * Inputs: None.
 * @returns {void} Resumes foreground status synchronization after startup.
 */
function syncForegroundState() {
  const wasBackgrounded = windowBackgrounded;
  windowBackgrounded = false;
  if (!startupComplete) return;
  refreshStatus().then(() => {
    if (!wasBackgrounded) return;
    if (sessionState === "unlocked" && currentView === "security") {
      refreshEmergencyRecovery();
    } else if (windowRole === "main" && sessionState !== "unlocked") {
      refreshLockedCeremonyResumeBanner();
    }
  });
  if (sessionState === "unlocked" && totpRevealed && currentItem?.has_totp && Date.now() >= totpExpiresAtMs - 1000) refreshTotpCode();
}

/**
 * Handles `coyote-window-backgrounded` when hiding into the Menu Bar / System Tray with
 * `keep_in_background` enabled (without locking `coyoted`): scrubs revealed Inspector fields, live
 * TOTP digits, Quick Access details, modals, recovery cameras/QR canvases, generators, and Large
 * Type tiles while preserving any open `#item-form` draft.
 * Inputs: None.
 * @returns {void} Scrubs transient revealed DOM secrets while keeping the background session intact.
 */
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
  if (historyLoaded || byId("password-history-panel").open) {
    scrubDynamicFieldInputs(byId("password-history-list"));
    clearChildren(byId("password-history-list"));
    byId("password-history-panel").open = false;
    historyLoaded = false;
  }
  stopRecoveryCamera();
  scrubRecoveryQr();
  clearGenerator();
  clearLargeType();
  scrubBrowserPairingTicketDom();
  scrubEmergencyRecoveryDomAndState();
  if (byId("item-form").hidden && currentItem && sessionState === "unlocked") {
    revealedInspectorFields.clear();
    startTotp();
    renderInspector();
  }
}

/**
 * Transitions the WebView immediately to `cold_locked` `#auth-view` upon receiving
 * `coyote-window-hidden` or `coyote-tray-locked` events from the Tauri bridge, scrubbing all
 * secrets, clipboards, and modals, hiding `#vault-switcher` and `#navigation`, and polling
 * `refreshStatus()`.
 * @param {boolean} [markBackgrounded=false] - Whether to mark `windowBackgrounded = true` to pause 5-second polling while hidden.
 * @returns {void} Scrubs the workspace and switches the UI to the locked authentication screen.
 */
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
window.addEventListener("pagehide", stopRecoveryCamera);
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    stopRecoveryCamera();
  } else {
    syncForegroundState();
  }
});
