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

import * as inspectorRenderUi from "./modules/inspector_render.js";
import * as quickAccessUi from "./modules/quick_access_ui.js";
import * as workspaceSessionUi from "./modules/workspace_session_ui.js";
import * as composerFormUi from "./modules/composer_form.js";
import * as foldersSharingUi from "./modules/folders_sharing_ui.js";
import * as importExportUi from "./modules/import_export_ui.js";
import * as securityPrefsUi from "./modules/security_prefs_ui.js";
import * as emergencyCeremonyUi from "./modules/emergency_ceremony_ui.js";

const currentWin = window;
const currentDoc = document;
const invoke = currentWin.__TAURI__.core.invoke;
const byId = (id) => currentDoc.getElementById(id);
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

const deleteTimers = new WeakMap();
let secretInputSequence = 0;
let currentRecoveryQr = null;
let recoveryStream = null;
let recoveryScanBusy = false;
let recoveryScanTimer = null;
let recoveryReturnEmergency = false;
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
const personalFolderNameById = new Map();
const sharedFolderNameById = new Map();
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
let sshAgentStatusReqSeq = 0;

// Per-boot stateless module context (isolated per window and `?aux_mini_boot=1` boot).
const appCtx = {
  win: currentWin,
  doc: currentDoc,
  byId,
  invoke,
  s: {
    get activeBrowserPairingTicket() { return activeBrowserPairingTicket; }, set activeBrowserPairingTicket(v) { activeBrowserPairingTicket = v; }, get activeFolderMenuRow() { return activeFolderMenuRow; }, set activeFolderMenuRow(v) { activeFolderMenuRow = v; },
    get activeFolderMenuTarget() { return activeFolderMenuTarget; }, set activeFolderMenuTarget(v) { activeFolderMenuTarget = v; }, get activeFolderMenuTrigger() { return activeFolderMenuTrigger; }, set activeFolderMenuTrigger(v) { activeFolderMenuTrigger = v; },
    get activeGuardianPassId() { return activeGuardianPassId; }, set activeGuardianPassId(v) { activeGuardianPassId = v; }, get activeIncidentId() { return activeIncidentId; }, set activeIncidentId(v) { activeIncidentId = v; },
    get activeModal() { return activeModal; }, set activeModal(v) { activeModal = v; }, get activePreferencesTab() { return activePreferencesTab; }, set activePreferencesTab(v) { activePreferencesTab = v; },
    get activeRefresh() { return activeRefresh; }, set activeRefresh(v) { activeRefresh = v; }, get activeRustClipboardGeneration() { return activeRustClipboardGeneration; }, set activeRustClipboardGeneration(v) { activeRustClipboardGeneration = v; },
    get activeScope() { return activeScope; }, set activeScope(v) { activeScope = v; }, get aliasDomainFilter() { return aliasDomainFilter; }, set aliasDomainFilter(v) { aliasDomainFilter = v; },
    get aliasRequestGeneration() { return aliasRequestGeneration; }, set aliasRequestGeneration(v) { aliasRequestGeneration = v; }, get allFiles() { return allFiles; }, set allFiles(v) { allFiles = v; },
    get allFolders() { return allFolders; }, set allFolders(v) { allFolders = v; }, get allItems() { return allItems; }, set allItems(v) { allItems = v; },
    get allPersonalFolders() { return allPersonalFolders; }, set allPersonalFolders(v) { allPersonalFolders = v; }, get allVaultFiles() { return allVaultFiles; }, set allVaultFiles(v) { allVaultFiles = v; },
    get authMode() { return authMode; }, set authMode(v) { authMode = v; }, get availableSystemChimes() { return availableSystemChimes; }, set availableSystemChimes(v) { availableSystemChimes = v; },
    get bootstrap() { return bootstrap; }, set bootstrap(v) { bootstrap = v; }, get breachAuditStatus() { return breachAuditStatus; }, set breachAuditStatus(v) { breachAuditStatus = v; },
    get breachPollTimer() { return breachPollTimer; }, set breachPollTimer(v) { breachPollTimer = v; }, get browserPairingsRefreshSeq() { return browserPairingsRefreshSeq; }, set browserPairingsRefreshSeq(v) { browserPairingsRefreshSeq = v; },
    get browserPairingsState() { return browserPairingsState; }, set browserPairingsState(v) { browserPairingsState = v; }, get cachedSortOrder() { return cachedSortOrder; }, set cachedSortOrder(v) { cachedSortOrder = v; },
    get clipboardExpiresAt() { return clipboardExpiresAt; }, set clipboardExpiresAt(v) { clipboardExpiresAt = v; }, get clipboardGeneration() { return clipboardGeneration; }, set clipboardGeneration(v) { clipboardGeneration = v; },
    get clipboardUiTimer() { return clipboardUiTimer; }, set clipboardUiTimer(v) { clipboardUiTimer = v; }, get compactWindow() { return compactWindow; }, set compactWindow(v) { compactWindow = v; },
    get consecutiveStatusFailures() { return consecutiveStatusFailures; }, set consecutiveStatusFailures(v) { consecutiveStatusFailures = v; }, get copyGeneration() { return copyGeneration; }, set copyGeneration(v) { copyGeneration = v; },
    get coyoteDropModalGeneration() { return coyoteDropModalGeneration; }, set coyoteDropModalGeneration(v) { coyoteDropModalGeneration = v; }, get currentAliasOptions() { return currentAliasOptions; }, set currentAliasOptions(v) { currentAliasOptions = v; },
    get currentItem() { return currentItem; }, set currentItem(v) { currentItem = v; }, get currentRecoveryQr() { return currentRecoveryQr; }, set currentRecoveryQr(v) { currentRecoveryQr = v; },
    get currentSlots() { return currentSlots; }, set currentSlots(v) { currentSlots = v; }, get currentStatus() { return currentStatus; }, set currentStatus(v) { currentStatus = v; },
    get currentTags() { return currentTags; }, set currentTags(v) { currentTags = v; }, get currentView() { return currentView; }, set currentView(v) { currentView = v; },
    get cxfCommitGeneration() { return cxfCommitGeneration; }, set cxfCommitGeneration(v) { cxfCommitGeneration = v; }, get cxfCommitInFlight() { return cxfCommitInFlight; }, set cxfCommitInFlight(v) { cxfCommitInFlight = v; },
    get cxfPreviewGeneration() { return cxfPreviewGeneration; }, set cxfPreviewGeneration(v) { cxfPreviewGeneration = v; }, get cxfPreviewHasImportable() { return cxfPreviewHasImportable; }, set cxfPreviewHasImportable(v) { cxfPreviewHasImportable = v; },
    get cxfPreviewInFlight() { return cxfPreviewInFlight; }, set cxfPreviewInFlight(v) { cxfPreviewInFlight = v; }, get daemonDegraded() { return daemonDegraded; }, set daemonDegraded(v) { daemonDegraded = v; },
    get degradedRetryTimer() { return degradedRetryTimer; }, set degradedRetryTimer(v) { degradedRetryTimer = v; }, get desktopPreferences() { return desktopPreferences; }, set desktopPreferences(v) { desktopPreferences = v; },
    get detailGeneration() { return detailGeneration; }, set detailGeneration(v) { detailGeneration = v; }, get emergencyCeremonyState() { return emergencyCeremonyState; }, set emergencyCeremonyState(v) { emergencyCeremonyState = v; },
    get emergencyCustomThreshold() { return emergencyCustomThreshold; }, set emergencyCustomThreshold(v) { emergencyCustomThreshold = v; }, get emergencyCustomTotal() { return emergencyCustomTotal; }, set emergencyCustomTotal(v) { emergencyCustomTotal = v; },
    get emergencyRefreshSeq() { return emergencyRefreshSeq; }, set emergencyRefreshSeq(v) { emergencyRefreshSeq = v; }, get emergencySetupMode() { return emergencySetupMode; }, set emergencySetupMode(v) { emergencySetupMode = v; },
    get emergencySetupSlots() { return emergencySetupSlots; }, set emergencySetupSlots(v) { emergencySetupSlots = v; }, get emergencyStatusState() { return emergencyStatusState; }, set emergencyStatusState(v) { emergencyStatusState = v; },
    get fileParentFilterTimer() { return fileParentFilterTimer; }, set fileParentFilterTimer(v) { fileParentFilterTimer = v; }, get filesRefreshSeq() { return filesRefreshSeq; }, set filesRefreshSeq(v) { filesRefreshSeq = v; },
    get filesRenderLimit() { return filesRenderLimit; }, set filesRenderLimit(v) { filesRenderLimit = v; }, get filesTableDirty() { return filesTableDirty; }, set filesTableDirty(v) { filesTableDirty = v; },
    get filteredItems() { return filteredItems; }, set filteredItems(v) { filteredItems = v; }, get foldersRefreshSeq() { return foldersRefreshSeq; }, set foldersRefreshSeq(v) { foldersRefreshSeq = v; },
    get generatorAlphabetSize() { return generatorAlphabetSize; }, set generatorAlphabetSize(v) { generatorAlphabetSize = v; }, get generatorMode() { return generatorMode; }, set generatorMode(v) { generatorMode = v; },
    get generatorTargetId() { return generatorTargetId; }, set generatorTargetId(v) { generatorTargetId = v; }, get generatorValue() { return generatorValue; }, set generatorValue(v) { generatorValue = v; },
    get guardianCountdownTimer() { return guardianCountdownTimer; }, set guardianCountdownTimer(v) { guardianCountdownTimer = v; }, get guardianInspectSeq() { return guardianInspectSeq; }, set guardianInspectSeq(v) { guardianInspectSeq = v; },
    get guardianInspectedToken() { return guardianInspectedToken; }, set guardianInspectedToken(v) { guardianInspectedToken = v; }, get guardianInspectionState() { return guardianInspectionState; }, set guardianInspectionState(v) { guardianInspectionState = v; },
    get guardianPassesState() { return guardianPassesState; }, set guardianPassesState(v) { guardianPassesState = v; }, get guardianReleaseStep() { return guardianReleaseStep; }, set guardianReleaseStep(v) { guardianReleaseStep = v; },
    get harvestLockedProfileId() { return harvestLockedProfileId; }, set harvestLockedProfileId(v) { harvestLockedProfileId = v; }, get historyLoaded() { return historyLoaded; }, set historyLoaded(v) { historyLoaded = v; },
    get importPreviewGeneration() { return importPreviewGeneration; }, set importPreviewGeneration(v) { importPreviewGeneration = v; }, get indexedEntries() { return indexedEntries; }, set indexedEntries(v) { indexedEntries = v; },
    get inspection() { return inspection; }, set inspection(v) { inspection = v; }, get integrationCapabilities() { return integrationCapabilities; }, set integrationCapabilities(v) { integrationCapabilities = v; },
    get integrationsRefreshSeq() { return integrationsRefreshSeq; }, set integrationsRefreshSeq(v) { integrationsRefreshSeq = v; }, get issuedGuardianInvites() { return issuedGuardianInvites; }, set issuedGuardianInvites(v) { issuedGuardianInvites = v; },
    get itemFormDirty() { return itemFormDirty; }, set itemFormDirty(v) { itemFormDirty = v; }, get itemFormHydrated() { return itemFormHydrated; }, set itemFormHydrated(v) { itemFormHydrated = v; },
    get itemsRefreshSeq() { return itemsRefreshSeq; }, set itemsRefreshSeq(v) { itemsRefreshSeq = v; }, get kdbxPreviewGeneration() { return kdbxPreviewGeneration; }, set kdbxPreviewGeneration(v) { kdbxPreviewGeneration = v; },
    get largeTypeState() { return largeTypeState; }, set largeTypeState(v) { largeTypeState = v; }, get lastAutoSavedSimpleLoginSignature() { return lastAutoSavedSimpleLoginSignature; }, set lastAutoSavedSimpleLoginSignature(v) { lastAutoSavedSimpleLoginSignature = v; },
    get lastVaultGeneration() { return lastVaultGeneration; }, set lastVaultGeneration(v) { lastVaultGeneration = v; }, get lastVelocityWarningCount() { return lastVelocityWarningCount; }, set lastVelocityWarningCount(v) { lastVelocityWarningCount = v; },
    get lockTransitionEpoch() { return lockTransitionEpoch; }, set lockTransitionEpoch(v) { lockTransitionEpoch = v; }, get lookoutFilter() { return lookoutFilter; }, set lookoutFilter(v) { lookoutFilter = v; },
    get lookoutRenderLimit() { return lookoutRenderLimit; }, set lookoutRenderLimit(v) { lookoutRenderLimit = v; }, get lookoutReport() { return lookoutReport; }, set lookoutReport(v) { lookoutReport = v; },
    get manualCurrentKeyfileOverride() { return manualCurrentKeyfileOverride; }, set manualCurrentKeyfileOverride(v) { manualCurrentKeyfileOverride = v; }, get miniAlwaysOnTop() { return miniAlwaysOnTop; }, set miniAlwaysOnTop(v) { miniAlwaysOnTop = v; },
    get miniItemTargetId() { return miniItemTargetId; }, set miniItemTargetId(v) { miniItemTargetId = v; }, get noticeTimer() { return noticeTimer; }, set noticeTimer(v) { noticeTimer = v; },
    get onboardingRecoveryQr() { return onboardingRecoveryQr; }, set onboardingRecoveryQr(v) { onboardingRecoveryQr = v; }, get pagedFileParentSeq() { return pagedFileParentSeq; }, set pagedFileParentSeq(v) { pagedFileParentSeq = v; },
    get pagedFirstActiveItemId() { return pagedFirstActiveItemId; }, set pagedFirstActiveItemId(v) { pagedFirstActiveItemId = v; }, get pagedItemLinkSeq() { return pagedItemLinkSeq; }, set pagedItemLinkSeq(v) { pagedItemLinkSeq = v; },
    get pagedLookoutHydrateSeq() { return pagedLookoutHydrateSeq; }, set pagedLookoutHydrateSeq(v) { pagedLookoutHydrateSeq = v; }, get pagedNextItemId() { return pagedNextItemId; }, set pagedNextItemId(v) { pagedNextItemId = v; },
    get pagedPrevItemId() { return pagedPrevItemId; }, set pagedPrevItemId(v) { pagedPrevItemId = v; }, get pagedQuerySeq() { return pagedQuerySeq; }, set pagedQuerySeq(v) { pagedQuerySeq = v; },
    get pagedQuickAccessSeq() { return pagedQuickAccessSeq; }, set pagedQuickAccessSeq(v) { pagedQuickAccessSeq = v; }, get pagedScopeTotal() { return pagedScopeTotal; }, set pagedScopeTotal(v) { pagedScopeTotal = v; },
    get pagedScrollInFlightCount() { return pagedScrollInFlightCount; }, set pagedScrollInFlightCount(v) { pagedScrollInFlightCount = v; }, get pagedScrollPendingCheck() { return pagedScrollPendingCheck; }, set pagedScrollPendingCheck(v) { pagedScrollPendingCheck = v; },
    get pagedSelectedIndex() { return pagedSelectedIndex; }, set pagedSelectedIndex(v) { pagedSelectedIndex = v; }, get pagedTotalItems() { return pagedTotalItems; }, set pagedTotalItems(v) { pagedTotalItems = v; },
    get pagedTotalMatched() { return pagedTotalMatched; }, set pagedTotalMatched(v) { pagedTotalMatched = v; }, get pagedVaultMode() { return pagedVaultMode; }, set pagedVaultMode(v) { pagedVaultMode = v; },
    get pendingBreachCheckAfterLookout() { return pendingBreachCheckAfterLookout; }, set pendingBreachCheckAfterLookout(v) { pendingBreachCheckAfterLookout = v; }, get pendingCadenceAfterReverify() { return pendingCadenceAfterReverify; }, set pendingCadenceAfterReverify(v) { pendingCadenceAfterReverify = v; },
    get pendingClearHibpKey() { return pendingClearHibpKey; }, set pendingClearHibpKey(v) { pendingClearHibpKey = v; }, get pendingClearRawDumpPath() { return pendingClearRawDumpPath; }, set pendingClearRawDumpPath(v) { pendingClearRawDumpPath = v; },
    get pendingClearSimpleLoginKey() { return pendingClearSimpleLoginKey; }, set pendingClearSimpleLoginKey(v) { pendingClearSimpleLoginKey = v; }, get pendingDraftReturnToVault() { return pendingDraftReturnToVault; }, set pendingDraftReturnToVault(v) { pendingDraftReturnToVault = v; },
    get pendingRotatedKitNeedsFinalize() { return pendingRotatedKitNeedsFinalize; }, set pendingRotatedKitNeedsFinalize(v) { pendingRotatedKitNeedsFinalize = v; }, get pendingSharedStepUp() { return pendingSharedStepUp; }, set pendingSharedStepUp(v) { pendingSharedStepUp = v; },
    get pendingUnsavedDiscardAction() { return pendingUnsavedDiscardAction; }, set pendingUnsavedDiscardAction(v) { pendingUnsavedDiscardAction = v; }, get personalFoldersRefreshSeq() { return personalFoldersRefreshSeq; }, set personalFoldersRefreshSeq(v) { personalFoldersRefreshSeq = v; },
    get promptDistressAfterOnboarding() { return promptDistressAfterOnboarding; }, set promptDistressAfterOnboarding(v) { promptDistressAfterOnboarding = v; }, get quickAccessIndex() { return quickAccessIndex; }, set quickAccessIndex(v) { quickAccessIndex = v; },
    get quickAccessResults() { return quickAccessResults; }, set quickAccessResults(v) { quickAccessResults = v; }, get quickDetailGeneration() { return quickDetailGeneration; }, set quickDetailGeneration(v) { quickDetailGeneration = v; },
    get quickDetailItem() { return quickDetailItem; }, set quickDetailItem(v) { quickDetailItem = v; }, get quickDetailTotpExpiresAtMs() { return quickDetailTotpExpiresAtMs; }, set quickDetailTotpExpiresAtMs(v) { quickDetailTotpExpiresAtMs = v; },
    get quickDetailTotpRevealed() { return quickDetailTotpRevealed; }, set quickDetailTotpRevealed(v) { quickDetailTotpRevealed = v; }, get quickDetailTotpSnapshot() { return quickDetailTotpSnapshot; }, set quickDetailTotpSnapshot(v) { quickDetailTotpSnapshot = v; },
    get quickDetailTotpTimer() { return quickDetailTotpTimer; }, set quickDetailTotpTimer(v) { quickDetailTotpTimer = v; }, get recoveryReturnEmergency() { return recoveryReturnEmergency; }, set recoveryReturnEmergency(v) { recoveryReturnEmergency = v; },
    get recoveryScanBusy() { return recoveryScanBusy; }, set recoveryScanBusy(v) { recoveryScanBusy = v; }, get recoveryScanTimer() { return recoveryScanTimer; }, set recoveryScanTimer(v) { recoveryScanTimer = v; },
    get recoveryStream() { return recoveryStream; }, set recoveryStream(v) { recoveryStream = v; }, get recoveryValidationGeneration() { return recoveryValidationGeneration; }, set recoveryValidationGeneration(v) { recoveryValidationGeneration = v; },
    get refreshQueued() { return refreshQueued; }, set refreshQueued(v) { refreshQueued = v; }, get registeredProfiles() { return registeredProfiles; }, set registeredProfiles(v) { registeredProfiles = v; },
    get removeTarget() { return removeTarget; }, set removeTarget(v) { removeTarget = v; }, get renderedItemCount() { return renderedItemCount; }, set renderedItemCount(v) { renderedItemCount = v; },
    get retrievingPendingRotatedKit() { return retrievingPendingRotatedKit; }, set retrievingPendingRotatedKit(v) { retrievingPendingRotatedKit = v; }, get secretInputSequence() { return secretInputSequence; }, set secretInputSequence(v) { secretInputSequence = v; },
    get sessionState() { return sessionState; }, set sessionState(v) { sessionState = v; }, get showMasterPassword() { return showMasterPassword; }, set showMasterPassword(v) { showMasterPassword = v; },
    get sidebarMetrics() { return sidebarMetrics; }, set sidebarMetrics(v) { sidebarMetrics = v; }, get simpleLoginVerifySeq() { return simpleLoginVerifySeq; }, set simpleLoginVerifySeq(v) { simpleLoginVerifySeq = v; },
    get slotsRefreshSeq() { return slotsRefreshSeq; }, set slotsRefreshSeq(v) { slotsRefreshSeq = v; }, get sshAgentStatusReqSeq() { return sshAgentStatusReqSeq; }, set sshAgentStatusReqSeq(v) { sshAgentStatusReqSeq = v; },
    get startupComplete() { return startupComplete; }, set startupComplete(v) { startupComplete = v; }, get stepUpAuthMode() { return stepUpAuthMode; }, set stepUpAuthMode(v) { stepUpAuthMode = v; },
    get stepUpInFlight() { return stepUpInFlight; }, set stepUpInFlight(v) { stepUpInFlight = v; }, get suppressAuthInspectOnUnexpectedLock() { return suppressAuthInspectOnUnexpectedLock; }, set suppressAuthInspectOnUnexpectedLock(v) { suppressAuthInspectOnUnexpectedLock = v; },
    get totpExpiresAtMs() { return totpExpiresAtMs; }, set totpExpiresAtMs(v) { totpExpiresAtMs = v; }, get totpRefreshing() { return totpRefreshing; }, set totpRefreshing(v) { totpRefreshing = v; },
    get totpRevealed() { return totpRevealed; }, set totpRevealed(v) { totpRevealed = v; }, get totpSnapshot() { return totpSnapshot; }, set totpSnapshot(v) { totpSnapshot = v; },
    get totpTimer() { return totpTimer; }, set totpTimer(v) { totpTimer = v; }, get typePickerIndex() { return typePickerIndex; }, set typePickerIndex(v) { typePickerIndex = v; },
    get userSwitchedVault() { return userSwitchedVault; }, set userSwitchedVault(v) { userSwitchedVault = v; }, get verifiedSimpleLoginMailboxes() { return verifiedSimpleLoginMailboxes; }, set verifiedSimpleLoginMailboxes(v) { verifiedSimpleLoginMailboxes = v; },
    get virtualEndIndex() { return virtualEndIndex; }, set virtualEndIndex(v) { virtualEndIndex = v; }, get virtualStartIndex() { return virtualStartIndex; }, set virtualStartIndex(v) { virtualStartIndex = v; },
    get windowBackgrounded() { return windowBackgrounded; }, set windowBackgrounded(v) { windowBackgrounded = v; }, get workspaceEpoch() { return workspaceEpoch; }, set workspaceEpoch(v) { workspaceEpoch = v; }
  },
  c: {
    CATEGORY_VIEWS, FILES_PAGE_SIZE, HTTPS_PREFIX, HTTP_PREFIX, ITEM_RENDER_BATCH_SIZE,
    LINK_FILTER_DEBOUNCE_MS, LOOKOUT_PAGE_SIZE, MAX_SELECT_ITEM_OPTIONS, PAGED_QUERY_WINDOW_SIZE,
    PAGED_VAULT_THRESHOLD, TITLE_COLLATOR, VIRTUAL_LIST_THRESHOLD, VIRTUAL_OVERSCAN_ROWS,
    VIRTUAL_ROW_PITCH_PX, activeItemLinkFilterTimers, deleteTimers, incomingLinksById,
    itemArrayIndexById, itemsById, missingSummaryIds, pagedWindowItems, personalFolderNameById,
    quickFilters, revealedInspectorFields, revealedQuickFields, sharedFolderNameById, titles,
    urlParams, views, windowRole
  },
  f: {
    activeProfileTitle, biometricName, buildDaemonItemScope, clearChildren, clearNotices,
    clearPendingLinkFilterTimers, confirmDiscardUnsavedItemDraft, currentAuthArgs,
    defaultDeviceLabel, emergencyKeychainBadge, filename, findProfile, formError,
    formatFriendlyPath, guardUnsavedItemDraft, hasDirtyOpenItemForm, hasOpenItemDraft,
    isStepUpRequiredError, itemTypeFullLabel, itemTypeLabel, keychainName,
    markAuxiliaryWindowReady, newItemShortcutLabel, notify, optional, parseOptionalInt,
    parseSerial, pathValue, preferencesShortcutLabel, refreshStatus, refreshStatusOnce,
    revealLabel, selectedProfileId, serialArgument, setPathInput, showView, start, stateName
  }
};
const bindStatelessModule = (mod) => Object.fromEntries(
  Object.entries(mod).map(([k, fn]) => [k, (...args) => fn(appCtx, ...args)])
);
const bound_inspectorRenderUi = bindStatelessModule(inspectorRenderUi);
const bound_quickAccessUi = bindStatelessModule(quickAccessUi);
const bound_workspaceSessionUi = bindStatelessModule(workspaceSessionUi);
const bound_composerFormUi = bindStatelessModule(composerFormUi);
const bound_foldersSharingUi = bindStatelessModule(foldersSharingUi);
const bound_importExportUi = bindStatelessModule(importExportUi);
const bound_securityPrefsUi = bindStatelessModule(securityPrefsUi);
const bound_emergencyCeremonyUi = bindStatelessModule(emergencyCeremonyUi);
Object.assign(appCtx.f, bound_inspectorRenderUi, bound_quickAccessUi, bound_workspaceSessionUi, bound_composerFormUi, bound_foldersSharingUi, bound_importExportUi, bound_securityPrefsUi, bound_emergencyCeremonyUi);
const {
  adjustSidebarMetricsForItem, appendLinkedItemRow, appendNextItemBatch, applyAvatarToElement,
  applyDaemonSidebarMetrics, applyPagedQueryPage, buildIndexedEntryForItem, buildItemRowElement,
  cardExpiryStatus, clearLargeType, closeInspectorMenu, compareIdsAscii, compareItemsBySortOrder,
  copyItemSecondaryField, copyItemSecret, copyTotpFor, ensureCachedSortOrder,
  ensureSummariesCachedForIds, expiryDescription, extractUrlHost, fetchPagedScrollWindow,
  filteredVaultItems, finalizeSortedSidebarTags, formatTag, hideClipboardCountdown,
  inspectorField, isItemExpired, itemAvatar, itemExpiresAtUnix, itemHasLargeTypeValue,
  itemIconVariantSeed, itemTotalBytes, itemTypeSearchAliases, loadPasswordHistory,
  openLinkedItem, parseSearchQuery, personalFolderName, primarySecretFieldKeyForItem,
  primarySecretMenuLabel, queryPagedVaultViewport, rebuildSearchIndex, refreshItems,
  refreshSingleItemSummary, refreshTotpCode, regenerateCurrentItemIcon,
  registerIncomingLinksForItem, removeLocalItemSummary, renderInspector,
  renderInspectorAttachments, renderInspectorFields, renderItems, renderLargeType,
  renderLinkedItems, renderLinkedItemsPaged, renderPagedVaultDom, renderSidebar,
  renderTotpSnapshot, renderVirtualItemWindow, resetSearchAndFilters, resolveWebsiteBrand,
  revealCleanInput, revealSelected, scopeLabel, scoreIndexedEntry, scrubDetail,
  secondaryPublicMenuInfo, selectItem, setActiveScope, showLargeType, startClipboardCountdown,
  startTotp, stopTotp, svgIcon, syncFolderNameCaches, syncSelectedItemRowHighlight,
  syncTotpEyeIcon, toggleInspectorMenu, toggleTotpReveal, tokenizeWords,
  unregisterIncomingLinksForItem, updatePagedSelectionNeighborsFromCache, upsertLocalItemSummary
} = bound_inspectorRenderUi;
const {
  copyQuickDetailSecret, copyQuickDetailTotp, copyQuickDetailUsername, dismissQuickAccessSurface,
  executeQuickAccess, openItemWebsite, openQuickAccess, openQuickAccessItemDetail,
  openQuickDetailInMainApp, openQuickDetailMiniWindow, openQuickDetailWebsite, popOutMiniItem,
  quickAccessCommands, quickDetailFieldRow, quickSecondaryCopy, refreshQuickDetailTotpCode,
  renderQuickAccess, renderQuickAccessDetailCard, renderQuickAccessPaged,
  renderQuickAccessResultsList, renderQuickDetailTotpSnapshot, returnToQuickAccessSearch,
  scrubQuickAccessDetail, syncAuxiliaryWindowSurface, syncQuickTotpEyeIcon, toggleCompactWindow,
  toggleMiniItemAlwaysOnTop, toggleQuickDetailTotpReveal
} = bound_quickAccessUi;
const {
  bindEyeToggle, checkVelocityAfterSecretAccess, clearDegradedRetryTimer, closeAllModals,
  closeModal, configureCurrentAuth, copyFieldSecret, copyPublicText, copy_secret,
  discardDraftAndExitDegradedWorkspace, exitCompactWindowIfNeeded, focusFirstModalControl,
  friendlyError, handleHarvestLockTransition, handleSecurityActionError,
  handleTransientWorkspaceFailure, hideRevealedReadOnlySecretsForOutage, inspectSelectedProfile,
  lockWorkspace, makeBadge, makeButton, makeCell, makeEyeToggle, mountCurrentAuthFields,
  openModal, parkCurrentAuthFields, preferredHumanSlot, refreshAll, refreshProfiles,
  refreshWorkspaceFromBackground, rememberKeyfile, renderAuth, renderDataFolderStatus,
  requestDelete, resetAllPasswordVisibility, resetDegradedWorkspaceState, resetDeleteButton,
  runForm, scheduleDegradedStatusRetry, scrubActiveClipboardState, scrubAllSecrets,
  scrubTransientSecretsForBackground, selectAuthMode, setPasswordVisibility, setSecretField,
  syncForegroundState, syncGenerationAfterLocalMutation, syncLockControlTooltips,
  transitionUiToLocked, updatePasswordHint, updateVelocitySlowdownBanner
} = bound_workspaceSessionUi;
const {
  addCustomField, apiExpiryInput, applyAliasToUsername, applyGeneratedSecret,
  attachToCurrentItem, clearGenerator, closeAliasPopover, closeNewItemMenu, commitTagInput,
  contextualNewItemType, copyFieldNameForInput, copySshPublicKey, createAndFillCustomAlias,
  createAndFillRandomAlias, customFieldsInput, deriveFallbackAliasPrefix, detailsInput,
  detectTotpDataUrl, editCurrentItem, emptyCurrentTrash, fillCurrentItemForm, generateSecret,
  generateSshKey, highlightTypePicker, inspectSshPublicKey, isBareUrlSchemeOnly, newItem,
  normalizeWebsiteUrlForSave, openGenerator, openItemComposer, openPreferencesFromDraft,
  populateAliasPopoverOptions, populateItemLinkSelect, populateItemLinkSelectPaged, randomIndex,
  renderOrganizationControls, renderTagChips, renderTypeFields, resolvedAliasNote,
  restoreCurrentItem, returnToPreservedDraft, sanitizeWebsiteInputWhileTyping,
  scrubDynamicFieldInputs, secretArgument, selectedAliasMailboxIds, setApiExpiry, setTagChips,
  setTechnicalFieldAttributes, stripUrlSchemeForDisplay, syncAliasAdvancedSummaryMeta,
  syncAliasSuffixChoices, syncSshAlgorithmLabel, tagsInput, toggleAliasPopover,
  toggleNewItemMenu, trashCurrentItem, updateComposerAvatar, updateCustomAliasPreview,
  updateNewItemSplitButton
} = bound_composerFormUi;
const {
  buildAddItemArgsFromDropPayload, clearCoyoteDropCreateOutput, closeFolderContextMenu,
  closeVaultSwitcherMenu, createCoyoteDropShare, createNewVaultProfile, fillSelect, folderName,
  formatBytes, lockForProfileSwitch, openConnectFromSwitcher, openCoyoteDropCreateModal,
  openCoyoteDropOpenModal, openCoyoteDropShare, openDeletePersonalFolderModal,
  openFolderContextMenu, openPersonalFolder, openSharedStepUpModal,
  populateFileParentSelect, populateFileParentSelectPaged, populateLocationSelects,
  refreshFiles, refreshFolders, refreshPersonalFolders, renderFilesTable,
  renderOpenedCoyoteDropResult, renderVaultQuickSwitch, renderVaultSwitcherMenu,
  saveOpenedCoyoteDropToPersonalVault, scrubCoyoteDropModals, sortedActiveFiles,
  submitCoyoteDropCreate, switchToProfile, syncFileFolderLock, syncSharedFolder,
  unshareCurrentSharedItem, unshareSharedFile
} = bound_foldersSharingUi;
const {
  csvUnsupportedCounts, executeVaultExport, exportApiFormat, exportExtensionForFormat,
  open1PuxImport, openCxfImport, openExportVaultModal, openKdbxImport, renderCxfImportPreview,
  renderImportPreview, renderKdbxImportPreview, run1PuxImport, runCxfImport, runKdbxImport,
  syncExportCsvOmissionNotice, syncExportModalFormat
} = bound_importExportUi;
const {
  acceptScannedConnectCode, accessKindLabel, accountModeOptionLabel, aliasModeOptionLabel,
  applyMasterPasswordCadenceSelection, applyThemeMode, autoSaveSimpleLoginSettings,
  breachPrivacyDisclosureText, canUseBiometricStepUp, cancelLookoutBreachCheck, closeEmergency,
  compactNowDataFolder, copyActiveBrowserPairingCode, copySshAgentSocket,
  decodeWithBarcodeDetector, executeLookoutScan, finalizeRotatedRecoveryKitIfNeeded,
  formatMasterPasswordCountdown, handleBeginBrowserPairingSubmit, handleEscape,
  handleInstallBrowserNativeHostSubmit, handleUpdateSshAgentConfig, harvestReasonLabel,
  isSecretExposureKind, issueLabel, loadSimpleLoginMailboxes, lookoutMatches,
  normalizedRecoveryCode, openAuthorizeSshAgentPrompt, openConnectVault, openDistressPinModal,
  openHarvestIncidentModal, openItemStepUpPrompt, openLookoutStepUpModal,
  openPendingRotatedRecoveryKitModal, openPreferences, openRecoveryGenerator,
  openReverifyMasterPasswordModal, pollBreachAuditOnce, populateSystemChimeSelect,
  preservedHibpArgsForSimpleLoginAutoSave, refreshBrowserPairings,
  refreshIntegrationCapabilities, refreshSlots, refreshSshAgentStatus, renderBreachProgressPill,
  renderBrowserPairingsCard, renderHarvestIncidentDetail, renderHomeAdvisories,
  renderIntegrationCapabilities, renderLookout, renderRecoveryQr, resolvedTheme,
  revokeBrowserPairingById, runStepUpModalAction, saveIntegrationSettingsForm, savePreferences,
  scanRecoveryFrame, scrubBrowserPairingTicketDom, scrubHarvestIncidentModal, scrubLookoutDom,
  scrubRecoveryQr, selectPreferencesTab, setRawDumpSelection, setStepUpAuthMode, showEmergency,
  showRecoveryKit, slotBadges, slotDisplayName, startBreachAuditPolling, stopBreachAuditPolling,
  stopRecoveryCamera, syncActivityCueControls, syncIntegrationsFormVisibility,
  syncLookoutSidebarCount, syncNowDataFolder, syncPreferencesView,
  syncSimpleLoginMailboxControls, triggerLookoutBreachCheck, updateLookoutPrivacyDisclosure,
  validateConnectRecoveryKey
} = bound_securityPrefsUi;
const {
  acceptGuardianPassFromFile, cancelActiveEmergencyCeremony, cancelCurrentGuardianClaim,
  chooseContactCardForSlot, chooseEmergencyRecoverFolder, claimRemainingSeconds,
  copyEmergencyRequestCode, copyGuardianIssuedToken, deleteGuardianPassById, exportMyContactCard,
  findActiveGuardianPass, handleAcceptGuardianPassSubmit, handleApplyEmergencyLocatorSubmit,
  handleBeginEmergencyCeremonySubmit, handleCompleteEmergencyRecoverySubmit,
  handleEmergencyDisableSubmit, handleEmergencySetupSubmit, handleGuardianActionSubmit,
  handleSubmitEmergencyShareSubmit, inspectCurrentGuardianRequest, loadEmergencyLocatorFile,
  loadEmergencyShareFile, loadGuardianChallengeFile, loadGuardianRequestFile,
  openEmergencyDisableModal, openEmergencyRecoverWizard, openEmergencySetupModal,
  openGuardianApprovalModal, openPasteGuardianPassModal, refreshEmergencyRecovery,
  refreshLockedCeremonyResumeBanner, renderEmergencyCeremonyState, renderEmergencyContactSlots,
  renderEmergencyOwnerCard, renderGuardianInspectionPanel, renderGuardianPassesCard,
  renderIssuedGuardianInvitesModal, resolveEmergencySetupQuorum, saveEmergencyRequestFile,
  saveGuardianIssuedToken, scrubEmergencyModalControls, scrubEmergencyRecoveryDomAndState,
  setEmergencySetupMode, setGuardianReleaseStep, stampGuardianClaimFetchedAt,
  stampGuardianPassFetchedAt, stopGuardianCountdownTimer, syncEmergencyCompleteSubmitState,
  syncEmergencyCustomQuorumControls, syncGuardianApprovalActionState
} = bound_emergencyCeremonyUi;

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


// --- Secret Field & Composer Helpers ---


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


// --- Memory & DOM Scrubbing ---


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


// --- Navigation, Profiles & Session State ---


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


// --- Live TOTP & Password History ---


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
 * Detects whether an IPC error string returned by the Tauri bridge encodes
 * `DaemonErrorKind::StepUpRequired`.
 * @param {unknown} error - Rejected value from `invoke(...)`.
 * @returns {boolean} `true` when per-item Step-Up authorization is required.
 */
function isStepUpRequiredError(error) {
  return String(error || "").includes("STEP_UP_REQUIRED:");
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


byId("lock-button").addEventListener("click", () => lockWorkspace(false));
byId("require-password-lock-button").addEventListener("click", () => lockWorkspace(true));

document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => {
  if (sessionState !== "unlocked" && button.dataset.view !== "security") return;
  if (button.dataset.view === "vault") setActiveScope(button.dataset.scope || "all");
  else if (button.dataset.view === "security") openPreferences();
  else guardUnsavedItemDraft(() => showView(button.dataset.view));
}));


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


byId("unlock-use-file").addEventListener("click", () => {
  document.querySelector('#keyfile-ready [data-target="unlock-keyfile"][data-picker="open"]')?.click();
});
byId("clear-unlock-keyfile").addEventListener("click", () => {
  setPathInput("unlock-keyfile", "");
  setPathInput("current-keyfile", "");
  renderAuth();
});


// --- Workspace Views, Sidebar & Inspector ---


// --- Lookout, Password Generator & Quick Access ---


// --- Lock-Isolated `#vault-switcher` & Profile Popover ---


// --- Integrations, Email Alias Popover & Cancellable Breach Checks ---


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


// --- 1Password (.1pux) Migration, Unified CYQ1 Connect, Sync & Distress PIN ---


byId("inspector-more-button").addEventListener("click", toggleInspectorMenu);
byId("menu-attach-file").addEventListener("click", attachToCurrentItem);
byId("attach-current-file").addEventListener("click", attachToCurrentItem);
byId("menu-share-drop")?.addEventListener("click", openCoyoteDropCreateModal);
byId("menu-unshare-item")?.addEventListener("click", () => {
  if (currentItem?.id) unshareCurrentSharedItem(currentItem.id);
});
byId("open-coyote-drop-nav")?.addEventListener("click", openCoyoteDropOpenModal);
byId("auth-open-coyote-drop").addEventListener("click", openCoyoteDropOpenModal);
byId("drop-create-mode")?.addEventListener("change", () => {
  byId("drop-create-contact-row").hidden = byId("drop-create-mode").value !== "pqc";
  clearCoyoteDropCreateOutput();
});
byId("drop-create-ttl")?.addEventListener("change", clearCoyoteDropCreateOutput);
byId("drop-create-note")?.addEventListener("input", clearCoyoteDropCreateOutput);
byId("choose-drop-contact")?.addEventListener("click", async () => {
  const epoch = workspaceEpoch;
  const gen = coyoteDropModalGeneration;
  const selected = await invoke("choose_file", { prompt: "Choose recipient .coyote-contact card" });
  if (!selected || gen !== coyoteDropModalGeneration || epoch !== workspaceEpoch || sessionState !== "unlocked" || activeModal !== "coyote-drop-create-modal") {
    return;
  }
  setPathInput("drop-create-contact-path", selected);
  clearCoyoteDropCreateOutput();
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
  byId("drop-open-passphrase").value = "";
  try {
    const res = await openCoyoteDropShare(tokenOrPath, passphrase);
    if (epoch !== workspaceEpoch || gen !== coyoteDropModalGeneration || activeModal !== "coyote-drop-open-modal") {
      if (epoch !== workspaceEpoch || activeModal !== "coyote-drop-open-modal") {
        invoke("clear_locked_drop_secrets").catch(() => {});
      }
      return;
    }
    const payload = res.payload || {};
    renderOpenedCoyoteDropResult(payload);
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
window.addEventListener("pagehide", () => {
  stopRecoveryCamera();
  scrubCoyoteDropModals();
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    stopRecoveryCamera();
    if (activeModal === "coyote-drop-create-modal" || activeModal === "coyote-drop-open-modal") {
      closeModal();
    } else {
      scrubCoyoteDropModals();
    }
  } else {
    syncForegroundState();
  }
});
