// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Process-wide `CoyoteMobileVault` handle and Jetpack Compose `ViewModel` delegating 100% of
// cryptographic, SQLite, blind-pool sync, autofill, generator, Lookout audit, Velocity Guard,
// Distress PIN, and Trusted Contact recovery operations to Rust (`crates/vault-uniffi`).

package com.coyotevault.android.ui

import android.app.Application
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.coyotevault.android.security.AndroidKeystoreStore
import com.coyotevault.android.security.SensitiveClipboard
import com.coyotevault.android.sync.SafBlindPoolTransport
import uniffi.coyote_mobile.CoyoteMobileVault
import uniffi.coyote_mobile.MobileAliasKind
import uniffi.coyote_mobile.MobileCoyoteDropCreated
import uniffi.coyote_mobile.MobileCoyoteDropOpened
import uniffi.coyote_mobile.MobileCoyoteDropTtl
import uniffi.coyote_mobile.MobileCustomField
import uniffi.coyote_mobile.MobileEmergencyCeremonyStatus
import uniffi.coyote_mobile.MobileEmergencyChallenge
import uniffi.coyote_mobile.MobileEmergencyInvite
import uniffi.coyote_mobile.MobileEmergencyRequestInspection
import uniffi.coyote_mobile.MobileEmergencyStatus
import uniffi.coyote_mobile.MobileFidoCxfExport
import uniffi.coyote_mobile.MobileFidoCxfImportReport
import uniffi.coyote_mobile.MobileFileSummary
import uniffi.coyote_mobile.MobileGuardianInput
import uniffi.coyote_mobile.MobileGuardianPassView
import uniffi.coyote_mobile.MobileHarvestIncidentView
import uniffi.coyote_mobile.MobileItemDetail
import uniffi.coyote_mobile.MobileItemInput
import uniffi.coyote_mobile.MobileItemSummary
import uniffi.coyote_mobile.MobileItemType
import uniffi.coyote_mobile.MobileLookoutReport
import uniffi.coyote_mobile.MobilePersonalFolderView
import uniffi.coyote_mobile.MobileProfileSummary
import uniffi.coyote_mobile.MobileRecoveryKitView
import uniffi.coyote_mobile.MobileSecretField
import uniffi.coyote_mobile.MobileSharedFolderMemberView
import uniffi.coyote_mobile.MobileSharedFolderView
import uniffi.coyote_mobile.MobileSshKeyAlgorithm
import uniffi.coyote_mobile.MobileSshKeypair
import uniffi.coyote_mobile.MobileStepUpAuth
import uniffi.coyote_mobile.MobileTotpCode
import uniffi.coyote_mobile.MobileVaultCreated
import uniffi.coyote_mobile.MobileVaultException
import uniffi.coyote_mobile.MobileVaultStatus
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

object CoyoteVaultRuntime {
    @Volatile
    private var instance: CoyoteMobileVault? = null

    fun get(context: Context): CoyoteMobileVault {
        instance?.let { return it }
        return synchronized(this) {
            instance ?: run {
                val appCtx = context.applicationContext
                val stateDir = File(appCtx.noBackupFilesDir, "coyote-state").apply { mkdirs() }
                CoyoteMobileVault(
                    stateDir = stateDir.absolutePath,
                    store = AndroidKeystoreStore(appCtx),
                ).also { instance = it }
            }
        }
    }
}

data class CoyoteUiState(
    val profiles: List<MobileProfileSummary> = emptyList(),
    val activeProfile: MobileProfileSummary? = null,
    val status: MobileVaultStatus = MobileVaultStatus(
        vaultExists = false,
        unlocked = false,
        biometricEnrolled = false,
        lockedByHarvestGuard = false,
        activeItemCount = 0u,
        blindChannelId = null,
        publicKeyFingerprint = null,
        simpleloginConfigured = false,
        emergencyRecoveryActive = false,
        distressConfigured = false,
        pendingHarvestIncidents = 0u,
    ),
    val items: List<MobileItemSummary> = emptyList(),
    val hasMoreItems: Boolean = false,
    val isLoadingMore: Boolean = false,
    val selectedDetail: MobileItemDetail? = null,
    val itemAttachments: List<MobileFileSummary> = emptyList(),
    val liveTotp: MobileTotpCode? = null,
    val createdKit: MobileVaultCreated? = null,
    val viewedRecoveryKit: MobileRecoveryKitView? = null,
    val personalFolders: List<MobilePersonalFolderView> = emptyList(),
    val sharedFolders: List<MobileSharedFolderView> = emptyList(),
    val sharedFolderMembers: Map<String, List<MobileSharedFolderMemberView>> = emptyMap(),
    val exportedSharedInviteJson: String? = null,
    val lookoutReport: MobileLookoutReport? = null,
    val harvestIncidents: List<MobileHarvestIncidentView> = emptyList(),
    val emergencyStatus: MobileEmergencyStatus? = null,
    val ceremonyStatus: MobileEmergencyCeremonyStatus? = null,
    val ceremonyChallenges: List<MobileEmergencyChallenge> = emptyList(),
    val issuedInvites: List<MobileEmergencyInvite> = emptyList(),
    val guardianPasses: List<MobileGuardianPassView> = emptyList(),
    val inspectedRequest: MobileEmergencyRequestInspection? = null,
    val exportedReplyToken: String? = null,
    val generatedOutput: String = "",
    val searchQuery: String = "",
    val selectedCategory: MobileItemType? = null,
    val selectedPersonalFolderId: String? = null,
    val selectedSharedFolderId: String? = null,
    val favoritesOnly: Boolean = false,
    val showTrash: Boolean = false,
    val hasSyncFolder: Boolean = false,
    val syncFolderLabel: String? = null,
    val isBusy: Boolean = false,
    val bannerMessage: String? = null,
    val errorMessage: String? = null,
)

class CoyoteMobileViewModel(app: Application) : AndroidViewModel(app) {
    private val vault: CoyoteMobileVault = CoyoteVaultRuntime.get(app)
    private val _state = MutableStateFlow(CoyoteUiState())
    val state: StateFlow<CoyoteUiState> = _state.asStateFlow()

    private val querySequence = AtomicLong(0L)
    private val activeDocumentPickerDepth = AtomicInteger(0)
    private var searchDebounceJob: Job? = null
    private var totpCountdownJob: Job? = null

    init {
        refresh()
    }

    // --- SAF / Document Picker Auto-Lock Guard ---

    fun beginExternalDocumentPicker() {
        activeDocumentPickerDepth.incrementAndGet()
    }

    fun endExternalDocumentPicker() {
        activeDocumentPickerDepth.updateAndGet { current ->
            if (current > 0) current - 1 else 0
        }
    }

    fun clearExternalDocumentPickerGuard() {
        activeDocumentPickerDepth.set(0)
    }

    fun isExternalDocumentPickerActive(): Boolean = activeDocumentPickerDepth.get() > 0

    // --- Core Refresh, Locking & Paginated Queries ---

    fun refresh() {
        searchDebounceJob?.cancel()
        val seq = querySequence.incrementAndGet()
        viewModelScope.launch {
            val appCtx = getApplication<Application>()
            val current = _state.value
            val queryOpt = current.searchQuery.trim().ifEmpty { null }
            val cat = current.selectedCategory
            val pfId = current.selectedPersonalFolderId
            val sfId = current.selectedSharedFolderId
            val favOnly = current.favoritesOnly
            val showTrash = current.showTrash

            runCatching {
                withContext(Dispatchers.IO) {
                    val st = vault.status()
                    val profileList = runCatching { vault.listProfiles() }.getOrDefault(emptyList())
                    val activeProf = runCatching { vault.activeProfile() }.getOrNull()
                    val folderLabel = SafBlindPoolTransport.savedFolderDisplayName(
                        appCtx,
                        activeProf?.profileId,
                    )
                    val firstPage = if (st.unlocked) {
                        vault.queryItems(
                            searchQuery = queryOpt,
                            category = cat,
                            personalFolderId = pfId,
                            folderId = sfId,
                            favoritesOnly = favOnly,
                            includeTrashed = showTrash,
                            offset = 0u,
                            limit = PAGE_SIZE,
                        )
                    } else {
                        emptyList()
                    }
                    val pFolders = if (st.unlocked) {
                        runCatching { vault.listPersonalFolders() }.getOrDefault(emptyList())
                    } else {
                        emptyList()
                    }
                    val sFolders = if (st.unlocked) {
                        runCatching { vault.listSharedFolders() }.getOrDefault(emptyList())
                    } else {
                        emptyList()
                    }
                    val incidents = if (st.unlocked) {
                        runCatching { vault.listHarvestIncidents() }.getOrDefault(emptyList())
                    } else {
                        emptyList()
                    }
                    val emg = if (st.unlocked) {
                        runCatching { vault.emergencyRecoveryStatus() }.getOrNull()
                    } else {
                        null
                    }
                    val passes = if (st.unlocked) {
                        runCatching { vault.listGuardianPasses() }.getOrDefault(emptyList())
                    } else {
                        emptyList()
                    }
                    val ceremony = runCatching {
                        vault.emergencyRecoveryCeremonyStatus()
                    }.getOrNull()
                    val challenges = if (ceremony?.locatorApplied == true) {
                        runCatching {
                            vault.issueEmergencyShareChallenges()
                        }.getOrDefault(emptyList())
                    } else {
                        emptyList()
                    }
                    RefreshSnapshot(
                        status = st,
                        profiles = profileList,
                        activeProfile = activeProf,
                        syncFolderLabel = folderLabel,
                        items = firstPage,
                        personalFolders = pFolders,
                        sharedFolders = sFolders,
                        harvestIncidents = incidents,
                        emergencyStatus = emg,
                        passes = passes,
                        ceremony = ceremony,
                        challenges = challenges,
                    )
                }
            }.onSuccess { snap ->
                if (seq != querySequence.get()) return@onSuccess
                if (!snap.status.unlocked) {
                    totpCountdownJob?.cancel()
                    totpCountdownJob = null
                }
                _state.update { prev ->
                    prev.copy(
                        status = snap.status,
                        profiles = snap.profiles,
                        activeProfile = snap.activeProfile,
                        items = snap.items,
                        hasMoreItems = snap.status.unlocked && snap.items.size.toUInt() >= PAGE_SIZE,
                        isLoadingMore = false,
                        personalFolders = snap.personalFolders,
                        sharedFolders = snap.sharedFolders,
                        harvestIncidents = snap.harvestIncidents,
                        emergencyStatus = snap.emergencyStatus,
                        guardianPasses = snap.passes,
                        ceremonyStatus = snap.ceremony,
                        ceremonyChallenges = snap.challenges,
                        hasSyncFolder = snap.syncFolderLabel != null,
                        syncFolderLabel = snap.syncFolderLabel,
                        selectedDetail = if (snap.status.unlocked) prev.selectedDetail else null,
                        itemAttachments = if (snap.status.unlocked) prev.itemAttachments else emptyList(),
                        liveTotp = if (snap.status.unlocked) prev.liveTotp else null,
                        viewedRecoveryKit = if (snap.status.unlocked) prev.viewedRecoveryKit else null,
                        lookoutReport = if (snap.status.unlocked) prev.lookoutReport else null,
                    )
                }
            }.onFailure { presentError(it) }
        }
    }

    private fun clearProfileSessionState() {
        searchDebounceJob?.cancel()
        searchDebounceJob = null
        totpCountdownJob?.cancel()
        totpCountdownJob = null
        clearExternalDocumentPickerGuard()
        querySequence.incrementAndGet()
        _state.update {
            it.copy(
                items = emptyList(),
                hasMoreItems = false,
                isLoadingMore = false,
                selectedDetail = null,
                itemAttachments = emptyList(),
                liveTotp = null,
                viewedRecoveryKit = null,
                lookoutReport = null,
                harvestIncidents = emptyList(),
                personalFolders = emptyList(),
                sharedFolders = emptyList(),
                sharedFolderMembers = emptyMap(),
                issuedInvites = emptyList(),
                inspectedRequest = null,
                exportedSharedInviteJson = null,
                exportedReplyToken = null,
                generatedOutput = "",
                emergencyStatus = null,
                guardianPasses = emptyList(),
                searchQuery = "",
                selectedCategory = null,
                selectedPersonalFolderId = null,
                selectedSharedFolderId = null,
                favoritesOnly = false,
                showTrash = false,
            )
        }
    }

    /**
     * Cold-locks `CoyoteMobileVault` without destroying an unacknowledged `createdKit` (which stays
     * protected by `FLAG_SECURE` until the user explicitly confirms offline `CYQ1` storage).
     */
    fun lockNow() {
        vault.lock()
        clearProfileSessionState()
        refresh()
    }

    fun acknowledgeRecoveryKit() {
        _state.update { it.copy(createdKit = null) }
        refresh()
    }

    fun dismissViewedRecoveryKit() {
        _state.update { it.copy(viewedRecoveryKit = null) }
    }

    fun clearBanner() {
        _state.update { it.copy(bannerMessage = null, errorMessage = null) }
    }

    fun setSearchQuery(next: String) {
        _state.update { it.copy(searchQuery = next) }
        searchDebounceJob?.cancel()
        val seq = querySequence.incrementAndGet()
        searchDebounceJob = viewModelScope.launch {
            delay(150L)
            executeQueryPage(reset = true, expectedSeq = seq)
        }
    }

    fun setCategoryFilter(category: MobileItemType?) {
        _state.update { it.copy(selectedCategory = category) }
        triggerImmediateQueryReset()
    }

    fun setFolderFilter(personalFolderId: String?, sharedFolderId: String?) {
        _state.update {
            it.copy(
                selectedPersonalFolderId = personalFolderId,
                selectedSharedFolderId = sharedFolderId,
            )
        }
        triggerImmediateQueryReset()
    }

    fun toggleFavoritesOnly() {
        _state.update { prev ->
            val nextFav = !prev.favoritesOnly
            prev.copy(
                favoritesOnly = nextFav,
                showTrash = if (nextFav) false else prev.showTrash,
            )
        }
        triggerImmediateQueryReset()
    }

    fun toggleTrash() {
        _state.update { prev ->
            val nextTrash = !prev.showTrash
            prev.copy(
                showTrash = nextTrash,
                favoritesOnly = if (nextTrash) false else prev.favoritesOnly,
            )
        }
        triggerImmediateQueryReset()
    }

    fun loadMoreItemsIfNeeded(lastVisibleIndex: Int) {
        val current = _state.value
        if (!current.status.unlocked || !current.hasMoreItems || current.isLoadingMore) {
            return
        }
        val threshold = (current.items.size - 20).coerceAtLeast(0)
        if (lastVisibleIndex < threshold) {
            return
        }
        val seq = querySequence.get()
        viewModelScope.launch {
            executeQueryPage(reset = false, expectedSeq = seq)
        }
    }

    private fun triggerImmediateQueryReset() {
        searchDebounceJob?.cancel()
        val seq = querySequence.incrementAndGet()
        viewModelScope.launch {
            executeQueryPage(reset = true, expectedSeq = seq)
        }
    }

    private suspend fun executeQueryPage(reset: Boolean, expectedSeq: Long) {
        val snapshot = _state.value
        if (!snapshot.status.unlocked) return
        val offset = if (reset) 0u else snapshot.items.size.toUInt()
        if (!reset) {
            _state.update { it.copy(isLoadingMore = true) }
        }
        val queryOpt = snapshot.searchQuery.trim().ifEmpty { null }
        val cat = snapshot.selectedCategory
        val pfId = snapshot.selectedPersonalFolderId
        val sfId = snapshot.selectedSharedFolderId
        val favOnly = snapshot.favoritesOnly
        val showTrash = snapshot.showTrash

        try {
            val page = withContext(Dispatchers.IO) {
                vault.queryItems(
                    searchQuery = queryOpt,
                    category = cat,
                    personalFolderId = pfId,
                    folderId = sfId,
                    favoritesOnly = favOnly,
                    includeTrashed = showTrash,
                    offset = offset,
                    limit = PAGE_SIZE,
                )
            }
            if (expectedSeq != querySequence.get()) return
            _state.update { prev ->
                val merged = if (reset) {
                    page
                } else {
                    val seen = prev.items.asSequence().map { it.itemId }.toHashSet()
                    prev.items + page.filter { it.itemId !in seen }
                }
                prev.copy(
                    items = merged,
                    hasMoreItems = page.size.toUInt() >= PAGE_SIZE,
                    isLoadingMore = false,
                )
            }
        } catch (err: Throwable) {
            if (expectedSeq == querySequence.get()) {
                _state.update { it.copy(isLoadingMore = false) }
                presentError(err)
            }
        }
    }

    fun dismissDetail() {
        totpCountdownJob?.cancel()
        totpCountdownJob = null
        _state.update {
            it.copy(
                selectedDetail = null,
                itemAttachments = emptyList(),
                liveTotp = null,
            )
        }
    }

    // --- Onboarding, Unlock & Post-Distress Shredded Reset ---

    fun clearSavedSyncFolder() {
        val profileId = _state.value.activeProfile?.profileId
        SafBlindPoolTransport.clearSavedTransport(getApplication(), profileId)
        _state.update {
            it.copy(
                hasSyncFolder = false,
                syncFolderLabel = null,
            )
        }
    }

    fun createVault(
        masterPassword: String,
        deviceLabel: String,
        enrollBiometric: Boolean,
        initialTreeUri: Uri?,
    ) {
        val appCtx = getApplication<Application>()
        val priorProfileId = _state.value.activeProfile?.profileId
        runIo {
            val transport = if (initialTreeUri != null) {
                SafBlindPoolTransport(appCtx, initialTreeUri)
            } else if (_state.value.hasSyncFolder) {
                SafBlindPoolTransport.loadSavedTransport(appCtx, priorProfileId)
            } else {
                null
            }
            val created = vault.createVault(
                masterPassword = masterPassword,
                deviceLabel = deviceLabel,
                enrollBiometric = enrollBiometric,
                initialTransport = transport,
            )
            val newPid = runCatching { vault.activeProfile()?.profileId }.getOrNull()
            if (newPid != null) {
                if (initialTreeUri != null) {
                    SafBlindPoolTransport.persistTreeUri(appCtx, initialTreeUri, newPid)
                } else {
                    SafBlindPoolTransport.migrateSavedTransportIfNeeded(appCtx, priorProfileId, newPid)
                }
            }
            _state.update { it.copy(createdKit = created, errorMessage = null) }
        }
    }

    fun connectVaultFolder(
        treeUri: Uri,
        cyq1Code: String,
        masterPassword: String,
        enrollBiometric: Boolean,
    ) {
        val appCtx = getApplication<Application>()
        runIo {
            val transport = SafBlindPoolTransport(appCtx, treeUri)
            val report = vault.connectVaultWithCyq1(
                transport = transport,
                recoveryQrCode = cyq1Code,
                masterPassword = masterPassword,
                enrollBiometric = enrollBiometric,
            )
            val newPid = runCatching { vault.activeProfile()?.profileId }.getOrNull()
            if (newPid != null) {
                SafBlindPoolTransport.persistTreeUri(appCtx, treeUri, newPid)
            }
            _state.update {
                it.copy(
                    bannerMessage = "Paired synced folder (${report.appliedItems} items).",
                    errorMessage = null,
                )
            }
        }
    }

    fun connectVaultProfile(
        displayName: String,
        treeUri: Uri,
        cyq1Code: String,
        masterPassword: String,
        enrollBiometric: Boolean,
    ) {
        val appCtx = getApplication<Application>()
        runIo {
            val transport = SafBlindPoolTransport(appCtx, treeUri)
            val report = vault.connectVaultProfileWithCyq1(
                displayName = displayName,
                transport = transport,
                recoveryQrCode = cyq1Code,
                masterPassword = masterPassword,
                enrollBiometric = enrollBiometric,
            )
            val newPid = runCatching { vault.activeProfile()?.profileId }.getOrNull()
            if (newPid != null) {
                SafBlindPoolTransport.persistTreeUri(appCtx, treeUri, newPid)
            }
            withContext(Dispatchers.Main) {
                clearProfileSessionState()
            }
            _state.update {
                it.copy(
                    bannerMessage = "Paired profile \"$displayName\" (${report.appliedItems} items).",
                    errorMessage = null,
                )
            }
        }
    }

    /**
     * Suppresses `biometricEnrolled` status refresh when `unlockWithPassword` fails while already
     * locked so Distress PIN execution never hides the Biometrics button as a coercion oracle.
     */
    fun unlockWithPassword(password: String) {
        val wasAlreadyLocked = !_state.value.status.unlocked
        runIo(refreshOnFailure = !wasAlreadyLocked) {
            vault.unlockWithPassword(password)
            _state.update { it.copy(errorMessage = null) }
        }
    }

    fun unlockWithBiometric() {
        runIo {
            vault.unlockWithBiometricFast("Unlock Coyote")
            _state.update { it.copy(errorMessage = null) }
        }
    }

    fun resetShreddedVault() {
        runIo {
            vault.resetShreddedLocalVault()
            _state.update {
                it.copy(
                    bannerMessage = "Removed unopenable local cache. You can now pair or create a vault.",
                    errorMessage = null,
                )
            }
        }
    }

    fun resetLocalVaultAuthenticated(masterPassword: String) {
        runIo {
            vault.resetLocalVault(masterPassword)
            _state.update {
                it.copy(
                    createdKit = null,
                    viewedRecoveryKit = null,
                    bannerMessage = "Local vault cache reset.",
                    errorMessage = null,
                )
            }
        }
    }

    // --- Cloud Sync ---

    fun saveSyncFolderAndSync(treeUri: Uri) {
        val appCtx = getApplication<Application>()
        val profileId = _state.value.activeProfile?.profileId
        SafBlindPoolTransport.persistTreeUri(appCtx, treeUri, profileId)
        syncNow()
    }

    fun syncNow() {
        val profileId = _state.value.activeProfile?.profileId
        val transport = SafBlindPoolTransport.loadSavedTransport(getApplication(), profileId) ?: run {
            _state.update { it.copy(errorMessage = "Select a Synced Data Folder first.") }
            return
        }
        runIo {
            val report = vault.syncWithTransport(transport)
            _state.update {
                it.copy(
                    bannerMessage = "Synced (${report.appliedItems} merged, ${report.pushedObjects} pushed).",
                    errorMessage = null,
                )
            }
        }
    }

    // --- All-6-Type Items, Rolling 1s TOTP, Concealed Copy, Trash & Encrypted Files ---

    fun openItemDetail(itemId: String) {
        totpCountdownJob?.cancel()
        totpCountdownJob = null
        runIo(refreshOnFailure = true) {
            val detail = vault.getItemDetail(itemId)
            val files = runCatching {
                vault.listFiles(itemId, detail.trashedAtUnix != null)
            }.getOrDefault(emptyList())
            _state.update {
                it.copy(
                    selectedDetail = detail,
                    itemAttachments = files,
                    liveTotp = null,
                )
            }
        }
    }

    fun revealTotp(itemId: String) {
        runIo {
            val totp = vault.generateTotp(itemId)
            _state.update { it.copy(liveTotp = totp) }
            startTotpCountdown(itemId)
        }
    }

    private fun startTotpCountdown(itemId: String) {
        totpCountdownJob?.cancel()
        totpCountdownJob = viewModelScope.launch {
            while (isActive) {
                delay(1_000L)
                val current = _state.value
                if (!current.status.unlocked || current.selectedDetail?.itemId != itemId) {
                    return@launch
                }
                val live = current.liveTotp ?: return@launch
                if (live.secondsRemaining > 1u) {
                    _state.update {
                        it.copy(
                            liveTotp = live.copy(
                                secondsRemaining = (live.secondsRemaining - 1u).toUShort(),
                            )
                        )
                    }
                } else {
                    try {
                        val refreshed = withContext(Dispatchers.IO) {
                            vault.generateTotp(itemId)
                        }
                        _state.update { it.copy(liveTotp = refreshed) }
                    } catch (err: Throwable) {
                        presentError(err)
                        refresh()
                        return@launch
                    }
                }
            }
        }
    }

    fun copySecretField(itemId: String, field: MobileSecretField, label: String) {
        runIo {
            val secret = vault.getItemSecret(itemId, field)
            withContext(Dispatchers.Main) {
                SensitiveClipboard.copySecret(getApplication(), label, secret)
            }
            _state.update { it.copy(bannerMessage = "$label copied (sensitive, clears in 30s).") }
        }
    }

    fun copyDirectSecret(label: String, secret: String) {
        if (secret.isEmpty()) return
        SensitiveClipboard.copySecret(getApplication(), label, secret)
        _state.update { it.copy(bannerMessage = "$label copied (sensitive, clears in 30s).") }
    }

    fun copyPublicField(label: String, value: String) {
        if (value.isEmpty()) return
        SensitiveClipboard.copyPublicText(getApplication(), label, value)
        _state.update { it.copy(bannerMessage = "$label copied.") }
    }

    fun copyTotp(itemId: String) {
        runIo {
            val totp = vault.generateTotp(itemId)
            withContext(Dispatchers.Main) {
                SensitiveClipboard.copySecret(getApplication(), "Verification Code", totp.code)
            }
            _state.update {
                it.copy(liveTotp = totp, bannerMessage = "2FA code copied (clears in 30s).")
            }
            startTotpCountdown(itemId)
        }
    }

    fun saveUnifiedItem(input: MobileItemInput, onSaved: () -> Unit = {}) {
        val sanitizedUrl = sanitizeOptionalUrl(input.url)
        val sanitizedFields = input.customFields.mapNotNull { field ->
            val label = field.label.trim()
            val cleanVal = if (field.kind == "url") {
                sanitizeOptionalUrl(field.value).orEmpty()
            } else {
                field.value
            }
            if (label.isEmpty() && cleanVal.isEmpty()) {
                null
            } else {
                MobileCustomField(
                    label = label.ifEmpty { "Field" },
                    kind = field.kind,
                    value = cleanVal,
                )
            }
        }
        val cleanInput = input.copy(
            url = sanitizedUrl,
            customFields = sanitizedFields,
        )
        runIo {
            val savedId = vault.saveItem(cleanInput)
            val reopenDetail = if (_state.value.selectedDetail?.itemId == savedId) {
                runCatching { vault.getItemDetail(savedId) }.getOrNull()
            } else {
                null
            }
            _state.update {
                it.copy(
                    selectedDetail = reopenDetail ?: it.selectedDetail,
                    bannerMessage = "Saved encrypted item.",
                    errorMessage = null,
                )
            }
            withContext(Dispatchers.Main) {
                onSaved()
            }
        }
    }

    fun setTrashed(itemId: String, trashed: Boolean) {
        runIo {
            vault.setItemTrashed(itemId, trashed)
            dismissDetail()
            _state.update {
                it.copy(
                    bannerMessage = if (trashed) "Moved item to Trash." else "Restored item.",
                )
            }
        }
    }

    fun deleteItemPermanently(itemId: String) {
        runIo {
            vault.deleteItem(itemId)
            dismissDetail()
            _state.update { it.copy(bannerMessage = "Permanently deleted item.") }
        }
    }

    fun emptyTrashNow() {
        runIo {
            val purged = vault.emptyTrash()
            dismissDetail()
            _state.update { it.copy(bannerMessage = "Emptied Trash ($purged records purged).") }
        }
    }

    fun unshareItemToPersonal(itemId: String, stepUpPassword: String? = null) {
        runIo {
            if (!stepUpPassword.isNullOrEmpty()) {
                vault.authorizeItemStepUpWithPassword(itemId, stepUpPassword)
            }
            vault.unshareItemToPersonal(itemId)
            dismissDetail()
            _state.update {
                it.copy(bannerMessage = "Cloned item to Personal vault and tombstoned shared copy.")
            }
        }
    }

    fun unshareFileToPersonal(fileId: String) {
        runIo {
            vault.unshareFileToPersonal(fileId)
            _state.update {
                it.copy(bannerMessage = "Moved file to Personal vault and tombstoned shared copy.")
            }
        }
    }

    fun authorizeItemStepUpWithPassword(itemId: String, masterPassword: String, onSuccess: () -> Unit = {}) {
        viewModelScope.launch {
            _state.update { it.copy(isBusy = true, errorMessage = null) }
            var succeeded = false
            try {
                withContext(Dispatchers.IO) {
                    vault.authorizeItemStepUpWithPassword(itemId, masterPassword)
                }
                succeeded = true
            } catch (err: Throwable) {
                presentError(err)
            } finally {
                _state.update { it.copy(isBusy = false) }
                refresh()
            }
            if (succeeded) {
                onSuccess()
            }
        }
    }

    fun authorizeItemStepUpWithBiometric(itemId: String, onSuccess: () -> Unit = {}) {
        viewModelScope.launch {
            _state.update { it.copy(isBusy = true, errorMessage = null) }
            var succeeded = false
            try {
                withContext(Dispatchers.IO) {
                    vault.authorizeItemStepUpWithBiometric(itemId)
                }
                succeeded = true
            } catch (err: Throwable) {
                presentError(err)
            } finally {
                _state.update { it.copy(isBusy = false) }
                refresh()
            }
            if (succeeded) {
                onSuccess()
            }
        }
    }

    fun createCoyoteDropForContact(
        itemId: String,
        recipientContactJson: String,
        ttl: MobileCoyoteDropTtl = MobileCoyoteDropTtl.TWENTY_FOUR_HOURS,
        senderNote: String? = null,
        onStepUpRequired: () -> Unit = {},
        onCreated: (MobileCoyoteDropCreated) -> Unit,
    ) {
        viewModelScope.launch {
            _state.update { it.copy(isBusy = true, errorMessage = null) }
            var succeeded = false
            try {
                val created = withContext(Dispatchers.IO) {
                    vault.createCoyoteDropForContact(itemId, recipientContactJson, ttl, senderNote)
                }
                succeeded = true
                _state.update { it.copy(bannerMessage = "Created post-quantum Coyote Drop token.") }
                onCreated(created)
            } catch (err: Throwable) {
                presentError(err)
                if (err is MobileVaultException.StepUpRequired) {
                    onStepUpRequired()
                }
            } finally {
                _state.update { it.copy(isBusy = false) }
                if (succeeded || _state.value.status.unlocked) {
                    refresh()
                }
            }
        }
    }

    fun createCoyoteDropWithPassphrase(
        itemId: String,
        ttl: MobileCoyoteDropTtl = MobileCoyoteDropTtl.TWENTY_FOUR_HOURS,
        senderNote: String? = null,
        onStepUpRequired: () -> Unit = {},
        onCreated: (MobileCoyoteDropCreated) -> Unit,
    ) {
        viewModelScope.launch {
            _state.update { it.copy(isBusy = true, errorMessage = null) }
            var succeeded = false
            try {
                val created = withContext(Dispatchers.IO) {
                    vault.createCoyoteDropWithPassphrase(itemId, ttl, senderNote)
                }
                succeeded = true
                _state.update { it.copy(bannerMessage = "Created passphrase Coyote Drop token.") }
                onCreated(created)
            } catch (err: Throwable) {
                presentError(err)
                if (err is MobileVaultException.StepUpRequired) {
                    onStepUpRequired()
                }
            } finally {
                _state.update { it.copy(isBusy = false) }
                if (succeeded || _state.value.status.unlocked) {
                    refresh()
                }
            }
        }
    }

    fun refreshProfiles() {
        runIo {
            val list = vault.listProfiles()
            val active = vault.activeProfile()
            _state.update { it.copy(profiles = list, activeProfile = active) }
        }
    }

    fun switchProfile(profileId: String) {
        clearProfileSessionState()
        runIo {
            vault.lock()
            val updated = vault.switchProfile(profileId)
            val list = vault.listProfiles()
            val active = vault.activeProfile()
            _state.update {
                it.copy(
                    status = updated,
                    profiles = list,
                    activeProfile = active,
                    bannerMessage = "Switched vault profile.",
                )
            }
        }
    }

    fun renameProfile(profileId: String, newDisplayName: String) {
        runIo {
            vault.renameProfile(profileId, newDisplayName)
            val list = vault.listProfiles()
            val active = vault.activeProfile()
            _state.update { it.copy(profiles = list, activeProfile = active, bannerMessage = "Profile renamed.") }
        }
    }

    fun createVaultProfile(
        displayName: String,
        masterPassword: String,
        deviceLabel: String = "Android",
        enrollBiometric: Boolean = false,
    ) {
        runIo {
            val created = vault.createVaultProfile(
                displayName,
                masterPassword,
                deviceLabel,
                enrollBiometric,
                null,
            )
            withContext(Dispatchers.Main) {
                clearProfileSessionState()
            }
            val st = vault.status()
            val list = vault.listProfiles()
            val active = vault.activeProfile()
            _state.update {
                it.copy(
                    status = st,
                    profiles = list,
                    activeProfile = active,
                    createdKit = created,
                    bannerMessage = "Created vault profile \"$displayName\".",
                )
            }
        }
    }

    fun deleteLocalProfile(
        profileId: String,
        masterPassword: String?,
        confirmShreddedRemoval: Boolean = false,
    ) {
        val appCtx = getApplication<Application>()
        val wasActive = _state.value.activeProfile?.profileId == profileId
        val wasUnlocked = _state.value.status.unlocked
        runIo(refreshOnFailure = wasUnlocked) {
            vault.deleteLocalProfile(profileId, masterPassword, confirmShreddedRemoval)
            SafBlindPoolTransport.clearSavedTransport(appCtx, profileId)
            val list = vault.listProfiles()
            if (list.isEmpty()) {
                SafBlindPoolTransport.clearSavedTransport(appCtx, null)
            }
            if (wasActive || list.isEmpty()) {
                withContext(Dispatchers.Main) {
                    clearProfileSessionState()
                }
            }
            val st = vault.status()
            val active = vault.activeProfile()
            _state.update {
                it.copy(
                    status = st,
                    profiles = list,
                    activeProfile = active,
                    bannerMessage = "Local profile removed. Cloud data folder was not touched.",
                )
            }
        }
    }

    fun autofillQuickSync(maxNewShards: UInt = 16u) {
        val appCtx = getApplication<Application>()
        runIo {
            val profileId = vault.activeProfile()?.profileId
            val transport = SafBlindPoolTransport.loadSavedTransport(appCtx, profileId)
                ?: throw MobileVaultException.InvalidInput("Select a Synced Data Folder first.")
            val report = vault.autofillQuickSync(transport, maxNewShards)
            _state.update { it.copy(bannerMessage = "Synced ${report.pulledObjects} update(s).") }
        }
    }

    fun openCoyoteDrop(
        token: String,
        passphrase: String? = null,
        onOpened: (MobileCoyoteDropOpened) -> Unit,
    ) {
        val shouldRefresh = _state.value.status.unlocked
        runIo(refreshOnFailure = shouldRefresh) {
            val opened = vault.openCoyoteDrop(token, passphrase)
            withContext(Dispatchers.Main) {
                onOpened(opened)
            }
        }
    }

    fun saveOpenedCoyoteDrop(
        opened: MobileCoyoteDropOpened,
        onSaved: (String) -> Unit = {},
    ) {
        runIo {
            val savedId = vault.saveOpenedCoyoteDrop(opened)
            val detail = try {
                vault.getItemDetail(savedId)
            } catch (err: MobileVaultException.HarvestLocked) {
                throw err
            } catch (_: Throwable) {
                null
            }
            val files = detail?.let { d ->
                runCatching { vault.listFiles(savedId, d.trashedAtUnix != null) }
                    .getOrDefault(emptyList())
            }.orEmpty()
            _state.update {
                it.copy(
                    selectedDetail = detail,
                    itemAttachments = files,
                    liveTotp = null,
                    bannerMessage = "Saved Coyote Drop to personal vault.",
                )
            }
            withContext(Dispatchers.Main) {
                onSaved(savedId)
            }
        }
    }

    fun readBoundedUtf8FromUri(
        sourceUri: Uri,
        maxBytes: Int = 192 * 1024,
        onLoaded: (String) -> Unit,
    ) {
        val appCtx = getApplication<Application>()
        viewModelScope.launch {
            _state.update { it.copy(isBusy = true, errorMessage = null) }
            try {
                val text = withContext(Dispatchers.IO) {
                    val bytes = appCtx.contentResolver.openInputStream(sourceUri)?.use { input ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(8_192)
                        var total = 0
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            total += n
                            if (total > maxBytes) {
                                throw MobileVaultException.InvalidInput(
                                    "Selected file exceeds the ${maxBytes / 1024} KiB limit."
                                )
                            }
                            out.write(buf, 0, n)
                        }
                        out.toByteArray()
                    } ?: throw MobileVaultException.InvalidInput("Unable to open selected file.")
                    bytes.toString(Charsets.UTF_8)
                }
                onLoaded(text)
            } catch (err: Throwable) {
                presentError(err)
            } finally {
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun attachFileFromUri(itemId: String, folderId: String?, sourceUri: Uri) {
        val appCtx = getApplication<Application>()
        runIo {
            val resolver = appCtx.contentResolver
            var displayName = "attachment.bin"
            var declaredSize: Long? = null
            resolver.query(sourceUri, null, null, null, null)?.use { cursor ->
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (cursor.moveToFirst()) {
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        displayName = cursor.getString(nameIdx)?.trim()?.ifEmpty { null }
                            ?: displayName
                    }
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        declaredSize = cursor.getLong(sizeIdx)
                    }
                }
            }
            if (declaredSize != null && declaredSize!! > MAX_ATTACHMENT_BYTES.toLong()) {
                throw MobileVaultException.InvalidInput("Encrypted attachments must be 12 MiB or smaller.")
            }
            val mimeType = resolver.getType(sourceUri)?.trim()?.ifEmpty { null }
                ?: "application/octet-stream"
            val bytes = resolver.openInputStream(sourceUri)?.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16_384)
                var total = 0
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    total += read
                    if (total > MAX_ATTACHMENT_BYTES) {
                        buf.fill(0)
                        throw MobileVaultException.InvalidInput(
                            "Encrypted attachments must be 12 MiB or smaller."
                        )
                    }
                    out.write(buf, 0, read)
                }
                buf.fill(0)
                out.toByteArray()
            } ?: throw MobileVaultException.Storage("Unable to read selected attachment file.")

            try {
                vault.addFileBytes(
                    filename = displayName,
                    mimeType = mimeType,
                    bytes = bytes,
                    attachedToItemId = itemId,
                    folderId = folderId,
                )
            } finally {
                bytes.fill(0)
            }

            val includeTrashed = _state.value.selectedDetail?.trashedAtUnix != null
            val updatedFiles = vault.listFiles(itemId, includeTrashed)
            _state.update {
                it.copy(
                    itemAttachments = updatedFiles,
                    bannerMessage = "Encrypted and attached $displayName.",
                )
            }
        }
    }

    fun exportAttachmentToUri(fileId: String, destUri: Uri) {
        val appCtx = getApplication<Application>()
        runIo {
            val plainBytes = vault.getFileBytes(fileId)
            try {
                val out = appCtx.contentResolver.openOutputStream(destUri, "wt")
                    ?: throw MobileVaultException.Storage("Unable to open destination file.")
                out.use { stream ->
                    stream.write(plainBytes)
                    stream.flush()
                }
            } finally {
                plainBytes.fill(0)
            }
            _state.update { it.copy(bannerMessage = "Exported decrypted attachment.") }
        }
    }

    // --- FIDO Passkey Portability (CXF) ---

    fun prepareFidoCxfExport(
        stepUp: MobileStepUpAuth,
        passphrase: String?,
        includeTrashed: Boolean = false,
        onPrepared: (MobileFidoCxfExport) -> Unit,
    ) {
        runIo {
            val cleanPassphrase = passphrase?.ifEmpty { null }
            val nowUnix = System.currentTimeMillis() / 1000L
            val exported = vault.exportFidoCxf(stepUp, cleanPassphrase, includeTrashed, nowUnix)
            withContext(Dispatchers.Main) {
                onPrepared(exported)
            }
        }
    }

    fun writeFidoCxfExportToUri(exported: MobileFidoCxfExport, destUri: Uri) {
        val appCtx = getApplication<Application>()
        runIo {
            val bytes = exported.payload
            try {
                val out = appCtx.contentResolver.openOutputStream(destUri, "wt")
                    ?: throw MobileVaultException.Storage("Unable to open export destination.")
                out.use { stream ->
                    stream.write(bytes)
                    stream.flush()
                }
            } finally {
                bytes.fill(0)
            }
            _state.update {
                it.copy(
                    bannerMessage = if (exported.encrypted) {
                        "Saved encrypted FIDO CXF export (${exported.exportedItems} passkey(s))."
                    } else {
                        "Saved unencrypted FIDO CXF JSON (${exported.exportedItems} passkey(s))."
                    },
                )
            }
        }
    }

    private class ZeroizingByteArrayOutputStream : ByteArrayOutputStream() {
        fun wipeInternalBuffer() {
            buf.fill(0)
            count = 0
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            val prevBuf = buf
            super.write(b, off, len)
            if (buf !== prevBuf) {
                prevBuf.fill(0)
            }
        }
    }

    fun importFidoCxfFromUri(
        sourceUri: Uri,
        passphrase: String?,
        dryRun: Boolean = false,
        onReport: ((MobileFidoCxfImportReport) -> Unit)? = null,
    ) {
        val appCtx = getApplication<Application>()
        runIo {
            val maxBytes = 64 * 1024 * 1024 + 16 * 1024
            val rawBytes = appCtx.contentResolver.openInputStream(sourceUri)?.use { input ->
                val out = ZeroizingByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                try {
                    var total = 0
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        total += read
                        if (total > maxBytes) {
                            throw MobileVaultException.InvalidInput("FIDO CXF file exceeds the 64 MiB limit.")
                        }
                        out.write(buf, 0, read)
                    }
                    out.toByteArray()
                } finally {
                    buf.fill(0)
                    out.wipeInternalBuffer()
                }
            } ?: throw MobileVaultException.Storage("Unable to open selected FIDO CXF file.")
            val report = try {
                val cleanPassphrase = passphrase?.ifEmpty { null }
                val nowUnix = System.currentTimeMillis() / 1000L
                vault.importFidoCxf(rawBytes, cleanPassphrase, dryRun, nowUnix)
            } finally {
                rawBytes.fill(0)
            }
            _state.update {
                it.copy(
                    bannerMessage = if (dryRun) {
                        "Preview: ${report.importedItems} passkey(s) ready (${report.skippedDuplicates} duplicate(s))."
                    } else {
                        "Imported ${report.importedItems} passkey(s) (${report.skippedDuplicates} duplicate(s) skipped)."
                    },
                )
            }
            if (onReport != null) {
                withContext(Dispatchers.Main) {
                    onReport(report)
                }
            }
        }
    }

    fun deleteAttachment(fileId: String, parentItemId: String) {
        runIo {
            vault.deleteFile(fileId)
            val includeTrashed = _state.value.selectedDetail?.trashedAtUnix != null
            val updatedFiles = vault.listFiles(parentItemId, includeTrashed)
            _state.update {
                it.copy(
                    itemAttachments = updatedFiles,
                    bannerMessage = "Deleted encrypted attachment.",
                )
            }
        }
    }

    // --- Generators, SSH Keygen & SimpleLogin Aliases ---

    fun generateQuickPassword(): String =
        runCatching { vault.generatePasswordFull(28u, true, true, true, true) }.getOrDefault("")

    fun generateQuickPassphrase(): String =
        runCatching { vault.generatePassphraseFull(5u, "-", true, true) }.getOrDefault("")

    fun generateStandalonePassword(
        length: Int,
        lowercase: Boolean,
        uppercase: Boolean,
        digits: Boolean,
        symbols: Boolean,
    ) {
        runCatching {
            vault.generatePasswordFull(
                length = length.coerceIn(12, 64).toUByte(),
                lowercase = lowercase,
                uppercase = uppercase,
                digits = digits,
                symbols = symbols,
            )
        }.onSuccess { generated ->
            _state.update { it.copy(generatedOutput = generated, errorMessage = null) }
        }.onFailure { presentError(it) }
    }

    fun generateStandalonePassphrase(
        words: Int,
        separator: String,
        capitalize: Boolean,
        includeNumber: Boolean,
    ) {
        runCatching {
            vault.generatePassphraseFull(
                words = words.coerceIn(4, 12).toUByte(),
                separator = separator.ifEmpty { "-" },
                capitalize = capitalize,
                includeNumber = includeNumber,
            )
        }.onSuccess { generated ->
            _state.update { it.copy(generatedOutput = generated, errorMessage = null) }
        }.onFailure { presentError(it) }
    }

    fun generateStandaloneAlias(kind: MobileAliasKind, note: String?) {
        runIo {
            val alias = vault.createSimpleloginAliasWithKind(
                kind = kind,
                note = note?.trim()?.ifEmpty { null },
            )
            _state.update {
                it.copy(
                    generatedOutput = alias,
                    bannerMessage = "Created SimpleLogin alias.",
                )
            }
        }
    }

    fun createAliasForEditor(
        kind: MobileAliasKind,
        note: String?,
        onCreated: (String) -> Unit,
    ) {
        runIo {
            val alias = vault.createSimpleloginAliasWithKind(
                kind = kind,
                note = note?.trim()?.ifEmpty { null },
            )
            withContext(Dispatchers.Main) {
                onCreated(alias)
            }
            _state.update { it.copy(bannerMessage = "Generated SimpleLogin alias.") }
        }
    }

    fun generateSshKeypairForEditor(
        algorithm: MobileSshKeyAlgorithm,
        comment: String?,
        onGenerated: (MobileSshKeypair) -> Unit,
    ) {
        runIo {
            val pair = vault.generateSshKeypair(
                algorithm = algorithm,
                comment = comment?.trim()?.ifEmpty { null },
            )
            withContext(Dispatchers.Main) {
                onGenerated(pair)
            }
            _state.update { it.copy(bannerMessage = "Generated ${pair.keyType} SSH keypair.") }
        }
    }

    fun configureSimplelogin(apiKey: String?, customBaseUrl: String?) {
        runIo {
            vault.configureSimplelogin(
                apiKey = apiKey?.trim()?.ifEmpty { null },
                customBaseUrl = customBaseUrl?.trim()?.ifEmpty { null },
            )
            _state.update {
                it.copy(
                    bannerMessage = if (apiKey.isNullOrBlank()) {
                        "Cleared SimpleLogin API key."
                    } else {
                        "Saved synced SimpleLogin API key."
                    },
                )
            }
        }
    }

    // --- Lookout Security Audit & Velocity Guard Forensics ---

    fun runLookoutAudit(masterPassword: String) {
        runIo {
            val report = vault.runLookoutAudit(masterPassword)
            _state.update {
                it.copy(
                    lookoutReport = report,
                    bannerMessage = "Lookout audit complete (Score: ${report.healthScore}/100).",
                )
            }
        }
    }

    fun acknowledgeHarvestIncidents(masterPassword: String) {
        runIo {
            vault.acknowledgeHarvestIncident(masterPassword)
            _state.update {
                it.copy(
                    harvestIncidents = emptyList(),
                    bannerMessage = "Acknowledged Velocity Guard forensic alert.",
                )
            }
        }
    }

    // --- Personal & Shared Folders ---

    fun createPersonalFolder(name: String) {
        runIo {
            vault.createPersonalFolder(name.trim())
            _state.update { it.copy(bannerMessage = "Created Personal Folder.") }
        }
    }

    fun renamePersonalFolder(folderId: String, newName: String) {
        runIo {
            vault.renamePersonalFolder(folderId, newName.trim())
            _state.update { it.copy(bannerMessage = "Renamed Personal Folder.") }
        }
    }

    fun deletePersonalFolder(folderId: String) {
        runIo {
            vault.deletePersonalFolder(folderId)
            _state.update { prev ->
                prev.copy(
                    selectedPersonalFolderId = prev.selectedPersonalFolderId
                        ?.takeIf { it != folderId },
                    bannerMessage = "Deleted Personal Folder (items moved to Unfiled).",
                )
            }
        }
    }

    fun createSharedFolder(name: String) {
        runIo {
            vault.createSharedFolder(name.trim())
            _state.update { it.copy(bannerMessage = "Created post-quantum Shared Folder.") }
        }
    }

    fun acceptSharedFolderInvite(inviteJson: String) {
        runIo {
            vault.acceptSharedFolderInviteJson(inviteJson.trim())
            _state.update { it.copy(bannerMessage = "Accepted Shared Folder invite.") }
        }
    }

    fun inviteSharedFolderMember(
        folderId: String,
        memberLabel: String,
        contactCardJson: String,
    ) {
        runIo {
            val inviteJson = vault.inviteSharedFolderMemberJson(
                folderId = folderId,
                memberLabel = memberLabel.trim(),
                contactCardJson = contactCardJson.trim(),
            )
            val members = runCatching {
                vault.listSharedFolderMembers(folderId)
            }.getOrDefault(emptyList())
            _state.update { prev ->
                prev.copy(
                    exportedSharedInviteJson = inviteJson,
                    sharedFolderMembers = prev.sharedFolderMembers + (folderId to members),
                    bannerMessage = "Minted Shared Folder invite for $memberLabel.",
                )
            }
        }
    }

    fun loadSharedFolderMembers(folderId: String) {
        runIo {
            val members = vault.listSharedFolderMembers(folderId)
            _state.update { prev ->
                prev.copy(sharedFolderMembers = prev.sharedFolderMembers + (folderId to members))
            }
        }
    }

    fun revokeSharedFolderMember(
        masterPassword: String,
        folderId: String,
        memberFingerprint: String,
    ) {
        runIo {
            val profileId = vault.activeProfile()?.profileId
            val transport = SafBlindPoolTransport.loadSavedTransport(getApplication(), profileId)
            vault.revokeSharedFolderMember(
                currentMasterPassword = masterPassword,
                folderId = folderId,
                memberFingerprint = memberFingerprint,
                transport = transport,
            )
            val members = runCatching {
                vault.listSharedFolderMembers(folderId)
            }.getOrDefault(emptyList())
            _state.update { prev ->
                prev.copy(
                    sharedFolderMembers = prev.sharedFolderMembers + (folderId to members),
                    bannerMessage = "Revoked member and rotated Shared Folder key epoch.",
                )
            }
        }
    }

    // --- Trusted Contact Emergency Recovery (ADR-036) ---

    fun copyContactCard() {
        runIo {
            val card = vault.exportContactCardJson()
            withContext(Dispatchers.Main) {
                SensitiveClipboard.copyPublicText(getApplication(), "Coyote Contact Card", card)
            }
            _state.update { it.copy(bannerMessage = "Copied canonical .coyote-contact JSON.") }
        }
    }

    fun configureTrustedContacts(
        masterPassword: String,
        ownerDisplayName: String,
        threshold: UByte,
        cooldownHours: UShort,
        verificationQuestion: String?,
        guardians: List<MobileGuardianInput>,
    ) {
        runIo {
            val profileId = vault.activeProfile()?.profileId
            val transport = SafBlindPoolTransport.loadSavedTransport(getApplication(), profileId)
            val invites = vault.configureEmergencyRecovery(
                currentMasterPassword = masterPassword,
                ownerDisplayName = ownerDisplayName.trim(),
                threshold = threshold,
                cooldownHours = cooldownHours,
                verificationQuestion = verificationQuestion?.trim()?.ifEmpty { null },
                guardians = guardians,
                transport = transport,
            )
            _state.update {
                it.copy(
                    issuedInvites = invites,
                    bannerMessage = "Trusted Contact recovery configured.",
                )
            }
        }
    }

    fun disableTrustedContacts(masterPassword: String) {
        runIo {
            val profileId = vault.activeProfile()?.profileId
            val transport = SafBlindPoolTransport.loadSavedTransport(getApplication(), profileId)
            vault.disableEmergencyRecovery(masterPassword, transport)
            _state.update {
                it.copy(
                    issuedInvites = emptyList(),
                    bannerMessage = "Disabled Trusted Contact Emergency Recovery.",
                )
            }
        }
    }

    fun beginTrustedContactRecovery(note: String?) {
        runIo {
            val ceremony = vault.beginEmergencyRecovery(note?.trim()?.ifEmpty { null })
            _state.update {
                it.copy(
                    ceremonyStatus = ceremony,
                    ceremonyChallenges = emptyList(),
                    bannerMessage = "Share your CYER1 token and verify the 4-Word Safety Phrase.",
                )
            }
        }
    }

    fun applyTrustedContactLocator(treeUri: Uri?, locatorToken: String) {
        val appCtx = getApplication<Application>()
        val profileId = _state.value.activeProfile?.profileId
        val transport = if (treeUri != null) {
            SafBlindPoolTransport(appCtx, treeUri)
        } else {
            SafBlindPoolTransport.loadSavedTransport(appCtx, profileId)
        } ?: run {
            _state.update { it.copy(errorMessage = "Select a Synced Data Folder first.") }
            return
        }
        runIo {
            val ceremony = vault.applyEmergencyLocator(transport, locatorToken.trim())
            if (treeUri != null) {
                SafBlindPoolTransport.persistTreeUri(appCtx, treeUri, profileId)
            }
            val challenges = vault.issueEmergencyShareChallenges()
            _state.update {
                it.copy(
                    ceremonyStatus = ceremony,
                    ceremonyChallenges = challenges,
                    bannerMessage = "Emergency Capsule located. Send each contact their CYEC1 ticket.",
                )
            }
        }
    }

    fun collectTrustedContactShare(shareReplyToken: String) {
        runIo {
            val ceremony = vault.collectEmergencyShare(shareReplyToken.trim())
            val challenges = runCatching {
                vault.issueEmergencyShareChallenges()
            }.getOrDefault(emptyList())
            _state.update {
                it.copy(
                    ceremonyStatus = ceremony,
                    ceremonyChallenges = challenges,
                    bannerMessage = if (ceremony.readyToComplete) {
                        "Quorum reached. Choose a new Master Password to finish recovery."
                    } else {
                        "Collected ${ceremony.collectedGuardianIndices.size} of ${ceremony.threshold} shares."
                    },
                )
            }
        }
    }

    fun completeTrustedContactRecovery(
        treeUri: Uri?,
        newMasterPassword: String,
        deviceLabel: String,
        enrollBiometric: Boolean,
    ) {
        val appCtx = getApplication<Application>()
        val profileId = _state.value.activeProfile?.profileId
        val transport = if (treeUri != null) {
            SafBlindPoolTransport(appCtx, treeUri)
        } else {
            SafBlindPoolTransport.loadSavedTransport(appCtx, profileId)
        } ?: run {
            _state.update { it.copy(errorMessage = "Select a Synced Data Folder first.") }
            return
        }
        runIo {
            val recoveredKit = vault.completeEmergencyRecovery(
                transport = transport,
                newMasterPassword = newMasterPassword,
                deviceLabel = deviceLabel,
                enrollBiometric = enrollBiometric,
            )
            val newPid = runCatching { vault.activeProfile()?.profileId }.getOrNull()
            if (newPid != null) {
                if (treeUri != null) {
                    SafBlindPoolTransport.persistTreeUri(appCtx, treeUri, newPid)
                } else {
                    SafBlindPoolTransport.migrateSavedTransportIfNeeded(appCtx, profileId, newPid)
                }
            }
            _state.update {
                it.copy(
                    createdKit = recoveredKit,
                    ceremonyChallenges = emptyList(),
                    bannerMessage = "Emergency recovery cutover complete. Store your new CYQ1 kit!",
                    errorMessage = null,
                )
            }
        }
    }

    fun cancelTrustedContactRecovery() {
        runIo {
            vault.cancelEmergencyRecovery()
            _state.update {
                it.copy(
                    ceremonyStatus = null,
                    ceremonyChallenges = emptyList(),
                    bannerMessage = "Canceled Emergency Recovery ceremony.",
                )
            }
        }
    }

    fun acceptGuardianInvite(token: String) {
        runIo {
            val pass = vault.acceptGuardianInvite(token.trim())
            _state.update {
                it.copy(bannerMessage = "Accepted Contact Pass for ${pass.ownerDisplayName}.")
            }
        }
    }

    fun inspectRequest(token: String) {
        val trimmed = token.trim()
        val info = if (trimmed.isEmpty()) {
            null
        } else {
            runCatching { vault.inspectEmergencyRequest(trimmed) }.getOrNull()
        }
        _state.update { it.copy(inspectedRequest = info) }
    }

    fun startOrExportLocator(passId: String, requestToken: String, masterPassword: String) {
        runIo {
            val reply = vault.startOrApproveGuardianLocator(
                passId = passId,
                requestToken = requestToken.trim(),
                currentMasterPassword = masterPassword,
            )
            _state.update {
                it.copy(
                    exportedReplyToken = reply,
                    bannerMessage = if (reply == null) {
                        "Waiting-period timer started."
                    } else {
                        "Step-1 CYEL1 Locator Token ready."
                    },
                )
            }
        }
    }

    fun approveShareChallenge(
        passId: String,
        challengeToken: String,
        masterPassword: String,
        requestToken: String?,
    ) {
        runIo {
            val reply = vault.approveGuardianShare(
                passId = passId,
                challengeToken = challengeToken.trim(),
                currentMasterPassword = masterPassword,
                requestToken = requestToken?.trim()?.ifEmpty { null },
            )
            _state.update {
                it.copy(
                    exportedReplyToken = reply,
                    bannerMessage = "Step-2 CYRS1 Share Reply ready.",
                )
            }
        }
    }

    fun cancelGuardianClaim(passId: String) {
        runIo {
            vault.cancelGuardianClaim(passId)
            _state.update { it.copy(bannerMessage = "Canceled active recovery claim.") }
        }
    }

    fun deleteGuardianPass(passId: String) {
        runIo {
            vault.deleteGuardianPass(passId)
            _state.update { it.copy(bannerMessage = "Deleted Trusted Contact Pass.") }
        }
    }

    // --- Biometrics, Distress PIN, Master Password & CYQ1 Kit Lifecycle ---

    fun enrollBiometrics(masterPassword: String, deviceLabel: String) {
        runIo {
            vault.enrollBiometricAutofill(
                currentMasterPassword = masterPassword,
                deviceLabel = deviceLabel.trim().ifEmpty { "Android Biometrics" },
            )
            _state.update { it.copy(bannerMessage = "Enabled hardware Biometric AutoFill.") }
        }
    }

    fun revokeBiometrics(masterPassword: String) {
        runIo {
            vault.revokeBiometricAutofill(masterPassword)
            _state.update { it.copy(bannerMessage = "Disabled Biometric AutoFill.") }
        }
    }

    fun setDistressPin(masterPassword: String, distressPin: String) {
        runIo {
            vault.setDistressPin(masterPassword, distressPin)
            _state.update { it.copy(bannerMessage = "Emergency Distress PIN configured.") }
        }
    }

    fun verifyDistressPin(candidatePin: String) {
        runIo {
            val matched = vault.verifyDistressPin(candidatePin)
            _state.update {
                it.copy(
                    bannerMessage = if (matched) {
                        "Verified: candidate matches your enrolled Distress PIN (non-destructive check)."
                    } else {
                        "Candidate did NOT match any enrolled Distress PIN."
                    },
                )
            }
        }
    }

    fun clearDistressPin(masterPassword: String) {
        runIo {
            vault.clearDistressPin(masterPassword)
            _state.update { it.copy(bannerMessage = "Cleared Emergency Distress PIN.") }
        }
    }

    fun viewRecoveryKit(masterPassword: String) {
        runIo {
            val kit = vault.exportRecoveryKit(masterPassword)
            _state.update { it.copy(viewedRecoveryKit = kit) }
        }
    }

    fun rotateRecoveryKit(masterPassword: String) {
        runIo {
            val profileId = vault.activeProfile()?.profileId
            val transport = SafBlindPoolTransport.loadSavedTransport(getApplication(), profileId)
            val rotated = vault.rotateRecoveryKit(masterPassword, transport)
            _state.update {
                it.copy(
                    viewedRecoveryKit = rotated,
                    bannerMessage = "Rotated CYQ1 Recovery Kit and blind channel.",
                )
            }
        }
    }

    fun rotateMasterPassword(currentMasterPassword: String, newMasterPassword: String) {
        runIo {
            val profileId = vault.activeProfile()?.profileId
            val transport = SafBlindPoolTransport.loadSavedTransport(getApplication(), profileId)
            vault.rotateMasterPassword(currentMasterPassword, newMasterPassword, transport)
            _state.update {
                it.copy(
                    bannerMessage = "Rotated Master Password (your printed CYQ1 kit remains valid).",
                )
            }
        }
    }

    // --- Helpers ---

    private fun sanitizeOptionalUrl(raw: String?): String? {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty() ||
            trimmed.equals("https://", ignoreCase = true) ||
            trimmed.equals("http://", ignoreCase = true)
        ) {
            return null
        }
        return trimmed
    }

    private fun runIo(refreshOnFailure: Boolean = true, block: suspend () -> Unit) {
        viewModelScope.launch {
            _state.update { it.copy(isBusy = true, errorMessage = null) }
            var succeeded = false
            try {
                withContext(Dispatchers.IO) { block() }
                succeeded = true
            } catch (err: Throwable) {
                presentError(err)
            } finally {
                _state.update { it.copy(isBusy = false) }
                if (succeeded || refreshOnFailure) {
                    refresh()
                }
            }
        }
    }

    private fun presentError(err: Throwable) {
        if (err is MobileVaultException.HarvestLocked) {
            SensitiveClipboard.clearNow(getApplication())
            totpCountdownJob?.cancel()
            totpCountdownJob = null
            _state.update {
                it.copy(
                    selectedDetail = null,
                    itemAttachments = emptyList(),
                    liveTotp = null,
                    viewedRecoveryKit = null,
                )
            }
        }
        val msg = when (err) {
            is MobileVaultException.AuthenticationFailed ->
                "Authentication failed. Verify your credentials."
            is MobileVaultException.HarvestLocked ->
                "Rapid secret reads tripped Velocity Guard. Unlock with your Master Password."
            is MobileVaultException.StepUpRequired ->
                "Step-Up authentication is required before accessing or modifying this item."
            is MobileVaultException.InvalidInput -> err.reason
            is MobileVaultException.NotFound -> "Requested record was not found."
            is MobileVaultException.UpdateRequired ->
                "Update Coyote to support ${err.objectBytes}-byte sync objects."
            is MobileVaultException.Storage -> err.reason
            is MobileVaultException.Network -> err.reason
            else -> err.message ?: "Unexpected mobile controller error."
        }
        _state.update { it.copy(errorMessage = msg) }
    }

    private data class RefreshSnapshot(
        val status: MobileVaultStatus,
        val profiles: List<MobileProfileSummary>,
        val activeProfile: MobileProfileSummary?,
        val syncFolderLabel: String?,
        val items: List<MobileItemSummary>,
        val personalFolders: List<MobilePersonalFolderView>,
        val sharedFolders: List<MobileSharedFolderView>,
        val harvestIncidents: List<MobileHarvestIncidentView>,
        val emergencyStatus: MobileEmergencyStatus?,
        val passes: List<MobileGuardianPassView>,
        val ceremony: MobileEmergencyCeremonyStatus?,
        val challenges: List<MobileEmergencyChallenge>,
    )

    companion object {
        private val PAGE_SIZE: UInt = 200u
        private const val MAX_ATTACHMENT_BYTES: Int = 12 * 1024 * 1024
    }
}
