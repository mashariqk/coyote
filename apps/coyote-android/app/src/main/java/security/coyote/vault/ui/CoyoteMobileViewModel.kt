// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Process-wide `CoyoteMobileVault` handle and Jetpack Compose `ViewModel` delegating 100% of
// cryptographic, sync, autofill, Velocity Guard, Distress PIN, and recovery operations to Rust
// (`crates/vault-uniffi`) on `Dispatchers.IO`.

package security.coyote.vault.ui

import android.app.Application
import android.content.Context
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import security.coyote.vault.security.AndroidKeystoreStore
import security.coyote.vault.security.SensitiveClipboard
import security.coyote.vault.sync.SafBlindPoolTransport
import uniffi.coyote_mobile.CoyoteMobileVault
import uniffi.coyote_mobile.MobileEmergencyCeremonyStatus
import uniffi.coyote_mobile.MobileEmergencyChallenge
import uniffi.coyote_mobile.MobileEmergencyInvite
import uniffi.coyote_mobile.MobileEmergencyRequestInspection
import uniffi.coyote_mobile.MobileEmergencyStatus
import uniffi.coyote_mobile.MobileGuardianInput
import uniffi.coyote_mobile.MobileGuardianPassView
import uniffi.coyote_mobile.MobileItemSummary
import uniffi.coyote_mobile.MobileLoginDetail
import uniffi.coyote_mobile.MobileSecretField
import uniffi.coyote_mobile.MobileTotpCode
import uniffi.coyote_mobile.MobileVaultCreated
import uniffi.coyote_mobile.MobileVaultException
import uniffi.coyote_mobile.MobileVaultStatus
import java.io.File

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
    ),
    val items: List<MobileItemSummary> = emptyList(),
    val selectedDetail: MobileLoginDetail? = null,
    val liveTotp: MobileTotpCode? = null,
    val createdKit: MobileVaultCreated? = null,
    val emergencyStatus: MobileEmergencyStatus? = null,
    val ceremonyStatus: MobileEmergencyCeremonyStatus? = null,
    val ceremonyChallenges: List<MobileEmergencyChallenge> = emptyList(),
    val issuedInvites: List<MobileEmergencyInvite> = emptyList(),
    val guardianPasses: List<MobileGuardianPassView> = emptyList(),
    val inspectedRequest: MobileEmergencyRequestInspection? = null,
    val exportedReplyToken: String? = null,
    val searchQuery: String = "",
    val showTrash: Boolean = false,
    val hasSyncFolder: Boolean = false,
    val isBusy: Boolean = false,
    val bannerMessage: String? = null,
    val errorMessage: String? = null,
)

class CoyoteMobileViewModel(app: Application) : AndroidViewModel(app) {
    private val vault: CoyoteMobileVault = CoyoteVaultRuntime.get(app)
    private val _state = MutableStateFlow(CoyoteUiState())
    val state: StateFlow<CoyoteUiState> = _state.asStateFlow()

    init {
        refresh()
    }

    fun refresh() {
        viewModelScope.launch {
            val appCtx = getApplication<Application>()
            val hasSaf = SafBlindPoolTransport.loadSavedTransport(appCtx) != null
            val query = _state.value.searchQuery.trim().ifEmpty { null }
            val showTrash = _state.value.showTrash
            runCatching {
                withContext(Dispatchers.IO) {
                    val st = vault.status()
                    val list = if (st.unlocked) {
                        vault.queryItems(
                            searchQuery = query,
                            category = null,
                            favoritesOnly = false,
                            includeTrashed = showTrash,
                            offset = 0u,
                            limit = 200u,
                        )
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
                    RefreshSnapshot(st, list, emg, passes, ceremony)
                }
            }.onSuccess { snap ->
                _state.update {
                    it.copy(
                        status = snap.status,
                        items = snap.items,
                        emergencyStatus = snap.emergencyStatus,
                        guardianPasses = snap.passes,
                        ceremonyStatus = snap.ceremony,
                        hasSyncFolder = hasSaf,
                        selectedDetail = if (snap.status.unlocked) it.selectedDetail else null,
                        liveTotp = if (snap.status.unlocked) it.liveTotp else null,
                    )
                }
            }.onFailure { presentError(it) }
        }
    }

    fun lockNow() {
        vault.lock()
        _state.update {
            it.copy(
                selectedDetail = null,
                liveTotp = null,
                createdKit = null,
            )
        }
        refresh()
    }

    fun acknowledgeRecoveryKit() {
        _state.update { it.copy(createdKit = null) }
        refresh()
    }

    fun setSearchQuery(next: String) {
        _state.update { it.copy(searchQuery = next) }
        refresh()
    }

    fun toggleTrash() {
        _state.update { it.copy(showTrash = !it.showTrash) }
        refresh()
    }

    fun dismissDetail() {
        _state.update { it.copy(selectedDetail = null, liveTotp = null) }
    }

    fun createVault(masterPassword: String, deviceLabel: String, enrollBiometric: Boolean) {
        runIo {
            val transport = SafBlindPoolTransport.loadSavedTransport(getApplication())
            val created = vault.createVault(
                masterPassword = masterPassword,
                deviceLabel = deviceLabel,
                enrollBiometric = enrollBiometric,
                initialTransport = transport,
            )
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
        SafBlindPoolTransport.persistTreeUri(appCtx, treeUri)
        runIo {
            val transport = SafBlindPoolTransport(appCtx, treeUri)
            val report = vault.connectVaultWithCyq1(
                transport = transport,
                recoveryQrCode = cyq1Code,
                masterPassword = masterPassword,
                enrollBiometric = enrollBiometric,
            )
            _state.update {
                it.copy(
                    bannerMessage = "Paired synced folder (${report.appliedItems} items).",
                    errorMessage = null,
                )
            }
        }
    }

    fun saveSyncFolderAndSync(treeUri: Uri) {
        val appCtx = getApplication<Application>()
        SafBlindPoolTransport.persistTreeUri(appCtx, treeUri)
        syncNow()
    }

    fun syncNow() {
        val transport = SafBlindPoolTransport.loadSavedTransport(getApplication()) ?: run {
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

    /**
     * Opens a single item detail view (`1` Velocity Guard slot) without eagerly calling `generateTotp`.
     */
    fun openItemDetail(itemId: String) {
        runIo {
            val detail = vault.getLoginDetail(itemId)
            _state.update { it.copy(selectedDetail = detail, liveTotp = null) }
        }
    }

    /**
     * Explicitly reveals the live 2FA verification code only when tapped by the user.
     */
    fun revealTotp(itemId: String) {
        runIo {
            val totp = vault.generateTotp(itemId)
            _state.update { it.copy(liveTotp = totp) }
        }
    }

    fun copyPassword(itemId: String) {
        runIo {
            val secret = vault.getItemSecret(itemId, MobileSecretField.PasswordOrPrimary)
            withContext(Dispatchers.Main) {
                SensitiveClipboard.copySecret(getApplication(), "Password", secret)
            }
            _state.update { it.copy(bannerMessage = "Password copied (sensitive, clears in 30s).") }
        }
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
        }
    }

    fun saveLogin(
        itemId: String?,
        title: String,
        username: String,
        password: String,
        url: String?,
        totpUri: String?,
        notes: String?,
        favorite: Boolean,
        tagsCsv: String,
    ) {
        val tags = tagsCsv.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        runIo {
            vault.saveLogin(
                itemId = itemId,
                title = title,
                username = username,
                password = password,
                url = url,
                totpUri = totpUri?.trim()?.ifEmpty { null },
                preserveExistingTotp = totpUri.isNullOrBlank() && itemId != null,
                notes = notes,
                favorite = favorite,
                tags = tags,
            )
            _state.update { it.copy(bannerMessage = "Saved encrypted item.") }
        }
    }

    fun setTrashed(itemId: String, trashed: Boolean) {
        runIo {
            vault.setItemTrashed(itemId, trashed)
            _state.update { it.copy(selectedDetail = null, liveTotp = null) }
        }
    }

    fun generatePassword(): String =
        runCatching { vault.generatePassword(28u, true, true, true) }.getOrDefault("")

    fun generatePassphrase(): String =
        runCatching { vault.generatePassphrase(5u, true, true) }.getOrDefault("")

    fun copyContactCard() {
        runIo {
            val card = vault.exportContactCardJson(null)
            withContext(Dispatchers.Main) {
                SensitiveClipboard.copyPublicText(getApplication(), "Coyote Contact Card", card)
            }
            _state.update { it.copy(bannerMessage = "Copied .coyote-contact JSON.") }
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
            val transport = SafBlindPoolTransport.loadSavedTransport(getApplication())
            val invites = vault.configureEmergencyRecovery(
                currentMasterPassword = masterPassword,
                ownerDisplayName = ownerDisplayName,
                threshold = threshold,
                cooldownHours = cooldownHours,
                verificationQuestion = verificationQuestion,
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

    fun beginTrustedContactRecovery(note: String?) {
        runIo {
            val ceremony = vault.beginEmergencyRecovery(note)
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
        if (treeUri != null) {
            SafBlindPoolTransport.persistTreeUri(appCtx, treeUri)
        }
        val transport = SafBlindPoolTransport.loadSavedTransport(appCtx) ?: run {
            _state.update { it.copy(errorMessage = "Select a Synced Data Folder first.") }
            return
        }
        runIo {
            val ceremony = vault.applyEmergencyLocator(transport, locatorToken)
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
            val ceremony = vault.collectEmergencyShare(shareReplyToken)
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
        newMasterPassword: String,
        deviceLabel: String,
        enrollBiometric: Boolean,
    ) {
        val transport = SafBlindPoolTransport.loadSavedTransport(getApplication()) ?: run {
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
            _state.update {
                it.copy(
                    createdKit = recoveredKit,
                    ceremonyChallenges = emptyList(),
                    errorMessage = null,
                )
            }
        }
    }

    fun acceptGuardianInvite(token: String) {
        runIo {
            val pass = vault.acceptGuardianInvite(token)
            _state.update {
                it.copy(bannerMessage = "Accepted Contact Pass for ${pass.ownerDisplayName}.")
            }
        }
    }

    fun inspectRequest(token: String) {
        val info = runCatching { vault.inspectEmergencyRequest(token) }.getOrNull()
        _state.update { it.copy(inspectedRequest = info) }
    }

    fun startOrExportLocator(passId: String, requestToken: String, masterPassword: String) {
        runIo {
            val reply = vault.startOrApproveGuardianLocator(passId, requestToken, masterPassword)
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

    fun approveShareChallenge(passId: String, challengeToken: String, masterPassword: String) {
        runIo {
            val reply = vault.approveGuardianShare(passId, challengeToken, masterPassword)
            _state.update {
                it.copy(
                    exportedReplyToken = reply,
                    bannerMessage = "Step-2 CYRS1 Share Reply ready.",
                )
            }
        }
    }

    fun setDistressPin(masterPassword: String, distressPin: String) {
        runIo {
            vault.setDistressPin(masterPassword, distressPin)
            _state.update { it.copy(bannerMessage = "Emergency Distress PIN configured.") }
        }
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
            _state.update { it.copy(selectedDetail = null, liveTotp = null) }
        }
        val msg = when (err) {
            is MobileVaultException.AuthenticationFailed ->
                "Authentication failed. Verify your credentials."
            is MobileVaultException.HarvestLocked ->
                "Rapid secret reads tripped Velocity Guard. Unlock with your Master Password."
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
        val items: List<MobileItemSummary>,
        val emergencyStatus: MobileEmergencyStatus?,
        val passes: List<MobileGuardianPassView>,
        val ceremony: MobileEmergencyCeremonyStatus?,
    )
}
